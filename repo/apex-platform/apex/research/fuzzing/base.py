"""Fuzzing primitives: targets, adapters, isolated execution and result models."""
from __future__ import annotations
import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

MAX_FUZZ_SECONDS = 900
DEFAULT_MEMORY_MB = 1024


class FuzzSafetyError(ValueError):
    """Raised when a fuzz request is not an authorized local/isolated target."""


@dataclass
class FuzzTarget:
    path: str                       # local harness or binary; never a URL
    language: str = ""
    adapter: str = ""
    args: list[str] = field(default_factory=list)
    corpus_dir: str = ""
    seed: int = 0

    def validate(self) -> None:
        p = self.path
        if re.match(r"^[a-z]+://", p, re.I):
            raise FuzzSafetyError("fuzzing only runs against local harnesses/binaries, never URLs or production services")
        if not Path(p).exists():
            raise FuzzSafetyError(f"target does not exist: {p}")
        if Path(p).resolve().is_relative_to(Path("/proc")):
            raise FuzzSafetyError("refusing to fuzz /proc")


@dataclass
class FuzzRunConfig:
    target: FuzzTarget
    max_seconds: int = 60
    memory_mb: int = DEFAULT_MEMORY_MB
    cpu_seconds: int = 120
    timeout_grace: int = 15
    workdir: str = ""
    artifact_prefix: str = ""
    extra_args: list[str] = field(default_factory=list)
    allow_network: bool = False

    def validate(self) -> None:
        self.target.validate()
        if not (1 <= self.max_seconds <= MAX_FUZZ_SECONDS):
            raise FuzzSafetyError(f"max_seconds must be 1..{MAX_FUZZ_SECONDS}; uncontrolled fuzzing is not permitted")
        if not (64 <= self.memory_mb <= 16384):
            raise FuzzSafetyError("memory_mb must be 64..16384")
        if self.cpu_seconds > MAX_FUZZ_SECONDS * 2:
            raise FuzzSafetyError("cpu_seconds too large")


@dataclass
class ProcResult:
    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    signal: int | None = None


@dataclass
class CrashArtifact:
    path: str
    sha256: str
    size: int
    signal: int | None = None
    stack: str = ""
    input_preview: str = ""
    kind: str = "crash"


@dataclass
class FuzzResult:
    adapter: str
    available: bool
    command: list[str] = field(default_factory=list)
    exit_code: int | None = None
    timed_out: bool = False
    duration: float = 0.0
    stats: dict = field(default_factory=dict)
    crashes: list[CrashArtifact] = field(default_factory=list)
    stdout_tail: str = ""
    stderr_tail: str = ""
    error: str = ""
    isolated: bool = True
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "adapter": self.adapter, "available": self.available, "command": self.command,
            "exit_code": self.exit_code, "timed_out": self.timed_out, "duration": round(self.duration, 2),
            "stats": self.stats, "crashes": [c.__dict__ for c in self.crashes],
            "stdout_tail": self.stdout_tail[-2000:], "stderr_tail": self.stderr_tail[-2000:],
            "error": self.error, "isolated": self.isolated, "metadata": self.metadata,
        }


def _limits(cpu_seconds: int, memory_mb: int):
    def apply() -> None:  # pragma: no cover - runs in the child process
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
            b = memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (b, b))
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
            resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except Exception:
            pass
    return apply


def _network_namespace_prefix(allow_network: bool) -> list[str]:
    """Best-effort network isolation when unshare is available.

    Container deployments must still enforce egress policy; this is defence in
    depth, not a guarantee. Set APEX_FUZZ_NETNS=0 to disable the prefix.
    """
    if allow_network or os.environ.get("APEX_FUZZ_NETNS", "1") == "0":
        return []
    exe = shutil.which("unshare")
    if not exe:
        return []
    try:
        r = subprocess.run([exe, "--net", "true"], capture_output=True, timeout=5)
        if r.returncode == 0:
            return [exe, "--net", "--"]
    except Exception:
        return []
    return []


def run_isolated(cmd: list[str], *, cwd: str, timeout: float, cpu_seconds: int, memory_mb: int,
                 allow_network: bool = False, env_extra: dict[str, str] | None = None) -> ProcResult:
    """Run a command in a resource-limited, separate process group.

    The child gets CPU, address-space, file-descriptor and process limits, a
    clean environment and its own session so the whole group can be killed.
    """
    workdir = Path(cwd).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "HOME": str(workdir),
        "TMPDIR": str(workdir / "tmp"),
        "PYTHONHASHSEED": "0",
    }
    (workdir / "tmp").mkdir(exist_ok=True)
    if env_extra:
        env.update(env_extra)
    full = _network_namespace_prefix(allow_network) + cmd
    start = time.time()
    try:
        p = subprocess.Popen(full, cwd=str(workdir), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, errors="replace", start_new_session=True,
                             preexec_fn=_limits(cpu_seconds, memory_mb) if os.name == "posix" else None,
                             stdin=subprocess.DEVNULL)
    except FileNotFoundError as e:
        return ProcResult(full, 127, "", str(e), 0.0)
    timed_out = False
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except Exception:
            p.kill()
        out, err = p.communicate()
    dur = time.time() - start
    return ProcResult(full, p.returncode, out or "", err or "", dur, timed_out,
                      signal=-p.returncode if p.returncode is not None and p.returncode < 0 else None)


class FuzzAdapter(Protocol):
    name: str
    language: str

    def available(self) -> bool: ...
    def build(self, cfg: FuzzRunConfig) -> list[str]: ...
    def parse(self, res: ProcResult, cfg: FuzzRunConfig) -> FuzzResult: ...
