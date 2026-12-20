"""Plugin registry lifecycle and capability-gated execution (no third-party code is loaded).

Trust paths:
  install_builtin      first-party Python, registered by APEX code only
  install_declarative  data-only rule, must pass the rule linter; starts quarantined
  install_external     records an out-of-process plugin; ALWAYS quarantined, never executed here
                       (the isolated worker runtime is not implemented in this release)
Plugins never receive ScanContext, sockets, httpx or subprocess: only a Facade that exposes the
capabilities the manifest declares, and every facade call checks the emergency stop first.
"""
from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import time
from typing import Any, Callable

from ..rules import dsl
from ..security.redact import redact, redact_text
from .manifest import (MODES, Manifest, ManifestError, compatibility, validate_options, APEX_VERSION)

FORBIDDEN_IMPORTS = {"socket", "ssl", "http", "urllib", "urllib3", "httpx", "requests", "aiohttp", "subprocess",
                     "ctypes", "multiprocessing", "importlib", "pickle", "marshal", "shutil", "ftplib", "smtplib", "telnetlib"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "open", "input", "breakpoint"}
EMITTABLE_STATES = {"POTENTIAL", "INFORMATIONAL", "RESEARCH_CANDIDATE"}


class CapabilityDenied(Exception):
    pass


class PluginStopped(Exception):
    """Raised inside a plugin when the emergency stop is active."""


class LifecycleError(Exception):
    pass


def lint_source(src: str) -> list[str]:
    """Static guard for first-party plugin modules. Defence in depth, not a sandbox."""
    problems = []
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [f"syntax error: {e}"]
    for n in ast.walk(tree):
        names = []
        if isinstance(n, ast.Import):
            names = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            names = [n.module or ""]
        for nm in names:
            if nm.split(".")[0] in FORBIDDEN_IMPORTS:
                problems.append(f"line {n.lineno}: forbidden import {nm}")
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in FORBIDDEN_CALLS:
            problems.append(f"line {n.lineno}: forbidden call {n.func.id}()")
        if isinstance(n, ast.Attribute) and n.attr in ("system", "popen") and isinstance(n.value, ast.Name) and n.value.id == "os":
            problems.append(f"line {n.lineno}: forbidden os.{n.attr}")
    return problems


class Facade:
    """The only object a plugin receives. Capabilities map to injected, scope-enforced callables."""

    def __init__(self, manifest: Manifest, *, stop: Callable[[], bool], http_get=None, observed=None,
                 source_files=None, scan_id: str | None = None, clock=time.time):
        self._m, self._stop, self._clock = manifest, stop, clock
        self._granted = set(manifest.capabilities)
        self._impl = {"http.read": http_get, "observed": observed, "source.read": source_files}
        self.scan_id = scan_id
        self.findings: list[dict] = []
        self.calls = 0

    def _gate(self, cap: str) -> None:
        if self._stop():
            raise PluginStopped("emergency stop active")
        if cap not in self._granted:
            raise CapabilityDenied(f"capability {cap!r} not granted to {self._m.id}")
        self.calls += 1

    async def http_get(self, url: str):
        self._gate("http.read")
        fn = self._impl["http.read"]
        if fn is None:
            raise CapabilityDenied("http client not provided for this run")
        return await fn(url)          # injected callable = scope/budget-enforced ScopedClient wrapper

    def observed_responses(self) -> list[dict]:
        self._gate("http.read")
        fn = self._impl["observed"]
        return list(fn()) if fn else []

    def source_files(self) -> list[dict]:
        self._gate("source.read")
        fn = self._impl["source.read"]
        return list(fn()) if fn else []

    def emit_finding(self, f: dict) -> None:
        """Plugins may only propose findings. State is capped; central verify()/FindingStore decide the rest."""
        self._gate("finding.emit")
        need = ("rule_id", "title", "asset", "evidence", "detection_method", "confidence", "limitations", "remediation")
        missing = [k for k in need if not f.get(k)]
        if missing:
            raise ValueError(f"finding missing required fields: {missing}")
        if f["rule_id"] not in self._m.tests:
            raise ValueError("rule_id is not declared in the manifest tests")
        state = f.get("state", "POTENTIAL")
        if state not in EMITTABLE_STATES:
            raise CapabilityDenied(f"plugins may not set state {state!r}; central verification decides")
        if f["confidence"] not in ("low", "medium", "high"):
            raise ValueError("confidence must be low|medium|high")
        rec = redact(dict(f))
        rec.update({"state": state, "plugin_id": self._m.id, "plugin_version": self._m.version,
                    "scan_id": self.scan_id, "observed_at": self._clock(), "origin": "plugin"})
        self.findings.append(rec)


class PluginRegistry:
    def __init__(self, apex_version: str = APEX_VERSION, audit: Callable[..., None] | None = None):
        self.apex_version = apex_version
        self._audit = audit or (lambda *a, **k: None)
        self._items: dict[str, dict] = {}

    # -------------------------------------------------------------- install
    def _put(self, m: Manifest, impl, status: str, reason: str, actor) -> dict:
        cur = self._items.get(m.id)
        history = []
        if cur:
            if cur["manifest"].version == m.version:
                raise LifecycleError(f"{m.id}@{m.version} already installed")
            if _vt(cur["manifest"].version) > _vt(m.version):
                raise LifecycleError("downgrade is only possible through rollback()")
            history = cur["history"] + [cur]   # an upgrade never stays enabled: status is reset below
        ok, why = compatibility(m, self.apex_version)
        if not ok:
            status, reason = "incompatible", why
        rec = {"manifest": m, "impl": impl, "status": status, "reason": reason, "history": history, "options": {}}
        self._items[m.id] = rec
        self._audit("plugin.installed", plugin=m.id, version=m.version, status=status, actor=_uid(actor))
        return rec

    def install_builtin(self, m: Manifest, impl, *, actor=None) -> dict:
        if m.plugin_type != "builtin":
            raise LifecycleError("install_builtin requires pluginType builtin")
        return self._put(m, impl, "disabled", "first-party module installed; enable to use", actor)

    def install_declarative(self, m: Manifest, rule: dict, *, actor=None) -> dict:
        if m.plugin_type != "declarative_rule":
            raise LifecycleError("install_declarative requires pluginType declarative_rule")
        if m.checksum_sha256:
            digest = hashlib.sha256(json.dumps(rule, sort_keys=True).encode()).hexdigest()
            if digest != m.checksum_sha256:
                raise LifecycleError("rule checksum does not match manifest")
        return self._put(m, rule, "quarantined", "new third-party rule: validate and release from quarantine", actor)

    def install_external(self, m: Manifest, *, actor=None) -> dict:
        if m.plugin_type == "builtin":
            raise LifecycleError("external packages may not claim pluginType builtin")
        return self._put(m, None, "quarantined",
                         "isolated worker runtime is not implemented; plugin cannot execute", actor)

    # ------------------------------------------------------------ lifecycle
    def _get(self, pid: str) -> dict:
        if pid not in self._items:
            raise LifecycleError(f"unknown plugin {pid!r}")
        return self._items[pid]

    def _admin(self, actor) -> None:
        if actor is None or not actor.can("plugin:manage"):
            raise LifecycleError("plugin:manage permission required")

    def enable(self, pid: str, actor, options: dict | None = None) -> dict:
        self._admin(actor)
        r = self._get(pid)
        m = r["manifest"]
        if r["status"] in ("quarantined", "incompatible", "failed", "deprecated"):
            raise LifecycleError(f"cannot enable a plugin in status {r['status']}: {r['reason']}")
        if m.plugin_type == "isolated_worker":
            raise LifecycleError("isolated worker plugins cannot be enabled: runtime not implemented")
        r["options"] = validate_options(m, options)
        r["status"], r["reason"] = "enabled", "enabled by administrator"
        self._audit("plugin.enabled", plugin=pid, version=m.version, actor=_uid(actor))
        return r

    def disable(self, pid: str, actor) -> dict:
        self._admin(actor)
        r = self._get(pid)
        if r["status"] == "enabled":
            r["status"], r["reason"] = "disabled", "disabled by administrator"
        self._audit("plugin.disabled", plugin=pid, actor=_uid(actor))
        return r

    def release_quarantine(self, pid: str, actor) -> dict:
        """Only data-only declarative rules can leave quarantine, and only if the linter passes."""
        self._admin(actor)
        r = self._get(pid)
        if r["status"] != "quarantined":
            raise LifecycleError("plugin is not quarantined")
        m = r["manifest"]
        if m.plugin_type != "declarative_rule":
            raise LifecycleError("only declarative rules can be released; executable plugins need the isolated worker runtime")
        problems = dsl.lint_rule(r["impl"])
        if problems:
            raise LifecycleError("rule failed validation: " + "; ".join(problems))
        res = dsl.run_fixtures(r["impl"])
        if not res["passed"]:
            raise LifecycleError("rule fixtures failed")
        if r["impl"].get("required_mode") != m.required_mode:
            raise LifecycleError("manifest requiredMode does not match the rule")
        r["status"], r["reason"] = "disabled", "validated; enable to use"
        self._audit("plugin.released", plugin=pid, actor=_uid(actor))
        return r

    def rollback(self, pid: str, actor) -> dict:
        self._admin(actor)
        r = self._get(pid)
        if not r["history"]:
            raise LifecycleError("no previous version")
        prev = r["history"][-1]
        prev = dict(prev, history=r["history"][:-1], status="disabled", reason="rolled back; re-enable to use")
        self._items[pid] = prev
        self._audit("plugin.rolled_back", plugin=pid, to=prev["manifest"].version, actor=_uid(actor))
        return prev

    def uninstall(self, pid: str, actor) -> None:
        """Removes the plugin. Historical findings/runs live elsewhere and are untouched."""
        self._admin(actor)
        self._get(pid)
        del self._items[pid]
        self._audit("plugin.uninstalled", plugin=pid, actor=_uid(actor))

    def list(self) -> list[dict]:
        return [self.describe(p) for p in sorted(self._items)]

    def describe(self, pid: str) -> dict:
        r = self._get(pid)
        m = r["manifest"]
        return {"id": m.id, "name": m.name, "version": m.version, "type": m.plugin_type, "status": r["status"],
                "reason": r["reason"], "required_mode": m.required_mode, "max_intrusiveness": m.max_intrusiveness,
                "capabilities": list(m.capabilities), "tests": list(m.tests), "category": m.category,
                "license": m.license, "implemented": m.plugin_type != "isolated_worker",
                "options": {k: ("[secret]" if v.get("secret") else r["options"].get(k, v.get("default")))
                            for k, v in m.options.items()}}

    def doctor(self) -> list[dict]:
        out = []
        for pid, r in sorted(self._items.items()):
            m, probs = r["manifest"], []
            ok, why = compatibility(m, self.apex_version)
            if not ok:
                probs.append(why)
            if m.plugin_type == "builtin" and r["impl"] is None:
                probs.append("no implementation registered")
            out.append({"id": pid, "ok": not probs, "problems": probs})
        return out

    # ------------------------------------------------------------ execution
    async def run(self, pid: str, *, scan_mode: str, stop: Callable[[], bool], scan_id: str | None = None,
                  timeout: float = 30.0, http_get=None, observed=None, source_files=None, clock=time.time) -> dict:
        r = self._get(pid)
        m = r["manifest"]
        rec = {"plugin_id": pid, "plugin_version": m.version, "scan_id": scan_id, "status": "skipped",
               "reason": "", "findings": [], "duration_ms": 0, "facade_calls": 0}

        def done(status, reason):
            rec.update(status=status, reason=reason)
            return rec
        if r["status"] != "enabled":
            return done("blocked", f"plugin status is {r['status']}")
        if m.plugin_type == "isolated_worker" or r["impl"] is None:
            return done("blocked", "no executable implementation available")
        if MODES.index(m.required_mode) > MODES.index(scan_mode):
            return done("blocked", f"requires mode {m.required_mode}; scan mode is {scan_mode}")
        if m.required_mode == "LAB_ONLY" and scan_mode != "LAB_ONLY":
            return done("blocked", "LAB_ONLY plugin outside a laboratory scan")
        if stop():
            return done("blocked", "emergency stop active")
        try:
            options = validate_options(m, r["options"])
        except ManifestError as e:
            return done("failed", "invalid options: " + "; ".join(e.problems))
        fac = Facade(m, stop=stop, http_get=http_get, observed=observed, source_files=source_files, scan_id=scan_id, clock=clock)
        t0 = time.monotonic()
        try:
            await asyncio.wait_for(r["impl"].run(fac, options), timeout)
            status, reason = "executed", "completed"
        except asyncio.TimeoutError:
            status, reason = "timeout", f"exceeded {timeout}s"
        except PluginStopped:
            status, reason = "blocked", "emergency stop during execution"
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - failure isolation: one plugin must not break the scan
            status, reason = "failed", redact_text(f"{type(e).__name__}: {e}")[:300]
        rec["findings"] = fac.findings if status == "executed" else []   # partial output from failed/timed-out runs is discarded
        rec.update(duration_ms=int((time.monotonic() - t0) * 1000), facade_calls=fac.calls)
        return done(status, reason)


def _vt(v: str) -> tuple:
    from .manifest import vtuple
    return vtuple(v)


def _uid(actor) -> Any:
    return getattr(actor, "user_id", None)
