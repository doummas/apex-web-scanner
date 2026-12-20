"""Event-driven scan orchestrator: dependency-ordered async modules with error isolation,
cancellation, persistent state and resumption."""
from __future__ import annotations
import asyncio, json, logging, time, uuid

import httpx
from dataclasses import dataclass, field
from typing import Awaitable, Callable
from sqlalchemy import text
from sqlalchemy.engine import Engine
from .. import __version__
from .context import ScanContext
from .scope import EmergencyStop, OutOfScope

log = logging.getLogger("apex.orchestrator")
ModuleFn = Callable[[ScanContext], Awaitable[None]]


@dataclass
class Module:
    name: str
    fn: ModuleFn
    depends_on: list[str] = field(default_factory=list)
    optional_deps: list[str] = field(default_factory=list)  # run after these but don't require success
    timeout: float = 300.0


class Orchestrator:
    def __init__(self, modules: list[Module], engine: Engine | None = None, on_event: Callable[[dict], None] | None = None):
        self.modules = {m.name: m for m in modules}
        self.engine = engine
        self.on_event = on_event or (lambda e: None)
        self._cancel = asyncio.Event()
        self.status: dict[str, str] = {}
        self.errors: dict[str, str] = {}
        self._validate()

    def _validate(self) -> None:
        for m in self.modules.values():
            for d in m.depends_on + m.optional_deps:
                if d not in self.modules:
                    raise ValueError(f"module {m.name} depends on unknown module {d}")
        # cycle detection
        seen: dict[str, int] = {}
        def visit(n: str) -> None:
            if seen.get(n) == 1:
                raise ValueError(f"dependency cycle at {n}")
            if seen.get(n) == 2:
                return
            seen[n] = 1
            for d in self.modules[n].depends_on + self.modules[n].optional_deps:
                visit(d)
            seen[n] = 2
        for n in self.modules:
            visit(n)

    def cancel(self) -> None:
        self._cancel.set()

    # persistence helpers
    def _db(self, sql: str, **p) -> None:
        if self.engine:
            with self.engine.begin() as c:
                c.execute(text(sql), p)

    def _set(self, scan_id: str, module: str, status: str, detail: str = "") -> None:
        self.status[module] = status
        now = time.time()
        self._db("INSERT INTO scan_modules(scan_id,module,status,detail,started_at,finished_at) VALUES (:s,:m,:st,:d,:t,NULL) "
                 "ON CONFLICT(scan_id,module) DO UPDATE SET status=:st, detail=:d, "
                 "finished_at=CASE WHEN :st IN ('done','failed','cancelled','skipped') THEN :t ELSE NULL END",
                 s=scan_id, m=module, st=status, d=detail[:2000], t=now)
        self.on_event({"type": "module", "scan_id": scan_id, "module": module, "status": status, "detail": detail[:200]})

    async def run(self, ctx: ScanContext, resume_done: set[str] | None = None) -> dict[str, str]:
        done_prev = resume_done or set()
        pending = set(self.modules)
        tasks: dict[str, asyncio.Task] = {}
        for n in done_prev & set(self.modules):
            self.status[n] = "done"
            pending.discard(n)

        async def run_one(m: Module) -> None:
            self._set(ctx.scan_id, m.name, "running")
            try:
                await asyncio.wait_for(m.fn(ctx), timeout=m.timeout)
                self._set(ctx.scan_id, m.name, "done")
            except asyncio.CancelledError:
                self._set(ctx.scan_id, m.name, "cancelled")
                raise
            except EmergencyStop as e:
                self._set(ctx.scan_id, m.name, "cancelled", str(e))
                self._cancel.set()
            except asyncio.TimeoutError:
                self.errors[m.name] = "timeout"
                self._set(ctx.scan_id, m.name, "failed", "timeout")
            except httpx.TimeoutException as e:
                # HTTPX timeout (connect/read/write/pool).  Normalize it as a
                # structured module error while preserving the exception type.
                detail = f"timeout: {type(e).__name__} (module={m.name}, target={getattr(ctx, 'target', '<unknown>')})"
                self.errors[m.name] = detail
                self._set(ctx.scan_id, m.name, "failed", detail[:2000])
            except OutOfScope as e:
                self.errors[m.name] = str(e)
                self._set(ctx.scan_id, m.name, "failed", f"scope: {e}")
            except Exception as e:  # error isolation: one module never kills the scan
                log.exception("module %s failed", m.name)
                self.errors[m.name] = f"{type(e).__name__}: {e}"
                self._set(ctx.scan_id, m.name, "failed", self.errors[m.name])

        total = len(self.modules)
        while pending or tasks:
            if self._cancel.is_set():
                for t in tasks.values():
                    t.cancel()
                for n in list(pending):
                    self._set(ctx.scan_id, n, "cancelled", "scan cancelled")
                    pending.discard(n)
                if tasks:
                    await asyncio.gather(*tasks.values(), return_exceptions=True)
                    tasks.clear()
                break
            for n in list(pending):
                m = self.modules[n]
                deps = m.depends_on + m.optional_deps
                if any(self.status.get(d) in (None, "running") for d in deps):
                    continue
                if any(self.status.get(d) != "done" for d in m.depends_on):
                    self._set(ctx.scan_id, n, "skipped", "required dependency did not complete")
                    pending.discard(n)
                    continue
                pending.discard(n)
                tasks[n] = asyncio.create_task(run_one(m))
            if tasks:
                done, _ = await asyncio.wait(tasks.values(), timeout=0.2, return_when=asyncio.FIRST_COMPLETED)
                for n, t in list(tasks.items()):
                    if t in done:
                        tasks.pop(n)
                finished = sum(1 for s in self.status.values() if s in ("done", "failed", "skipped", "cancelled"))
                self.on_event({"type": "progress", "scan_id": ctx.scan_id, "progress": finished / total,
                               "completed": finished, "total": total,
                               "running": sorted(n for n, s in self.status.items() if s == "running"),
                               "status_counts": {s: sum(1 for v in self.status.values() if v == s)
                                                 for s in ("done", "running", "failed", "skipped", "cancelled")},
                               "limits": {k: (getattr(ctx, "options", {}) or {}).get(k) for k in
                                          ("max_pages", "max_depth", "max_requests", "max_endpoints",
                                           "crawl_budget_seconds", "max_browser_states")}})
            elif pending:
                await asyncio.sleep(0.01)
        return dict(self.status)
