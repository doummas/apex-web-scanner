"""Assessment time windows, blackouts and duration budgets (evaluated, not simulated)."""
from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def window_open(w: dict, now: datetime) -> bool:
    local = now.astimezone(ZoneInfo(w.get("tz", "UTC")))
    if _DAYS[local.weekday()] not in w.get("days", _DAYS):
        return False
    hm = local.strftime("%H:%M")
    start, end = w.get("start", "00:00"), w.get("end", "23:59")
    return start <= hm <= end if start <= end else (hm >= start or hm <= end)


def evaluate(schedule: dict, now: datetime | None = None) -> dict:
    """Return {allowed, reasons}. Every window layer must be open; no blackout may cover `now`."""
    now = now or datetime.now(timezone.utc)
    reasons: list[str] = []
    for layer in schedule.get("windows", []):
        if not any(window_open(w, now) for w in layer["windows"]):
            reasons.append(f"outside the assessment window defined by '{layer['layer']}'")
    for b in schedule.get("blackouts", []):
        if datetime.fromisoformat(b["start"]) <= now < datetime.fromisoformat(b["end"]):
            reasons.append(f"blackout in effect ({b.get('reason') or 'no reason recorded'}; layer '{b.get('layer')}')")
    return {"allowed": not reasons, "reasons": reasons, "evaluated_at": now.isoformat()}
