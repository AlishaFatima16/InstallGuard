"""Redis pub/sub events on channel installguard.events (proposal section 4, steps 6-7)."""

from __future__ import annotations

import json
from datetime import date, datetime


def _default(obj):
    if isinstance(obj, (datetime, date)):
        from .timeutil import to_iso

        return to_iso(obj) if isinstance(obj, datetime) else obj.isoformat()
    raise TypeError(f"not JSON serialisable: {type(obj).__name__}")


def dumps(obj) -> str:
    return json.dumps(obj, default=_default, separators=(",", ":"))


def alert_event(alert: dict) -> str:
    return dumps({"type": "alert", "alert": alert})


def batch_event(batch_id: str, source: str, new_alerts: int, rows_written: int) -> str:
    return dumps(
        {"type": "batch", "batch_id": batch_id, "source": source, "new_alerts": new_alerts, "rows_written": rows_written}
    )
