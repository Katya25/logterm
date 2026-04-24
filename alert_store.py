import json
import time
from pathlib import Path
from typing import Any, Dict, List

ALERT_DIR = Path("alert_store")
ALERT_JSONL = ALERT_DIR / "alerts.jsonl"


def _ensure_dir() -> None:
    ALERT_DIR.mkdir(parents=True, exist_ok=True)


def add_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Adds one alert as a single JSON line.
    """
    _ensure_dir()

    obj = dict(alert)
    obj.setdefault("ts", int(time.time()))

    with ALERT_JSONL.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

    return obj


def get_recent_alerts(limit: int = 50) -> List[Dict[str, Any]]:
    """
    Returns last N alerts (newest first).
    """
    if not ALERT_JSONL.exists():
        return []

    lines = ALERT_JSONL.read_text(encoding="utf-8").splitlines()
    lines = [ln.strip() for ln in lines if ln.strip()]

    tail = lines[-limit:]

    out: List[Dict[str, Any]] = []
    for ln in reversed(tail):  # newest first
        try:
            out.append(json.loads(ln))
        except Exception:
            continue

    return out


def clear_alerts() -> None:
    _ensure_dir()
    ALERT_JSONL.write_text("", encoding="utf-8")