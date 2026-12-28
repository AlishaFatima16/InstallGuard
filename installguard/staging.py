"""The staging area shared by the ingestor (writer) and workers (readers).

Layout under STAGING_DIR:
    raw/<batch_id>.jsonl     raw responses exactly as received, one JSON object per line
    pending/<batch_id>.json  message waiting for a publisher confirm
    state/                   ingestor-only state (fetch times, watchlist cache, run lock)

Every file is written atomically (temp file + rename), so a crash never
leaves a half-written batch behind.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Iterable

from .timeutil import utcnow


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(3)}")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def atomic_write_json(path: Path, obj) -> None:
    atomic_write_bytes(path, json.dumps(obj, indent=2, sort_keys=True).encode("utf-8"))


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_batch_id(source: str) -> str:
    # Timestamp first so that sorting by name sorts oldest first.
    return f"b-{utcnow():%Y%m%dT%H%M%S}-{source}-{secrets.token_hex(3)}"


def encode_jsonl(records: Iterable[dict]) -> bytes:
    return "".join(
        json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in records
    ).encode("utf-8")


class Staging:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.raw = self.root / "raw"
        self.pending = self.root / "pending"
        self.state = self.root / "state"

    def ensure(self) -> "Staging":
        for d in (self.raw, self.pending, self.state):
            d.mkdir(parents=True, exist_ok=True)
        return self

    def write_batch(self, source: str, records: list[dict], batch_id: str | None = None) -> dict:
        """Stage one batch and its pending marker. Returns the queue message."""
        batch_id = batch_id or new_batch_id(source)
        data = encode_jsonl(records)
        rel_path = f"raw/{batch_id}.jsonl"
        atomic_write_bytes(self.root / rel_path, data)
        message = {"batch_id": batch_id, "source": source, "path": rel_path, "sha256": sha256_hex(data)}
        atomic_write_json(self.pending / f"{batch_id}.json", message)
        return message

    def pending_messages(self) -> list[dict]:
        """Messages still waiting for a publisher confirm, oldest first."""
        out = []
        for marker in sorted(self.pending.glob("*.json")):
            msg = read_json(marker)
            if isinstance(msg, dict) and {"batch_id", "source", "path", "sha256"} <= msg.keys():
                out.append(msg)
        return out

    def remove_marker(self, batch_id: str) -> None:
        try:
            (self.pending / f"{batch_id}.json").unlink()
        except FileNotFoundError:
            pass

    def resolve(self, rel_path: str) -> Path:
        """Resolve a message path inside the staging root (no path traversal)."""
        root = self.root.resolve()
        path = (root / rel_path).resolve()
        if root not in path.parents:
            raise ValueError(f"path {rel_path!r} is outside the staging area")
        return path
