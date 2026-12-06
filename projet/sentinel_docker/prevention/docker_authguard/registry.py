"""Trusted container IDs persisted in a root-owned SQLite database."""
from __future__ import annotations
from pathlib import Path
import os
import sqlite3
import re

FULL_ID = re.compile(r'^[0-9a-f]{64}$')


class Registry:
    def __init__(self, location):
        self.path = Path(location)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.path.parent, 0o700)
        # This path is used only by our own root-managed service, not untrusted users.
        with self._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS approved (
                container_id TEXT PRIMARY KEY,
                added_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )''')
        os.chmod(self.path, 0o600)

    def _connect(self):
        return sqlite3.connect(str(self.path), timeout=3)

    def approved(self, cid):
        if not isinstance(cid, str) or not FULL_ID.fullmatch(cid):
            return False
        with self._connect() as db:
            return db.execute('SELECT 1 FROM approved WHERE container_id=?', (cid,)).fetchone() is not None

    def add(self, cid):
        if not isinstance(cid, str) or not FULL_ID.fullmatch(cid):
            raise ValueError('Invalid Docker container ID')
        with self._connect() as db:
            db.execute('INSERT OR IGNORE INTO approved (container_id) VALUES (?)', (cid,))

    def remove(self, cid):
        if not isinstance(cid, str) or not FULL_ID.fullmatch(cid):
            raise ValueError('Invalid Docker container ID')
        with self._connect() as db:
            db.execute('DELETE FROM approved WHERE container_id=?', (cid,))
