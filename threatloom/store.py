"""Write DuckDB files safely, and the ingest run's database. The files hold attacker data, so they must stay in data/."""
import hashlib
import hmac
import os
from datetime import datetime, timezone
from pathlib import Path

import duckdb

from threatloom.events import Reject
from threatloom.sessions import Session

SCHEMA = """
CREATE TABLE runs (input_name VARCHAR, input_bytes BIGINT, files INTEGER, rules_version VARCHAR, started_at TIMESTAMP,
    finished_at TIMESTAMP, lines BIGINT, events BIGINT, other_events BIGINT, rejected BIGINT);
CREATE TABLE templates (template_id VARCHAR PRIMARY KEY, masked_text VARCHAR NOT NULL, skeleton VARCHAR NOT NULL);
CREATE TABLE sessions (session_key VARCHAR NOT NULL, source_file VARCHAR NOT NULL, sensor_id VARCHAR NOT NULL,
    src_id VARCHAR NOT NULL, started_at TIMESTAMP NOT NULL, command_count INTEGER NOT NULL, template_id VARCHAR NOT NULL);
CREATE TABLE artefacts (artefact_id VARCHAR PRIMARY KEY, kind VARCHAR NOT NULL, value VARCHAR);
CREATE TABLE session_artefacts (session_key VARCHAR NOT NULL, artefact_id VARCHAR NOT NULL, command_index INTEGER);
CREATE TABLE rejects (source_file VARCHAR NOT NULL, line_no BIGINT NOT NULL, reason VARCHAR NOT NULL);
"""


class StoreError(Exception):
    """A database problem. The message names the table only, because DuckDB's own errors can quote rows."""


def pseudonym(value: str, key: bytes) -> str:
    return hmac.new(key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]


def _sha256(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()


def _naive_utc(ts: datetime) -> datetime:
    return ts.astimezone(timezone.utc).replace(tzinfo=None)


class Database:
    """Builds <path>.tmp and only gives it the real name in publish(), so a dead run never looks complete."""

    def __init__(self, path: Path, schema: str):
        self.path, self.tmp = path, path.with_name(path.name + ".tmp")
        try:
            self._remove_tmp()
            self.con = duckdb.connect(str(self.tmp))
            self.con.execute(schema)
        except (OSError, duckdb.Error):
            raise StoreError(f"can't create {self.tmp.name}. Is another run using it?") from None

    def _remove_tmp(self) -> None:
        for f in (self.tmp, self.tmp.with_name(self.tmp.name + ".wal")):
            f.unlink(missing_ok=True)

    def insert(self, table: str, rows: list[tuple]) -> None:
        if not rows:
            return
        columns = [list(c) for c in zip(*rows)]
        try:
            self.con.execute(f"INSERT INTO {table} SELECT {', '.join(['unnest(?)'] * len(columns))}", columns)
        except (duckdb.Error, ValueError, TypeError, OverflowError):
            raise StoreError(f"can't write to table {table}") from None

    def publish(self) -> None:
        try:
            self.con.close()
            os.replace(self.tmp, self.path)
        except (OSError, duckdb.Error):
            raise StoreError(f"can't replace {self.path.name}. Is it open somewhere?") from None

    def abort(self) -> None:
        self.con.close()
        self._remove_tmp()


class Store(Database):
    """The session database that ingest builds."""

    def __init__(self, path: Path, key: bytes):
        super().__init__(path, SCHEMA)
        self.key = key
        self.templates: set[str] = set()
        self.artefacts: dict[tuple[str, str], str] = {}
        self.rejected = 0

    def add_file(self, sessions: list[Session], rejects: list[Reject]) -> None:
        templates, session_rows, artefacts, links = {}, [], [], []
        for s in sessions:
            template_id = _sha256(s.masked_text)
            if template_id not in self.templates:
                templates[template_id] = (template_id, s.masked_text, s.skeleton)
            session_key = pseudonym("\0".join((s.source_file, s.sensor, s.session)), self.key)
            session_rows.append((session_key, s.source_file, pseudonym(s.sensor, self.key), pseudonym(s.src_ip, self.key),
                                 _naive_utc(s.started_at), s.command_count, template_id))
            for kind, value, index in s.artefacts:
                artefact_id = self.artefacts.get((kind, value))
                if artefact_id is None:
                    artefact_id = self.artefacts[kind, value] = _sha256(kind, value)
                    artefacts.append((artefact_id, kind, value))
                links.append((session_key, artefact_id, index))
        self.templates |= templates.keys()
        self.rejected += len(rejects)
        self.insert("templates", sorted(templates.values()))
        self.insert("sessions", session_rows)
        self.insert("artefacts", sorted(artefacts))
        self.insert("session_artefacts", sorted(links, key=lambda x: (x[0], x[1], -1 if x[2] is None else x[2])))
        self.insert("rejects", rejects)

    def finish(self, run: dict) -> None:
        """Check the data, record the run, then swap the file in under its real name."""
        total, distinct = self.con.execute("SELECT count(*), count(DISTINCT session_key) FROM sessions").fetchone()
        if total != distinct:
            self.abort()
            raise StoreError("duplicate rows in table sessions")
        self.insert("runs", [(run["input_name"], run["input_bytes"], run["files"], run["rules_version"], _naive_utc(run["started_at"]),
                               _naive_utc(datetime.now(timezone.utc)), run["lines"], run["events"], run["other_events"], self.rejected)])
        self.publish()
