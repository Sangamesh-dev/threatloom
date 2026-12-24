"""Read Cowrie log lines safely. All log content is hostile data.

Rejects and errors carry a file name, line number and reason, never the line itself.
"""
import gzip
import io
import json
import lzma
import re
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, BinaryIO, NamedTuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_LINE_BYTES = 1_048_576
MAX_INPUT_CHARS = 65_536
MAX_REJECTS = 100_000          # per file; a real daily file holds about 4 million lines
USED_EVENTS = frozenset({"cowrie.command.input", "cowrie.session.file_download", "cowrie.session.file_upload"})
CONNECT, CLOSED = END_EVENTS = ("cowrie.session.connect", "cowrie.session.closed")
LOG_NAME = re.compile(r"\.(json|jsonl|ndjson)(\.gz)?$")
SHA256 = re.compile(r"[0-9a-f]{64}")

ShortText = Annotated[str, Field(min_length=1, max_length=64)]


class InputError(Exception):
    """An input file that can't be used. The message names the file and the problem only."""


class Reject(NamedTuple):
    source_file: str
    line_no: int
    reason: str


class Event(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, hide_input_in_errors=True)

    eventid: ShortText
    session: ShortText
    src_ip: ShortText
    sensor: ShortText
    ts: datetime
    input: Annotated[str, Field(max_length=MAX_INPUT_CHARS)] = ""
    shasum: str | None = None

    def __repr__(self) -> str:
        return "Event(<hidden>)"

    __str__ = __repr__


def _utc(text: object) -> datetime:
    ts = datetime.fromisoformat(text)
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _parse(line: bytes, ends: dict[str, set[int]]) -> Event | str | None:
    """An Event we use, None for a valid event we don't use, or a reject reason."""
    try:
        d = json.loads(line.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return "bad_json"
    if not isinstance(d, dict):
        return "not_an_object"
    eventid = d.get("eventid")
    if not (isinstance(eventid, str) and eventid in USED_EVENTS):
        ok = all(isinstance(v, str) and v for v in (eventid, d.get("session"), d.get("src_ip")))
        if ok and eventid in END_EVENTS and isinstance(sensor := d.get("honeypot_ip") or d.get("sensor"), str):
            ends.setdefault(eventid, set()).add(session_mark(sensor, d["session"]))
        return None if ok else "bad_field"
    shasum = d.get("shasum")
    shasum = shasum.lower() if isinstance(shasum, str) else ""
    text = d.get("input")
    try:
        return Event(
            eventid=eventid, session=d.get("session"), src_ip=d.get("src_ip"),
            sensor=d.get("honeypot_ip") or d.get("sensor"), ts=_utc(d.get("ts") or d.get("timestamp")),
            input="" if text is None else text, shasum=shasum if SHA256.fullmatch(shasum) else None)
    except ValidationError as e:
        return "bad_unicode" if any(x["type"] == "string_unicode" for x in e.errors(include_input=False)) else "bad_field"
    except (ValueError, TypeError, OverflowError):      # unusable time
        return "bad_field"


def session_mark(sensor: str, session: str) -> int:
    """A number that stands for one session. Holding the names of every session would take far more memory.

    Python changes these numbers in every process, so never store or pass them on.
    """
    return hash((sensor, session))


def read_events(name: str, fh: BinaryIO, counts: Counter, ends: dict[str, set[int]] | None = None) -> Iterator[Event | Reject]:
    """Yield the events we use, plus rejects. Totals go into counts when reading ends.

    ends collects which sessions connected and closed in this file, so sessions cut at midnight can be found.
    """
    ends = {} if ends is None else ends
    lines = events = other = rejected = 0
    try:
        while raw := fh.readline(MAX_LINE_BYTES + 1):
            lines += 1
            if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
                while raw and not raw.endswith(b"\n"):
                    raw = fh.readline(MAX_LINE_BYTES)
                got = "line_too_long"
            else:
                got = _parse(raw, ends)
            if isinstance(got, str):
                rejected += 1
                if rejected > MAX_REJECTS:
                    raise InputError(f"{name}: too many bad lines")
                yield Reject(name, lines, got)
                continue
            events += 1
            if got is None:
                other += 1
            else:
                yield got
    except (OSError, EOFError, zlib.error, lzma.LZMAError, zipfile.BadZipFile):
        raise InputError(f"{name}: damaged or cut off after line {lines}") from None
    finally:
        counts.update({k: v for k, v in dict(lines=lines, events=events, other_events=other, rejected=rejected).items() if v})


# What Python's zip reader raises on damaged, encrypted or unsupported files. UnicodeDecodeError is a ValueError.
ZIP_ERRORS = (OSError, EOFError, ValueError, RuntimeError, zlib.error, lzma.LZMAError, zipfile.BadZipFile)


def _stream(name: str, raw: BinaryIO, size: int) -> BinaryIO:
    if not name.endswith(".gz"):
        return raw
    if size == 0:               # Python reads this as an empty log, but a real gzip is never 0 bytes
        raise InputError(f"{name}: empty file, probably cut off")
    return io.BufferedReader(gzip.open(raw), 1 << 18)


def _check_names(names: list[str]) -> None:
    if len(set(names)) < len(names):
        raise InputError("two log files share one name")


def _open_zip(path: Path) -> tuple[zipfile.ZipFile, list[tuple[str, zipfile.ZipInfo]]]:
    try:
        z = zipfile.ZipFile(path)
        entries = [(i.filename.rsplit("/", 1)[-1], i) for i in z.infolist() if LOG_NAME.search(i.filename)]
    except ZIP_ERRORS:
        raise InputError(f"{path.name}: damaged zip") from None
    return z, sorted(entries, key=lambda e: e[0])


def open_sources(path: Path) -> Iterator[tuple[str, BinaryIO]]:
    """Yield (name, open file) for each log, in name order. Each file closes when the next is asked for.

    Zip entries are read in place and never extracted. Only their base name is used.
    """
    if zipfile.is_zipfile(path):
        z, entries = _open_zip(path)
        with z:
            _check_names([name for name, _ in entries])
            for name, info in entries:
                try:
                    raw = z.open(info)
                except ZIP_ERRORS:
                    raise InputError(f"{name}: can't open zip entry") from None
                with raw:
                    yield name, _stream(name, raw, info.file_size)
        return
    if path.is_dir():
        files = sorted((f for f in path.rglob("*") if f.is_file() and LOG_NAME.search(f.name)), key=lambda f: f.name)
        _check_names([f.name for f in files])
    elif path.is_file() and LOG_NAME.search(path.name):
        files = [path]
    else:
        raise InputError(f"{path.name}: not a log file, folder or zip")
    for f in files:
        try:
            size, raw = f.stat().st_size, f.open("rb")
        except OSError:
            raise InputError(f"{f.name}: can't open file") from None
        with raw:
            yield f.name, _stream(f.name, raw, size)
