"""The command line, and the ingest command: raw Cowrie logs in, one DuckDB file out. Prints counts, never log content."""
import argparse
import os
import sys
import time
import traceback
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from multiprocessing import get_context
from pathlib import Path

from threatloom.events import InputError, Reject, open_sources, read_events
from threatloom.link import link
from threatloom.masking import RULES_VERSION
from threatloom.sessions import Joiner, OpenPart, Session, build_sessions
from threatloom.store import Store, StoreError

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
KEY_NAME = "THREATLOOM_HASH_KEY"
MAX_REJECTED_SHARE = 0.01


def _work(path: Path, want: str) -> tuple[list[Session], list[Reject], list[OpenPart], Counter]:
    """Read one log file. Runs in a worker process."""
    counts, ends = Counter(), {}
    try:
        for name, fh in open_sources(path):
            if name == want:
                return *build_sessions(name, read_events(name, fh, counts, ends), ends), counts
        raise InputError(f"{want}: disappeared during the run")
    except InputError:
        raise
    except Exception as e:              # its message could hold log content, so pass on only the type and place
        at = traceback.extract_tb(e.__traceback__)[-1]
        raise InputError(f"{want}: unexpected {type(e).__name__} at {Path(at.filename).name}:{at.lineno}") from None


def _check_out(out: Path) -> None:
    if not out.resolve().is_relative_to(DATA_DIR.resolve()):
        raise InputError("--out must be inside the project's data/ folder, because the file holds raw attacker data")
    if out.suffix != ".duckdb":
        raise InputError("--out must end in .duckdb, so it can't overwrite a log file")


def ingest(path: Path, out: Path, workers: int, key: bytes) -> None:
    started, clock = datetime.now(timezone.utc), time.perf_counter()
    names = [name for name, _ in open_sources(path)]
    if not names:
        raise InputError("no events found")
    out.parent.mkdir(parents=True, exist_ok=True)
    store = Store(out, key)
    counts, reasons, sessions, joiner = Counter(), Counter(), 0, Joiner()

    def save(new: list[Session], rejects: list[Reject]) -> None:
        nonlocal sessions
        store.add_file(new, rejects)
        reasons.update(r.reason for r in rejects)
        sessions += len(new)

    try:
        # fresh workers on Linux too: copying a process that has a database open can hang
        with ProcessPoolExecutor(min(workers, len(names)), mp_context=get_context("spawn")) as pool:
            try:
                for file_sessions, rejects, parts, file_counts in pool.map(_work, [path] * len(names), names):
                    joined, too_large = joiner.add(parts)
                    save(file_sessions + joined, rejects + too_large)
                    counts += file_counts
                save(*joiner.finish())
            except BaseException:
                pool.shutdown(cancel_futures=True)
                raise
        if not counts["events"]:
            raise InputError("no events found")
        if reasons.total() > MAX_REJECTED_SHARE * counts["lines"]:
            raise InputError(f"{reasons.total()} of {counts['lines']} lines rejected, over the 1% limit: {dict(reasons)}")
        size = sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) if path.is_dir() else path.stat().st_size
        store.finish(dict(input_name=path.name, input_bytes=size, files=len(names), rules_version=RULES_VERSION, started_at=started,
                          lines=counts["lines"], events=counts["events"], other_events=counts["other_events"]))
    except BaseException:
        store.abort()
        raise
    print(f"files {len(names)}, lines {counts['lines']}, events {counts['events']}, other events {counts['other_events']}\n"
          f"sessions {sessions} ({joiner.joined} joined across files), templates {len(store.templates)}, artefacts {len(store.artefacts)}\n"
          f"rejected {reasons.total()} {dict(reasons) or ''}\n"
          f"database {out.name}, {out.stat().st_size / 1e6:.1f} MB, {time.perf_counter() - clock:.0f} seconds")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="threatloom", description="Evidence links between Cowrie SSH honeypot sessions.")
    commands = parser.add_subparsers(required=True, dest="command")
    command = commands.add_parser("ingest", help="turn raw Cowrie logs into one database")
    command.add_argument("input", type=Path, help="a log file, a folder of logs or a zip")
    command.add_argument("--out", type=Path, default=DATA_DIR / "threatloom.duckdb", help="database to create or replace, inside data/")
    command.add_argument("--workers", type=int, choices=range(1, 17), default=4, metavar="1-16", help="files read at once (default 4)")
    command = commands.add_parser("link", help="find shared evidence in a finished database")
    command.add_argument("source", type=Path, nargs="?", default=DATA_DIR / "threatloom.duckdb", help="database made by ingest")
    command.add_argument("--out", type=Path, default=DATA_DIR / "links.duckdb", help="database to create or replace, inside data/")
    args = parser.parse_args(argv)
    try:
        _check_out(args.out)
        if args.command == "link":
            link(args.source, args.out)
            return 0
        key = os.environ.get(KEY_NAME, "")
        if len(key) < 32:
            raise InputError(f"set {KEY_NAME} to random text of at least 32 characters")
        ingest(args.input, args.out, args.workers, key.encode())
    except (InputError, StoreError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except Exception as e:              # as above: never print a message that could hold log content
        print(f"error: unexpected {type(e).__name__}", file=sys.stderr)
        return 1
    return 0
