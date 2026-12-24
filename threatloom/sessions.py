"""Group events into masked sessions, one daily file at a time, and join the ones that cross midnight."""
from collections.abc import Iterable
from datetime import datetime

from threatloom.events import CLOSED, CONNECT, Event, Reject, session_mark
from threatloom.masking import EMPTY, artefacts, skeleton, template

MAX_SESSION_CHARS = 262_144


class Session:
    """One masked session. A plain class, because pytest prints the fields of dataclasses and named tuples.

    artefacts holds (kind, value, command index). The index is None for file events.
    """
    __slots__ = ("source_file", "sensor", "session", "src_ip", "started_at", "command_count",
                 "masked_text", "skeleton", "artefacts")

    def __init__(self, source_file: str, sensor: str, session: str, src_ip: str, started_at: datetime,
                 command_count: int, masked_text: str, skeleton: str,
                 artefacts: frozenset[tuple[str, str, int | None]]):
        self.source_file = source_file
        self.sensor = sensor
        self.session = session
        self.src_ip = src_ip
        self.started_at = started_at
        self.command_count = command_count
        self.masked_text = masked_text
        self.skeleton = skeleton
        self.artefacts = artefacts

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Session) and all(getattr(self, k) == getattr(other, k) for k in self.__slots__)

    __hash__ = None

    def __repr__(self) -> str:
        return "Session(<hidden>)"


class OpenPart:
    """The raw commands of one session, or of the piece of it that is in one file. Kept in memory only, never stored."""
    __slots__ = ("source_file", "first", "started_at", "commands", "size", "hashes", "connected", "closed")

    def __init__(self, source_file: str, first: Event):
        self.source_file, self.first, self.started_at = source_file, first, first.ts
        self.commands, self.size, self.hashes = [], -1, set()
        self.connected = self.closed = True

    def __repr__(self) -> str:
        return "OpenPart(<hidden>)"

    def add(self, e: Event) -> None:
        self.started_at = min(self.started_at, e.ts)
        if e.eventid == "cowrie.command.input":
            self.size += len(e.input) + 1       # joined with newlines
            if self.size <= MAX_SESSION_CHARS:
                self.commands.append((e.ts, e.input))
        elif e.shasum and e.shasum != EMPTY:
            self.hashes.add(("hash", e.shasum, None))

    def extend(self, later: "OpenPart") -> None:
        self.size += later.size + 1
        self.commands = self.commands + later.commands if self.size <= MAX_SESSION_CHARS else []
        self.hashes |= later.hashes
        self.started_at = min(self.started_at, later.started_at)
        self.closed = later.closed


def _command_artefacts(commands: list[str], text: str) -> set[tuple[str, str, int | None]]:
    """The artefacts of the joined text, as in Milestone 1, each with the commands that hold it."""
    whole = artefacts(text)
    if not whole:
        return set()
    found = {(*a, i) for i, c in enumerate(commands) for a in artefacts(c) & whole}
    # A key split over two commands is only visible in the joined text.
    return found | {(*a, None) for a in whole - {(kind, value) for kind, value, _ in found}}


def _finish(parts: Iterable[OpenPart]) -> tuple[list[Session], list[Reject]]:
    """Mask whole sessions. Those without a command are left out. A rejected session has line number 0."""
    sessions, rejects = [], []
    for p in parts:
        if p.size > MAX_SESSION_CHARS:
            rejects.append(Reject(p.source_file, 0, "session_too_large"))
            continue
        commands = [text for _, text in sorted(p.commands, key=lambda c: c[0])]     # equal times keep the log's order
        text = "\n".join(commands)
        if text.strip():
            sessions.append(Session(p.source_file, p.first.sensor, p.first.session, p.first.src_ip, p.started_at, len(commands),
                                    template(text), skeleton(text), frozenset(p.hashes | _command_artefacts(commands, text))))
    return sessions, rejects


def build_sessions(name: str, items: Iterable[Event | Reject],
                   ends: dict[str, set[int]] | None = None) -> tuple[list[Session], list[Reject], list[OpenPart]]:
    """Whole sessions that typed at least one command, all rejects, and the pieces that may go on in another file.

    ends is filled by read_events while items are read. Without it, every session counts as whole.
    """
    seen: dict[tuple[str, str], OpenPart] = {}
    rejects: list[Reject] = []
    for e in items:
        if isinstance(e, Reject):
            rejects.append(e)
            continue
        p = seen.get((e.sensor, e.session))
        if p is None:
            p = seen[e.sensor, e.session] = OpenPart(name, e)
        p.add(e)
    if ends is not None:
        for key, p in seen.items():
            mark = session_mark(*key)
            p.connected, p.closed = (mark in ends.get(e, ()) for e in (CONNECT, CLOSED))
    sessions, too_large = _finish(p for p in seen.values() if p.connected and p.closed)
    return sessions, rejects + too_large, [p for p in seen.values() if not (p.connected and p.closed)]


class Joiner:
    """Joins sessions that cross midnight. Give it each file's pieces in date order, then call finish().

    Two pieces are one session when the first has no closed event, the second has no connect event, they are in
    neighbouring files, and the sensor, session ID and source IP are all the same.
    """

    def __init__(self):
        self.waiting: dict[tuple[str, str, str], OpenPart] = {}
        self.joined = 0

    def add(self, parts: list[OpenPart]) -> tuple[list[Session], list[Reject]]:
        waiting, done = {}, []
        for p in parts:
            key = (p.first.sensor, p.first.session, p.first.src_ip)
            if not p.connected and key in self.waiting:
                earlier = self.waiting.pop(key)
                earlier.extend(p)
                p = earlier
                self.joined += 1
            if p.closed:
                done.append(p)
            else:
                waiting[key] = p
        done += self.waiting.values()           # nothing in this file continued these
        self.waiting = waiting
        return _finish(done)

    def finish(self) -> tuple[list[Session], list[Reject]]:
        return self.add([])
