"""Blind review in the terminal. Everything from the logs is shown as harmless plain text. Nothing is run, decoded or fetched.

  python tools/review.py pairs                                    judge the 30 script pairs
  python tools/review.py export                                   write the 30 pairs to one safe text file for the AI review
  python tools/review.py report                                   compare both AI reviewers with the cut-off, only when all answers are saved
  python tools/review.py prepare evidence|keys data/data_all.zip  copy the raw text of the listed sessions into data/review/
  python tools/review.py evidence|keys                            judge shared evidence, the first 50 on the list

Each answer is saved at once, so you can stop and carry on later.
"""
import csv
import hashlib
import json
import os
import re
import sys
import textwrap
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from draw_review import LISTS, read_list  # noqa: E402
from threatloom.events import Event, open_sources, read_events  # noqa: E402
from threatloom.store import pseudonym  # noqa: E402
from threatloom.tooling import SAME_TOOLING, similarity  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
PAIRS = LISTS["pairs"]
DEFINITIONS = """Same tooling: one script looks like an edited copy of the other.
Different: written separately, even if they do the same job.
Pick the closer one if unsure. <url>, <ip> and similar stand for hidden values, and numbers are shown as 0.
[.] is a dot that can't become a link. [0x1b] is a hidden character shown as its code."""
WIDTH, MAX_COMMAND = 110, 3_000
FIRST = 50                 # the owner judges the first 50 in the locked order, fixed 23 Dec 2026 before any was judged
KINDS = {"key": "SSH key", "host": "host", "hash": "file (SHA-256)", "host_list": "list of hosts"}


def safe(text: str) -> str:
    """Printable ASCII only, and no link a terminal could make clickable."""
    text = "".join(c if " " <= c <= "~" else f"[0x{ord(c):02x}]" for c in text)
    return re.sub(r"(?<=\w)([.@])(?=\w)", r"[\1]", text.replace("://", "[:]//"))


def block(text: str) -> list[str]:
    """Indented lines, broken after ; && and ||. The bar in front means no line can start with hostile text."""
    lines = [part for line in text.split("\n") for part in re.split(r"(?<=;)\s*|(?<=&&)\s*|(?<=\|\|)\s*", line) if part.strip()]
    return [f"  | {row}" for line in lines for row in textwrap.wrap(safe(line), WIDTH) or [""]]


def query(sql: str, *values) -> list[tuple]:
    with duckdb.connect(str(DATA / "threatloom.duckdb"), read_only=True) as con:
        return con.execute(sql, list(values)).fetchall()


def answers(name: str) -> dict[int, str]:
    """The last answer given for each number."""
    path = DATA / "review" / f"{name}_answers.csv"
    return {int(r["review_no"]): r["answer"] for r in read_list(path)} if path.exists() else {}


def _save(name: str, number: int, answer: str, reason: str) -> None:
    path = DATA / "review" / f"{name}_answers.csv"
    reason = "".join(c for c in reason if c.isprintable())
    new = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        if new:
            writer.writerow(("review_no", "answer", "reason"))
        writer.writerow((number, answer, "'" + reason if reason[:1] in tuple("=+-@") else reason))      # or a spreadsheet would run it
        fh.flush()
        os.fsync(fh.fileno())


def judge(name: str, what: str, pages: list, choices: dict[str, str], ask_reason: bool) -> None:
    """Show one page at a time and save each answer. pages holds functions that return the lines to show."""
    done = answers(name)
    at = next((n for n in range(1, len(pages) + 1) if n not in done), len(pages) + 1)
    help_text = ", ".join(f"{k} = {v}" for k, v in choices.items()) + ", b = back one, q = stop for now"
    while at <= len(pages):
        print("\n".join(["", "-" * WIDTH, f"{what} {at} of {len(pages)}", *pages[at - 1](), "", help_text]))
        typed = input("Your answer: ").strip().lower()
        if typed == "q":
            print(f"Stopped. {len(done)} of {len(pages)} answers are saved. Run the same command to carry on.")
            return
        if typed == "b":
            at = max(1, at - 1)
        elif typed in choices:
            reason = ""
            while ask_reason and not reason:
                reason = input("Why, in one line: ").strip()
            _save(name, at, typed, reason)
            done[at] = typed
            at = next((n for n in range(at + 1, len(pages) + 1) if n not in done), len(pages) + 1)
        else:
            print("Please type one of the letters.")
    print(f"All {len(pages)} answers are saved.")


def _pair_pages(name: str = PAIRS) -> list:
    text = dict(query("SELECT template_id, masked_text FROM templates"))
    return [lambda r=r: ["", "Script A", *block(text[r["template_a"]]), "", "Script B", *block(text[r["template_b"]])]
            for r in read_list(DATA / "review" / f"{name}.csv")]


def review_pairs() -> None:
    print(DEFINITIONS)
    judge(PAIRS, "Pair", _pair_pages(), {"s": "same tooling", "d": "different"}, False)


def export(name: str = PAIRS, file: str = "ai_review_pairs.txt") -> None:
    pages = _pair_pages(name)
    lines = [DEFINITIONS]
    for number, page in enumerate(pages, 1):
        lines += ["", "-" * WIDTH, f"Pair {number} of {len(pages)}", *page()]
    out = DATA / "review" / file
    out.write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"{len(pages)} pairs written to {out.name}, SHA-256 {hashlib.sha256(out.read_bytes()).hexdigest()}")


def _reviewer(number: int, wanted: list[int], name: str = PAIRS) -> tuple[list[dict], str]:
    """One AI reviewer's answers, only if every pair has exactly one valid answer."""
    path = DATA / "review" / f"{name}_ai_{number}.csv"
    rows = read_list(path) if path.exists() else []
    if [r["review_no"] for r in rows] != list(map(str, wanted)) or any(r["answer"] not in ("s", "d") or r["unsure"] not in ("yes", "no") for r in rows):
        sys.exit(f"No scores yet: reviewer {number} has no complete set of answers.")
    return rows, hashlib.sha256(path.read_bytes()).hexdigest()


def report() -> None:
    pairs = read_list(DATA / "review" / f"{PAIRS}.csv")
    wanted = [int(r["review_no"]) for r in pairs]
    (first, sum1), (second, sum2) = _reviewer(1, wanted), _reviewer(2, wanted)         # both are checked before any score is worked out
    text = dict(query("SELECT template_id, masked_text FROM templates"))
    scores = [similarity(text[r["template_a"]], text[r["template_b"]]) for r in pairs]
    print(f"AI review, not human review\nAnswer files SHA-256 {sum1} and {sum2}")
    split = [n for n, a, b in zip(wanted, first, second) if a["answer"] != b["answer"]]
    print(f"The reviewers agreed on {len(wanted) - len(split)} of {len(wanted)} pairs")
    print(f"They disagreed on pairs {', '.join(map(str, split))}" if split else "They disagreed on no pairs")
    for number, rows in enumerate((first, second), 1):
        high = [r["answer"] for r, score in zip(rows, scores) if score >= SAME_TOOLING]
        low = [r["answer"] for r, score in zip(rows, scores) if score < SAME_TOOLING]
        print(f"Reviewer {number}: {SAME_TOOLING:.0%} or more, {len(high)} pairs: {high.count('s')} same, {high.count('d')} different. "
              f"Under {SAME_TOOLING:.0%}, {len(low)} pairs: {low.count('s')} same, {low.count('d')} different. "
              f"Matches the cut-off on {high.count('s') + low.count('d')} of {len(rows)}. Unsure on {sum(r['unsure'] == 'yes' for r in rows)}.")
    for score, n, a, b in sorted(zip(scores, wanted, first, second), key=lambda x: (-x[0], x[1])):
        print(f"  pair {n:2}  {score:.1%}  reviewer 1: {a['answer']}, reviewer 2: {b['answer']}")


def _raw(path: Path, want: str, sessions: set[str], key: bytes) -> dict[str, dict]:
    """The raw text of the wanted sessions in one log file. Runs in a worker process."""
    keys, found = {}, {}
    for name, fh in open_sources(path):
        if name != want:
            continue
        for e in read_events(name, fh, Counter()):
            if not isinstance(e, Event):
                continue
            if (e.sensor, e.session) not in keys:
                keys[e.sensor, e.session] = pseudonym("\0".join((name, e.sensor, e.session)), key)
            if (session := keys[e.sensor, e.session]) in sessions:
                part = found.setdefault(session, {"commands": [], "files": []})
                if e.eventid == "cowrie.command.input":
                    part["commands"].append((e.ts.isoformat(), e.input))
                elif e.shasum:
                    part["files"].append(e.shasum)
        break
    for part in found.values():
        part["commands"] = [text for _, text in sorted(part["commands"], key=lambda c: c[0])]
        part["files"] = sorted(set(part["files"]))
    return found


def prepare(name: str, logs: Path) -> None:
    listed = {r[k] for r in read_list(DATA / "review" / f"{name}.csv") for k in ("session_a", "session_b")}
    rows = query("SELECT session_key, source_file, command_count FROM sessions WHERE session_key IN (SELECT unnest(?))", sorted(listed))
    by_file: dict[str, set[str]] = {}
    for session, file, _ in rows:
        by_file.setdefault(file, set()).add(session)
    key, raw = os.environ["THREATLOOM_HASH_KEY"].encode(), {}
    with ProcessPoolExecutor(min(4, len(by_file)), mp_context=get_context("spawn")) as pool:
        for part in pool.map(_raw, [logs] * len(by_file), by_file, by_file.values(), [key] * len(by_file)):
            raw |= part
    whole = sum(s in raw and len(raw[s]["commands"]) == count for s, _, count in rows)
    (DATA / "review" / f"{name}_raw.json").write_text(json.dumps(raw), encoding="ascii")
    print(f"{len(raw)} of {len(listed)} sessions copied, {whole} of them complete")


def _session(title: str, part: dict, value: str) -> list[str]:
    out = ["", title]
    for number, command in enumerate(part["commands"], 1):
        out.append(f"  command {number}" + (" (contains the shared value)" if value in command else ""))
        if len(command) > MAX_COMMAND:
            at = max(0, command.find(value) - 300)
            piece = command[at:at + len(value) + 600] if value in command else command[:MAX_COMMAND]
            out += [f"  ({len(command):,} characters, only {len(piece):,} shown)", *block(piece)]
        else:
            out += block(command)
    return out + [f"  file seen: {safe(f)}" + (" (the shared value)" if f == value else "") for f in part["files"]]


def review_evidence(name: str) -> None:
    raw_file = DATA / "review" / f"{name}_raw.json"
    if not raw_file.exists():
        sys.exit("Run the prepare step first.")
    value = {i: (kind, v) for i, kind, v in query("SELECT artefact_id, kind, value FROM artefacts")}
    raw = json.loads(raw_file.read_text(encoding="ascii"))
    print("Justified only if all three hold:\n"
          "  1. Both sessions really contain the shared value.\n"
          "  2. The attacker controls it. Public services, system files and tool defaults don't count.\n"
          "  3. Nothing in the two sessions clearly contradicts the link.\n"
          "Anything uncertain is not justified. [.] is a dot that can't become a link. [0x1b] is a hidden character shown as its code.")

    def page(r: dict) -> list[str]:
        kind, v = value[r["evidence_id"]]
        return ["", f"Shared {KINDS[kind]}", *block(v), *_session("Session A", raw[r["session_a"]], v), *_session("Session B", raw[r["session_b"]], v)]

    judge(name, "Evidence", [lambda r=r: page(r) for r in read_list(DATA / "review" / f"{name}.csv")[:FIRST]],
          {"j": "justified", "n": "not justified or unsure"}, True)


def main(argv: list[str]) -> None:
    match argv:
        case ["pairs"]:
            review_pairs()
        case ["export"]:
            export()
        case ["report"]:
            report()
        case ["evidence" | "keys" as which]:
            review_evidence(LISTS[which])
        case ["prepare", "evidence" | "keys" as which, logs]:
            prepare(LISTS[which], Path(logs))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
