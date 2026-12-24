"""The sanitised export for the public demo. Reads both databases and writes only inside data/.

  python tools/export.py words      list the words that need the owner's OK, in data/review/words_to_approve.csv
  python tools/export.py export     build data/export/demo.json, only if both leak checks pass
  python tools/export.py sheet      write every string in it to data/export/check.txt and check_scripts_NN.txt, for the owner to read
  python tools/export.py approve    for the owner only: approve that exact file

Two locks, because pattern scans miss things. Lock 1 allows only our own texts, counts, made-up IDs and approved words.
Lock 2 looks for every real artefact value and for anything shaped like one. Neither ever prints what it found.
"""
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evaluate  # noqa: E402
from draw_review import read_list  # noqa: E402
from threatloom.store import pseudonym  # noqa: E402
from threatloom.tooling import KNOWN_PROGRAMS, WHY  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
MIN_IPS, MAX_TEXT = 20, 1_500
HIDDEN, CUT = "[hidden]", " [cut]"
PLACEHOLDER = r"<(?:url|ip|key|in|file|blob|user|run)>"
PIECE = re.compile(PLACEHOLDER + r"|\s+|[;|&()<>\"'`]|[^\s;|&()<>\"'`]+")
FREE = re.compile(PLACEHOLDER + r"|0|[!-/:-@\[-`{-~]{1,3}")          # masked numbers are all 0, and up to 3 symbols can't spell anything
NAMES = {"host": "Host", "hash": "File", "key": "SSH key", "host_list": "Host list"}
CREDIT = [
    'Based on "Deployment of 160 Cowrie SSH honeypot instances across four distinct configurations" by Matúš Mikuláš, Patrik Krajčík, '
    "Pavol Helebrandt and Ivan Kotuliak (2026), licensed under CC BY 4.0.",
    "Dataset: https://zenodo.org/records/21260400",
    "Licence: https://creativecommons.org/licenses/by/4.0/",
    "Article in Scientific Data: https://doi.org/10.1038/s41597-026-08668-0",
    "Changed: filtered, masked, grouped and summarised by ThreatLoom. The data comes with no warranty. The authors do not endorse this project.",
    "ThreatLoom's own code is under the MIT licence. The data keeps CC BY 4.0.",
]
# Shapes that must never appear. Deliberately broad: a false alarm only hides a word.
PATTERNS = {kind: re.compile(rule, re.I) for kind, rule in {
    "URL": r"\w://|\bwww\.",
    "defanged link": r"hxxp|[\[({](?:\.|dot|:)[\])}]",
    "IPv4 address": r"\d{1,3}(?:\.\d{1,3}){3}",
    "IPv6 address": r"[0-9a-f]{1,4}:(?:[0-9a-f]{1,4}:|:)[0-9a-f:]*",
    "email or login": r"[\w.+-]+@[\w-]+",
    "domain or file name": r"[a-z0-9_-]+\.[a-z]{2,}",
    "SSH or private key": r"ssh-(?:rsa|dss|ed25519)|ecdsa-sha2|AAAA[0-9a-z+/]{8,}|PRIVATE KEY",
    "file hash or internal ID": r"[0-9a-f]{16,}",
    "long mixed string": r"[a-z0-9+/]{20,}",
}.items()}


# Script text

def _allowed(piece: str, approved: set[str]) -> bool:
    if piece in (HIDDEN, CUT.strip()) or piece in KNOWN_PROGRAMS or FREE.fullmatch(piece):
        return True
    return piece in approved and re.fullmatch(r"[!-~]+", piece) is not None


def safe_script(text: str, approved: set[str]) -> str:
    """Masked script text as a visitor sees it. Every piece that isn't known or approved becomes [hidden]."""
    pieces = [" " if p.isspace() else p if _allowed(p, approved) else HIDDEN for p in PIECE.findall(text)]
    if len("".join(pieces)) <= MAX_TEXT:
        return "".join(pieces)
    while sum(map(len, pieces)) > MAX_TEXT - len(CUT):
        pieces.pop()
    return "".join(pieces).rstrip() + CUT


def _connect(links: Path, source: Path):
    con = duckdb.connect(str(links), read_only=True)
    con.execute("ATTACH '{}' AS src (READ_ONLY)".format(str(source).replace("'", "''")))
    if con.execute("SELECT source_started_at FROM link_runs").fetchall() != con.execute("SELECT started_at FROM src.runs").fetchall():
        sys.exit("The links were made from another build of the session database. Run link again.")
    return con


# The word list

def words_to_approve(con) -> list[tuple[str, int, int]]:
    """Every word of a shown script that needs the owner's OK, with its source IPs and scripts. Most widespread first.

    Words from under 20 IPs, and words shaped like a leak, are never offered, so they always stay hidden.
    """
    home = dict(con.execute("""SELECT template_id, cluster_id FROM cluster_members JOIN cluster_families USING (cluster_id)
        JOIN tooling_clusters USING (cluster_id) WHERE ips > 1""").fetchall())
    text = dict(con.execute("SELECT template_id, masked_text FROM src.templates").fetchall())
    sources = defaultdict(set)
    for template, src in con.execute("SELECT DISTINCT template_id, src_id FROM src.sessions").fetchall():
        sources[template].add(src)
    shown = {w for cluster in set(home.values()) for w in PIECE.findall(text[cluster])}
    ips, scripts = defaultdict(set), defaultdict(int)
    for template in home:
        for word in shown.intersection(PIECE.findall(text[template])):
            ips[word] |= sources[template]
            scripts[word] += 1
    return sorted(((w, len(ips[w]), scripts[w]) for w in shown
                   if len(ips[w]) >= MIN_IPS and not w.isspace() and not _allowed(w, set()) and _allowed(w, {w}) and not find_leaks(w, set())),
                  key=lambda x: (-x[1], -x[2], x[0]))


def write_words(out: Path) -> None:
    with _connect(DATA / "links.duckdb", DATA / "threatloom.duckdb") as con:
        words = words_to_approve(con)
    try:
        with out.open("x", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh, lineterminator="\n")
            writer.writerow(("no", "word", "ips", "scripts", "ok"))
            writer.writerows((n, "'" + w if w[0] in "=+-@" else w, ips, scripts, "") for n, (w, ips, scripts) in enumerate(words, 1))    # or a spreadsheet runs it
    except FileExistsError:
        sys.exit(f"{out.name} already exists and may hold the owner's answers. Nothing was changed.")
    print(f"{len(words)} words written to {out.name}. Only a y in the ok column approves a word.")


def approved_words() -> set[str]:
    """Words marked y by the owner that are still on offer, so an edited list can't add one."""
    path = DATA / "review" / "words_to_approve.csv"
    if not path.exists():
        return set()
    with _connect(DATA / "links.duckdb", DATA / "threatloom.duckdb") as con:
        offered = {w for w, *_ in words_to_approve(con)}
    return {w for r in read_list(path) if r["ok"].strip().lower() == "y" and (w := r["word"].removeprefix("'")) in offered}


# The export

def _about(families: int, clusters: int) -> dict:
    return {"headline": f"{families} script families seen from two or more IPs, holding {clusters} tooling clusters",
            "claim": "Potentially related activity. Nothing here shows that sessions share a person.",
            "mixed_family": "This is a large mixed family. Scripts at its opposite ends may not be alike.",
            "credit": CREDIT}


def _evaluation(scores: dict[str, evaluate.Score]) -> dict:
    return {"verdict": evaluate.verdict(scores["overall"]), "label": evaluate.LABEL, "correction": evaluate.CORRECTION,
            "results": [[name, *evaluate.row(scores[which])] for which, name in evaluate.RESULTS.items()],
            "causes": [list(c) for c in evaluate.CAUSES], "ai_label": evaluate.AI, "ai_checks": [list(c) for c in evaluate.AI_CHECKS],
            "false_links": evaluate.FALSE_LINKS}


def _numbered(rows: list[tuple], letter: str, width: int, key: bytes) -> dict[str, str]:
    """IDs by size only. rows start with (id, ips, sessions). Ties are ordered by a keyed hash, so the order gives nothing away."""
    ordered = sorted(rows, key=lambda r: (-r[1], -r[2], pseudonym(r[0], key)))
    return {r[0]: f"{letter}{n:0{width}}" for n, r in enumerate(ordered, 1)}


def _families(con, approved: set[str], key: bytes) -> list[dict]:
    families = con.execute("SELECT family_id, ips, sessions, templates FROM script_families WHERE ips > 1").fetchall()
    clusters = con.execute("""SELECT cluster_id, c.ips, c.sessions, c.templates, any_value(family_id), min(m.similarity), any_value(masked_text), any_value(skeleton)
        FROM tooling_clusters c JOIN cluster_families USING (cluster_id) JOIN cluster_members m USING (cluster_id) JOIN src.templates t ON t.template_id = cluster_id
        WHERE c.ips > 1 GROUP BY cluster_id, c.ips, c.sessions, c.templates""").fetchall()
    why = defaultdict(list)
    for cluster, words in con.execute("""SELECT cluster_id, words FROM cluster_evidence WHERE template_id <> cluster_id
            GROUP BY cluster_id, words ORDER BY count(*) DESC, max(weight) DESC, words""").fetchall():
        if HIDDEN not in (phrase := safe_script(words, approved)) and len(why[cluster]) < WHY:
            why[cluster].append(phrase)
    family_name, cluster_name = _numbered(families, "F", 2, key), _numbered(clusters, "C", 3, key)
    inside = defaultdict(list)
    for cluster, ips, sessions, versions, family, lowest, text, skeleton in clusters:
        inside[family].append({"id": cluster_name[cluster], "ips": ips, "sessions": sessions, "versions": versions, "lowest_percent": int(lowest * 100),
                               "programs": [p for p in dict.fromkeys(skeleton.split()) if p in KNOWN_PROGRAMS],
                               "script": safe_script(text, approved), "why": why[cluster]})
    biggest = max((templates for *_, templates in families), default=0)
    return sorted(({"id": family_name[f], "ips": ips, "sessions": sessions, "scripts": templates, "mixed": templates == biggest,
                    "clusters": sorted(inside[f], key=lambda c: c["id"])} for f, ips, sessions, templates in families), key=lambda f: f["id"])


def _groups(con, key: bytes) -> list[dict]:
    groups = con.execute("""SELECT group_id, count(DISTINCT src_id), count(DISTINCT session_key) FROM artefact_groups JOIN evidence_members USING (evidence_id)
        JOIN src.sessions USING (session_key) GROUP BY group_id""").fetchall()
    held = defaultdict(list)
    for group, *piece in con.execute("SELECT group_id, evidence_id, ips, sessions, kind, templates FROM artefact_groups JOIN evidence USING (evidence_id)").fetchall():
        held[group].append(piece)
    names, order, ips_of = {}, {}, {}
    for pieces in held.values():
        for kind in NAMES:
            same = [p for p in pieces if p[3] == kind]
            for n, (evidence, ips, *_) in enumerate(sorted(same, key=lambda p: (-p[1], -p[2], pseudonym(p[0], key))), 1):
                names[evidence], order[evidence], ips_of[evidence] = f"{NAMES[kind]} {n}", (NAMES[kind], n), ips
    links = defaultdict(list)
    for group, *pair, shared in con.execute("""SELECT group_id, evidence_a, evidence_b, shared_ips FROM group_links JOIN artefact_groups ON evidence_id = evidence_a
            WHERE decision = 'merged'""").fetchall():
        a, b = sorted(pair, key=order.get)
        links[group].append((order[a], order[b], {"a": names[a], "b": names[b], "shared_ips": shared, "smaller_ips": min(ips_of[a], ips_of[b])}))
    group_name = _numbered(groups, "G", 3, key)
    return sorted(({"id": group_name[g], "ips": ips, "sessions": sessions,
                    "pieces": [{"name": names[e], "kind": evaluate.KINDS[kind], "ips": n, "sessions": count, "one_script": scripts < 2}
                               for e, n, count, kind, scripts in sorted(held[g], key=lambda p: order[p[0]])],
                    "links": [link for *_, link in sorted(links[g], key=lambda x: x[:2])]} for g, ips, sessions in groups), key=lambda g: g["id"])


def build_export(links: Path, source: Path, approved: set[str], scores: dict[str, evaluate.Score]) -> dict:
    if not (key := os.environ.get("THREATLOOM_HASH_KEY", "").encode()):
        sys.exit("Set THREATLOOM_HASH_KEY first.")
    with _connect(links, source) as con:
        families, groups = _families(con, approved, key), _groups(con, key)
    return {"about": _about(len(families), sum(len(f["clusters"]) for f in families)), "evaluation": _evaluation(scores),
            "limits": [list(x) for x in evaluate.LIMITS], "families": families, "groups": groups}


# Lock 1: only known text

def _check(value, want, at: str) -> None:
    """want is a dict of fields, a one-item list for a list, a type for a count or flag, or a test for a text."""
    if isinstance(want, dict):
        ok = isinstance(value, dict) and value.keys() == want.keys()
    elif isinstance(want, list):
        ok = isinstance(value, list)
    elif isinstance(want, type):
        ok = type(value) is want
    else:
        ok = isinstance(value, str) and bool(want(value))
    if not ok:
        sys.exit(f"Nothing was written: {at} holds something nobody approved.")
    if isinstance(want, dict):
        for name in want:
            _check(value[name], want[name], f"{at}.{name}")
    elif isinstance(want, list):
        for item in value:
            _check(item, want[0], at)


def check_text(export: dict, approved: set[str], scores: dict[str, evaluate.Score]) -> None:
    """Stop unless every field is a count, one of our own texts, a made-up ID, or script text made of approved words."""
    def like(rule):
        return re.compile(rule).fullmatch

    def script(text):
        return safe_script(text, approved) == text

    piece = like(f"(?:{'|'.join(NAMES.values())}) [0-9]{{1,4}}")
    cluster = {"id": like("C[0-9]{3}"), "ips": int, "sessions": int, "versions": int, "lowest_percent": int, "programs": [KNOWN_PROGRAMS.__contains__],
               "script": script, "why": [script]}
    _check({k: export.get(k) for k in ("families", "groups")}, {
        "families": [{"id": like("F[0-9]{2}"), "ips": int, "sessions": int, "scripts": int, "mixed": bool, "clusters": [cluster]}],
        "groups": [{"id": like("G[0-9]{3}"), "ips": int, "sessions": int,
                    "pieces": [{"name": piece, "kind": set(evaluate.KINDS.values()).__contains__, "ips": int, "sessions": int, "one_script": bool}],
                    "links": [{"a": piece, "b": piece, "shared_ips": int, "smaller_ips": int}]}]}, "export")
    ours = {"about": _about(len(export["families"]), sum(len(f["clusters"]) for f in export["families"])), "evaluation": _evaluation(scores),
            "limits": [list(x) for x in evaluate.LIMITS]}
    if export.keys() != {*ours, "families", "groups"} or any(export[k] != v for k, v in ours.items()):
        sys.exit("Nothing was written: the fixed texts hold something nobody approved.")


# Lock 2: nothing raw

def raw_values(source: Path) -> set[str]:
    """Every artefact value and input file name. Internal IDs are long hex strings, which a pattern covers."""
    with duckdb.connect(str(source), read_only=True) as con:
        return {v for v, in con.execute("SELECT value FROM artefacts UNION SELECT source_file FROM sessions UNION SELECT input_name FROM runs").fetchall() if v}


def find_leaks(text: str, raw: set[str]) -> list[str]:
    """The kinds of leak in this text. Never the value."""
    lower = text.lower()
    return [kind for kind, rule in PATTERNS.items() if rule.search(text)] + (["real artefact value or log file name"] if any(v.lower() in lower for v in raw) else [])


def write_export(out: Path, approved: set[str], scores: dict[str, evaluate.Score]) -> None:
    made = build_export(DATA / "links.duckdb", DATA / "threatloom.duckdb", approved, scores)
    check_text(made, approved, scores)
    text = json.dumps(made, ensure_ascii=False, indent=1) + "\n"
    scanned = text
    for line in CREDIT:                                     # our own credit has links on purpose. Lock 1 has checked it word for word
        scanned = scanned.replace(json.dumps(line, ensure_ascii=False), "")
    raw = raw_values(DATA / "threatloom.duckdb")
    if found := find_leaks(scanned, raw):
        sys.exit(f"Leak found, nothing was written: {', '.join(found)}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print("\n".join([made["about"]["headline"], f"{len(made['groups'])} artefact groups, {len(approved)} approved words",
                     f"Lock 1, only known text: passed. Lock 2, {len(raw):,} real values and {len(PATTERNS)} patterns over {len(scanned):,} characters:",
                     *(f"  {kind}: none" for kind in [*PATTERNS, "real artefact value or log file name"]),
                     f"0 leaks. Written to {out.name}, SHA-256 {_sha(out)}"]))


# The owner's approval

def _sha(file: Path) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()


def _strings(value) -> set[str]:
    if isinstance(value, dict):
        return set(value).union(*map(_strings, value.values()))
    if isinstance(value, list):
        return set().union(*map(_strings, value))
    return {value} if isinstance(value, str) else set()


SECTIONS = {"ids": "IDs and names", "kind": "Kinds of artefact", "programs": "Program names", "why": "Shared phrases, from \"Why linked?\"",
            "ours": "Our own texts", "field": "Field names, never shown to a visitor"}
SECTION_OF = {"id": "ids", "name": "ids", "a": "ids", "b": "ids", "kind": "kind", "programs": "programs", "why": "why", "script": "script"}
BATCH = 10


def _plain(text: str) -> str:
    """The text as it is, with hidden and control characters written out."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)


def _sort_strings(value, section: str, found: dict[str, Counter]) -> None:
    """Count every string under its type. One in a place we don't know goes under "unknown", so none can be missed."""
    if isinstance(value, dict):
        for name, inner in value.items():
            found["field"][name] += 1
            _sort_strings(inner, "ours" if name in ("about", "evaluation", "limits") else section if section == "ours" else SECTION_OF.get(name, "unknown"), found)
    elif isinstance(value, list):
        for inner in value:
            _sort_strings(inner, section, found)
    elif isinstance(value, str):
        found[section][value] += 1


def _numbered_once(strings: Counter) -> list[str]:
    """G001 to G218 as one line, but only if no number is missing."""
    families = defaultdict(dict)
    for text in strings:
        letters = text.rstrip("0123456789")
        families[letters][text] = text[len(letters):]
    lines = []
    for letters, texts in sorted(families.items()):
        numbers = sorted(int(n) for n in texts.values() if n)
        if len(numbers) == len(texts) > 2 and numbers == list(range(1, len(texts) + 1)):
            ends = sorted(texts, key=lambda t: int(texts[t]))
            lines.append(f"{ends[0]} to {ends[-1]}, none missing ({len(texts)} different, used {sum(strings[t] for t in texts):,} times)")
        else:
            lines += [f"{_plain(t)} (used {strings[t]:,} times)" for t in sorted(texts)]
    return lines


def _unusual(found: dict[str, Counter], where: dict[str, str]) -> list[str]:
    lines = [f"{_plain(t)}  <- not a type of text we know" for t in sorted(found["unknown"])]
    for text in sorted(set().union(*found.values())):
        name = where.get(text, _plain(text))
        if re.search(r"[^ -~]", text):
            lines.append(f"{name}  <- has something other than plain English letters and symbols")
        if "://" in text:
            lines.append(f"{name}  <- holds a link")
    for text, name in where.items():
        words = text.split()
        if text.endswith(CUT):
            lines.append(f"{name}  <- long script, cut at {MAX_TEXT:,} characters")
        if text.count(HIDDEN) * 2 > len(words):
            lines.append(f"{name}  <- more than half of it is hidden")
    pieces = {p for text in where for p in PIECE.findall(text)} - {HIDDEN}
    uses = defaultdict(list)
    for text, name in where.items():
        words = [p for p in PIECE.findall(text) if not p.isspace()]
        for at in {" ".join(words[max(0, n - 1):n + 2]) for n, p in enumerate(words) if "password" in p.lower()}:
            uses[at].append(name)
    lines += [f"{_plain(at)}  <- has the word password in it, in {', '.join(names)}. Is it a prompt, or a real one?" for at, names in sorted(uses.items())]
    lines += [f"{_plain(p)}  <- long for one word" for p in sorted(pieces) if len(p) > 20 and p not in KNOWN_PROGRAMS]
    return lines


def _script_batches(where: dict[str, str]) -> list[str]:
    """Every script in full. A line that no earlier script had starts with >."""
    seen, shown = set(), []
    for text, name in where.items():
        lines = [part for part in re.split(r"(?<=;)\s*|(?<=&&)\s*|(?<=\|\|)\s*", text) if part.strip()]
        shown.append("\n".join([name, *(f"{'  ' if line in seen else '> '}{_plain(line)}" for line in lines)]))
        seen.update(lines)
    parts = [shown[n:n + BATCH] for n in range(0, len(shown), BATCH)]
    return ["\n\n".join([f"Script text, batch {n} of {len(parts)}. Lines starting with > are new. The others were in an earlier script.", *part]) + "\n"
            for n, part in enumerate(parts, 1)]


def sheet(file: Path) -> None:
    made, found = json.loads(file.read_text(encoding="utf-8")), defaultdict(Counter)
    _sort_strings(made, "unknown", found)
    homes = defaultdict(list)
    for family in made.get("families", []):
        for cluster in family.get("clusters", []):
            homes[cluster["script"]].append(cluster["id"])
    where = {text: ", ".join(names) for text, names in homes.items()}
    batches = _script_batches(where)
    unusual = _unusual(found, where)
    lines = [f"Everything in {file.name}, SHA-256 {_sha(file)}", f"{len(set().union(*found.values()))} different strings.", "",
             "1. UNUSUAL, with the reason", *(unusual or ["Nothing."])]
    for number, (section, title) in enumerate(SECTIONS.items(), 2):
        strings = found[section]
        listed = _numbered_once(strings) if section == "ids" else [_plain(t) + (f"  (used {n:,} times)" if n > 1 else "") for t, n in strings.items()]
        lines += ["", f"{number}. {title.upper()} ({len(strings)})", *listed]
    lines += ["", f"{len(SECTIONS) + 2}. SCRIPT TEXT ({len(where)})", f"In {len(batches)} separate files, check_scripts_01.txt and up."]
    for old in file.parent.glob("check_scripts_*.txt"):
        old.unlink()
    for number, batch in enumerate(batches, 1):
        file.with_name(f"check_scripts_{number:02}.txt").write_text(batch, encoding="utf-8", newline="\n")
    file.with_name("check.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(set().union(*found.values()))} different strings: check.txt, and {len(where)} scripts in {len(batches)} files. {len(unusual)} unusual.")


def approve(file: Path) -> None:
    file.with_name("approved.txt").write_text(_sha(file) + "\n", encoding="ascii", newline="\n")
    print(f"Approved this exact file: {_sha(file)}")


def is_approved(file: Path) -> bool:
    mark = file.with_name("approved.txt")
    return mark.exists() and mark.read_text(encoding="ascii").split("\n")[0].strip() == _sha(file)       # the date and the wording may follow


def main(argv: list[str]) -> None:
    demo = DATA / "export" / "demo.json"
    match argv:
        case ["words"]:
            write_words(DATA / "review" / "words_to_approve.csv")
        case ["export"]:
            write_export(demo, approved_words(), evaluate.scored())
        case ["sheet"]:
            sheet(demo)
        case ["approve"]:
            approve(demo)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
