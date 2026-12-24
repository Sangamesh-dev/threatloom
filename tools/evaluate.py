"""Score the owner's 50 evidence answers and write the evaluation report.

  python tools/evaluate.py report    check the locked files, then write docs/EVALUATION.md

It never changes the review files. It refuses to run if the list or the answers changed, and never prints or writes a reason.
"""
import hashlib
import sys
from pathlib import Path
from typing import NamedTuple

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from draw_review import read_list  # noqa: E402
from fair_check import spread  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
FIRST, BAR = 50, 48        # both fixed on 23 Dec 2026, before any piece was judged
LIST_SHA = "d587611117cd02d43280b629223c186ce36d1fb85731bda0e4a8275efda2dc3f"
ANSWERS_SHA = "955235096732d9de741e8d1faf37052df59df459da29dd8263fd8ab6d0ee8d53"      # locked 24 Dec 2026, before scoring
KINDS = {"host": "host", "hash": "file", "key": "SSH key", "host_list": "list of hosts"}
AI = "AI review, not human review"
LABEL = ("Human review by the project owner. The owner reviewed all 50 pieces and made every decision. "
         "An LLM was used only to tidy the wording of the written reasons.")
CORRECTION = ("Corrected by the owner on 24 Dec 2026. Two earlier versions described the LLM's part differently: the first said none, "
              "the second said more than this. No answer and no score changed.")
RESULTS = {"overall": "Overall", "weak": "Weak: seen in one script", "stronger": "Stronger: seen in two or more scripts"}
AI_CHECKS = (
    ("First", 30, "All 30 were the same tooling, 19 of them under the 80% cut-off. All came from one script family."),
    ("Fair", 40, "0 of 20 joined pairs were wrong. All 20 kept-apart pairs were the same tooling, so the cut-off splits copies."),
    ("Final", 30, "10 of 10 easy controls were different. 8 of 10 chain ends were the same, exactly the pass mark. 10 of 10 near misses were the same."),
)
FALSE_LINKS = ("8 kinds of attempt and 1 extra tried to join two known groups by adding false sessions. On made-up data and on a copy of the real data, "
               "no two groups were merged. In one attempt on the real copy, flooding made at least one group lose a piece.")
CAUSES = (                 # general causes for the answers that are not justified, and how many each covers
    ("The shared host looks like an ordinary website, with no sign that it belongs to the attacker", 2),
    ("The shared file could be ordinary output, not something the attacker brought", 1),
)

LIMITS = (
    # The review
    ("One reviewer", "One person, who also built the tool, made every final decision. The answers were saved over about 26 minutes."),
    ("Small sample", "50 pieces were judged, so the range is wide. Weak and stronger evidence have smaller samples and wider ranges."),
    ("One pair each", "Each piece was judged on one pair of sessions. Other sessions that share it were not checked."),
    ("Pieces, not sessions", "The result is a share of distinct pieces of evidence. It is not the share of session pairs that are linked correctly."),
    ("No SSH keys", "Neither of the 2 rare SSH keys was in the sample, and they have not been reviewed separately. The result says nothing about keys."),
    ("Unsure counts against", "The reviewer had one answer for both \"not justified\" and \"unsure\", so the two can't be told apart."),
    # Not measured
    ("Missed links", "How many real links are missed is not measured, because nobody knows the true answer for this data."),
    ("One dataset", "All data is from one public dataset, SSH only, 27 Jun to 17 Aug 2025. Other places and times may look different."),
    # Evidence
    ("Weak evidence", "119 of the 295 rare pieces were seen in one script only, so they add little beyond \"similar tooling\"."),
    ("Few IPs", "134 of the 295 rare pieces were seen from exactly two IPs."),
    ("Few independent groups", "Only 18 independent groups were found, under the bar of 20. That is why the project was narrowed."),
    # Families
    ("A count under a rule", "42 script families is a count under a fixed rule, not a number of different programs. It could be off in either direction."),
    ("The biggest family is mixed", "The biggest is a large mixed family. Scripts at its opposite ends may not be alike."),
    ("Split copies", "Some copies of one script end up in different clusters, and some in different families."),
    ("Chosen cut-offs", "The 70% step for families and the 80% cut-off for clusters are choices, not facts. At a 60% step there are 40 families, at 80% there are 59."),
    ("Short scripts", "Short scripts are left out of the headline, because they match by chance too easily. Most sessions ran one."),
    # Clusters
    ("Order matters", "26% to 37% of scripts change cluster when the scripts are read in another order. Script families don't change."),
    # AI checks
    ("Script checks", f"The script pairs were only checked by AI ({AI}). No person has checked them."),
    ("Same model twice", f"Each script check ({AI}) used the same model twice, so both sessions can make the same mistakes. Agreement is not independent proof."),
    ("Small, easy AI checks", f"Each script check ({AI}) used 30 or 40 pairs. The controls were easy, so they only show that obvious differences are spotted."),
    ("First AI check", f"The first script check ({AI}) was not fully blind. A message that named the 80% cut-off was passed on to both sessions."),
    # Groups
    ("Mostly single artefacts", "199 of the 218 artefact groups hold one artefact, so \"group\" says little more than \"shared artefact\" for them."),
    ("Overlapping groups", "Groups can share IPs, so they are not 218 separate things."),
    ("Flooding", "Someone can split a group by flooding the logs with one of its artefacts."),
    ("Faked links", "Someone with enough IPs can fake a merge by using everything from two groups together."),
    # IPs and masking
    ("An IP is not a person", "An IP is a machine or a shared address. Nothing here shows that sessions share a person."),
    ("Masking", "Masking hides the kinds of private value we know about. It can miss ones we haven't thought of."),
)


class Score(NamedTuple):
    justified: int
    judged: int
    low: float
    high: float


def _score(answers: list[str]) -> Score:
    good = answers.count("j")
    return Score(good, len(answers), *(spread(good, len(answers)) if answers else (0.0, 1.0)))


def score(answers: dict[int, str], weak: dict[int, bool]) -> dict[str, Score]:
    return {"overall": _score(list(answers.values())),
            "weak": _score([a for n, a in answers.items() if weak[n]]),
            "stronger": _score([a for n, a in answers.items() if not weak[n]])}


def row(s: Score) -> tuple[str, str, str]:
    """Count, share and 95% range, as shown in a table."""
    if not s.judged:
        return "0 of 0", "-", "-"
    return f"{s.justified} of {s.judged}", f"{s.justified / s.judged:.0%}", f"{s.low:.0%} to {s.high:.0%}"


def verdict(overall: Score) -> str:
    count, share, limits = row(overall)
    if overall.justified >= BAR:
        return f"Target met in this sample: {count} ({share}). 95% range {limits}. The true rate could still be below 95%."
    return f"**Target missed:** {count} ({share}). The target was at least {BAR}. 95% range {limits}."


def _locked(name: str, wanted: str) -> list[dict]:
    path = DATA / "review" / name
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != wanted:
        sys.exit(f"{name} is missing or changed since it was locked. Nothing was scored.")
    return read_list(path)


def load() -> tuple[dict[int, str], int, list[str]]:
    """The final answer for each number, how many answers were changed, and the 50 evidence IDs in order."""
    listed = _locked("evidence_100.csv", LIST_SHA)[:FIRST]
    answers: dict[int, str] = {}
    changed = 0
    for r in _locked("evidence_100_answers.csv", ANSWERS_SHA):
        number = int(r["review_no"])
        changed += answers.get(number, r["answer"]) != r["answer"]
        answers[number] = r["answer"]
    if sorted(answers) != list(range(1, FIRST + 1)) or not set(answers.values()) <= {"j", "n"}:
        sys.exit(f"No score yet: there isn't a valid answer for each of the {FIRST} pieces, and nothing else.")
    return answers, changed, [r["evidence_id"] for r in listed]


def _table(header: tuple, rows: list[tuple]) -> list[str]:
    return ["", *("| " + " | ".join(map(str, r)) + " |" for r in (header, ("---",) * len(header), *rows)), ""]


def _judged() -> tuple[dict[int, str], int, dict[int, tuple[str, int, str]], dict[str, Score]]:
    """The answers, how many changed, the kind, scripts and group of each piece, and the scores."""
    answers, changed, listed = load()
    with duckdb.connect(str(DATA / "links.duckdb"), read_only=True) as con:
        about = {e: (kind, scripts, group) for e, kind, scripts, group in con.execute(
            "SELECT evidence_id, kind, templates, group_id FROM evidence JOIN artefact_groups USING (evidence_id)").fetchall()}
    pieces = {n: about[e] for n, e in enumerate(listed, 1)}
    return answers, changed, pieces, score(answers, {n: scripts < 2 for n, (_, scripts, _) in pieces.items()})


def scored() -> dict[str, Score]:
    """The locked result, for the export."""
    return _judged()[3]


def write_report(out: Path) -> None:
    answers, changed, pieces, scores = _judged()
    with duckdb.connect(str(DATA / "links.duckdb"), read_only=True) as con:
        clusters = [n for n, in con.execute("""SELECT count(*) FILTER (c.ips > 1) FROM script_families f JOIN cluster_families USING (family_id)
            JOIN tooling_clusters c USING (cluster_id) WHERE f.ips > 1 GROUP BY family_id, f.templates ORDER BY f.templates DESC""").fetchall()]
    overall = scores["overall"]
    missed, covered = overall.judged - overall.justified, sum(n for _, n in CAUSES)
    if covered != missed:
        sys.exit(f"The causes cover {covered} answers, but {missed} are not justified.")
    by_kind = [(KINDS[kind], *row(_score([answers[n] for n, p in pieces.items() if p[0] == kind]))) for kind in KINDS if kind in {p[0] for p in pieces.values()}]
    header = ("Evidence", "Justified", "Share", "95% range")
    results = [(f"**{name}**" if which == "overall" else name, *row(scores[which])) for which, name in RESULTS.items()]
    lines = [
        "# Evaluation: are the shared-artefact links justified?", "", verdict(overall), "",
        f"**{LABEL}** It covers shared-artefact links only.",
        *_table(header, results),
        CORRECTION, "",
        f"Only the overall result is measured against the target, which was fixed at {BAR} of {FIRST} before any piece was judged.",
        "Weak and stronger evidence have smaller samples, so their ranges are wider.", "",
        "You have to take the owner's word for that order. The target and the list were fixed first in a private working copy, "
        "and readers can't check that from the public history.", "",
        "## What was judged", "",
        f"- {FIRST} distinct pieces of rare shared evidence, from 295. They are the first {FIRST} of a random list of 100 that was locked beforehand.",
        "  The other 50 were not judged and were never swapped in.",
        "- Each piece came with one pair of sessions from two source IPs.",
        f"- The {FIRST} pieces come from {len({p[2] for p in pieces.values()})} artefact groups.",
        "- The review screen showed the raw commands. It did not show scores, IP counts, or whether a piece was weak or stronger.",
        f"- {changed} {'answer was' if changed == 1 else 'answers were'} changed during the review. The last answer counts.",
        "- The 2 rare SSH keys have not been reviewed.", "",
        "A piece is justified only if all three hold. Anything uncertain counts as not justified.", "",
        "1. Both sessions really contain the shared value.",
        "2. The attacker controls it. Public services, system files and tool defaults don't count.",
        "3. Nothing in the two sessions clearly contradicts the link.", "",
        "## Results by kind", *_table(("Kind", *header[1:]), by_kind),
        "## Why some were not justified", "",
        *(["The written reasons, grouped into general causes. Each answer is counted once.",
           *_table(("Cause", "Pieces"), list(CAUSES))] if missed else ["None were judged not justified.", ""]),
        "No rule, cut-off or masking was changed because of this result.", "",
        "## Script families", "",
        "Script families are groups of similar scripts. This review does not test them.",
        *_table(("Seen from two or more IPs", "Script families", "Tooling clusters"),
                [("All", len(clusters), sum(clusters)), ("Without the biggest", len(clusters[1:]), sum(clusters[1:]))]),
        "The biggest is a large mixed family. Scripts at its opposite ends may not be alike.", "",
        f"## Script checks: {AI}", "",
        "Three small checks of script pairs, each by two sessions of the same AI model. No person checked these pairs.",
        *_table(("Check", "Pairs", "What both sessions said"), list(AI_CHECKS)),
        "## False-link test", "",
        FALSE_LINKS, "",
        "## Known limits", "", *(f"- **{title}.** {sentence}" for title, sentence in LIMITS), "",
        "## How to run it again", "",
        "`.venv\\Scripts\\python tools\\evaluate.py report`", "",
        "It needs the local files in `data/`, which are not published. It stops if either review file is different from these:", "",
        f"- Review list, SHA-256 `{LIST_SHA}`", f"- Answers, SHA-256 `{ANSWERS_SHA}`"]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join([verdict(overall), *(f"  {name}: {', '.join(cells)}" for name, *cells in results), f"written to {out.name}"]))


def main(argv: list[str]) -> None:
    if argv != ["report"]:
        sys.exit(__doc__)
    write_report(ROOT / "docs" / "EVALUATION.md")


if __name__ == "__main__":
    main(sys.argv[1:])
