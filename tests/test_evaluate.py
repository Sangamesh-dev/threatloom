"""The evaluation report: no early score, no changed answers, and a miss is published as plainly as a hit. Made-up answers only."""
import csv
import hashlib
import re
import sys

import duckdb
import pytest

from conftest import ROOT
from threatloom.link import SCHEMA

sys.path.append(str(ROOT / "tools"))
import evaluate  # noqa: E402

MARKER = "MARKreason 1.2.3.4 http://evil.example/x"
HALF_WEAK = {n: n % 2 == 0 for n in range(1, 51)}


def some(justified, judged=50):
    return {n: "j" if n <= justified else "n" for n in range(1, judged + 1)}


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def project(tmp_path, monkeypatch):
    """100 listed pieces and a matching links database. Returns a function that saves the answers and locks them."""
    review = tmp_path / "review"
    review.mkdir()
    monkeypatch.setattr(evaluate, "DATA", tmp_path)
    monkeypatch.setattr(evaluate, "LIST_SHA", write_csv(
        review / "evidence_100.csv", ("review_no", "evidence_id", "session_a", "session_b"), [(n, f"e{n}", f"a{n}", f"b{n}") for n in range(1, 101)]))
    with duckdb.connect(str(tmp_path / "links.duckdb")) as con:
        con.execute(SCHEMA)
        con.executemany("INSERT INTO evidence VALUES (?, ?, 2, 2, ?, 1.0, false)",
                        [(f"e{n}", "host" if n <= 30 else "hash", 1 if n % 2 == 0 else 3) for n in range(1, 101)])
        con.executemany("INSERT INTO artefact_groups VALUES (?, ?)", [(f"g{n % 40}", f"e{n}") for n in range(1, 101)])
        con.executemany("INSERT INTO script_families VALUES (?, ?, ?, ?, 9)", [("big", 2, 90, 50), ("small", 1, 3, 2), ("one_ip", 1, 1, 1)])
        con.executemany("INSERT INTO tooling_clusters VALUES (?, 1, ?, 9, false)", [("c1", 9), ("c2", 1), ("c3", 2), ("c4", 1)])
        con.executemany("INSERT INTO cluster_families VALUES (?, ?)", [("big", "c1"), ("big", "c2"), ("small", "c3"), ("one_ip", "c4")])

    def save(rows, causes=()):
        monkeypatch.setattr(evaluate, "ANSWERS_SHA", write_csv(
            review / "evidence_100_answers.csv", ("review_no", "answer", "reason"), [(n, a, MARKER) for n, a in rows]))
        monkeypatch.setattr(evaluate, "CAUSES", causes)
        return tmp_path / "EVALUATION.md"

    return save


def test_the_bar_is_48_of_50():
    hit, miss = (evaluate.verdict(evaluate.score(some(n), HALF_WEAK)["overall"]) for n in (48, 47))
    assert hit == "Target met in this sample: 48 of 50 (96%). 95% range 87% to 99%. The true rate could still be below 95%."
    assert miss == "**Target missed:** 47 of 50 (94%). The target was at least 48. 95% range 84% to 98%."


def test_weak_and_stronger_add_up_to_overall():
    s = evaluate.score(some(45), HALF_WEAK)
    assert (s["weak"].justified, s["weak"].judged) == (22, 25) and (s["stronger"].justified, s["stronger"].judged) == (23, 25)
    assert (s["overall"].justified, s["overall"].judged) == (45, 50)


def test_an_empty_side_says_0_of_0():
    empty = evaluate.score(some(50), dict.fromkeys(range(1, 51), False))["weak"]
    assert evaluate.row(empty) == ("0 of 0", "-", "-")


@pytest.mark.parametrize("rows", [list(some(40, 49).items()), []])
def test_no_score_until_all_50_are_answered(project, rows, capsys):
    out = project(rows)
    with pytest.raises(SystemExit) as stop:
        evaluate.write_report(out)
    assert "No score yet" in str(stop.value) and not out.exists()
    shown = str(stop.value) + "".join(capsys.readouterr())
    assert not re.search(r"\b(40|9)\b", shown) and "MARK" not in shown


def test_the_last_answer_counts_and_changes_are_reported(project):
    out = project([(1, "n"), *some(50).items()])
    evaluate.write_report(out)
    assert "50 of 50" in out.read_text(encoding="utf-8") and "1 answer was changed" in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("file", ["evidence_100.csv", "evidence_100_answers.csv"])
def test_a_changed_list_or_answer_is_refused(project, file):
    out = project(some(50).items())
    path = evaluate.DATA / "review" / file
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(SystemExit, match="changed"):
        evaluate.write_report(out)
    assert not out.exists()


def test_the_real_locks_are_the_recorded_ones():
    report = (ROOT / "docs/EVALUATION.md").read_text(encoding="utf-8")
    assert f"Review list, SHA-256 `{evaluate.LIST_SHA}`" in report and f"Answers, SHA-256 `{evaluate.ANSWERS_SHA}`" in report
    assert evaluate.ANSWERS_SHA == "955235096732d9de741e8d1faf37052df59df459da29dd8263fd8ab6d0ee8d53"       # written out again, because the report is made from the same constant
    assert evaluate.LIST_SHA == "d587611117cd02d43280b629223c186ce36d1fb85731bda0e4a8275efda2dc3f"


@pytest.mark.parametrize("extra", [(51, "j"), (50, "x")])
def test_answers_past_50_or_unknown_letters_are_refused(project, extra):
    out = project([*some(50).items(), extra])
    with pytest.raises(SystemExit, match="No score yet"):
        evaluate.write_report(out)
    assert not out.exists()


def test_a_miss_is_published_as_plainly_as_a_hit(project):
    out = project(some(30).items(), (("Made-up cause", 20),))
    evaluate.write_report(out)
    title, blank, first = out.read_text(encoding="utf-8").splitlines()[:3]
    assert title.startswith("# ") and not blank and first.startswith("**Target missed:** 30 of 50 (60%)")


def test_every_answer_not_justified_needs_a_cause(project):
    out = project(some(30).items(), (("Made-up cause", 19),))
    with pytest.raises(SystemExit, match="causes"):
        evaluate.write_report(out)
    assert not out.exists()


def test_the_table_has_sizes_and_ranges(project):
    out = project(some(49).items(), (("Made-up cause", 1),))         # the miss is number 50, a weak piece
    evaluate.write_report(out)
    text = out.read_text(encoding="utf-8")
    assert "| **Overall** | 49 of 50 | 98% | 90% to 100% |" in text
    assert "| Weak: seen in one script | 24 of 25 | 96% | 80% to 99% |" in text
    assert "| Stronger: seen in two or more scripts | 25 of 25 | 100% | 87% to 100% |" in text
    assert "| host | 30 of 30 |" in text and "| file | 19 of 20 |" in text
    assert "40 artefact groups" in text and "| Made-up cause | 1 |" in text


def test_families_are_shown_with_and_without_the_biggest(project):
    out = project(some(50).items())
    evaluate.write_report(out)
    text = out.read_text(encoding="utf-8")
    assert "| All | 2 | 2 |" in text and "| Without the biggest | 1 | 1 |" in text
    assert "large mixed family" in text and "opposite ends may not be alike" in text


def test_every_limit_is_in_the_report(project):
    out = project(some(50).items())
    evaluate.write_report(out)
    text = out.read_text(encoding="utf-8")
    assert len(evaluate.LIMITS) > 20 and all(f"**{title}.** {sentence}" in text for title, sentence in evaluate.LIMITS)


def test_the_owners_label_and_dated_correction_stand_next_to_the_score(project):
    out = project(some(50).items())
    evaluate.write_report(out)
    text = out.read_text(encoding="utf-8")
    top = text[:text.index("\n## ")]
    assert ("**Human review by the project owner. The owner reviewed all 50 pieces and made every decision. "
            "An LLM was used only to tidy the wording of the written reasons.**") in top
    assert "Corrected by the owner on 24 Dec 2026" in top and "26 minutes" in text and "**One reviewer.**" in text
    assert not re.search("AI-assisted|explained the commands|suggested answers|LLM help", text)
    assert "2 rare SSH keys have not been reviewed" in text
    assert "fixed at 48 of 50 before any piece was judged" in top and "can't check that from the public history" in top


def test_ai_checks_are_labelled(project):
    out = project(some(50).items())
    evaluate.write_report(out)
    assert "\n## Script checks: AI review, not human review\n" in out.read_text(encoding="utf-8")
    for title, sentence in evaluate.LIMITS:
        if re.search(r"\bAI\b|reviewers", title + sentence):
            assert "AI review, not human review" in sentence, title


def test_the_owners_reasons_are_never_published(project, capsys):
    out = project(some(30).items(), (("Made-up cause", 20),))
    evaluate.write_report(out)
    shown = out.read_text(encoding="utf-8") + "".join(capsys.readouterr())
    assert "MARK" not in shown and "1.2.3.4" not in shown and "evil" not in shown


def test_banned_words_are_absent(project):
    out = project(some(50).items())
    evaluate.write_report(out)
    assert not re.search(r"toolset|campaign", out.read_text(encoding="utf-8"), re.I)
