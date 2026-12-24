"""The review tool: hostile text must reach the screen as harmless plain text."""
import csv
import json
import re
import sys

import pytest

from conftest import ROOT
from helpers import good
from test_cli import data, write  # noqa: F401
from threatloom import ingest

sys.path.append(str(ROOT / "tools"))
import draw_review  # noqa: E402
import review  # noqa: E402

FORMULA = '=HYPERLINK("http://evil.example/x","open")'
ESCAPES = "\x1b]8;;http://evil.example/x\x07click\x1b]8;;\x07 \x1b[2J\x1b[31mred\x07\r\x9b\u202egnp.exe\u200b"


def is_harmless(text):
    return (re.fullmatch(r"[ -~\n]*", text) is not None and "://" not in text and "evil.example" not in text
            and not any(line.lstrip().startswith("=") for line in text.splitlines()))


def test_escape_codes_and_hidden_characters_are_shown_as_text():
    shown = review.safe(ESCAPES)
    assert is_harmless(shown)
    assert "[0x1b]" in shown and "[0x202e]" in shown and "[0x200b]" in shown and "[0x9b]" in shown and "[0x0d]" in shown


@pytest.mark.parametrize("link", ["http://evil.example/a", "https://1.2.3.4:80/x", "www.evil.example", "ftp://evil.example", "me@evil.example", "1.2.3.4"])
def test_links_are_not_clickable(link):
    shown = review.safe(link)
    assert "://" not in shown and not re.search(r"\w\.\w|\w@\w", shown)


def test_readable_text_stays_readable():
    assert review.safe("cd /tmp; ./run -x <file> | sh") == "cd /tmp; ./run -x <file> | sh"


def test_no_line_starts_with_an_equals_sign():
    assert is_harmless("\n".join(review.block(FORMULA + "\n=1+1" + " =2+2" * 100)))


@pytest.fixture
def ready(data, monkeypatch):  # noqa: F811
    """A whole project from logs to lists: 3 IPs share a host, with a formula and escape codes in their commands."""
    monkeypatch.setattr(review, "DATA", data / "data")
    monkeypatch.setattr(draw_review, "DATA", data / "data")
    for n in range(3):
        write(data / "in", f"{n}.json.gz", good(session=f"s{n}", src_ip=f"1.2.9.{n}", input=FORMULA),
              good(session=f"s{n}", src_ip=f"1.2.9.{n}", input=ESCAPES), good(session="other", input="MARKother"),
              good(session=f"s{n}", src_ip=f"1.2.9.{n}", input="wget http://files.shared.example/=a"))
    assert ingest.main(["ingest", str(data / "in"), "--workers", "1", "--out", str(data / "data" / "threatloom.duckdb")]) == 0
    assert ingest.main(["link", str(data / "data" / "threatloom.duckdb"), "--out", str(data / "data" / "links.duckdb")]) == 0
    draw_review.main(["evidence"])
    return data


def answer(monkeypatch, *typed):
    left = iter(typed)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(left))


def saved(data, name):  # noqa: F811
    with (data / "data" / "review" / f"{name}_answers.csv").open(newline="") as fh:
        return [tuple(r) for r in csv.reader(fh)][1:]


def test_evidence_review_shows_raw_text_safely_and_saves_answers(ready, monkeypatch, capsys):
    review.main(["prepare", "evidence", str(ready / "in")])
    assert "evil" not in capsys.readouterr().out
    count = len(draw_review.read_list(ready / "data" / "review" / "evidence_100.csv"))
    answer(monkeypatch, *["j", "=both fetch it"] * count)
    review.main(["evidence"])
    shown = capsys.readouterr().out
    assert is_harmless(shown) and "HYPERLINK" in shown and "[0x1b]" in shown and "files[.]shared[.]example" in shown
    assert "MARKother" not in shown and "1.2.9" not in shown and "1[.]2[.]9" not in shown
    assert not re.search(r"arity|source IPs|weak|common", shown)            # blind
    assert saved(ready, "evidence_100") == [(str(n + 1), "j", "'=both fetch it") for n in range(count)]


def test_prepared_raw_text_holds_only_the_listed_sessions(ready):
    review.main(["prepare", "evidence", str(ready / "in")])
    raw = json.loads((ready / "data" / "review" / "evidence_100_raw.json").read_text())
    listed = {r[k] for r in draw_review.read_list(ready / "data" / "review" / "evidence_100.csv") for k in ("session_a", "session_b")}
    assert set(raw) == listed and "MARKother" not in repr(raw)


WORDS = [f"w{a}{b}" for a in "abcd" for b in "abcdefghijklmnopqrst"]            # letters only, because masking changes digits
A, B, C = ("cd wget chmod sh " + " ".join(WORDS[n:60 + n]) for n in (0, 4, 9))


@pytest.fixture
def pairs(data, monkeypatch):  # noqa: F811
    monkeypatch.setattr(review, "DATA", data / "data")
    write(data / "in", "1.json.gz", *(good(session=f"s{n}", input=f"{t}; =1+1; {ESCAPES}") for n, t in enumerate((A, B, C))))
    assert ingest.main(["ingest", str(data / "in"), "--workers", "1", "--out", str(data / "data" / "threatloom.duckdb")]) == 0
    ids = review.query("SELECT template_id FROM templates JOIN sessions USING (template_id) ORDER BY session_key")
    folder = data / "data" / "review"
    folder.mkdir()
    (folder / "script_pairs_30.csv").write_text("review_no,template_a,template_b\n" + "".join(
        f"{n},{a},{b}\n" for n, (a, b) in enumerate([(ids[0][0], ids[1][0]), (ids[1][0], ids[2][0]), (ids[0][0], ids[2][0])], 1)))
    return data


def test_pairs_are_shown_safely_without_scores(pairs, monkeypatch, capsys):
    answer(monkeypatch, "s", "x", "d", "s")
    review.main(["pairs"])
    shown = capsys.readouterr().out
    assert is_harmless(shown) and "[0x1b]" in shown and "Script A" in shown and "Script B" in shown
    assert "%" not in shown and not re.search(r"0\.\d", shown) and "score" not in shown.lower()
    assert [r[:2] for r in saved(pairs, "script_pairs_30")] == [("1", "s"), ("2", "d"), ("3", "s")]


def test_review_can_stop_resume_and_go_back(pairs, monkeypatch, capsys):
    answer(monkeypatch, "s", "q")
    review.main(["pairs"])
    assert "Pair 2 of 3" in capsys.readouterr().out
    answer(monkeypatch, "b", "d", "s", "s")             # back to 1, change it, then 2 and 3
    review.main(["pairs"])
    assert "Pair 2 of 3" in capsys.readouterr().out
    assert review.answers("script_pairs_30") == {1: "d", 2: "s", 3: "s"}


def test_export_is_one_safe_file_with_no_hint_of_the_score(pairs, capsys):
    review.main(["export"])
    text = (pairs / "data" / "review" / "ai_review_pairs.txt").read_text(encoding="ascii")
    assert is_harmless(text) and review.DEFINITIONS in text and text.count("Script A") == text.count("Script B") == 3
    assert "Pair 1 of 3" in text and "Pair 3 of 3" in text
    assert not re.search(r"%|0\.\d|score|cut-off|cluster|similarity", text, re.I) and "evil" not in capsys.readouterr().out


def ai_answers(data, reviewer, *rows):  # noqa: F811
    path = data / "data" / "review" / f"script_pairs_30_ai_{reviewer}.csv"
    path.write_text("review_no,answer,unsure,reason\n" + "".join(f"{n},{a},{u},because\n" for n, a, u in rows))


def test_no_score_before_both_reviewers_are_saved(pairs, monkeypatch, capsys):
    monkeypatch.setattr(review, "similarity", lambda a, b: pytest.fail("a score was worked out too early"))
    ai_answers(pairs, 1, (1, "s", "no"), (2, "d", "no"), (3, "s", "no"))
    for second in ([], [(1, "s", "no"), (2, "d", "no")], [(1, "s", "no"), (2, "d", "no"), (2, "s", "no")], [(1, "s", "no"), (2, "x", "no"), (3, "s", "no")],
                   [(1, "s", "no"), (2, "d", "maybe"), (3, "s", "no")]):
        if second:
            ai_answers(pairs, 2, *second)
        with pytest.raises(SystemExit) as stop:
            review.main(["report"])
        assert "No scores yet" in str(stop.value) and "%" not in capsys.readouterr().out


def test_report_compares_both_ai_reviewers_with_the_cut_off(pairs, monkeypatch, capsys):
    ai_answers(pairs, 1, (1, "s", "no"), (2, "d", "yes"), (3, "s", "no"))
    ai_answers(pairs, 2, (1, "s", "no"), (2, "s", "no"), (3, "d", "no"))
    monkeypatch.setattr(review, "similarity", lambda a, b, scores=iter((0.85, 0.8, 0.75)): next(scores))
    review.main(["report"])
    shown = capsys.readouterr().out
    for line in ("AI review, not human review", "The reviewers agreed on 1 of 3 pairs", "They disagreed on pairs 2, 3",
                 "Reviewer 1: 80% or more, 2 pairs: 1 same, 1 different. Under 80%, 1 pairs: 1 same, 0 different. Matches the cut-off on 1 of 3. Unsure on 1.",
                 "Reviewer 2: 80% or more, 2 pairs: 2 same, 0 different. Under 80%, 1 pairs: 0 same, 1 different. Matches the cut-off on 3 of 3. Unsure on 0."):
        assert line in shown


def test_review_tool_can_not_run_or_fetch_anything():
    source = (ROOT / "tools" / "review.py").read_text(encoding="utf-8")
    assert not re.search(r"subprocess|socket|urllib|requests|webbrowser|os\.(system|startfile|popen)|\beval\(|\bexec\(|b64decode", source)


def test_evidence_review_stops_after_the_first_fifty_in_file_order(ready, monkeypatch, capsys):
    review.main(["prepare", "evidence", str(ready / "in")])
    path = ready / "data" / "review" / "evidence_100.csv"
    header, row, *_ = path.read_text().splitlines()
    path.write_text("\n".join([header, *(f"{n},{row.split(',', 1)[1]}" for n in range(1, 101))]) + "\n")
    answer(monkeypatch, *["n", "unsure"] * 50)
    review.main(["evidence"])
    assert [a[0] for a in saved(ready, "evidence_100")] == [str(n) for n in range(1, 51)]
    assert "Evidence 1 of 50" in (out := capsys.readouterr().out) and "All 50 answers are saved." in out
