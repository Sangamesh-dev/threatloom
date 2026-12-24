"""The fair pair check, on made-up scripts: one big family, small clusters outside it, and short scripts."""
import csv
import sys

import pytest
from conftest import ROOT
from test_link import build_scripts, data  # noqa: F401
from threatloom.tooling import Script, cluster, is_short, similarity

sys.path.append(str(ROOT / "tools"))
import cluster_checks  # noqa: E402
import fair_check  # noqa: E402
import review  # noqa: E402


def script(name, start, size=60):
    return "cd wget chmod sh " + " ".join(f"{name}{chr(97 + n // 26)}{chr(97 + n % 26)}" for n in range(start, start + size))


BIG = [(1 + n % 3, script("big", 5 * n)) for n in range(12)]                    # neighbours are about 83% alike, the ends share nothing
SMALL = [(n, script(name, start)) for name in "pqrs" for n, start in ((4, 0), (5, 0), (6, 3), (7, 9))]     # the last one is about 72% like the first
ALONE = [(8, script(name, 0)) for name in "tuv"]
SHORT = [(9, "wget <url>"), (10, "wget <url>")]


def rows(path):
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture
def scripts(data, monkeypatch):  # noqa: F811
    build_scripts(data / "threatloom.duckdb", *BIG, *SMALL, *ALONE, *SHORT)
    monkeypatch.setattr(fair_check, "DATA", data)
    monkeypatch.setattr(review, "DATA", data)
    return cluster_checks.load(data / "threatloom.duckdb")[0]


def test_family_is_a_chain_of_similar_scripts(scripts):
    family, text = fair_check.families(scripts), {s.template_id: s.text for s in scripts}
    ends = [t for t, x in text.items() if x in (BIG[0][1], BIG[-1][1])]
    assert similarity(*(text[t] for t in ends)) < 0.2 and family[ends[0]] == family[ends[1]]
    assert len(set(family.values())) == 1 + 4 + 3                                # short scripts have no family
    assert not any(is_short(s) for s in scripts if s.template_id in family)


def test_family_step_is_70_percent():
    def made(*starts):
        return [Script(f"t{n}", script("x", start), "cd wget chmod sh", 1, 1) for n, start in enumerate(starts)]

    near, far = made(0, 8), made(0, 15)
    assert 0.7 < similarity(near[0].text, near[1].text) < 0.8 and 0.5 < similarity(far[0].text, far[1].text) < 0.7
    assert len(set(fair_check.families(near).values())) == 1 and len(set(fair_check.families(far).values())) == 2


def test_family_does_not_depend_on_the_order(scripts):
    assert fair_check.families(scripts) == fair_check.families(scripts[::-1])


def test_draw_leaves_out_the_big_family_and_uses_each_cluster_once(scripts, data):  # noqa: F811
    joined, apart = fair_check.draw_pairs(scripts)
    home, text = {m.template_id: m.cluster_id for m in cluster(scripts)}, {s.template_id: s.text for s in scripts}
    assert len(joined) == 4 and all(home[b] == a != b for a, b in joined)        # a reference and a script that joined it
    assert len({home[a] for a, _ in joined}) == 4
    used = [home[t] for pair in apart for t in pair]
    assert len(apart) == 5 and len(used) == len(set(used))                       # 11 clusters outside the big family, so one is left over
    assert all("biga" not in text[t] for pair in joined + apart for t in pair)
    first = [similarity(text[a], text[b]) for a, b in apart[:4]]
    assert all(0.7 < x < 0.8 for x in first) and first == sorted(first, reverse=True)       # the closest ones come first


def test_draw_stops_at_the_wanted_number(scripts):
    joined, apart = fair_check.draw_pairs(scripts, wanted=2)
    assert len(joined) == len(apart) == 2


def test_list_is_mixed_repeatable_and_says_nothing_about_the_kind(scripts, data, capsys):  # noqa: F811
    fair_check.main(["draw"])
    out = data / "review" / "fair_pairs_40.csv"
    before, got = out.read_bytes(), rows(out)
    assert list(got[0]) == ["review_no", "template_a", "template_b"] and [r["review_no"] for r in got] == [str(n) for n in range(1, 10)]
    home = {m.template_id: m.cluster_id for m in cluster(scripts)}
    kinds = [home[r["template_a"]] == home[r["template_b"]] for r in got]
    assert kinds != sorted(kinds) and kinds != sorted(kinds, reverse=True)
    with pytest.raises(FileExistsError):
        fair_check.main(["draw"])
    out.rename(out.with_suffix(".old"))
    fair_check.main(["draw"])
    assert out.read_bytes() == before
    shown = capsys.readouterr().out
    assert "4 joined, 5 kept apart" in shown and got[0]["template_a"] not in shown


def test_export_holds_only_definitions_and_scripts(scripts, data):  # noqa: F811
    fair_check.main(["draw"])
    fair_check.main(["export"])
    text = (data / "review" / "fair_pairs_40.txt").read_text(encoding="ascii").lower()
    assert "pair 9 of 9" in text and not any(w in text for w in ("cluster", "%", "cut-off", "score", "joined", "apart", "0.8"))


def answer(data, number, answers, name="fair_pairs_40"):  # noqa: F811
    lines = ["review_no,answer,unsure,reason", *(f"{n},{a},no,x" for n, a in enumerate(answers, 1))]
    (data / "review" / f"{name}_ai_{number}.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_report_counts_wrong_and_missed_joins(scripts, data, capsys):  # noqa: F811
    fair_check.main(["draw"])
    home = {m.template_id: m.cluster_id for m in cluster(scripts)}
    right = ["s" if home[r["template_a"]] == home[r["template_b"]] else "d" for r in rows(data / "review" / "fair_pairs_40.csv")]
    swapped = [{"s": "d", "d": "s"}[a] for a in right]
    capsys.readouterr()
    answer(data, 1, right)
    with pytest.raises(SystemExit, match="reviewer 2"):
        fair_check.main(["report"])
    assert "joins" not in capsys.readouterr().out
    answer(data, 2, swapped)
    fair_check.main(["report"])
    shown = capsys.readouterr().out
    assert "AI review, not human review" in shown and "agreed on 0 of 9" in shown
    assert "Reviewer 1: wrong joins 0 of 4 (0%, range 0% to 49%), missed joins 0 of 5 (0%, range 0% to 43%)" in shown
    assert "Reviewer 2: wrong joins 4 of 4 (100%, range 51% to 100%), missed joins 5 of 5 (100%, range 57% to 100%)" in shown


def test_range_matches_the_report():
    low, high = fair_check.spread(95, 100)
    assert round(low, 2) == 0.89 and round(high, 2) == 0.98


def test_families_seen_from_two_ips_are_counted(scripts, data, capsys):  # noqa: F811
    ips = cluster_checks.load(data / "threatloom.duckdb")[1]
    assert fair_check.count_families(scripts, ips, 0.7) == (8, 5)                      # the three alone were seen from one IP each
    fair_check.main(["families"])
    shown = capsys.readouterr().out
    assert "chain step 70%: 8 families, 5 across IPs" in shown and "toolset" not in shown and "wget" not in shown


# The final check: more families, so that no group runs out.
TWO = [(1, script(f"{a}{b}", 0)) for a in "ab" for b in "abcdefghijkl"]                             # 24 families of one script
NEAR = [(2, script(f"c{b}", start)) for b in "ab" for start in (0, 15)]                              # 4 families, two pairs about 60% alike

WIDE = [(3, script("cz", start)) for start in (0, 3, 9, 12)]                                         # one family with room for two chain ends


@pytest.fixture
def more(data, monkeypatch):  # noqa: F811
    build_scripts(data / "threatloom.duckdb", *BIG, *SMALL, *TWO, *NEAR, *WIDE, *SHORT)
    monkeypatch.setattr(fair_check, "DATA", data)
    monkeypatch.setattr(review, "DATA", data)
    return cluster_checks.load(data / "threatloom.duckdb")[0]


def test_final_groups_follow_their_rules(more):
    controls, near, ends = fair_check.draw_final(more, wanted=7)
    family, text = fair_check.families(more), {s.template_id: s.text for s in more}
    score = {pair: similarity(text[pair[0]], text[pair[1]]) for pair in controls + near + ends}
    assert (len(controls), len(near), len(ends)) == (7, 7, 7)
    assert all(family[a] == family[b] for a, b in ends) and all(family[a] != family[b] for a, b in controls + near)
    assert all(score[p] < 0.2 for p in controls)
    assert all(0.5 < score[p] < 0.7 for p in near[:2]) and score[near[2]] < 0.2                      # the closest ones come first
    big = [p for p in ends if " big" in text[p[0]]]
    assert len(big) == 3 and len({t for p in big for t in p}) == 6 and all(score[p] < 0.3 for p in big)          # no script twice
    assert len({family[a] for a, _ in ends}) == 5                                                    # one pair from every other family


def test_other_families_give_one_chain_end_each(more):
    assert len(fair_check.draw_final(more, wanted=20)[2]) == 3 + 4 + 1                               # 3 from the big family, 1 from each of 5


def test_controls_must_score_low(more, monkeypatch):
    monkeypatch.setattr(fair_check, "UNLIKE", 0.001)                                                  # every pair here shares a few words
    assert fair_check.draw_final(more, wanted=7)[0] == []


def test_final_draw_spreads_over_families(more):
    controls, near, ends = fair_check.draw_final(more, wanted=7)
    family = fair_check.families(more)
    used = [family[t] for pair in controls for t in pair]
    assert len(used) == len(set(used)) and not set(used) & {family[t] for pair in near + ends for t in pair}
    used = [family[t] for pair in near for t in pair]
    assert len(used) == len(set(used))


def test_final_list_and_export_give_no_hint(more, data):  # noqa: F811
    fair_check.main(["final-draw"])
    got = rows(data / "review" / "final_pairs_30.csv")
    assert list(got[0]) == ["review_no", "template_a", "template_b"]
    fair_check.main(["final-export"])
    text = (data / "review" / "final_pairs_30.txt").read_text(encoding="ascii").lower()
    hints = ("cluster", "famil", "%", "cut-off", "score", "control", "near miss", "chain", "0.8")
    assert f"pair {len(got)} of {len(got)}" in text and not any(w in text for w in hints)
    prompt = (ROOT / "tools" / "final_check_prompt.txt").read_text(encoding="ascii").lower()
    assert not any(w in prompt for w in hints) and prompt.index("main difference") < prompt.index("s or d")


@pytest.mark.parametrize("controls, ends, want", [
    ((9, 9), (8, 8), "passes"), ((10, 10), (10, 10), "passes"), ((9, 9), (7, 10), "fails"), ((9, 9), (10, 7), "fails"),
    ((8, 10), (10, 10), "unusable"), ((10, 8), (10, 10), "unusable"), ((0, 0), (10, 10), "unusable"),
])
def test_pass_rules(controls, ends, want):
    assert want in fair_check.verdict(controls, ends)


def test_final_report_needs_both_reviewers_and_applies_the_rules(more, data, monkeypatch, capsys):  # noqa: F811
    drawn = fair_check.draw_final(more, wanted=7)
    monkeypatch.setattr(fair_check, "draw_final", lambda scripts: drawn)
    fair_check.main(["final-draw"])
    kind = {frozenset(p): k for k, group in zip(("control", "near", "end"), drawn) for p in group}
    right = [{"control": "d", "near": "d", "end": "s"}[kind[frozenset((r["template_a"], r["template_b"]))]] for r in rows(data / "review" / "final_pairs_30.csv")]
    answer(data, 1, right, "final_pairs_30")
    capsys.readouterr()
    with pytest.raises(SystemExit, match="reviewer 2"):
        fair_check.main(["final-report"])
    assert capsys.readouterr().out == ""
    answer(data, 2, ["s"] * 21, "final_pairs_30")
    fair_check.main(["final-report"])
    shown = capsys.readouterr().out
    assert "AI review, not human review" in shown
    assert "Reviewer 1: controls called different 7 of 7, chain ends called same 7 of 7, near misses called same 0 of 7" in shown
    assert "Reviewer 2: controls called different 0 of 7, chain ends called same 7 of 7, near misses called same 7 of 7" in shown
    assert "unusable" in shown
