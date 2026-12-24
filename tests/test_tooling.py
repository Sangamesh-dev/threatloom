"""Tooling clusters, on made-up scripts."""
import random

import pytest
from hypothesis import given, settings, strategies as st

from threatloom.tooling import SAME_TOOLING, Script, cluster, describe_cluster, families, is_short, moved, similarity

SKELETON = "cd wget chmod sh"


def words(start, count, prefix="w"):
    return " ".join(f"{prefix}{n}" for n in range(start, start + count))


def script(name, text, ips=1, sessions=1, skeleton=SKELETON):
    return Script(name, text, skeleton, ips, sessions)


def groups(scripts, **options):
    found = {}
    for m in cluster(scripts, **options):
        found.setdefault(m.cluster_id, set()).add(m.template_id)
    return sorted(map(sorted, found.values()))


def test_small_edit_joins_the_same_cluster():
    a, b = words(0, 40), words(0, 20) + " changed " + words(21, 19)
    assert similarity(a, b) == pytest.approx(35 / 41) and similarity(a, a) == 1.0
    assert groups([script("a", a), script("b", b)]) == [["a", "b"]]


def test_different_scripts_stay_apart():
    shared = "cd /tmp ; wget <url> ; "
    a, b = shared + words(0, 40, "x"), shared + words(0, 40, "y")
    assert similarity(a, b) < 0.2 and groups([script("a", a), script("b", b)]) == [["a"], ["b"]]


def test_no_chaining():
    a, b, c = words(0, 60), words(5, 60), words(10, 60)
    assert similarity(a, b) >= 0.8 and similarity(b, c) >= 0.8 > similarity(a, c)
    assert groups([script("a", a, ips=9), script("b", b, ips=5), script("c", c)]) == [["a", "b"], ["c"]]


def test_exactly_the_cut_off_joins():
    a, b = words(0, 42), words(0, 34)           # 40 and 32 sequences
    assert similarity(a, b) == SAME_TOOLING == 0.8
    assert len(groups([script("a", a), script("b", b)])) == 1


def test_script_joins_the_most_similar_reference():
    a, c = words(0, 60), words(9, 60)
    b = words(5, 60)                            # like both, closer to c
    assert similarity(a, c) < 0.8 <= similarity(a, b) < similarity(b, c)
    assert groups([script("a", a, ips=9), script("c", c, ips=8), script("b", b)]) == [["a"], ["b", "c"]]


def test_reference_is_the_script_from_most_ips_then_sessions_then_id():
    a, b, c = (script(name, words(0, 40) + f" {name}", ips, sessions) for name, ips, sessions in (("a", 1, 9), ("b", 5, 1), ("c", 5, 2)))
    assert {m.cluster_id for m in cluster([a, b, c])} == {"c"}
    assert {m.cluster_id for m in cluster([a._replace(ips=5, sessions=2), b, c])} == {"a"}


def test_short_scripts_are_weak_and_never_join():
    a, b = (script(f"s{n}", f"wget <url> ; chmod 0 * ; sh <file> arg{n}", skeleton="wget chmod sh") for n in (1, 2))
    assert groups([a, b]) == [["s1"], ["s2"]] and all(m.weak for m in cluster([a, b]))


def test_what_counts_as_short():
    assert not is_short(script("a", words(0, 12))) and is_short(script("a", words(0, 11) + " <url> <file> ; |"))
    assert is_short(script("a", words(0, 40), skeleton="cd wget cd wget sh"))


def test_a_long_script_never_joins_a_short_one():
    short = script("short", words(0, 40), ips=9, skeleton="cd wget sh")
    assert groups([short, script("long", words(0, 40) + " end")]) == [["long"], ["short"]]


def test_edit_to_a_popular_script_stays_in_its_cluster():
    copies = [script(f"s{n:02}", words(0, 20) + f" only{n} " + words(20, 40)) for n in range(50)]
    assert len(groups(copies)) == 1


@pytest.mark.parametrize("text", ["<blob>", "<url> <url>", "| | |", ""])
def test_script_of_only_placeholders_is_weak_and_alone(text):
    found = cluster([script("a", text, skeleton=""), script("b", text + " <key>", skeleton=""), script("c", words(0, 40))])
    assert len({m.cluster_id for m in found}) == 3 and [m.weak for m in found if m.template_id != "c"] == [True, True]


def test_placeholders_and_symbols_alone_do_not_make_scripts_similar():
    filler = " ; <url> | <file> ; <ip>" * 20
    assert similarity(words(0, 20, "x") + filler, words(0, 20, "y") + filler) < 0.1


@settings(max_examples=25, deadline=None)
@given(st.randoms(use_true_random=False))
def test_row_order_does_not_matter(rng):
    scripts = [script(f"s{n}", words(n * 3, 60), ips=n % 4) for n in range(12)]
    expected = cluster(scripts)
    rng.shuffle(scripts)
    assert cluster(scripts) == expected


def test_why_lists_the_rarest_shared_words():
    a, b = script("a", words(0, 40), ips=9), script("b", words(0, 38))
    others = [script(f"o{n}", words(5, 20) + " " + words(100 * n, 40, "z")) for n in range(1, 5)]
    why = next(m.why for m in cluster([a, b, *others]) if m.template_id == "b")
    assert len(why) == 5 and [w for _, w in why] == sorted((w for _, w in why), reverse=True)
    assert all(text in a.text and text in b.text and text not in others[0].text for text, _ in why)


def test_cut_off_can_be_changed_for_information():
    a, b = script("a", words(0, 60)), script("b", words(10, 60))
    assert 0.7 <= similarity(a.text, b.text) < 0.8
    assert len(groups([a, b])) == 2 and len(groups([a, b], cutoff=0.7)) == 1


def test_order_can_be_changed_for_the_order_check():
    a, b, c = script("a", words(0, 60), ips=9), script("b", words(5, 60)), script("c", words(10, 60), ips=5)
    assert similarity(a.text, b.text) == similarity(c.text, b.text) and groups([a, b, c]) == [["a", "b"], ["c"]]     # a tie: the wider one wins
    assert groups([a, b, c], order=lambda s: s.template_id != "b") == [["a", "b", "c"]]


def as_clusters(*sets):
    return {t: str(n) for n, s in enumerate(sets) for t in s}


def test_moved_counts_scripts_outside_their_matched_cluster():
    old = as_clusters("abcd", "ef")
    assert moved(old, as_clusters("ef", "abcd")) == 0          # only the names changed
    assert moved(old, as_clusters("abc", "def")) == 1
    assert moved(old, as_clusters("abc", "d", "ef")) == 1      # a split counts
    assert moved(old, as_clusters("abcdef")) == 2              # so does a merge
    assert moved(old, as_clusters("ab", "cd", "e", "f")) == 3


def test_cluster_description_is_careful_and_hides_unknown_words():
    text = describe_cluster(ips=34, total=21_747, sessions=1_200, versions=5, lowest=0.834, weak=False, skeleton="cd wget evilname wget sh")
    assert text.startswith("Similar tooling observed")
    for part in ("34 of 21,747 source IPs (0.16%)", "1,200 sessions", "5 versions", "83%", "cd, wget, sh", "1 other [hidden]",
                 "does not show that one person or group"):
        assert part in text
    assert "evilname" not in text


def test_weak_cluster_description_says_so():
    text = describe_cluster(ips=3, total=100, sessions=4, versions=1, lowest=1.0, weak=True, skeleton="wget sh")
    assert "Weak evidence" in text and "exactly the same script" in text


def test_family_reaches_past_a_cluster_but_not_past_the_step():
    def made(*starts):
        return [script(f"t{n}", "cd wget chmod sh " + " ".join(f"n{i:03}" for i in range(start, start + 60))) for n, start in enumerate(starts)]

    near, far = made(0, 8), made(0, 12)
    assert len({m.cluster_id for m in cluster(near)}) == 2 and len(set(families(near).values())) == 1
    assert len(set(families(far).values())) == 2
    assert families(near + [script("short", "wget a")]).keys() == {"t0", "t1"}
