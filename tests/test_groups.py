"""Merge rules for artefact groups, on made-up evidence. The 8 false links are in test_false_links.py."""
from collections import defaultdict

from hypothesis import given
from hypothesis import strategies as st

from threatloom.evidence import Evidence
from threatloom.groups import build_groups, describe_group


def groups_of(*seen, common=()):
    """Each item is (IP numbers, evidence names). Every IP has one session with those pieces. A name starts with its kind."""
    members = [(name, f"s{n}-{ip}", ip) for n, (ips, names) in enumerate(seen) for ip in ips for name in names.split()]
    return build_groups(evidence_of(members, common), members)


def evidence_of(members, common=()):
    ips, sessions = defaultdict(set), defaultdict(set)
    for name, session, ip in members:
        ips[name].add(ip)
        sessions[name].add(session)
    return [Evidence(name, name.rsplit("-", 1)[0], len(ips[name]), len(sessions[name]), 1, 1.0, name in common) for name in sorted(ips)]


def decisions(links):
    return {(x.evidence_a, x.evidence_b): x.decision for x in links}


X, Y = (range(6), "hash-x host-x"), (range(10, 16), "hash-y host-y")


def test_a_host_and_a_file_used_together_make_one_group():
    groups, links = groups_of(X, Y)
    assert groups == {"hash-x": "hash-x", "host-x": "hash-x", "hash-y": "hash-y", "host-y": "hash-y"}
    assert links == [("hash-x", "host-x", 6, 6, "merged"), ("hash-y", "host-y", 6, 6, "merged")]


def test_the_reason_for_each_refusal_is_recorded():
    one, both = [90], "hash-y host-x"
    assert decisions(groups_of(X, Y, (one, both))[1])["hash-y", "host-x"] == "one_ip"
    assert decisions(groups_of(X, Y, ([90, 91], both))[1])["hash-y", "host-x"] == "under_half"
    assert decisions(groups_of(X, Y, (range(90, 96), both))[1])["hash-y", "host-x"] == "single_link"
    assert decisions(groups_of(X, Y, (range(90, 96), "host-x host-y"))[1])["host-x", "host-y"] == "same_kind"
    assert decisions(groups_of(X, (range(6), "host-x host_list-l"))[1])["host-x", "host_list-l"] == "long_list"


def test_exactly_half_is_enough_and_less_is_not():
    assert decisions(groups_of((range(4), "hash-x host-x"), (range(10, 14), "hash-x"), (range(20, 24), "host-x"))[1]) == {("hash-x", "host-x"): "merged"}
    assert decisions(groups_of((range(4), "hash-x host-x"), (range(10, 15), "hash-x"), (range(20, 25), "host-x"))[1]) == {("hash-x", "host-x"): "under_half"}


def test_half_is_measured_on_the_smaller_artefact():
    assert decisions(groups_of((range(4), "hash-x host-x"), (range(10, 90), "host-x"))[1]) == {("hash-x", "host-x"): "merged"}


def test_one_shared_ip_is_never_enough_even_when_it_is_half():
    groups, links = groups_of(([1, 2], "hash-x host-x"), ([3, 4], "hash-y host-y"), ([1], "hash-y host-x hash-x host-y"))
    assert groups["hash-x"] != groups["hash-y"]
    assert decisions(links)["hash-y", "host-x"] == "one_ip"


def test_many_sessions_from_one_ip_count_once():
    _, links = groups_of(X, Y, *[([90], "hash-y host-x")] * 300)
    assert ("hash-y", "host-x", 1, 300, "one_ip") in links


def test_groups_that_belong_together_do_merge():
    groups, links = groups_of(X, Y, (range(90, 96), "hash-y host-x"), (range(80, 86), "hash-x host-y"))
    assert set(groups.values()) == {"hash-x"}
    assert set(decisions(links).values()) == {"merged"}


def test_a_single_piece_can_join_a_group_through_one_link():
    groups, _ = groups_of(X, (range(6), "hash-x key-x"))
    assert set(groups.values()) == {"hash-x"}


def test_common_evidence_has_no_group_and_no_link():
    groups, links = groups_of(X, (range(6), "host-x key-c hash-x"), Y, (range(10, 16), "host-y key-c hash-y"), common={"key-c"})
    assert "key-c" not in groups and groups["hash-x"] != groups["hash-y"]
    assert not any("key-c" in x[:2] for x in links)


def test_evidence_with_no_link_is_a_group_of_its_own():
    assert groups_of(([1, 2], "host-x"))[0] == {"host-x": "host-x"}


@given(st.randoms(use_true_random=False), st.lists(st.tuples(st.lists(st.integers(0, 6), min_size=2, max_size=4, unique=True), st.lists(
    st.sampled_from(["host-a", "host-b", "hash-a", "hash-b", "key-a", "key-b"]), min_size=1, max_size=4, unique=True).map(" ".join)), min_size=1, max_size=8))
def test_row_order_does_not_matter(random, seen):
    members = [(name, f"s{n}-{ip}", ip) for n, (ips, names) in enumerate(seen) for ip in ips for name in names.split()]
    evidence = evidence_of(members)
    want = build_groups(evidence, members)
    random.shuffle(members)
    random.shuffle(evidence)
    assert build_groups(evidence, members) == want


def test_a_group_reads_as_plain_counts_with_every_value_hidden():
    pieces = [Evidence("RAWID1", "host", 12, 90, 3, 0.7, False), Evidence("RAWID2", "hash", 9, 80, 2, 0.8, False), Evidence("RAWID3", "host", 2, 4, 1, 1.0, False)]
    assert describe_group(pieces, 14, 110, 21_747).splitlines() == [
        "Potentially related: 3 shared artefacts that were used together",
        "14 source IPs, 110 sessions. That is 14 of 21,747 source IPs (0.06%).",
        "  12 source IPs named the same host: [hidden]",
        "  9 source IPs handled a file with the same contents: [hidden]",
        "  2 source IPs named the same host: [hidden]",
        "They are grouped because different kinds of artefact turned up in the same sessions, from at least two source IPs each time.",
        "Not every IP used all of them.",
        "This does not show that one person or group was behind these sessions."]


BIG_X, BIG_Y = (range(6), "host-x1 host-x2 hash-x"), (range(10, 16), "host-y1 host-y2 hash-y")


def test_cutting_a_false_link_does_not_break_the_groups_it_touched():
    groups, links = groups_of(BIG_X, BIG_Y, (range(90, 96), "host-x1 hash-y"))
    assert len({groups[n] for n in BIG_X[1].split()}) == len({groups[n] for n in BIG_Y[1].split()}) == 1
    assert groups["hash-x"] != groups["hash-y"]
    assert [x[:2] for x in links if x.decision == "single_link"] == [("hash-y", "host-x1")]


def test_equally_weak_single_links_are_all_cut():
    """host-a - hash-b - host-c - hash-d - host-e, every link exactly as strong: neither middle link gets to win by its name."""
    chain = [(range(10 * n, 10 * n + 4), pair) for n, pair in enumerate(("host-a hash-b", "hash-b host-c", "host-c hash-d", "hash-d host-e"))]
    links = decisions(groups_of(*chain, (range(90, 94), "host-a"), (range(80, 84), "host-e"))[1])
    assert {pair for pair, d in links.items() if d == "single_link"} == {("hash-b", "host-c"), ("hash-d", "host-c")}


def test_a_group_only_says_some_ips_missed_a_piece_when_they_did():
    pieces = [Evidence("RAWID1", "host", 3, 9, 1, 1.0, False), Evidence("RAWID2", "hash", 3, 9, 1, 1.0, False)]
    assert "Every IP used all of them." in describe_group(pieces, 3, 9, 100) and "Not every" not in describe_group(pieces, 3, 9, 100)
