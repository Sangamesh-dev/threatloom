"""Evidence rules, on made-up sessions written with the real Store."""
import hashlib
from datetime import datetime, timezone

import duckdb
import pytest

from threatloom.evidence import TRIVIAL_HASHES, Evidence, describe, find_evidence, is_common, rarity
from threatloom.masking import RULES_VERSION
from threatloom.sessions import Session
from threatloom.store import Store

NOW = datetime(2025, 7, 1, 10, tzinfo=timezone.utc)
RUN = dict(input_name="in", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0)
KEY = ("key", "AAAAkey", 0)
FILE = ("hash", "a" * 64, None)


def hosts(*last, command=0):
    return [("host", f"1.2.3.{n}", command) for n in last]


def find(tmp_path, *sessions):
    """Each session is (source IP number, artefacts) or (source IP number, artefacts, script)."""
    path = tmp_path / "s.duckdb"
    store = Store(path, b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", f"1.2.9.{ip}", NOW, 1, *(text or ["id"]) * 2, frozenset(arts))
                    for n, (ip, arts, *text) in enumerate(sessions)], [])
    store.finish(RUN)
    con = duckdb.connect()
    con.execute(f"ATTACH '{path}' AS src (READ_ONLY)")
    evidence, counts = find_evidence(con)
    members = con.execute("SELECT evidence_id, count(*), count(DISTINCT session_key), count(DISTINCT src_id) FROM members GROUP BY 1").fetchall()
    assert sorted(members) == [(e.evidence_id, e.sessions, e.sessions, e.ips) for e in evidence]
    con.close()
    return evidence, counts


def kinds(evidence):
    return sorted(e.kind for e in evidence)


def test_rarity_scale():
    assert rarity(2, 20_000) == 1.0 and rarity(20_000, 20_000) == 0.0
    assert rarity(2, 20_000) > rarity(50, 20_000) > rarity(5_000, 20_000)
    assert rarity(2, 2) == 0.0


def test_common_needs_over_one_percent_and_over_twenty_ips():
    assert not is_common(217, 21_747) and is_common(218, 21_747)
    assert not is_common(20, 50) and is_common(21, 50)


def test_shared_artefact_is_counted(tmp_path):
    (e,), counts = find(tmp_path, (1, [KEY], "a"), (1, [KEY], "a"), (2, [KEY], "b"), (3, [], "c"))
    assert (e.kind, e.ips, e.sessions, e.templates, e.common) == ("key", 2, 3, 2, False)
    assert e.rarity == 1.0 and counts == {"source_ips": 3, "trivial_hashes": 0, "long_lists": 0}


def test_artefact_from_one_ip_is_not_evidence(tmp_path):
    assert find(tmp_path, *[(1, [KEY])] * 100, (2, []))[0] == []


def test_artefact_repeated_in_one_session_counts_once(tmp_path):
    (e,), _ = find(tmp_path, (1, hosts(1) + hosts(1, command=3)), (2, hosts(1)))
    assert (e.ips, e.sessions) == (2, 2)


@pytest.mark.parametrize("content", [b"", b"1\n", b"test\r\n", b" "])
def test_trivial_file_is_ignored(tmp_path, content):
    trivial = ("hash", hashlib.sha256(content).hexdigest(), None)
    evidence, counts = find(tmp_path, *[(ip, [trivial]) for ip in range(5)])
    assert evidence == [] and counts["trivial_hashes"] == 1


def test_other_files_are_not_trivial():
    assert len(TRIVIAL_HASHES) == 27 and hashlib.sha256(b"#!/bin/sh\n").hexdigest() not in TRIVIAL_HASHES


def test_long_ip_list_is_one_piece_of_evidence(tmp_path):
    evidence, counts = find(tmp_path, (1, hosts(1, 2, 3, 4, 5)), (2, hosts(5, 4, 3, 2, 1)))
    assert kinds(evidence) == ["host_list"] and counts["long_lists"] == 2


def test_four_hosts_stay_separate_evidence(tmp_path):
    evidence, counts = find(tmp_path, (1, hosts(1, 2, 3, 4)), (2, hosts(1, 2, 3, 4)))
    assert kinds(evidence) == ["host"] * 4 and counts["long_lists"] == 0


def test_hosts_spread_over_commands_are_not_a_list(tmp_path):
    spread = [h for n in range(1, 7) for h in hosts(n, command=n)]
    assert kinds(find(tmp_path, (1, spread), (2, spread))[0]) == ["host"] * 6


def test_host_in_a_list_and_on_its_own(tmp_path):
    long = hosts(1, 2, 3, 4, 5)
    evidence, _ = find(tmp_path, (1, long), (2, long + hosts(1, command=1)), (3, hosts(1)))
    assert [(e.kind, e.ips) for e in sorted(evidence, key=lambda e: e.kind)] == [("host", 2), ("host_list", 2)]


def test_key_inside_a_long_list_command_still_counts(tmp_path):
    evidence, _ = find(tmp_path, (1, hosts(1, 2, 3, 4, 5) + [KEY]), (2, hosts(6, 7, 8, 9, 10) + [KEY]))
    assert kinds(evidence) == ["key"]


def test_different_lists_sharing_hosts_do_not_link(tmp_path):
    assert find(tmp_path, (1, hosts(*range(50))), (2, hosts(*range(1, 51))))[0] == []


def test_no_sessions_with_artefacts_gives_no_evidence(tmp_path):
    assert find(tmp_path, (1, [])) == ([], {"source_ips": 1, "trivial_hashes": 0, "long_lists": 0})


def test_evidence_comes_back_sorted(tmp_path):
    ids = [e.evidence_id for e in find(tmp_path, (1, hosts(1, 2, 3) + [KEY, FILE]), (2, hosts(1, 2, 3) + [KEY, FILE]))[0]]
    assert len(ids) == 5 and ids == sorted(ids)


def test_description_is_careful_and_hides_the_value():
    e = Evidence("f" * 64, "host", 12, 48, 2, 0.807, False)
    text = describe(e, 21_747)
    assert text.startswith("Potentially related: shared artefact")
    for part in ("12 source IPs", "48 sessions", "2 different scripts", "12 of 21,747 source IPs (0.06%)", "[hidden]", "does not show that one person or group"):
        assert part in text
    assert "arity" not in text and "0.8" not in text        # the score is internal
    assert "ffff" not in text           # the ID is a plain hash, so an IP address could be worked out from it


def test_description_of_common_evidence_claims_no_link():
    text = describe(Evidence("f" * 64, "key", 11_788, 438_293, 1_491, 0.07, True), 21_747)
    assert text.startswith("Common artefact") and "Potentially related" not in text


def test_very_small_share_is_not_shown_as_zero():
    assert "2 of 1,000,000 source IPs (under 0.01%)" in describe(Evidence("f" * 64, "key", 2, 2, 2, 1.0, False), 1_000_000)


def test_description_says_when_one_script_explains_the_link():
    text = describe(Evidence("f" * 64, "hash", 3, 9, 1, 0.9, False), 21_747)
    assert "one script" in text and "same tooling" in text
