"""Shared evidence: which rare artefacts were seen from more than one source IP. Never looks at pairs of sessions."""
import hashlib
from math import log
from typing import NamedTuple

LIST_SIZE = 5
COMMON_PERCENT, COMMON_FLOOR = 1, 20
TRIVIAL_HASHES = frozenset(hashlib.sha256(text + end).hexdigest() for end in (b"", b"\n", b"\r\n")
                           for text in (b"", b" ", b"0", b"1", b"a", b"x", b"ok", b"test", b"hello"))
WORDING = {"key": "used the same SSH key", "host": "named the same host", "hash": "handled a file with the same contents",
           "host_list": f"named the same list of {LIST_SIZE} or more hosts"}


class Evidence(NamedTuple):
    evidence_id: str
    kind: str
    ips: int
    sessions: int
    templates: int
    rarity: float
    common: bool


def rarity(ips: int, total: int) -> float:
    """1.0 when only two source IPs have it, 0.0 when all of them do."""
    return log(total / ips) / log(total / 2) if total > 2 else 0.0


def is_common(ips: int, total: int) -> bool:
    return ips * 100 > total * COMMON_PERCENT and ips > COMMON_FLOOR


def find_evidence(con) -> tuple[list[Evidence], dict[str, int]]:
    """Read the session database attached as src. Also fills the temporary table members(evidence_id, session_key, src_id)."""
    trivial = sorted(TRIVIAL_HASHES)
    con.execute(f"""CREATE TEMP TABLE lists AS
        SELECT session_key, command_index, sha256('host_list' || string_agg(artefact_id, '' ORDER BY artefact_id)) AS evidence_id
        FROM src.session_artefacts JOIN src.artefacts USING (artefact_id)
        WHERE kind = 'host' AND command_index IS NOT NULL
        GROUP BY session_key, command_index HAVING count(*) >= {LIST_SIZE}""")
    con.execute("""CREATE TEMP TABLE seen AS
        SELECT DISTINCT kind, artefact_id AS evidence_id, session_key
        FROM src.session_artefacts JOIN src.artefacts USING (artefact_id) LEFT JOIN lists USING (session_key, command_index)
        WHERE NOT (kind = 'hash' AND value IN (SELECT unnest(?))) AND NOT (kind = 'host' AND lists.evidence_id IS NOT NULL)
        UNION SELECT 'host_list', evidence_id, session_key FROM lists""", [trivial])
    found = con.execute("""SELECT evidence_id, kind, count(DISTINCT src_id) AS ips, count(*), count(DISTINCT template_id)
        FROM seen JOIN src.sessions USING (session_key) GROUP BY evidence_id, kind HAVING ips > 1 ORDER BY evidence_id""").fetchall()
    con.execute("""CREATE TEMP TABLE members AS SELECT evidence_id, session_key, src_id FROM seen JOIN src.sessions USING (session_key)
        WHERE evidence_id IN (SELECT unnest(?::VARCHAR[]))""", [[row[0] for row in found]])
    total, = con.execute("SELECT count(DISTINCT src_id) FROM src.sessions").fetchone()
    ignored, = con.execute("SELECT count(*) FROM src.artefacts WHERE kind = 'hash' AND value IN (SELECT unnest(?))", [trivial]).fetchone()
    long_lists, = con.execute("SELECT count(*) FROM lists").fetchone()
    evidence = [Evidence(*row, rarity(row[2], total), is_common(row[2], total)) for row in found]
    return evidence, {"source_ips": total, "trivial_hashes": ignored, "long_lists": long_lists}


def share(ips: int, total: int) -> str:
    percent = 100 * ips / total
    return f"{ips:,} of {total:,} source IPs ({f'{percent:.2f}%' if percent >= 0.005 else 'under 0.01%'})"


def describe(e: Evidence, total: int) -> str:
    """One link as a user reads it. No value and no ID: the ID is a plain hash, so an IP address could be guessed from it."""
    return "\n".join([
        "Common artefact: too widespread to count as a link" if e.common else "Potentially related: shared artefact",
        f"{e.ips:,} source IPs {WORDING[e.kind]}: [hidden]",
        f"Seen in {e.sessions:,} sessions, " + (f"through {e.templates:,} different scripts." if e.templates > 1 else
                                              'all running one script, so it adds little beyond "same tooling".'),
        f"That is {share(e.ips, total)}.",
        "This does not show that one person or group was behind these sessions."])
