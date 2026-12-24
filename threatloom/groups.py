"""Artefact groups: which shared artefacts were used together. Never sees scripts, and never compares two sessions."""
from collections import Counter, defaultdict
from collections.abc import Iterable
from itertools import combinations
from typing import NamedTuple

from threatloom.evidence import WORDING, Evidence, share

MIN_SHARED_IPS = 2


class Link(NamedTuple):
    evidence_a: str
    evidence_b: str
    shared_ips: int
    shared_sessions: int
    decision: str


def _parts(nodes: Iterable[str], pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
    """The smallest name in each connected part, for every node."""
    home = {n: n for n in nodes}

    def top(n):
        while home[n] != n:
            n = home[n]
        return n

    for a, b in pairs:
        first, second = sorted((top(a), top(b)))
        home[second] = first
    return {n: top(n) for n in home}


def _decide(a: Evidence, b: Evidence, shared_ips: int) -> str:
    """The first rule that refuses this link, or merged."""
    if a.kind == b.kind:
        return "same_kind"
    if "host_list" in (a.kind, b.kind):
        return "long_list"
    if shared_ips < MIN_SHARED_IPS:
        return "one_ip"
    if shared_ips * 2 < min(a.ips, b.ips):
        return "under_half"
    return "merged"


def _single_links(nodes: Iterable[str], pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Every link that is the only thing joining two halves of two or more pieces each."""
    found = []
    for pair in pairs:
        part = _parts(nodes, (p for p in pairs if p != pair))
        sizes = Counter(part.values())
        if part[pair[0]] != part[pair[1]] and min(sizes[part[pair[0]]], sizes[part[pair[1]]]) >= 2:
            found.append(pair)
    return found


def build_groups(evidence: list[Evidence], members: Iterable[tuple[str, str, str]]) -> tuple[dict[str, str], list[Link]]:
    """members holds (evidence_id, session_key, src_id). Returns the group of every rare piece of evidence, and every link looked at."""
    rare = {e.evidence_id: e for e in evidence if not e.common}
    held = defaultdict(set)                                                         # what one session holds, never which sessions match
    for evidence_id, session, src in members:
        if evidence_id in rare:
            held[session, src].add(evidence_id)
    ips, sessions = defaultdict(set), Counter()
    for (_, src), pieces in held.items():
        for pair in combinations(sorted(pieces), 2):
            ips[pair].add(src)
            sessions[pair] += 1
    decision = {(a, b): _decide(rare[a], rare[b], len(ips[a, b])) for a, b in sorted(ips)}
    passing = [pair for pair, d in decision.items() if d == "merged"]
    strength = {(a, b): len(ips[a, b]) / min(rare[a].ips, rare[b].ips) for a, b in passing}
    while single := _single_links(rare, passing):                                   # weakest first, then look again: a false link can make the true
        weakest = min(strength[pair] for pair in single)                            # link beside it look single too. Ties all go, so order can't matter
        decision |= {pair: "single_link" for pair in single if strength[pair] == weakest}
        passing = [pair for pair in passing if decision[pair] == "merged"]
    groups = _parts(rare, passing)
    return groups, [Link(*pair, len(ips[pair]), sessions[pair], d) for pair, d in decision.items()]


def describe_group(pieces: list[Evidence], ips: int, sessions: int, total: int) -> str:
    """A group of two or more as a user reads it. No value and no ID is shown."""
    return "\n".join([
        f"Potentially related: {len(pieces)} shared artefacts that were used together",
        f"{ips:,} source IPs, {sessions:,} sessions. That is {share(ips, total)}.",
        *(f"  {e.ips:,} source IPs {WORDING[e.kind]}: [hidden]" for e in sorted(pieces, key=lambda e: (-e.ips, e.evidence_id))),
        "They are grouped because different kinds of artefact turned up in the same sessions, from at least two source IPs each time.",
        "Every IP used all of them." if all(e.ips == ips for e in pieces) else "Not every IP used all of them.",
        "This does not show that one person or group was behind these sessions."])
