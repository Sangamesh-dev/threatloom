"""Tooling clusters: scripts that are at least 80% alike, each compared with one real reference script. Script families group
clusters through a chain of scripts, each step at least 70% alike. Never sees artefacts."""
import re
from collections import Counter
from collections.abc import Callable, Iterator
from itertools import combinations
from math import log
from typing import NamedTuple

from threatloom.evidence import share

SAME_TOOLING = 0.8
SAME_FAMILY = 0.7
MIN_WORDS, MIN_PROGRAMS = 12, 4
WHY = 5
TOKEN = re.compile(r"<\w+>|[^\s;|&()<>\"'`]+|[;|&<>]")
KNOWN_PROGRAMS = frozenset("""awk base64 bash busybox cat cd chattr chmod chpasswd cp crontab curl cut dd df echo export find free ftpget grep
    head history id ifconfig kill killall ls lscpu lspci mkdir mount mv nohup nproc openssl passwd perl pgrep pkill ps pwd python python3 rm
    screen sed sh sleep sudo systemctl tail tar tee tftp top touch uname unset uptime useradd usermod w wc wget which whoami xargs""".split())

Sequence = tuple[str, ...]


class Script(NamedTuple):
    template_id: str
    text: str
    skeleton: str
    ips: int
    sessions: int


class Member(NamedTuple):
    cluster_id: str
    template_id: str
    similarity: float
    weak: bool
    why: tuple[tuple[str, float], ...]


def _is_word(token: str) -> bool:
    return not token.startswith("<") and re.search(r"\w", token) is not None


def _sequences(text: str) -> frozenset[Sequence]:
    """Every three tokens in a row, unless all three are placeholders or symbols."""
    t = TOKEN.findall(text)
    return frozenset(s for s in zip(t, t[1:], t[2:]) if any(map(_is_word, s)))


def _overlap(a: frozenset[Sequence], b: frozenset[Sequence]) -> float:
    both = len(a & b)
    return both / (len(a) + len(b) - both) if both else 0.0


def similarity(a: str, b: str) -> float:
    """Shared sequences / all sequences in either script."""
    return _overlap(_sequences(a), _sequences(b))


def similarity_table(scripts: list[Script]) -> Iterator[tuple[str, str, float]]:
    """Every pair of scripts with its similarity. Pairs of scripts, never of sessions, and nothing is stored."""
    for (a, x), (b, y) in combinations([(s.template_id, _sequences(s.text)) for s in scripts], 2):
        yield a, b, _overlap(x, y)


def is_short(script: Script) -> bool:
    return sum(map(_is_word, TOKEN.findall(script.text))) < MIN_WORDS or len(set(script.skeleton.split())) < MIN_PROGRAMS


def _widest_first(s: Script) -> tuple:
    return -s.ips, -s.sessions, s.template_id


def cluster(scripts: list[Script], order: Callable[[Script], object] | None = None, cutoff: float = SAME_TOOLING) -> list[Member]:
    """Go through scripts in a fixed order. Each joins its most similar reference script, or becomes a new one.

    order and cutoff only change for the order check and the 70% and 90% counts.
    shortcut: every script is compared with every reference, fine up to about 10,000 templates, then add an index.
    """
    sequences = {s.template_id: _sequences(s.text) for s in scripts}
    seen_in = Counter(q for found in sequences.values() for q in found)
    references, members = [], []
    for s in sorted(scripts, key=order or _widest_first):
        mine, weak = sequences[s.template_id], is_short(s)
        best, home = 1.0, s.template_id
        if not weak:
            found = max(((_overlap(mine, sequences[r]), -n) for n, r in enumerate(references)), default=(0.0, 0))
            if found[0] >= cutoff:
                best, home = found[0], references[-found[1]]
            else:
                references.append(s.template_id)
        shared = sorted(((" ".join(q), log(len(scripts) / seen_in[q])) for q in mine & sequences[home]), key=lambda w: (-w[1], w[0]))
        members.append(Member(home, s.template_id, best, weak, tuple(shared[:WHY])))
    return members


def families(scripts: list[Script], step: float = SAME_FAMILY) -> dict[str, str]:
    """The family of every script that is not short. The order of scripts makes no difference, and no cluster changes.

    A cluster is always inside one family, because its members are at least 80% like its reference.
    Known limit: two scripts at the ends of a long chain can have nothing in common.
    """
    full = [s for s in scripts if not is_short(s)]
    home = {s.template_id: s.template_id for s in full}

    def top(t):
        while home[t] != t:
            t = home[t]
        return t

    for a, b, score in similarity_table(full):
        if score >= step:
            first, second = sorted((top(a), top(b)))
            home[second] = first
    return {t: top(t) for t in home}


def moved(old: dict[str, str], new: dict[str, str]) -> int:
    """How many scripts changed cluster. Clusters are paired by most shared scripts, each used once, so splits and merges count."""
    left_old, left_new, stayed = set(old.values()), set(new.values()), 0
    for (a, b), count in sorted(Counter((old[t], new[t]) for t in old).items(), key=lambda x: (-x[1], x[0])):
        if a in left_old and b in left_new:
            left_old.remove(a)
            left_new.remove(b)
            stayed += count
    return len(old) - stayed


def describe_cluster(ips: int, total: int, sessions: int, versions: int, lowest: float, weak: bool, skeleton: str) -> str:
    """One cluster as a user reads it. Names only well-known programs, because attackers choose the other words."""
    programs = list(dict.fromkeys(skeleton.split()))
    known = [p for p in programs if p in KNOWN_PROGRAMS]
    hidden = len(programs) - len(known)
    return "\n".join([
        "Similar tooling observed" + (". Weak evidence: strangers can write the same short script" if weak else ""),
        f"Seen from {share(ips, total)}, in {sessions:,} sessions.",
        "All ran exactly the same script, once addresses, names and passwords are hidden." if versions == 1 else
        f"{versions:,} versions of one script, each at least {int(lowest * 100)}% the same as the most widespread version.",
        f"Programs used: {', '.join(known) or 'none well known'}" + (f", and {hidden} other [hidden]" if hidden else ""),
        "This does not show that one person or group was behind these sessions."])
