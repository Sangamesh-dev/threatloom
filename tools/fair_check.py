"""A fair check on tooling clusters: do scripts that were joined look the same, and scripts that were kept apart look different?

  python tools/fair_check.py draw       up to 20 joined and 20 kept-apart pairs, mixed, from outside the biggest script family
  python tools/fair_check.py export     write them to one safe text file for the AI reviewers
  python tools/fair_check.py report     wrong and missed joins, only when both reviewers' answers are saved
  python tools/fair_check.py families   how many script families there are, and what changes at other chain steps

The final check: 10 controls, 10 near misses and 10 chain ends, with pass rules fixed before the draw.
  python tools/fair_check.py final-draw | final-export | final-report

A script family: two scripts belong together if a chain of scripts links them and each step is at least 70% alike.
Short scripts have no family. Families only count and pick, they never change a cluster.
"""
import random
import sys
from collections import Counter, defaultdict
from math import sqrt
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import review  # noqa: E402
from cluster_checks import load  # noqa: E402
from draw_review import _write, read_list  # noqa: E402
from threatloom.tooling import SAME_FAMILY, Script, cluster, families, similarity, similarity_table  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
NAME, SEED, WANTED = "fair_pairs_40", 20261224, 20
FINAL, FINAL_SEED, FINAL_WANTED = "final_pairs_30", 20261225, 10
UNLIKE, BIG_ENDS = 0.2, 3
MIN_CONTROLS, MIN_ENDS = 9, 8                       # of 10, set by the owner before the draw
Pair = tuple[str, str]


def draw_pairs(scripts: list[Script], wanted: int = WANTED) -> tuple[list[Pair], list[Pair]]:
    """Joined pairs from random clusters, and the closest pairs that were kept apart."""
    family = families(scripts)
    big = Counter(family.values()).most_common(1)[0][0]
    outside = [s for s in scripts if family.get(s.template_id, big) != big]
    home = {m.template_id: m.cluster_id for m in cluster(scripts)}
    groups = defaultdict(list)
    for s in outside:
        if home[s.template_id] != s.template_id:
            groups[home[s.template_id]].append(s.template_id)
    rng = random.Random(SEED)
    joined = [(ref, rng.choice(sorted(groups[ref]))) for ref in rng.sample(sorted(groups), min(wanted, len(groups)))]
    apart, used = [], set()
    for score, a, b in sorted(((-score, *sorted((a, b))) for a, b, score in similarity_table(outside) if home[a] != home[b])):
        if len(apart) < wanted and not {home[a], home[b]} & used:
            apart.append((a, b))
            used |= {home[a], home[b]}
    return joined, apart


def _write_mixed(name: str, seed: int, pairs: list[Pair]) -> str:
    """Save the pairs in random order, each pair in random order too. Returns the checksum."""
    rng = random.Random(seed)
    mixed = [rng.sample(pair, 2) for pair in rng.sample(pairs, len(pairs))]
    return _write(DATA / "review" / f"{name}.csv", ("review_no", "template_a", "template_b"), [(n, *p) for n, p in enumerate(mixed, 1)])[0]


def draw() -> None:
    joined, apart = draw_pairs(load(DATA / "threatloom.duckdb")[0])
    checksum = _write_mixed(NAME, SEED, joined + apart)
    print(f"{len(joined + apart)} pairs drawn with seed {SEED}: {len(joined)} joined, {len(apart)} kept apart, SHA-256 of the list {checksum}")


def draw_final(scripts: list[Script], wanted: int = FINAL_WANTED) -> tuple[list[Pair], list[Pair], list[Pair]]:
    """Controls, near misses and chain ends."""
    family, text = families(scripts), {s.template_id: s.text for s in scripts}
    big = Counter(family.values()).most_common(1)[0][0]
    table = sorted((score, *sorted((a, b))) for a, b, score in similarity_table([s for s in scripts if s.template_id in family]))
    ends, taken, seen = [], Counter(), set()
    for _, a, b in table:                                               # least alike first
        f = family[a]
        if len(ends) < wanted and f == family[b] and taken[f] < (BIG_ENDS if f == big else 1) and not {a, b} & seen:
            ends.append((a, b))
            taken[f] += 1
            seen |= {a, b}
    near, used = [], set()
    for _, a, b in sorted((-score, a, b) for score, a, b in table):     # most alike first
        if len(near) < wanted and family[a] != family[b] and not {family[a], family[b]} & used:
            near.append((a, b))
            used |= {family[a], family[b]}
    rng, members = random.Random(FINAL_SEED), defaultdict(list)
    for t in sorted(family):
        members[family[t]].append(t)
    free = sorted(set(members) - used - set(taken))
    rng.shuffle(free)
    picked = [(rng.choice(members[f]), rng.choice(members[g])) for f, g in zip(free[::2], free[1::2])]
    return [(a, b) for a, b in picked if similarity(text[a], text[b]) < UNLIKE][:wanted], near, ends


def final_draw() -> None:
    controls, near, ends = draw_final(load(DATA / "threatloom.duckdb")[0])
    checksum = _write_mixed(FINAL, FINAL_SEED, controls + near + ends)
    print(f"{len(controls + near + ends)} pairs drawn with seed {FINAL_SEED}: {len(controls)} controls, {len(near)} near misses, {len(ends)} chain ends, "
          f"SHA-256 of the list {checksum}")


def verdict(controls: tuple[int, int], ends: tuple[int, int]) -> str:
    """The owner's pass rules. controls: called different. ends: called same. One number per reviewer."""
    if min(controls) < MIN_CONTROLS:
        return "The AI check is unusable, including the earlier 70 answers"
    return "Option B " + ("passes" if min(ends) >= MIN_ENDS else "fails")


def final_report() -> None:
    pairs = read_list(DATA / "review" / f"{FINAL}.csv")
    wanted = [int(r["review_no"]) for r in pairs]
    (first, sum1), (second, sum2) = review._reviewer(1, wanted, FINAL), review._reviewer(2, wanted, FINAL)    # both before any score
    scripts = load(DATA / "threatloom.duckdb")[0]
    text = {s.template_id: s.text for s in scripts}
    scores = [similarity(text[r["template_a"]], text[r["template_b"]]) for r in pairs]
    group = {frozenset(p): kind for kind, drawn in zip(("control", "near miss", "chain end"), draw_final(scripts)) for p in drawn}
    kinds = [group[frozenset((r["template_a"], r["template_b"]))] for r in pairs]
    print(f"AI review, not human review\nAnswer files SHA-256 {sum1} and {sum2}")
    print(f"The reviewers agreed on {sum(a['answer'] == b['answer'] for a, b in zip(first, second))} of {len(pairs)} pairs")
    controls, ends = [], []
    for number, rows in enumerate((first, second), 1):
        said = {k: [r["answer"] for r, kind in zip(rows, kinds) if kind == k] for k in ("control", "chain end", "near miss")}
        controls.append(said["control"].count("d"))
        ends.append(said["chain end"].count("s"))
        print(f"Reviewer {number}: controls called different {controls[-1]} of {len(said['control'])}, chain ends called same {ends[-1]} of "
              f"{len(said['chain end'])}, near misses called same {said['near miss'].count('s')} of {len(said['near miss'])}. "
              f"Unsure on {sum(r['unsure'] == 'yes' for r in rows)}.")
    print(verdict(tuple(controls), tuple(ends)))
    for kind, score, n, a, b in sorted(zip(kinds, scores, wanted, first, second), key=lambda x: (x[0], -x[1], x[2])):
        print(f"  pair {n:2}  {kind:9}  {score:.1%}  reviewer 1: {a['answer']}, reviewer 2: {b['answer']}")


def spread(hits: int, total: int) -> tuple[float, float]:
    """95% range for a share (Wilson)."""
    z, p = 1.96, hits / total
    middle, half = p + z * z / (2 * total), z * sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return (middle - half) / (1 + z * z / total), (middle + half) / (1 + z * z / total)


def _share(hits: int, total: int) -> str:
    if not total:
        return "0 of 0"
    low, high = spread(hits, total)
    return f"{hits} of {total} ({hits / total:.0%}, range {max(low, 0):.0%} to {min(high, 1):.0%})"


def report() -> None:
    pairs = read_list(DATA / "review" / f"{NAME}.csv")
    wanted = [int(r["review_no"]) for r in pairs]
    (first, sum1), (second, sum2) = review._reviewer(1, wanted, NAME), review._reviewer(2, wanted, NAME)      # both before any score
    scripts = load(DATA / "threatloom.duckdb")[0]
    text, home = {s.template_id: s.text for s in scripts}, {m.template_id: m.cluster_id for m in cluster(scripts)}
    joined = [home[r["template_a"]] == home[r["template_b"]] for r in pairs]
    scores = [similarity(text[r["template_a"]], text[r["template_b"]]) for r in pairs]
    print(f"AI review, not human review\nAnswer files SHA-256 {sum1} and {sum2}")
    print(f"The reviewers agreed on {sum(a['answer'] == b['answer'] for a, b in zip(first, second))} of {len(pairs)} pairs")
    for number, rows in enumerate((first, second), 1):
        wrong = [r["answer"] == "d" for r, j in zip(rows, joined) if j]
        missed = [r["answer"] == "s" for r, j in zip(rows, joined) if not j]
        print(f"Reviewer {number}: wrong joins {_share(sum(wrong), len(wrong))}, missed joins {_share(sum(missed), len(missed))}. "
              f"Unsure on {sum(r['unsure'] == 'yes' for r in rows)}.")
    for score, j, n, a, b in sorted(zip(scores, joined, wanted, first, second), key=lambda x: (not x[1], -x[0], x[2])):
        print(f"  pair {n:2}  {'joined    ' if j else 'kept apart'}  {score:.1%}  reviewer 1: {a['answer']}, reviewer 2: {b['answer']}")


def count_families(scripts: list[Script], ips: dict[str, set[str]], step: float) -> tuple[int, int]:
    """Families, and families seen from two or more IPs."""
    seen = defaultdict(set)
    for t, f in families(scripts, step).items():
        seen[f] |= ips[t]
    return len(seen), sum(len(x) > 1 for x in seen.values())


def show_families() -> None:
    scripts, ips = load(DATA / "threatloom.duckdb")
    for step in (0.6, SAME_FAMILY, 0.8):
        print("chain step {:.0%}: {} families, {} across IPs".format(step, *count_families(scripts, ips, step)))
    family, home = families(scripts), {m.template_id: m.cluster_id for m in cluster(scripts)}
    big = Counter(family.values()).most_common(1)[0][0]
    inside = [s for s in scripts if family.get(s.template_id) == big]
    groups = defaultdict(set)
    for s in inside:
        groups[home[s.template_id]] |= ips[s.template_id]
    print(f"biggest family: {len(inside)} of {len(family)} scripts, {len(groups)} clusters, {sum(len(x) > 1 for x in groups.values())} of them across IPs, "
          f"{len(set().union(*groups.values()))} IPs, {sum(s.sessions for s in inside)} sessions")


def main(argv: list[str]) -> None:
    match argv:
        case ["draw"]:
            draw()
        case ["export"]:
            review.export(NAME, f"{NAME}.txt")
        case ["report"]:
            report()
        case ["final-draw"]:
            final_draw()
        case ["final-export"]:
            review.export(FINAL, f"{FINAL}.txt")
        case ["final-report"]:
            final_report()
        case ["families"]:
            show_families()
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
