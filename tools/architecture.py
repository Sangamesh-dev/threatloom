"""The architecture diagram for the "How it's built" page. The README's Mermaid diagram shows the same parts, and a test compares the two.

The drawing is always finished. app.js only adds movement on top of it.
"""
import html
from dataclasses import dataclass


@dataclass(frozen=True)
class Part:
    key: str
    name: str
    does: str
    public: bool = False
    tick: bool = False


PARTS = (
    Part("dataset", "Public dataset", "Other researchers published 211.7 million log events from 160 SSH honeypots."),
    Part("validate", "Validate", "Every line must fit a strict format and a size limit. Lines that don’t are rejected and counted."),
    Part("mask", "Mask", "Addresses, links, keys and common ways of passing a password are swapped for labels before anything is compared."),
    Part("duckdb", "DuckDB", "One database file on my computer. It still holds real hosts and keys, so it is never published."),
    Part("link", "Link", "Fixed rules group similar scripts, and find rare hosts, files and SSH keys that sessions share."),
    Part("evaluate", "Evaluate", "I judged 50 pieces of shared evidence, picked at random."),
    Part("export", "Export", "Writes only what the public may see, then scans it for real values. One leak stops it.", tick=True),
    Part("approval", "Owner approval", "I approve one exact file. If a single byte changes, it needs approval again.", tick=True),
    Part("site", "Static site", "Plain pages, built only from the approved file. No server code and no database.", public=True),
)
PLANNED = Part("honeypot", "Live honeypot", "Planned, not deployed. Nothing on this site comes from it.")
TICKS = {"export": "Leak scan", "approval": "Owner approval"}
WORDS = (("some-address", "<ip>"), ("some-link", "<url>"), ("some-key", "<key>"))       # made up, never from the logs


def text(x: float, y: float, words: str, kind: str, anchor: str = "middle") -> str:
    return f'<text class="{kind}" x="{x:g}" y="{y:g}" text-anchor="{anchor}">{html.escape(words)}</text>'


def box(p: Part, x: float, y: float, w: float, h: float, label: str, at: float | None = None) -> str:
    """One part: a link to its explanation, so it works with a mouse, with a keyboard and without the script."""
    kind, lit = ("part", f' data-at="{at:.2f}"') if at is not None else ("part planned", "")
    return (f'<a class="{kind}" href="#part-{p.key}" aria-describedby="part-{p.key}"{lit}>'
            f'<rect class="box" x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}"/>{label}</a>')


def tick(x: float, y: float, words: str) -> str:
    return f'<g class="tick"><rect x="{x - 10:g}" y="{y - 10:g}" width="20" height="20"/><path d="M{x - 5:g} {y:g}l4 4l7 -8"/></g>{words}'


def samples(x: float, y: float, anchor: str) -> str:
    """The made-up sample words at Mask. The finished drawing shows only the labels."""
    return "".join(f'<g class="word">{text(x, y + n * 18, was, "was", anchor)}{text(x, y + n * 18, now, "now", anchor)}</g>' for n, (was, now) in enumerate(WORDS))


def lines(x: float, y: float, name: str) -> str:
    """A name in the middle of a box, on two lines if it has two words."""
    parts = name.split()
    rows = " ".join(f'<tspan x="{x:g}" y="{y + (n - (len(parts) - 1) / 2) * 18:g}">{part}</tspan>' for n, part in enumerate(parts))
    return f'<text class="label" text-anchor="middle">{rows}</text>'


def wide() -> tuple[int, int, str]:
    w, h, top, thread = 100, 84, 52, 118
    left = [22 + n * 120 + (32 if p.public else 0) for n, p in enumerate(PARTS)]
    end, wall = left[-1] + w, 989

    def at(x: float) -> float:
        return 100 * (x - left[0]) / (end - left[0])

    out = ['<rect class="zone" x="8" y="8" width="968" height="214"/><rect class="zone safe" x="1002" y="8" width="124" height="214"/>',
           text(22, 34, "Hostile data, kept on my computer", "side", "start"), text(1064, 34, "Public-safe data", "side"),
           f'<path class="wall" data-stop="{at(wall - 8):.2f}" d="M{wall} 8V{thread - 14}M{wall} {thread + 14}V240"/>',
           text(wall, 262, "Trust boundary", "side"), text(wall, 283, "Only an approved export crosses it", "small")]
    out += [box(p, x, top, w, h, lines(x + w / 2, top + 34, p.name), at(x)) for p, x in zip(PARTS, left)]
    out += [f'<path class="track" d="M{left[0]} {thread}H{end}"/><path class="thread" pathLength="100" d="M{left[0]} {thread}L{end} {thread}"/>']
    for p, x in zip(PARTS, left):
        if p.key == "mask":
            out.append(samples(x + w / 2, 164, "middle"))
        elif p.tick:
            out.append(tick(x + w / 2, 166, text(x + w / 2, 200, TICKS[p.key], "small")))
    out.append(box(PLANNED, 22, 244, 220, 60, text(132, 270, PLANNED.name, "label") + text(132, 291, "Planned, not deployed", "small")))
    return 1134, 312, "\n".join(out)


def tall() -> tuple[int, int, str]:
    w, h, left, thread = 160, 44, 24, 44
    top = [48 + n * 60 + (84 if p.public else 0) for n, p in enumerate(PARTS)]
    end, wall = top[-1] + h, 552

    def at(y: float) -> float:
        return 100 * (y - top[0]) / (end - top[0])

    out = ['<rect class="zone" x="8" y="8" width="324" height="516"/><rect class="zone safe" x="8" y="580" width="324" height="88"/>',
           text(24, 34, "Hostile data, kept on my computer", "side", "start"), text(64, 602, "Public-safe data", "side", "start"),
           f'<path class="wall" data-stop="{at(wall - 8):.2f}" d="M8 {wall}H{thread - 14}M{thread + 14} {wall}H332"/>',
           text(64, wall - 7, "Trust boundary", "side", "start"), text(64, wall + 18, "Only an approved export crosses it", "small", "start")]
    out += [box(p, left, y, w, h, text(64, y + h / 2 + 5, p.name, "label", "start"), at(y)) for p, y in zip(PARTS, top)]
    out += [f'<path class="track" d="M{thread} {top[0]}V{end}"/><path class="thread" pathLength="100" d="M{thread} {top[0]}L{thread} {end}"/>']
    for p, y in zip(PARTS, top):
        if p.key == "mask":
            out.append(samples(200, y + 8, "start"))
        elif p.tick:
            out.append(tick(206, y + h / 2, text(224, y + h / 2 + 5, TICKS[p.key], "small", "start")))
    out.append(box(PLANNED, left, 690, 220, 60, text(134, 716, PLANNED.name, "label") + text(134, 737, "Planned, not deployed", "small")))
    return 340, 762, "\n".join(out)


def diagram(across: bool) -> str:
    """Left to right for laptops, top to bottom for phones. The page holds both, and the style sheet shows one."""
    width, height, body = wide() if across else tall()
    return (f'<svg class="built {"across" if across else "down"}" viewBox="0 0 {width} {height}" role="group" aria-label="How the data moves, from the public dataset to this site">\n'
            f"{body}\n</svg>")
