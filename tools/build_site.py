"""Turns the approved export into the static site, and nothing else. tools/build_public.py runs it.

It builds only if the owner approved this exact export and no leak is found.
"""
import html
import json
import re
import shutil
import sys
from collections import defaultdict
from html.parser import HTMLParser
from math import ceil, hypot
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from architecture import PARTS, PLANNED, diagram  # noqa: E402
import explore  # noqa: E402
from export import CUT, find_leaks, is_approved  # noqa: E402

BRAND = ("favicon.svg", "threatloom-logo-dark.svg")
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
          "require-trusted-types-for 'script'")
CREDIT_LINKS = ("https://zenodo.org/records/21260400", "https://creativecommons.org/licenses/by/4.0/", "https://doi.org/10.1038/s41597-026-08668-0")
OWNER_LINKS = ("https://github.com/Sangamesh-dev", "https://sangamesh-dev.github.io")
COUNTS = (("211.7 million", "log events"), ("3.3 million", "sessions with commands"), ("160", "honeypots"))     # docs/ARCHITECTURE.md
TARGET = .95                                                # set before any piece was judged, docs/EVALUATION.md
COSTS = (("Time", "About 15 minutes", "5.4 seconds"), ("Peak memory", "2.25 GB", "1.38 GB"), ("Database file", "142 MB", "30 MB"))    # docs/ARCHITECTURE.md
TESTS = 774                                                 # a test counts the suite and compares
OPEN = 5                                                    # clusters shown open on a family page
TOTAL_IPS = 21_747                                          # every source IP in the dataset, from docs/ARCHITECTURE.md. Not in the export
LOOM, WALK = "F07", "G003"                                  # shortcut: the two examples are picked by hand, choose again when the export changes
STRANDS = 12
STEP = re.compile(r"(?<=;)\s*|(?<=&&)\s*|(?<=\|\|)\s*|(?<=\s&)\s+")
BLOCKS = {"p", "li", "h1", "h2", "h3", "td", "th", "caption", "summary", "title", "button", "label", "text", "desc", "dt", "dd"}


# Text

def esc(value) -> str:
    """The only way a value gets into a page. Text stays text."""
    return html.escape("".join(c if c.isprintable() else " " for c in str(value)), quote=True)


def many(count: int, one: str, more: str = "") -> str:
    return f"{count:,} {one if count == 1 else more or one + 's'}"


def code(text: str) -> str:
    return f"<code>{esc(text)}</code>"


def steps(script: str) -> list[str]:
    return [part.strip() for part in STEP.split(script) if part and part.strip()]


def of_all(ips: int) -> str:
    percent = 100 * ips / TOTAL_IPS
    return f"{ips:,} of {TOTAL_IPS:,} IPs in the data ({f'{percent:.2f}%' if percent < 10 else f'{percent:.0f}%'})"


def items(texts) -> str:
    return "<ul>" + "".join(f"<li>{t}</li>" for t in texts) + "</ul>"


# Parts used on several pages

BUILT_BY = f'<p>Built by Sangamesh Dandin: <a href="{OWNER_LINKS[0]}">GitHub</a>, <a href="{OWNER_LINKS[1]}">portfolio</a></p>'


def page(made: dict, name: str, title: str, about: str, body: str) -> str:
    up = "../" if "/" in name else ""
    here = {"family": "families.html", "group": "groups.html"}.get(name.split("/")[0], name)
    nav = "".join(f'<li><a href="{up}{to}"{" aria-current=" + chr(34) + ("page" if to == name else "true") + chr(34) if to == here else ""}>{text}</a></li>'
                  for to, text in (("index.html", "Overview"), ("families.html", "Families"), ("groups.html", "Groups"), ("explore.html", "Explore"), ("accuracy.html", "Accuracy and limits"),
                                   ("built.html", "How it’s built"), ("about.html", "About")))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{POLICY}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="description" content="{esc(about)}">
<title>{esc(title)} | ThreatLoom</title>
<link rel="icon" href="{up}brand/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{up}style.css">
<script src="{up}app.js" defer></script>
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
<header class="night top">
  <div class="wrap">
    <a class="brand" href="{up}index.html"><img src="{up}brand/threatloom-logo-dark.svg" alt="ThreatLoom" width="164" height="36"></a>
    <nav aria-label="Main"><ul>{nav}</ul></nav>
  </div>
</header>
<main id="main">
{body}
</main>
<footer class="foot">
  <div class="wrap">
    <p>{esc(made["about"]["claim"])}</p>
    <p><a href="{up}about.html#credit">Dataset credit and licences</a></p>
    {BUILT_BY}
  </div>
</footer>
</body>
</html>
"""


def table(caption: str, heads: list[str], rows: list[str], sort: bool = False, text: tuple[int, ...] = ()) -> str:
    head = "".join(f'<th scope="col"{" class=" + chr(34) + "text" + chr(34) if i in text else ""}>{h}</th>' for i, h in enumerate(heads))
    return (f'<div class="scroll"><table class="data"{" data-sort" if sort else ""}><caption>{caption}</caption>\n<thead><tr>{head}</tr></thead>\n<tbody>\n'
            + "\n".join(rows) + "\n</tbody></table></div>")


def number(value: int) -> str:
    return f'<td data-value="{value}">{value:,}</td>'


def warning(made: dict, family: dict) -> str:
    return f'<p class="warn"><strong>{family["id"]} is the biggest family.</strong> {esc(made["about"]["mixed_family"])}</p>'


def verdict(made: dict) -> str:
    first, _, rest = made["evaluation"]["verdict"].replace("**", "").partition(":")
    return f'<p class="verdict"><strong>{esc(first)}:</strong>{esc(rest)}</p>'


def result(made: dict) -> str:
    """The main result as one plain sentence for the Overview. The Accuracy page keeps the exact verdict."""
    _, count, share, span = made["evaluation"]["results"][0]
    right, total = (int(n) for n in count.split(" of "))
    target = ceil(TARGET * total)
    missed = target - right
    ending = f"so it missed by {'one' if missed == 1 else missed}" if missed > 0 else "so it was met"
    return (f'<p class="verdict"><strong>{esc(share)} of the evidence checked held up: {esc(count)}.</strong> The target was {target}, {ending}. '
            f"The 95% range is {esc(span)}.</p>")


def panel(name: str, level_title: str, evidence: str, rare: str, tier: str, wrong: list[str]) -> str:
    return (f'<section class="why" aria-labelledby="why-{name}"><h2 id="why-{name}">{level_title}</h2>\n<div class="four">'
            f"<div><h3>Shared evidence</h3>{evidence}</div><div><h3>How rare it is</h3>{rare}</div>"
            f"<div><h3>How strong the claim is</h3>{tier}</div><div><h3>What could make it wrong</h3>{items(wrong)}</div></div></section>")


# Script families

def loom_rows(clusters: list[dict]) -> list[tuple[str, list[bool]]]:
    """Each step of the first script, and whether every other script is still the same up to that step."""
    scripts = [steps(c["script"]) for c in clusters]
    return [(step, [s[:n] == scripts[0][:n] for s in scripts]) for n, step in enumerate(scripts[0], 1)]


def loom(family: dict) -> str:
    clusters, rows = family["clusters"], loom_rows(family["clusters"])
    heads = "".join(f'<th scope="col">{c["id"]} <span>{many(c["ips"], "IP")}</span></th>' for c in clusters)
    body = ""
    for n, (step, held) in enumerate(rows):
        cells = ""
        for i, on in enumerate(held):
            last = on and (n + 1 == len(rows) or not rows[n + 1][1][i])
            cells += f'<td class="{"end" if last else "on" if on else "off"}"><span class="sr">{"same, then it stops" if last else "same" if on else "stopped"}</span></td>'
        body += f'<tr><th scope="row">{code(step)}</th>{cells}</tr>\n'
    return (f'<table class="loom"><caption>Three attack scripts from {many(family["ips"], "IP address", "IP addresses")}. Each thread is one script.</caption>\n'
            f'<thead><tr><th scope="col">Step</th>{heads}</tr></thead>\n<tbody>\n{body}</tbody></table>')


def why_cluster(c: dict) -> str:
    if c["versions"] == 1:
        evidence = f'<p>All {many(c["ips"], "IP")} ran the same script, once private values are hidden.</p>'
    else:
        evidence = f'<p>{many(c["versions"], "version")} of one script, each at least {c["lowest_percent"]}% alike.</p>'
        evidence += (f'<p>Most distinctive phrases they share:</p>{items(code(w) for w in c["why"])}' if c["why"]
                     else "<p>Their shared phrases hold words that are hidden, so none are listed.</p>")
    wrong = ["Attack scripts are easy to copy, so unrelated people can run the same one."]
    if c["versions"] > 1 and c["lowest_percent"] < 85:
        wrong.append(f'The least alike version is only {c["lowest_percent"]}% alike. The cut-off is 80%, which is a choice, not a fact.')
    if c["ips"] == 2:
        wrong.append("It was seen from only two IPs.")
    return panel(c["id"], f'Why linked? <span class="sr">{c["id"]}</span>', evidence, f'<p>Seen from {of_all(c["ips"])}.{" That is common, so sharing it says little." if c["ips"] > TOTAL_IPS / 100 else ""}</p>',
                 "<p><strong>Similar tooling observed.</strong> This is the weaker of the two tiers: it says the scripts are alike, nothing more.</p>", wrong)


def cluster_block(c: dict, twins: list[str], rest: bool = False) -> str:
    notes = ""
    if c["script"].endswith(CUT):
        notes += '<p class="note">This script was cut at 1,500 characters. The full script is longer.</p>'
    if len(twins) > 1:
        notes += (f'<p class="note"><strong>{" and ".join(twins)} look the same here.</strong> Both are cut at 1,500 characters, and their full scripts differ '
                  "further down. That is why they are separate clusters.</p>")
    programs = f'<p class="programs">Programs: {" ".join(map(code, c["programs"]))}</p>' if c["programs"] else ""
    lines = "\n".join(esc(s) for s in steps(c["script"]))
    name = f'<strong>{c["id"]}</strong> {many(c["ips"], "IP")}, {many(c["sessions"], "session")}'
    body = f"""{why_cluster(c)}
{programs}
{notes}
<details><summary>Show the script of {c["id"]}</summary><pre tabindex="0" aria-label="Script of {c["id"]}"><code>{lines}</code></pre></details>"""
    if rest:                                                # the target of a link is inside, so browsers open it even without our script
        return (f'<article class="cluster" aria-label="Cluster {c["id"]}"><details class="rest"><summary class="cluster-name">{name}</summary>\n'
                f'<div class="inside" id="{c["id"]}">{body}</div></details></article>')
    return f"""<article class="cluster" id="{c["id"]}" aria-label="Cluster {c["id"]}">
<p class="cluster-name">{name}</p>
{body}
</article>"""


def left_out(f: dict) -> str:
    """The totals count every script of the family. The list holds only clusters seen from two or more IPs."""
    count = f["scripts"] - sum(c["versions"] for c in f["clusters"])
    if count < 1:
        return ""
    seen, them = ("that was", "it") if count == 1 else ("that were each", "them")
    return f"<p>The totals include {many(count, 'script')} {seen} seen from only one IP. The list of clusters leaves {them} out.</p>\n"


def family_page(made: dict, f: dict) -> str:
    alike = defaultdict(list)
    for c in f["clusters"]:
        if c["script"].endswith(CUT):
            alike[c["script"]].append(c["id"])
    rows = [f'<tr><th scope="row"><a href="#{c["id"]}">{c["id"]}</a></th>{number(c["ips"])}{number(c["sessions"])}{number(c["versions"])}</tr>' for c in f["clusters"]]
    return f"""<div class="wrap">
<div class="title">
<p><a href="../families.html">All families</a></p>
<h1>{f["id"]}: {many(len(f["clusters"]), "cluster")} of similar scripts</h1>
<p class="lead">Similar tooling observed. {many(f["ips"], "IP")}, {many(f["sessions"], "session")}, {many(f["scripts"], "script")}.</p>
{left_out(f)}{warning(made, f) if f["mixed"] else ""}
</div>
<div class="case">
<div class="evidence">
<h2 id="clusters">Clusters</h2>
{table("Near-identical scripts share a cluster.", ["Cluster", "IPs", "Sessions", "Versions"], rows, sort=len(rows) > 1)}
<h2>How to read the scripts</h2>
<p>This is attacker text, shown as plain text. A new line starts after each command separator. Digits are shown as 0. {code("[hidden]")} is a word nobody approved for
publishing. {code("<url>")}, {code("<ip>")}, {code("<file>")} and similar stand for private values.</p>
</div>
<div class="board">
{chr(10).join(cluster_block(c, alike.get(c["script"], []), n >= OPEN) for n, c in enumerate(f["clusters"]))}
</div>
</div>
</div>"""


def families_page(made: dict) -> str:
    biggest = next((f for f in made["families"] if f["mixed"]), None)
    rows = [f'<tr><th scope="row"><a href="family/{f["id"]}.html">{f["id"]}</a>{" <span class=" + chr(34) + "tag" + chr(34) + ">Mixed</span>" if f["mixed"] else ""}</th>'
            f'{number(f["ips"])}{number(f["sessions"])}{number(len(f["clusters"]))}{number(f["scripts"])}</tr>' for f in made["families"]]
    return f"""<div class="wrap">
<div class="title"><h1>Script families</h1>
<p class="lead">{esc(made["about"]["headline"])}.</p></div>
<div class="desk">
<div>{table("Open a family to see its scripts and why they were linked.", ["Family", "IPs", "Sessions", "Clusters", "Scripts"], rows, sort=True)}</div>
<aside class="side" aria-label="How to read this list">
{warning(made, biggest) if biggest else ""}
<h2>Cluster</h2><p>Scripts that are at least 80% alike.</p>
<h2>Family</h2><p>Clusters joined by a chain of scripts, where each step is at least 70% alike.</p>
<h2>How strong the claim is</h2><p>Similar tooling observed. The scripts are alike. It says nothing about who ran them.</p>
</aside>
</div>
</div>"""


# Shared evidence

USED = {"host": "named the same host", "file": "handled a file with the same contents", "SSH key": "used the same SSH key"}


def holds(group: dict) -> str:
    counts = defaultdict(int)
    for p in group["pieces"]:
        counts[p["kind"]] += 1
    return ", ".join(many(n, kind) for kind, n in counts.items())


def shared(group: dict, link: dict) -> str:
    ips = {p["name"]: p["ips"] for p in group["pieces"]}
    rarer = [n for n in (link["a"], link["b"]) if ips[n] == link["smaller_ips"]]
    if link["shared_ips"] == link["smaller_ips"]:
        return f"{many(link['shared_ips'], 'IP')} used both. That is every IP that used {' or '.join(map(esc, rarer))}."
    return f"{many(link['shared_ips'], 'IP')} used both. That is {link['shared_ips']:,} of the {link['smaller_ips']:,} IPs that used {esc(rarer[0])}."


def weak_line(weak: list[dict], count: int) -> str:
    names = [esc(p["name"]) for p in weak]
    if len(weak) == 1:
        return f"{names[0]} was only seen in one script, so it adds little beyond similar tooling."
    if len(weak) == count:
        return "Every piece here was only seen in one script, so it adds little beyond similar tooling."
    return f"{', '.join(names[:-1])} and {names[-1]} were only seen in one script each, so they add little beyond similar tooling."


def why_group(made: dict, g: dict) -> str:
    pieces = g["pieces"]
    if g["links"]:
        first = max(g["links"], key=lambda x: x["shared_ips"])
        evidence = f"<p>{esc(first['a'])} and {esc(first['b'])}: {shared(g, first)}</p>"
        if len(g["links"]) > 1:
            evidence += "<p>Every link in this group is in the table below.</p>"
        evidence += "<p>Two pieces are linked only if they are different kinds, at least 2 IPs used both, and those IPs are at least half of the ones that used the rarer piece.</p>"
    else:
        p = pieces[0]
        evidence = f"<p>{esc(p['name'])}: {many(p['ips'], 'IP')} {USED[p['kind']]}. The real value is hidden on purpose.</p>"
    return panel(g["id"], "Why linked?", evidence, how_rare(pieces), how_strong(pieces), doubts(made, pieces, g["ips"]))


def how_rare(pieces: list[dict]) -> str:
    widest = max(pieces, key=lambda p: p["ips"])
    return (f"<p>{'The most widespread piece here is ' + esc(widest['name']) + ', seen' if len(pieces) > 1 else 'Seen'} from {of_all(widest['ips'])}.</p>"
            "<p>Anything seen from more than 1% of them is too common to count.</p>")


def how_strong(pieces: list[dict]) -> str:
    weak = [p for p in pieces if p["one_script"]]
    tier = "<p><strong>Potentially related: shared artefact.</strong> This is the stronger of the two tiers.</p>"
    if weak:
        tier += f"<p><strong>Weak evidence:</strong> {weak_line(weak, len(pieces))}</p>"
    return tier


def doubts(made: dict, pieces: list[dict], ips: int) -> list[str]:
    kinds, causes = {p["kind"] for p in pieces}, dict(zip(("host", "file"), (n for _, n in made["evaluation"]["causes"])))
    wrong = []
    if "host" in kinds:
        wrong.append(f"The host could be an ordinary website that the attacker doesn’t control. The review found {causes.get('host', 0)} like that.")
    if "file" in kinds:
        wrong.append(f"The file could be ordinary output, not something the attacker brought. The review found {causes.get('file', 0)} like that.")
    if "SSH key" in kinds:
        wrong.append("The key could come with a shared attack kit. The review did not cover SSH keys.")
    if ips == 2:
        wrong.append("This rests on only two IPs.")
    return [*wrong, "Unrelated people can use the same server, file or kit."]


ACROSS = {True: (760, 110, 380, 130, 630), False: (360, 62, 180, 78, 282)}       # drawing width, beam alone, beam in the middle, left, right


def layout(g: dict, wide: bool) -> dict[str, tuple[float, float]]:
    """Where each piece stands. The piece with the most links is the beam, the others hang from it."""
    _, alone, centre, left, right = ACROSS[wide]
    links = defaultdict(int)
    for link in g["links"]:
        links[link["a"]] += 1
        links[link["b"]] += 1
    names = [p["name"] for p in g["pieces"]]
    beam = max(names, key=lambda n: links[n])
    rest = [n for n in names if n != beam]
    sides = 2 if len(rest) > 8 else 1
    tall = (len(rest) + sides - 1) // sides
    middle = max(tall * 42, 100) / 2 + 8
    spots = {beam: (centre if sides == 2 else alone, middle)}
    for i, name in enumerate(rest):
        row, side = divmod(i, sides)
        spots[name] = (right if side or sides == 1 else left, middle + (row - (tall - 1) / 2) * 42)
    return spots


def shape(kind: str, x: float, y: float, r: float = 15) -> str:
    if kind == "host":
        return f'<rect class="kind" x="{x - r:g}" y="{y - r:g}" width="{2 * r:g}" height="{2 * r:g}"/>'
    if kind == "file":
        return f'<path class="kind" d="M{x - r:g} {y - r:g}H{x + r - 9:g}L{x + r:g} {y - r + 9:g}V{y + r:g}H{x - r:g}Z"/>'
    return f'<circle class="kind" cx="{x:g}" cy="{y:g}" r="{r + 1:g}"/>'


def graph(g: dict, wide: bool = False) -> str:
    spots, (width, alone, centre, left, _), name = layout(g, wide), ACROSS[wide], f'graph-{g["id"]}{"-wide" if wide else ""}'
    high = max(y + (52 if x in (alone, centre) else 26) for x, y in spots.values())
    out = []
    for n, link in enumerate(g["links"]):
        (ax, ay), (bx, by) = spots[link["a"]], spots[link["b"]]
        long, count = hypot(bx - ax, by - ay), min(link["shared_ips"], STRANDS)
        paths = ""
        for i in range(count):
            off = (i - (count - 1) / 2) * 3.4
            paths += f'<path d="M{ax:g} {ay:.1f}Q{(ax + bx) / 2 - (by - ay) / long * off:.1f} {(ay + by) / 2 + (bx - ax) / long * off:.1f} {bx:g} {by:.1f}"/>'
        out.append(f'<g class="strands" data-link="{n}">{paths}</g>')
    for i, p in enumerate(g["pieces"]):
        x, y = spots[p["name"]]
        short = "".join(re.findall(r"[A-Z]|\d+$", p["name"].replace("SSH key", "K")))
        if x in (alone, centre):                             # the beam has its name underneath
            at, anchor, line = (x, y + 32), "middle", 13
        else:
            at, anchor, line = (x - 22 if x == left else x + 22, y - 2), "end" if x == left else "start", 13
        out.append(f'<g>{shape(p["kind"], x, y)}<text class="mark" x="{x:g}" y="{y + 4.5:.1f}">{short}</text>'
                   f'<text class="name" x="{at[0]:g}" y="{at[1]:.1f}" text-anchor="{anchor}">{esc(p["name"])}</text>'
                   f'<text class="many" x="{at[0]:g}" y="{at[1] + line:.1f}" text-anchor="{anchor}">{many(p["ips"], "IP")}</text></g>')
    return (f'<svg class="graph {"wide" if wide else "narrow"}" viewBox="0 0 {width} {high:.0f}" role="img" aria-labelledby="{name}"><title id="{name}">How the {len(g["pieces"])} pieces of '
            f'evidence in {g["id"]} are linked</title>' + "".join(out) + "</svg>")


def legend(g: dict) -> str:
    marks = {"host": "Host", "file": "File", "SSH key": "SSH key"}
    kinds = dict.fromkeys(p["kind"] for p in g["pieces"])
    return ('<ul class="legend">' + "".join(f'<li><svg viewBox="0 0 36 36" aria-hidden="true">{shape(k, 18, 18)}</svg>{marks[k]}</li>' for k in kinds)
            + f"<li>Each thread is an IP that used both, up to {STRANDS} drawn</li></ul>")


def group_page(made: dict, g: dict) -> str:
    rows = [f'<tr><th scope="row">{esc(p["name"])}</th>{number(p["ips"])}{number(p["sessions"])}<td class="text">{"Weak" if p["one_script"] else "Stronger"}</td></tr>'
            for p in g["pieces"]]
    if g["links"]:
        links = [f'<tr data-link="{n}"><th scope="row">{esc(x["a"])} and {esc(x["b"])}</th><td class="text">{shared(g, x)}</td></tr>' for n, x in enumerate(g["links"])]
        drawing = (f'<h2>How the pieces connect</h2><div class="drawn">{graph(g, True)}{graph(g)}{legend(g)}</div>'
                   f'<div data-pick>{table("The same links as the drawing.", ["Link", "IPs that used both"], links, text=(1,))}</div>')
    else:
        drawing = "<p>This group holds one piece of evidence, so there is nothing to draw. The IPs are grouped only because they share it.</p>"
    title = f'{g["id"]}: {many(len(g["pieces"]), "piece")} of shared evidence'
    return f"""<div class="wrap">
<div class="title">
<p><a href="../groups.html">All groups</a></p>
<h1>{title}</h1>
<p class="lead">Potentially related. {many(g["ips"], "IP")}, {many(g["sessions"], "session")}. {holds(g)}.</p>
</div>
<div class="case">
<div class="evidence">
<h2>Evidence</h2>
{table("Real addresses, files and keys are hidden on purpose.", ["Piece", "IPs", "Sessions", "Strength"], rows, text=(3,))}
<p class="note">Stronger means it was seen in two or more different scripts. Weak means one script only.</p>
</div>
<div class="board">
{why_group(made, g)}
{drawing}
</div>
</div>
</div>"""


# Explore: the linked groups, one at a time

START = "G003"                                              # the group the page opens on, chosen by the owner: four pieces, 83 IPs
STRENGTH = {True: "weak", False: "stronger"}


def short_name(piece: dict) -> str:
    return "".join(re.findall(r"[A-Z]|\d+$", piece["name"].replace("SSH key", "K")))


def hexagon(x: float, y: float) -> str:
    """The source IPs. No piece of evidence has this shape."""
    return f'<polygon class="kind" points="{x:g},{y - 24:g} {x + 20.8:g},{y - 12:g} {x + 20.8:g},{y + 12:g} {x:g},{y + 24:g} {x - 20.8:g},{y + 12:g} {x - 20.8:g},{y - 12:g}"/>'


def web(g: dict, short: bool = False) -> str:
    """One group. Without the script, every node and line is a plain link to the group's page."""
    made, to, pieces = explore.place(g, short), f'href="group/{g["id"]}.html"', {p["name"]: (n, p) for n, p in enumerate(g["pieces"])}
    links = {link["b"] if link["a"] == made.hub else link["a"]: (n, link) for n, link in enumerate(g["links"])}

    def line(key: str, ends: str, a: str | None, b: str, weak: bool, kinds: str, ips: int, says: str) -> str:
        width = explore.THIN if a is None else explore.thickness(ips)
        return (f'<a class="link{" count-only" if a is None else ""}" data-key="{g["id"]}-{key}" data-ends="{ends}" data-strength="{STRENGTH[weak]}" data-kinds="{kinds}" {to} aria-label="{says}">'
                f'<path class="grab" d="{explore.grab(made, a, b)}"/><path class="line" d="{explore.route(made, a, b)}" stroke-width="{width:g}"/></a>')

    def used(name: str) -> str:
        n, p = pieces[name]
        return line(f"u{n}", f'{g["id"]} {g["id"]}-p{n}', None, name, p["one_script"], p["kind"], p["ips"],
                    f'Source IPs and {esc(name)}: {p["ips"]:,} of {many(g["ips"], "IP")} used it')

    def node(name: str) -> str:
        (n, p), (x, y), (left, base) = pieces[name], made.spots[name], explore.words(made, name)
        size = explore.NODE if name == made.hub else made.size
        count = f'<text class="count" x="{left:g}" y="{base:g}">{many(p["ips"], "IP")}</text>'
        return (f'<a class="node" data-key="{g["id"]}-p{n}" data-kind="{p["kind"]}" {to} aria-label="{short_name(p)}, {esc(name)}, {many(p["ips"], "IP")}">'
                f'<circle class="ring" cx="{x:g}" cy="{y:g}" r="{size + 8}"/>{shape(p["kind"], x, y, size)}'
                f'<text class="mark" x="{x:g}" y="{y + 4.5:g}">{short_name(p)}</text>{count}</a>')

    x, y = explore.IPS_X, made.middle
    out = [f'<a class="node ips" data-key="{g["id"]}" {to} aria-label="{many(g["ips"], "source IP")} in {g["id"]}"><circle class="ring" cx="{x}" cy="{y:g}" r="29"/>{hexagon(x, y)}'
           f'<text class="mark" x="{x}" y="{y + 1:g}">{g["ips"]:,}</text><text class="mark small" x="{x}" y="{y + 12:g}">IPs</text></a>']
    for name in made.spots:
        if name != made.hub:
            n, link = links[name]
            ends = [pieces[link["a"]], pieces[link["b"]]]
            out += [used(name), node(name), line(f"l{n}", " ".join(f'{g["id"]}-p{i}' for i, _ in ends), name, made.hub, any(p["one_script"] for _, p in ends),
                                                 ",".join(dict.fromkeys(p["kind"] for _, p in ends)), link["shared_ips"],
                                                 f'{esc(link["a"])} and {esc(link["b"])}: {many(link["shared_ips"], "IP")} used both')]
    left = [p["kind"] for p in g["pieces"] if p["name"] not in made.spots]
    if left:
        what = f"{left[0]}s" if len(set(left)) == 1 else "pieces"
        out.append(f'<text class="count" x="{explore.MIDDLE_X}" y="{made.more:g}">{len(left)} more {what}</text>')
    out += [used(made.hub), node(made.hub)]
    return (f'<svg class="web{" grid" if made.grid else " tight" if len(made.spots) > 6 else ""}" viewBox="0 0 {made.width} {made.height:g}" role="group" '
            f'aria-label="{g["id"]}: source IPs and the evidence they used"{" hidden" if short else ""}>' + "\n".join(out) + '<g class="over" aria-hidden="true"></g></svg>')


def slip(g: dict, name: str, plain: str, evidence: str, rare: str, tier: str, wrong: list[str]) -> str:
    """What the evidence panel says about one group, piece or line. All of it is in the page, so the script never writes any wording."""
    return (f'<h2 tabindex="-1">Why linked?</h2><p class="what">{name}</p><p class="says">{plain}</p>'
            f"<h3>Shared evidence</h3>{evidence}<h3>How rare it is</h3>{rare}<h3>How strong the claim is</h3>{tier}<h3>What could make it wrong</h3>{items(wrong)}"
            f'<p><a href="group/{g["id"]}.html">Open the full page of {g["id"]}</a></p>')


def both_ends(g: dict, of: str = "") -> str:
    return ('<p>IPs that used both ends of each link:</p><ul class="lines">'
            + "".join(f'<li><a href="group/{g["id"]}.html" data-show="{g["id"]}-l{n}">{esc(link["a"])} and {esc(link["b"])}</a> {many(link["shared_ips"], "IP")}</li>'
                      for n, link in enumerate(g["links"]) if of in ("", link["a"], link["b"])) + "</ul>")


def slips(made: dict, g: dict) -> str:
    """The panels for the pieces and the links. A line from the source IPs to a piece shares the piece's panel."""
    pieces, out = {p["name"]: p for p in g["pieces"]}, {}
    for n, p in enumerate(g["pieces"]):
        out[f"p{n}"] = slip(g, f'{g["id"]}: {esc(p["name"])}', f'{p["ips"]:,} of the {many(g["ips"], "source IP")} in {g["id"]} {USED[p["kind"]]}.',
                            f"<p>Seen in {many(p['sessions'], 'session')}. The real value is hidden on purpose.</p>{both_ends(g, p['name'])}",
                            how_rare([p]), how_strong([p]), doubts(made, [p], p["ips"]))
    for n, link in enumerate(g["links"]):
        ends = [pieces[link["a"]], pieces[link["b"]]]
        rare = "".join(f"<p>{esc(p['name'])}: {of_all(p['ips'])}.</p>" for p in ends) + "<p>Anything seen from more than 1% of them is too common to count.</p>"
        out[f"l{n}"] = slip(g, f'{g["id"]}: {esc(link["a"])} and {esc(link["b"])}', f'{many(link["shared_ips"], "source IP")} in {g["id"]} used both {esc(link["a"])} and {esc(link["b"])}.',
                            f"<p>{shared(g, link)}</p>", rare, how_strong(ends), doubts(made, ends, link["shared_ips"]))
    return "\n".join(f'<template data-for="{g["id"]}-{key}">{text}</template>' for key, text in out.items())


def view(made: dict, g: dict, first: bool) -> str:
    """One group: its graph, and next to it the evidence."""
    kinds, count = dict.fromkeys(p["kind"] for p in g["pieces"]), len(g["pieces"])
    marks = "".join(f'<li><svg viewBox="0 0 36 36" aria-hidden="true">{shape(k, 18, 18)}</svg>{k[0].upper() if k != "SSH key" else "K"}: {k[0].upper() + k[1:]}</li>' for k in kinds)
    large = count - 1 > explore.LARGE
    whole = slip(g, f'{g["id"]}: {holds(g)}', f'{many(g["ips"], "source IP")} used at least one of these {count} rare pieces, and enough of them used the same two to link the pieces.',
                 both_ends(g), how_rare(g["pieces"]), how_strong(g["pieces"]), doubts(made, g["pieces"], g["ips"]))
    return f"""<section class="view{" first" if first else ""}" id="{g["id"]}" aria-labelledby="{g["id"]}-name"{f' data-all="Expand to all {count} pieces" data-few="Show fewer pieces"' if large else ""}>
<div class="board"><h2 id="{g["id"]}-name">{g["id"]}</h2>
<p>{many(g["ips"], "source IP")}, {many(g["sessions"], "session")}. {holds(g)}.</p>
{web(g)}{web(g, True) if large else ""}
<ul class="legend"><li class="ips"><svg viewBox="0 0 52 52" aria-hidden="true">{hexagon(26, 26)}</svg>Source IPs, as one count</li>{marks}
<li><svg class="lines-key" viewBox="0 0 60 36" aria-hidden="true"><path d="M2 18H58" stroke-width="10"/></svg>Thick line, a link: IPs that used both pieces. Thicker: more IPs</li>
<li><svg class="lines-key" viewBox="0 0 60 36" aria-hidden="true"><path class="thin" d="M2 18H58" stroke-width="3"/></svg>Thin line, only a count: IPs that used that one piece</li>
<li><svg class="lines-key" viewBox="0 0 60 36" aria-hidden="true"><path d="M2 11H58" stroke-width="10" stroke-dasharray="12 9"/><path class="thin" d="M2 28H58" stroke-width="3" stroke-dasharray="8 6"/></svg>Dashed, thick or thin: weak, seen in one script only</li></ul></div>
<aside class="slip" aria-label="Evidence for {g["id"]}"><div class="told">{whole}</div></aside>
</section>"""


MOVES = (("in", "Zoom in", "M4 10H16M10 4V16"), ("out", "Zoom out", "M4 10H16"), ("left", "Move left", "M12 4L6 10L12 16"), ("right", "Move right", "M8 4L14 10L8 16"),
         ("up", "Move up", "M4 12L10 6L16 12"), ("down", "Move down", "M4 8L10 14L16 8"))


def explore_page(made: dict) -> str:
    groups = [g for g in made["groups"] if len(g["pieces"]) > 1]
    start = START if any(g["id"] == START for g in groups) else groups[0]["id"]
    moves = [f'<button type="button" class="press" data-move="{move}" aria-label="{text}"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="{path}"/></svg></button>'
             for move, text, path in MOVES]
    rows = []
    for g in groups:
        best = max(g["links"], key=lambda x: x["shared_ips"])
        rows.append(f'<tr><th scope="row"><a href="group/{g["id"]}.html">{g["id"]}</a></th>{number(g["ips"])}'
                    f'<td class="text">{holds(g)}. {esc(best["a"])} and {esc(best["b"])}: {many(best["shared_ips"], "IP")} used both.</td></tr>')
    picks = "".join(f'<option value="{g["id"]}">{g["id"]}: {many(len(g["pieces"]), "piece")}, {many(g["ips"], "IP")}</option>' for g in groups)
    names = "".join(f'<li><a href="#{g["id"]}"><b>{g["id"]}</b> {many(len(g["pieces"]), "piece")}, {many(g["ips"], "IP")}</a></li>' for g in groups)
    return f"""<div class="wrap">
<div class="title"><h1>Explore the evidence</h1>
<p class="lead">Each line shows how many of a group’s source IPs used the same rare files, hosts or SSH keys, and a link doesn’t mean the same person was behind them.</p>
<p><a href="#listed">Read the {len(groups)} groups as a list</a></p></div>
<div class="stage">
<div class="left"><nav class="pick" aria-label="Groups"><h2>Groups</h2><ul>{names}</ul></nav></div>
{chr(10).join(view(made, g, g["id"] == start) for g in groups)}
</div>
<div class="reading listed"><section aria-labelledby="listed"><h2 id="listed">The {len(groups)} groups as a list</h2>
{table("Each group, with the link that most IPs used. Groups can share IPs, so don’t add them up.", ["Group", "IPs", "Evidence"], rows, text=(2,))}
<p>The other {len(made["groups"]) - len(groups)} groups hold one piece each, so they have no links. <a href="groups.html">See all groups</a></p></section></div>
</div>
<template class="tools"><div class="tools">
<label class="choose">Group <select name="open">{picks}</select></label>
<details class="fold"><summary>Filters and search</summary><div class="tools">
<label>Strength <select name="strength" data-by="strength"><option value="">Any strength</option><option value="stronger" data-none="stronger links">Stronger: two or more scripts</option><option value="weak" data-none="weak links">Weak: one script only</option></select></label>
<label>Kind <select name="kind" data-by="kinds"><option value="">All kinds</option><option value="file" data-none="files">Files</option><option value="host" data-none="hosts">Hosts</option><option value="SSH key" data-none="SSH keys">SSH keys</option></select></label>
<form><label>Jump to a group <input type="text" name="group" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="8" placeholder="{groups[0]["id"]}"></label><button class="press">Go</button></form>
</div></details></div></template>
<template class="bar"><div class="bar"><div class="moves" role="group" aria-label="Zoom">{"".join(moves[:2])}</div>
<button type="button" class="press more"></button><button type="button" class="press wide" aria-pressed="false" data-no="This browser didn’t allow fullscreen.">Fullscreen</button>
<p class="found" role="status" data-said="{{id}}: the filters hide {{n}} of {{m}} lines. A line is weak if either piece is weak." data-all="{{id}}: {{m}} lines drawn."></p></div></template>
<template class="far"><div class="bar moves" role="group" aria-label="Move">{"".join(moves[2:])}<button type="button" class="press" data-move="reset">Reset</button></div></template>
<template class="none"><div class="none" data-one="{{id}} has no {{a}}" data-both="{{id}} has no {{a}} with {{b}}"><p></p><button type="button" class="press">Show all</button></div></template>
<template class="said"><div class="said"><p class="hint">Select a line or shape to see the evidence.</p><p class="now"></p><button type="button" class="press below">Go to the evidence</button></div></template>
<template class="clear"><button type="button" class="press clear">Clear the selection</button></template>
<template class="nothing"><h2 tabindex="-1">Not on this page</h2>
<p>This page has the {len(groups)} groups with two or more pieces, such as {groups[0]["id"]}. The rest are in <a href="groups.html">the full list</a>.</p></template>
{chr(10).join(slips(made, g) for g in groups)}"""


def groups_page(made: dict) -> str:
    rows = [f'<tr data-pieces="{len(g["pieces"])}"><th scope="row"><a href="group/{g["id"]}.html">{g["id"]}</a></th>{number(g["ips"])}{number(g["sessions"])}'
            f'<td class="text" data-value="{len(g["pieces"])}">{holds(g)}</td></tr>' for g in sorted(made["groups"], key=lambda g: len(g["pieces"]) < 2)]
    linked = sum(len(g["pieces"]) > 1 for g in made["groups"])
    return f"""<div class="wrap">
<div class="title"><h1>Shared evidence</h1>
<p class="lead">{many(len(made["groups"]), "group")} of rare hosts, files and SSH keys, each used from two or more IPs.</p></div>
<div class="desk">
<div data-first data-said="Showing {{n}} of {{all}} groups." data-all="Show all {len(rows)}" data-few="Show only the {linked} with two or more pieces">
{table("Open a group to see why it was linked.", ["Group", "IPs", "Sessions", "Evidence"], rows, sort=True, text=(3,))}</div>
<aside class="side" aria-label="How to read this list">
<h2>Group</h2><p>Rare evidence that was used together. {linked} of the {len(made["groups"])} groups hold two or more pieces. The rest hold one.</p>
<h2>Rare</h2><p>Seen from two or more IPs, but not from more than 1% of all IPs in the data.</p>
<h2>How strong the claim is</h2><p>Potentially related: shared artefact. It says nothing about who ran the scripts.</p>
<h2>Overlap</h2><p>Groups can share IPs, so don’t add them up.</p>
</aside>
</div>
</div>"""


# Overview, accuracy, about

def limit(made: dict, title: str) -> str:
    return next((f"<li><strong>{esc(t)}.</strong> {esc(text)}</li>" for t, text in made["limits"] if t == title), "")


def overview(made: dict) -> str:
    family, group = (next(x for x in made[kind] if x["id"] == name) for kind, name in (("families", LOOM), ("groups", WALK)))
    biggest = next((f for f in made["families"] if f["mixed"]), None)
    link = max(group["links"], key=lambda x: x["shared_ips"])
    return f"""<div class="night hero">
<div class="wrap">
<div>
<h1>ThreatLoom finds attack scripts shared by different machines, and shows why they match.</h1>
<p class="lead">It reads the logs of SSH honeypots, which are fake servers set up to be attacked. It never claims that two machines belong to the same person.</p>
<p class="tagline">Every link shows its evidence.</p>
<p class="go-line"><a class="go" href="explore.html">Explore the evidence</a> <a href="group/{WALK}.html">See one link explained</a></p>
</div>
<div class="cloth">{loom(family)}
<p class="loom-note">Real scripts from family <a href="family/{LOOM}.html">{LOOM}</a>. A thread runs down while a script is the same, and is tied off where it stops. Addresses and file names are hidden. Digits are shown as 0.</p></div>
</div>
</div>
<div class="wrap scale">
<ul class="counts">{"".join(f"<li><strong>{count}</strong> {what}</li>" for count, what in (*COUNTS, (str(len(made["families"])), "script families")))}</ul>
<p>The logs come from a <a href="about.html#credit">public dataset of 160 honeypots</a>, recorded 27 Jun to 17 Aug 2025. This is a fixed snapshot, not a live feed.</p>
</div>
<div class="wrap tour">
<h2>From logs to evidence</h2>
<ol class="story">
<li><h3>Machines break in and run scripts</h3>
<p>The honeypots recorded every command that {TOTAL_IPS:,} IP addresses sent. ThreatLoom hides addresses, file names, keys and common ways of passing a password, then compares the scripts.</p></li>
<li><h3>Similar scripts become families</h3>
<p>{esc(made["about"]["headline"])}.</p>
{warning(made, biggest) if biggest else ""}
<p><a href="families.html">See all families</a></p></li>
<li><h3>Rare things used together become evidence</h3>
<p>In group {WALK}, {esc(link["a"])} and {esc(link["b"])} go together. {shared(group, link)}</p>
<div class="mini">{graph(group)}{legend(group)}</div>
<p><a href="groups.html">See all groups</a>, or <a href="explore.html">explore the linked ones as graphs</a></p></li>
<li><h3>Check any link yourself</h3>
<p>Each page answers four questions: what is shared, how rare it is, how strong the claim is, and what could make it wrong.</p>
<p><a href="group/{WALK}.html">See why {WALK} was linked</a></p></li>
</ol>
<section aria-labelledby="how-good"><h2 id="how-good">How often is it right?</h2>
{result(made)}
<p>{esc(made["evaluation"]["label"])}</p>
<p>This covers shared evidence only, not script families. <a href="accuracy.html">See the full result and every known limit</a></p></section>
<section aria-labelledby="cannot"><h2 id="cannot">What it can’t tell you</h2>
<ul class="plain">{limit(made, "An IP is not a person")}{limit(made, "Faked links")}{limit(made, "Missed links")}</ul></section>
</div>"""


def ranges(made: dict) -> str:
    """The 95% ranges on one line each. The table under it has the same numbers."""
    rows, out = made["evaluation"]["results"], []
    low = min(int(r[3].split("%")[0]) for r in rows) // 10 * 10

    def x(percent):
        return 8 + (percent - low) / (100 - low) * 344

    for n, (name, count, share, span) in enumerate(rows):
        a, b = (int(v) for v in re.findall(r"(\d+)%", span))
        y = 34 + n * 50
        out.append(f'<text class="name" x="8" y="{y - 12}">{esc(name)}: {esc(count)}</text><path class="track" d="M8 {y}H352"/><path class="span" d="M{x(a):.1f} {y}H{x(b):.1f}"/>'
                   f'<circle class="dot" cx="{x(int(share[:-1])):.1f}" cy="{y}" r="6"/>')
    end = 34 + len(rows) * 50 - 18
    marks = "".join(f'<text x="{x(p):.1f}" y="{end + 6}" text-anchor="{"start" if p == low else "end" if p == 100 else "middle"}">{p}%</text>' for p in range(low, 101, 10))
    return (f'<svg class="ranges" viewBox="0 0 360 {end + 14}" role="img" aria-labelledby="ranges-title"><title id="ranges-title">Share judged justified, with the 95% range. '
            f'The table has the same numbers.</title>{"".join(out)}{marks}</svg>')


def accuracy(made: dict) -> str:
    e = made["evaluation"]
    results = [f'<tr><th scope="row">{esc(name)}</th><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(c)}</td></tr>' for name, a, b, c in e["results"]]
    causes = [f'<tr><th scope="row">{esc(c)}</th>{number(n)}</tr>' for c, n in e["causes"]]
    checks = [f'<tr><th scope="row">{esc(n)}</th>{number(pairs)}<td class="text">{esc(text)}</td></tr>' for n, pairs, text in e["ai_checks"]]
    return f"""<div class="wrap">
<div class="title"><h1>Accuracy and limits</h1>
{verdict(made)}</div>
<div class="reading">
<section aria-labelledby="result"><h2 id="result">The result</h2>
<p><strong>{esc(e["label"])}</strong></p>
<p class="note">{esc(e["correction"])}</p>
<figure>{ranges(made)}<figcaption>The dot is the result. The line is the 95% range: where the true share could reasonably be.</figcaption></figure>
{table("Pieces of shared evidence judged justified.", ["Evidence", "Justified", "Share", "95% range"], results)}
<p>The target was set before any piece was judged. It applies to the overall result only.</p></section>
<section aria-labelledby="judged"><h2 id="judged">How a piece was judged</h2>
<p>Each piece came with the commands from two sessions. It counted as justified only if all three were true. Anything uncertain counted against it.</p>
<ol class="plain"><li>Both sessions really contain the shared value.</li><li>The attacker controls it. Public services, system files and tool defaults don’t count.</li>
<li>Nothing in the two sessions clearly contradicts the link.</li></ol></section>
<section aria-labelledby="causes"><h2 id="causes">Why some were not justified</h2>
{table("General causes. Each piece is counted once.", ["Cause", "Pieces"], causes)}</section>
<section aria-labelledby="ai-checks"><h2 id="ai-checks">Checks of the script families</h2>
<p><strong>{esc(e["ai_label"])}.</strong> No person has checked the script pairs, so these are kept apart from the result above.</p>
{table(esc(e["ai_label"]) + ".", ["Check", "Pairs", "What it found"], checks, text=(2,))}</section>
<section aria-labelledby="attempts"><h2 id="attempts">Trying to fake a link</h2><p>{esc(e["false_links"])}</p></section>
<section aria-labelledby="limits"><h2 id="limits">Every known limit</h2>
<ul class="limits">{"".join(f"<li><strong>{esc(t)}.</strong> {esc(text)}</li>" for t, text in made["limits"])}</ul></section>
</div>
</div>"""


def linked(line: str) -> str:
    """A credit line, with its address as a link if it is one of the three we know."""
    for url in CREDIT_LINKS:
        if line.endswith(url):
            return f'{esc(line.removesuffix(url))}<a href="{url}">{esc(url)}</a>'
    return esc(line)


DECISIONS = (
    ("Rules instead of machine learning", "I set a bar of 50 independent groups for training a model. This data has 18.",
     "The cut-offs, such as 80% alike, are choices I have to defend."),
    ("Store evidence, not session pairs", "There are about 97 billion pairs. Storing who used what takes 1.4 million rows.",
     "Comparing two particular sessions takes an extra lookup."),
    ("Mask before comparing", "One script with a random password looked like 25,585 different scripts. Masked, it is one.",
     "Masking too much could make different scripts look alike, so I checked each new rule for that."),
    ("Two kinds of evidence to merge groups", "One script can name two download hosts. That alone shouldn’t join them.",
     "Some real links may stay apart: 218 groups instead of 200."),
    ("Static site, no backend", "With no server code or database, there is far less to attack, and it costs nothing to run.",
     "Nothing updates by itself. Every change needs a new export and approval."),
    ("Publish a missed target", "The target was fixed before any evidence was judged. Moving it later would make the result worthless.",
     "The first result you read here is a miss, by one."),
)


def how_built(made: dict) -> str:
    does = "".join(f'<li id="part-{p.key}"><strong>{p.name}.</strong> {esc(p.does)}</li>' for p in PARTS)
    decisions = [f'<tr><th scope="row">{what}</th><td class="text">{why}</td><td class="text">{cost}</td></tr>' for what, why, cost in DECISIONS]
    costs = [f'<tr><th scope="row">{what}</th><td>{read}</td><td>{link}</td></tr>' for what, read, link in COSTS]
    return f"""<div class="wrap">
<div class="title"><h1>How it’s built</h1>
<p class="lead">Attack logs go in at one end. This site comes out at the other, but only after a leak scan and my approval.</p></div>
</div>
<div class="night flow" data-ask="Pick a part to see what it does." data-replay="Replay" data-pause="Pause" data-resume="Resume">
<div class="wrap">
{diagram(True)}
{diagram(False)}
<p class="made-up">The sample words at Mask are made up.</p>
</div>
</div>
<div class="wrap">
<div class="reading how">
<section aria-labelledby="parts"><h2 id="parts">What each part does</h2>
<ol class="parts">{does}</ol>
<p id="part-{PLANNED.key}"><strong>{PLANNED.name}.</strong> {esc(PLANNED.does)}</p></section>
<section aria-labelledby="decisions"><h2 id="decisions">Decisions I made, and why</h2>
{table("Each decision, the reason for it and the trade-off.", ["Decision", "Why", "What it costs"], decisions, text=(1, 2)).replace('class="data"', 'class="data stack"')}</section>
<section aria-labelledby="run"><h2 id="run">What it takes to run</h2>
{table("All 52 daily log files, on one quiet computer.", ["Measure", "Reading the logs", "Linking"], costs)}
<p>{TESTS} automated tests check the code.</p></section>
<section aria-labelledby="next"><h2 id="next">What I’d do next</h2>
<ul class="plain">
<li><strong>Look for stronger links in new data.</strong> A third tier would need a second kind of evidence, close in time, and data with at least 20 independent groups.</li>
<li><strong>Handle flooded logs before any live honeypot.</strong> Today 100,000 bad lines in a file stop the whole run. On a live honeypot, an attacker could hide behind that.</li>
<li><strong>Close the masking gaps.</strong> Some aren’t hidden yet, such as a password written in two parts. <a href="about.html#hidden">See the gaps</a></li>
</ul></section>
</div>
</div>"""


def about(made: dict) -> str:
    return f"""<div class="wrap">
<div class="title"><h1>About ThreatLoom</h1>
<p class="lead">A solo portfolio project. It links attack sessions by evidence you can check, using fixed rules instead of machine learning.</p>
{BUILT_BY}</div>
<div class="reading">
<section aria-labelledby="how"><h2 id="how">How it works</h2>
<ol class="plain">
<li><strong>Read.</strong> Each session’s commands are joined into one script. The kinds of private value I know about are replaced with labels such as {code("<url>")}.</li>
<li><strong>Compare scripts.</strong> Two scripts are compared by the three-word sequences they share. At least 80% alike makes a cluster, and steps of at least 70% join clusters into a family.</li>
<li><strong>Find rare evidence.</strong> A host, file or SSH key counts if two or more IPs used it, but not more than 1% of all IPs. A download host that isn’t part of a full web link isn’t counted, unless it is an IP address.</li>
<li><strong>Join evidence carefully.</strong> Two pieces join a group only if they are different kinds, at least 2 IPs used both, and those IPs are at least half of the ones that used the rarer piece.</li>
</ol></section>
<section aria-labelledby="tiers"><h2 id="tiers">The two tiers</h2>
<p><strong>Similar tooling observed.</strong> The scripts are alike.</p>
<p><strong>Potentially related: shared artefact.</strong> The sessions used the same rare host, file or SSH key.</p>
<p>{esc(made["about"]["claim"])}</p></section>
<section aria-labelledby="ai"><h2 id="ai">How AI was used</h2>
<ul class="plain">
<li><strong>Not in the linking.</strong> Links come from fixed rules. No AI decides whether two sessions are linked.</li>
<li><strong>Writing the code.</strong> The code, tests and this site were written with Claude Code, an AI coding tool. The project owner set the rules, made the decisions and approved each stage.</li>
<li><strong>Evidence review.</strong> {esc(made["evaluation"]["label"])}</li>
<li><strong>Checking script pairs.</strong> {esc(made["evaluation"]["ai_label"])}. No person has checked them.</li>
<li><strong>Checking this data before release.</strong> Human review by the project owner, plus a separate AI read.</li>
</ul></section>
<section aria-labelledby="hidden"><h2 id="hidden">What is hidden, and why</h2>
<p>Addresses, keys, web links, attackers’ file names and common ways of passing a password are hidden. Programs and ordinary system paths such as {code("/tmp")} are shown. Every unusual word in a
script stays {code("[hidden]")} unless the project owner approved it.
Names like Host 1 and G003 were made up for this site.</p>
<p><strong>Known gaps.</strong> Common ways of passing a password are hidden, but not all. Masking misses a plain password after {code("useradd -p")}, {code("mysql -p")} or
{code("wget --password")}, some uses of {code("echo")} or {code("printf")} piped into {code("chpasswd")}, and a password written in two parts for {code("sudo")}. I searched the original commands for these and found no readable password.</p>
<p>All attacker text is shown as plain text. The site loads nothing from other sites and stores nothing on your device.</p></section>
<section aria-labelledby="credit"><h2 id="credit">Dataset credit and licences</h2>
{"".join(f"<p>{linked(line)}</p>" for line in made["about"]["credit"])}</section>
</div>
</div>"""


# Building and checking

def build_pages(made: dict) -> dict[str, str]:
    says = "ThreatLoom finds attack scripts shared by different machines, and shows why they match."
    found = {"index.html": page(made, "index.html", "Overview", says, overview(made)),
             "families.html": page(made, "families.html", "Script families", "Every script family, with the evidence for each.", families_page(made)),
             "groups.html": page(made, "groups.html", "Shared evidence", "Every group of rare shared evidence, and why it was linked.", groups_page(made)),
             "explore.html": page(made, "explore.html", "Explore the evidence", "The linked evidence, one group at a time.", explore_page(made)),
             "accuracy.html": page(made, "accuracy.html", "Accuracy and limits", "How often the links were judged justified, and every known limit.", accuracy(made)),
             "built.html": page(made, "built.html", "How it’s built", "How ThreatLoom is put together, and the decisions behind it.", how_built(made)),
             "about.html": page(made, "about.html", "About", "How ThreatLoom works, how AI was used, and the dataset credit.", about(made))}
    for f in made["families"]:
        found[f"family/{f['id']}.html"] = page(made, f"family/{f['id']}.html", f"Family {f['id']}", f"The scripts in family {f['id']}, and why they were linked.", family_page(made, f))
    for g in made["groups"]:
        found[f"group/{g['id']}.html"] = page(made, f"group/{g['id']}.html", f"Group {g['id']}", f"The shared evidence in group {g['id']}, and why it was linked.", group_page(made, g))
    return found


class Text(HTMLParser):
    """The words of a page, one block at a time. With code=False, attacker text is left out."""
    def __init__(self, text: str, code: bool):
        super().__init__()
        self.blocks, self.now, self.code, self.inside = [], "", code, 0
        self.feed(text)
        self.end()

    def end(self):
        if self.now.strip():
            self.blocks.append(" ".join(self.now.split()))
        self.now = ""

    def handle_starttag(self, tag, attrs):
        if tag in BLOCKS:
            self.end()
        if tag == "code":
            self.inside += 1
            self.now += "" if self.code else "[script text]"
        given = dict(attrs)
        self.blocks += [given[k] for k in ("alt", "aria-label", "data-said", "data-all", "data-few", "data-no", "data-ask", "data-replay", "data-pause", "data-resume") if given.get(k)]
        if given.get("name") == "description":
            self.blocks.append(given["content"])

    def handle_endtag(self, tag):
        if tag == "code":
            self.inside -= 1
        if tag in BLOCKS:
            self.end()

    def handle_data(self, data):
        if self.code or not self.inside:
            self.now += data


def leaks(files: dict[str, str], raw: set[str]) -> set[str]:
    """Lock 2 again, on the finished files. Real values are looked for in every byte, leak shapes in every word a visitor can see."""
    lines = {line for text in files.values() for line in (*text.splitlines(), *html.unescape(text).splitlines())}
    words = {b for name, text in files.items() if name.endswith(".html") for b in Text(text, code=True).blocks}
    seen = "\n".join(words)
    for url in CREDIT_LINKS:
        seen = seen.replace(url, "")
    return set(find_leaks("\n".join(lines), raw)) & {"real artefact value or log file name"} | set(find_leaks(seen, set()))


def build(export: Path, out: Path, raw: set[str]) -> int:
    if not is_approved(export):
        sys.exit("This exact export has not been approved. The owner runs: python tools/export.py approve")
    files = build_pages(json.loads(export.read_text(encoding="utf-8")))
    count = len(files)
    files |= {name: (ROOT / "tools" / "site" / name).read_text(encoding="utf-8") for name in ("style.css", "app.js")}
    files |= {f"brand/{name}": (ROOT / "docs" / "brand" / name).read_text(encoding="utf-8") for name in BRAND}
    if found := leaks(files, raw):
        sys.exit(f"Leak found, nothing was written: {', '.join(sorted(found))}")
    for old in out.rglob("*.html"):
        if old.relative_to(out).as_posix() not in files:
            old.unlink()
    for name, text in files.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    for name in BRAND:
        shutil.copyfile(ROOT / "docs" / "brand" / name, out / "brand" / name)
    return count


def our_text(out: Path, export: dict | None = None) -> str:
    """Every piece of wording on the site that is not in the export. Wording that differs only in its numbers or made-up names is listed once."""
    def strings(value):
        if isinstance(value, dict | list):
            return {s for v in (value.values() if isinstance(value, dict) else value) for s in strings(v)}
        return {" ".join(value.replace("**", "").split())} if isinstance(value, str) else set()

    known = sorted(strings({k: v for k, v in (export or {}).items() if k in ("about", "evaluation", "limits")}), key=len, reverse=True)
    kinds = {"family": "Family pages", "group": "Group pages"}
    seen, parts = set(), defaultdict(list)
    for file in sorted(out.rglob("*.html"), key=lambda p: (p.parent != out, p.as_posix())):
        name = file.relative_to(out).as_posix()
        for block in Text(file.read_text(encoding="utf-8"), code=False).blocks:
            for text in known:
                if len(text) > 25 or block == text:
                    block = block.replace(text, "(from the export)")
            block = re.sub(r"\[script text\](?:,? \[script text\])+", "[script text]", block)
            shape = re.sub(r"\d[\d,.]*\d|\d", "#", re.sub(r"(?:\(piece\), )+", "", re.sub(r"\b(?:Host|File|SSH key) \d+", "(piece)", re.sub(r"\b[FCG]\d{2,3}\b", "(ID)", block))))
            shape = re.sub(r"s\b", "", shape)
            if re.search(r"[A-Za-z]{2}", re.sub(r"\([^)]*\)", "", shape)) and shape not in seen:
                seen.add(shape)
                parts[kinds.get(name.split("/")[0], name)].append(block)
    return "\n".join(f"## {part}\n\n" + "\n".join(f"- {b}" for b in blocks) + "\n" for part, blocks in parts.items())
