"""The static site. Made-up export only, with hostile text in it."""
import hashlib
import json
import re
import subprocess
import sys
from html.parser import HTMLParser

import pytest

from conftest import ROOT

sys.path.append(str(ROOT / "tools"))
import architecture as arch  # noqa: E402
import build_site as site  # noqa: E402

HOSTILE = """echo "</code><script>alert(1)</script>" ; <img src=x onerror='alert(2)'> && ls"""


def cluster(name, **changes):
    return {"id": name, "ips": 5, "sessions": 9, "versions": 3, "lowest_percent": 81, "programs": ["cd", "wget"],
            "script": "cd /tmp ; wget <url>", "why": ["cd /tmp ;"]} | changes


def piece(name, kind, ips, one_script=False):
    return {"name": name, "kind": kind, "ips": ips, "sessions": ips * 2, "one_script": one_script}


def star(count):
    return {"id": "G003", "ips": 4, "sessions": 40, "pieces": [*(piece(f"File {n}", "file", 4) for n in range(1, count)), piece("SSH key 1", "SSH key", 4)],
            "links": [{"a": f"File {n}", "b": "SSH key 1", "shared_ips": 3, "smaller_ips": 4} for n in range(1, count)]}


def export(**changes):
    long = "ls ; " * 298 + "ls [cut]"
    return {
        "about": {"headline": "3 script families", "claim": "Nothing here shows that sessions share a person.", "mixed_family": "This is a large mixed family.",
                  "credit": ["Based on made-up data.", "Dataset: https://zenodo.org/records/21260400"]},
        "evaluation": {"verdict": "**Target missed:** 30 of 50 (60%). 95% range 46% to 72%.", "label": "Human review, exact label.", "correction": "Corrected once.",
                       "results": [["Overall", "30 of 50", "60%", "46% to 72%"], ["Weak", "10 of 20", "50%", "30% to 70%"]],
                       "causes": [["The host looks ordinary", 2], ["The file could be output", 1]], "ai_label": "AI review, not human review",
                       "ai_checks": [["First", 30, "All alike."]], "false_links": "8 kinds of attempt."},
        "limits": [["Small sample", "50 pieces were judged."], ["An IP is not a person", "An IP is a machine."], ["Faked links", "Can be faked."],
                   ["Missed links", "Not measured."]],
        "families": [{"id": "F01", "ips": 900, "sessions": 9000, "scripts": 40, "mixed": True,
                      "clusters": [cluster("C001", script=HOSTILE, why=["<b>bold</b>"]), cluster("C002", versions=1, lowest_percent=100, why=[])]},
                     {"id": "F02", "ips": 8, "sessions": 20, "scripts": 4, "mixed": False, "clusters": [cluster("C003", script=long), cluster("C004", script=long, ips=2)]},
                     {"id": "F07", "ips": 9, "sessions": 11, "scripts": 3, "mixed": False,
                      "clusters": [cluster("C021", script="cd /tmp ; wget <url> && sh <file> & ls"), cluster("C029", script="cd /tmp ; wget <url> && sh <file> &"),
                                   cluster("C035", script="cd /tmp ;")]}],
        "groups": [{"id": "G001", "ips": 2, "sessions": 4, "pieces": [piece("Host 1", "host", 2, True)], "links": []},
                   {"id": "G002", "ips": 5, "sessions": 9, "pieces": [piece("File 1", "file", 3), piece("Host 1", "host", 5)],
                    "links": [{"a": "File 1", "b": "Host 1", "shared_ips": 3, "smaller_ips": 3}]}, star(37)]} | changes


def approve(folder, made):
    file = folder / "demo.json"
    file.write_text(json.dumps(made), encoding="utf-8")
    (folder / "approved.txt").write_text(hashlib.sha256(file.read_bytes()).hexdigest() + "\n", encoding="ascii")
    return file


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    folder = tmp_path_factory.mktemp("site")
    site.build(approve(folder, export()), folder / "out", set())
    return folder / "out"


def pages(out):
    return {p.relative_to(out).as_posix(): p.read_text(encoding="utf-8") for p in sorted(out.rglob("*.html"))}


class Reader(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.ids, self.words = [], set(), []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self.ids |= {v for k, v in attrs if k == "id"}

    def handle_data(self, data):
        self.words.append(data)

    @property
    def text(self):
        return " ".join("".join(self.words).split())


# Only the approved export

def test_an_unapproved_or_changed_export_is_refused(tmp_path):
    file = approve(tmp_path, export())
    file.write_text(file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(SystemExit, match="approve"):
        site.build(file, tmp_path / "out", set())
    (tmp_path / "approved.txt").unlink()
    with pytest.raises(SystemExit, match="approve"):
        site.build(file, tmp_path / "out", set())
    assert not (tmp_path / "out").exists()


def test_a_raw_value_or_a_leak_shape_stops_the_build(tmp_path):
    with pytest.raises(SystemExit, match="Leak") as stop:
        site.build(approve(tmp_path, export()), tmp_path / "out", {"WGET <URL>".lower().replace("<", "&lt;").replace(">", "&gt;")})
    assert "wget" not in str(stop.value).lower()
    for leak in ("1.2.3.4", "evil.example", "a@b", "hxxp", "a" * 24):
        made = export(limits=[["Small sample", leak]])
        with pytest.raises(SystemExit, match="Leak"):
            site.build(approve(tmp_path, made), tmp_path / "out", set())
    assert not (tmp_path / "out").exists()


def test_a_raw_value_inside_an_attribute_is_found(tmp_path):
    with pytest.raises(SystemExit, match="Leak"):
        site.build(approve(tmp_path, export()), tmp_path / "out", {"width=device-width"})


def test_old_pages_are_removed(tmp_path):
    out = tmp_path / "out"
    site.build(approve(tmp_path, export()), out, set())
    site.build(approve(tmp_path, export(groups=export()["groups"][1:])), out, set())
    assert not (out / "group" / "G001.html").exists() and (out / "group" / "G002.html").exists()


# Hostile text

def test_hostile_text_is_plain_text(built):
    page = pages(built)["family/F01.html"]
    read = Reader(page)
    assert "<script>alert(1)</script>" in read.text and "<b>bold</b>" in read.text
    assert not any(tag == "img" and a.get("src") == "x" for tag, a in read.tags) and not any(tag == "b" for tag, _ in read.tags)
    assert [a for tag, a in read.tags if tag == "script"] == [{"src": "../app.js", "defer": None}]


def test_attacker_text_is_only_ever_inside_code(built):
    for name, page in pages(built).items():
        outside = re.sub(r"<code.*?</code>", "", page, flags=re.S)
        assert "wget" not in outside.replace("Programs: ", "") and "alert(" not in outside, name


# Security

def test_policy_is_on_every_page_and_nothing_is_inline(built):
    for name, page in pages(built).items():
        read = Reader(page)
        policy = [a["content"] for tag, a in read.tags if tag == "meta" and a.get("http-equiv") == "Content-Security-Policy"]
        assert policy == [site.POLICY], name
        assert page.index("Content-Security-Policy") < page.index("<link") and "unsafe" not in site.POLICY and "default-src 'none'" in site.POLICY
        assert not any(tag == "style" or k == "style" or k.startswith("on") for tag, a in read.tags for k in [*a, ""]), name
        assert any(tag == "meta" and a.get("name") == "referrer" and a["content"] == "no-referrer" for tag, a in read.tags)


def test_nothing_loads_from_another_site(built):
    for name, page in pages(built).items():
        for tag, a in Reader(page).tags:
            for key in ("src", "srcset", "href", "action", "data", "poster"):
                if "//" in (a.get(key) or ""):
                    assert tag == "a" and key == "href" and (a[key] in site.OWNER_LINKS or a[key] in site.CREDIT_LINKS and name == "about.html"), (name, a)
    for file in ("style.css", "app.js"):
        text = (built / file).read_text(encoding="utf-8")
        assert "//" not in re.sub(r"^\s*//.*$", "", text, flags=re.M) and "url(" not in text and "@import" not in text
        assert not re.search("innerHTML|insertAdjacentHTML|eval|document.write|fetch|localStorage|cookie", text)


def test_every_link_between_pages_works(built):
    made = pages(built)
    ids = {name: Reader(page).ids for name, page in made.items()}
    for name, page in made.items():
        for tag, a in Reader(page).tags:
            for key in ("href", "src"):
                if (to := a.get(key)) and "//" not in to:
                    path, _, part = to.partition("#")
                    file = (built / name).parent.joinpath(path).resolve() if path else (built / name).resolve()
                    assert file.is_file(), (name, to)
                    assert not part or part in ids[file.relative_to(built.resolve()).as_posix()], (name, to)


# Brand

def test_the_logo_is_a_file_and_never_in_the_code(built):
    for file in site.BRAND:
        assert (built / "brand" / file).read_bytes() == (ROOT / "docs" / "brand" / file).read_bytes()
    drawn = re.findall(r' d="([^"]{40,})"', (ROOT / "docs/brand/threatloom-logo-dark.svg").read_text(encoding="utf-8"))
    sources = "".join(p.read_text(encoding="utf-8") for p in [ROOT / "tools/build_site.py", *(ROOT / "tools/site").iterdir()]) + "".join(pages(built).values())
    assert drawn and not any(d[:40] in sources for d in drawn)


# What the pages say

def test_a_miss_is_shown_on_the_overview_and_accuracy_pages(built):
    overview, accuracy = (Reader(pages(built)[name]).text for name in ("index.html", "accuracy.html"))
    assert "Target missed: 30 of 50 (60%). 95% range 46% to 72%." in accuracy and "**" not in accuracy + overview
    assert "60% of the evidence checked held up: 30 of 50. The target was 48, so it missed by 18. The 95% range is 46% to 72%." in overview


@pytest.mark.parametrize("right, says", [(47, "so it missed by one."), (48, "so it was met."), (50, "so it was met.")])
def test_the_overview_result_is_true_for_a_miss_and_for_a_hit(right, says):
    made = export()
    made["evaluation"]["results"][0] = ["Overall", f"{right} of 50", f"{right * 2}%", "84% to 98%"]
    assert f"{right * 2}% of the evidence checked held up: {right} of 50. The target was 48, {says}" in Reader(site.result(made)).text


def test_every_page_names_the_owner_with_both_links(built):
    for name, page in pages(built).items():
        foot = page[page.index("<footer"):]
        assert "Built by Sangamesh Dandin" in foot and all(f'href="{url}"' in foot for url in site.OWNER_LINKS), name
    about = pages(built)["about.html"].split("<footer")[0]
    assert "Built by Sangamesh Dandin" in about and all(f'href="{url}"' in about for url in site.OWNER_LINKS)


def test_the_overview_counts_and_where_the_logs_come_from(built):
    page = pages(built)["index.html"]
    counts = Reader(page[page.index('<ul class="counts"'):page.index("The logs come from")]).text
    for wanted in ("211.7 million log events", "3.3 million sessions with commands", "160 honeypots", "3 script families"):
        assert wanted in counts, wanted
    assert ('<p>The logs come from a <a href="about.html#credit">public dataset of 160 honeypots</a>, recorded 27 Jun to 17 Aug 2025. '
            "This is a fixed snapshot, not a live feed.</p>") in page
    assert "Digits are shown as 0." in page and "<h3>Check any link yourself</h3>" in page


def test_the_counts_match_our_docs():
    docs = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    for wanted in ("| Log events | 211,706,969 |", "| Sessions with commands | 3,335,572 |", "| Script templates, after masking | 1,514 |", "160 Cowrie sensors",
                   f"| Source IPs that typed commands | {site.TOTAL_IPS:,} |"):
        assert wanted in docs, wanted
    assert site.COUNTS[:3] == (("211.7 million", "log events"), ("3.3 million", "sessions with commands"), ("160", "honeypots"))


def test_accuracy_has_the_exact_label_the_correction_and_every_limit(built):
    text, made = Reader(pages(built)["accuracy.html"]).text, export()
    e = made["evaluation"]
    for wanted in (e["label"], e["correction"], e["false_links"], e["ai_label"], *(x for r in e["results"] for x in r), *(c for c, _ in e["causes"]),
                   *(x for limit in made["limits"] for x in limit)):
        assert wanted in text, wanted


def test_ai_checks_stand_under_the_ai_label(built):
    page = pages(built)["accuracy.html"]
    section = page[page.index('id="ai-checks"'):]
    assert section.index("AI review, not human review") < section.index("All alike.")


def test_the_mixed_family_warning_is_wherever_that_family_is_listed(built):
    for name, page in pages(built).items():
        if "F01" in Reader(page).text:
            assert "This is a large mixed family." in Reader(page).text, name


def test_every_family_and_group_page_makes_no_claim_about_a_person(built):
    for name, page in pages(built).items():
        if "/" in name:
            assert "Nothing here shows that sessions share a person." in Reader(page).text, name


def test_forbidden_claims_are_nowhere(built):
    for name, page in pages(built).items():
        text = Reader(re.sub(r"<code.*?</code>", "", page, flags=re.S)).text.lower()
        assert not re.search(r"\bcampaigns?\b|toolsets?|same (attacker|actor|hacker)|threat actors? (is|are|was|were) ", text), name


def test_every_why_panel_has_its_four_parts(built):
    for name, page in pages(built).items():
        if "/" in name:
            panels = page.split('<section class="why"')[1:]
            assert panels, name
            for panel in panels:
                panel = panel.split("</section>")[0]
                assert all(f"<h3>{t}</h3>" in panel for t in ("Shared evidence", "How rare it is", "How strong the claim is", "What could make it wrong")), name


def test_renamed_headings_are_renamed_everywhere(built):
    everything = "".join(pages(built).values())
    assert ">Tier<" not in everything and "Rare phrases they share" not in everything and "Most distinctive phrases they share:" in everything


def test_the_why_panel_gives_the_numbers(built):
    made = pages(built)
    group, single, family = (Reader(made[n]).text for n in ("group/G002.html", "group/G001.html", "family/F01.html"))
    assert "3 IPs used both. That is every IP that used File 1." in group and "shared artefact" in group
    assert "5 of 21,747 IPs in the data" in group and "only seen in one script" in single and "only two IPs" in single
    assert "Similar tooling observed" in family and "at least 81% alike" in family


def test_a_cut_script_says_so_and_twins_are_explained(built):
    text = Reader(pages(built)["family/F02.html"]).text
    assert text.count("cut at 1,500 characters") >= 2
    assert "C003 and C004 look the same here" in text and "differ further down" in text
    assert "look the same here" not in Reader(pages(built)["family/F01.html"]).text


def test_about_has_the_ai_section_and_the_credit(built):
    page = pages(built)["about.html"]
    assert "How AI was used" in page and "Based on made-up data." in page and 'href="https://zenodo.org/records/21260400"' in page


# The graph

def test_the_graph_has_every_piece_and_link_and_a_table_with_the_same_facts(built):
    page = pages(built)["group/G003.html"]
    graph = page[page.index('<svg class="graph wide"'):page.index("</svg>", page.index('<svg class="graph wide"'))]
    for n in range(1, 37):
        assert f">File {n}<" in graph and f"File {n} and SSH key 1" in page
    assert graph.count('class="strands"') == 36 and "<title" in graph


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("count", [2, 5, 9, 10, 37])
def test_pieces_do_not_overlap(count, wide):
    spots = list(site.layout(star(count), wide).values())
    assert len(spots) == count
    assert all(abs(ax - bx) >= 60 or abs(ay - by) >= 34 for i, (ax, ay) in enumerate(spots) for bx, by in spots[i + 1:])


def test_the_graph_is_full_width_above_the_link_table(built):
    page = pages(built)["group/G003.html"]
    assert "pair" not in page and page.index('class="graph wide"') < page.index('class="graph narrow"') < page.index("The same links as the drawing.")
    for wide, width in ((True, 760), (False, 360)):
        spots = site.layout(star(37), wide)
        assert all(60 <= x <= width - 60 for x, _ in spots.values()) and max(x for x, _ in spots.values()) > width * .75


def test_one_piece_gets_a_sentence_and_no_graph(built):
    page = pages(built)["group/G001.html"]
    assert "one piece of evidence" in page and "<svg" not in page


# Reading it

def test_page_basics(built):
    titles = set()
    for name, page in pages(built).items():
        read = Reader(page)
        tags = [t for t, _ in read.tags]
        assert page.startswith("<!DOCTYPE html>") and ("html", {"lang": "en"}) in read.tags and tags.count("h1") == 1 and tags.count("main") == 1, name
        assert ("a", {"class": "skip", "href": "#main"}) in read.tags and "main" in read.ids
        assert all("scope" in a for t, a in read.tags if t == "th") and all(a.get("alt") is not None for t, a in read.tags if t == "img")
        assert len(read.ids) == len(re.findall(r'\bid="', page)), f"{name} repeats an id"
        levels = [int(t[1]) for t in tags if re.fullmatch("h[1-6]", t)]
        assert all(b - a <= 1 for a, b in zip(levels, levels[1:])), (name, levels)
        titles.add(re.search("<title>(.*?)</title>", page)[1])
    assert len(titles) == len(pages(built))


def test_every_page_is_complete_without_javascript(built):
    for name, page in pages(built).items():
        assert not re.search(r"<(p|section|table|div|li)[^>]* hidden", page), name
    assert {a["href"] for t, a in Reader(pages(built)["groups.html"]).tags if t == "a"} >= {"group/G001.html", "group/G002.html", "group/G003.html"}


def test_groups_with_two_or_more_pieces_come_first_and_all_are_in_the_page(built):
    page = pages(built)["groups.html"]
    assert re.findall(r'data-pieces="(\d+)"', page) == ["2", "37", "1"]
    assert 'data-all="Show all 3"' in page and 'data-few="Show only the 2 with two or more pieces"' in page


def test_only_the_first_five_clusters_of_a_big_family_are_open(tmp_path):
    made = export()
    made["families"][1]["clusters"] = [cluster(f"C1{n:02}") for n in range(7)]
    site.build(approve(tmp_path, made), tmp_path / "out", set())
    page = pages(tmp_path / "out")["family/F02.html"]
    blocks = page.split('<article class="cluster"')[1:]
    assert ['<details class="rest">' in b for b in blocks] == [False] * 5 + [True] * 2
    for n, b in enumerate(blocks):                          # the target is inside, so a browser opens it even without our script
        assert f'id="C1{n:02}"' in (b.split("</summary>", 1)[1] if n > 4 else b)
    assert "rest" not in pages(tmp_path / "out")["family/F01.html"]


def test_the_loom_shows_where_each_script_stops():
    rows = site.loom_rows(export()["families"][2]["clusters"])
    assert rows == [("cd /tmp ;", [True, True, True]), ("wget <url> &&", [True, True, False]), ("sh <file> &", [True, True, False]), ("ls", [True, False, False])]


# Colour

def light(value):
    parts = [int(value[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (p / 12.92 if p <= .04045 else ((p + .055) / 1.055) ** 2.4 for p in parts)
    return .2126 * r + .7152 * g + .0722 * b


def contrast(a, b):
    a, b = sorted((light(a), light(b)), reverse=True)
    return (a + .05) / (b + .05)


def test_contrast_in_light_and_dark():
    css = (ROOT / "tools/site/style.css").read_text(encoding="utf-8")
    first, second = (dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", block)) for block in re.findall(r":root \{(.*?)\}", css, re.S)[:2])
    assert first["night"].upper() == "#0B0E17" and first["thread"].upper() == "#FF4719"
    for c in (first, first | second):
        for text, back in (("ink", "ground"), ("ink", "sheet"), ("ink", "wash"), ("soft", "ground"), ("soft", "sheet"), ("soft", "wash"),
                           ("on-night", "night"), ("dim", "night"), ("thread", "night"), ("night", "thread"), ("on-kind", "kind")):
            assert contrast(c[text], c[back]) >= 4.5, (text, back)
        for mark, back in (("thread", "sheet"), ("thread", "ground"), ("control", "sheet"), ("control", "ground")):
            assert contrast(c[mark], c[back]) >= 3, (mark, back)


def test_orange_text_only_stands_on_the_dark_background():
    css = re.sub(r"/\*.*?\*/", "", (ROOT / "tools/site/style.css").read_text(encoding="utf-8"), flags=re.S)
    for rule, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if re.search(r"(^|;)\s*(color|fill):\s*var\(--thread\)", body):
            assert all(".night" in part for part in rule.split(",")), rule


# The text to approve

def test_the_text_list_holds_our_wording_and_no_attacker_text(built):
    words = site.our_text(built)
    assert "How AI was used" in words and "Skip to the content" in words
    assert "wget" not in words and "alert(" not in words and "of 21,747 IPs in the data" in words


def test_weak_evidence_reads_right_for_one_piece_and_for_more():
    piece = {"name": "File 1", "kind": "file", "ips": 3, "sessions": 3, "one_script": True}
    assert site.weak_line([piece], 2) == "File 1 was only seen in one script, so it adds little beyond similar tooling."
    assert site.weak_line([piece, {**piece, "name": "Host 1"}], 3) == "File 1 and Host 1 were only seen in one script each, so they add little beyond similar tooling."
    assert site.weak_line([piece] * 3, 3) == "Every piece here was only seen in one script, so it adds little beyond similar tooling."


def test_our_wording_is_listed_once_even_when_the_numbers_differ(built):
    lines = [line for line in site.our_text(built).splitlines() if line.startswith("- ")]
    assert len([x for x in lines if re.match(r"- Seen from \d", x)]) == 1 and len([x for x in lines if x.startswith("- Programs:")]) <= 1


def test_the_hidden_promise_allows_for_ordinary_system_paths(built):
    text = (built / "about.html").read_text(encoding="utf-8")
    assert "ordinary system paths" in text and "file name from the logs is shown" not in text


def test_a_script_seen_from_many_ips_is_called_common_not_rare():
    c = {"id": "C001", "ips": 9730, "sessions": 9, "versions": 1, "lowest_percent": 100, "programs": [], "script": "ls", "why": []}
    assert "That is common, so sharing it says little." in site.why_cluster(c)
    assert "common" not in site.why_cluster({**c, "ips": 217})


def test_names_and_counts_never_run_together(built):
    assert not re.search(r"\bC\d{3}<span>", (built / "index.html").read_text(encoding="utf-8"))


# How it's built

def built_page(built):
    return pages(built)["built.html"]


def test_how_its_built_is_in_the_menu_of_every_page(built):
    for name, page in pages(built).items():
        assert re.search(r'<a href="(\.\./)?built\.html"[^>]*>How it’s built</a>', page), name


def test_the_page_holds_the_finished_diagram_and_one_line_per_part(built):
    page, ids = built_page(built), Reader(built_page(built)).ids
    assert page.count('class="built across"') == 1 and page.count('class="built down"') == 1
    for part in (*arch.PARTS, arch.PLANNED):
        assert f"part-{part.key}" in ids and site.esc(part.does) in page
    assert "playing" not in page and "<button" not in page       # buttons do nothing without the script, so the script adds them


def test_only_a_playing_diagram_can_look_unfinished(built):
    """The finished look is the default. Anything unlit or faded needs the class that the script adds while it plays."""
    css = re.sub(r"/\*.*?\*/", "", (built / "style.css").read_text(encoding="utf-8"), flags=re.S)
    faded = [rule.strip() for rule, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css) if re.search(r"opacity:\s*0", body)]
    assert faded and all(rule == ".built .was" or all(".playing" in part for part in rule.split(",")) for rule in faded), faded
    unlit = [rule for rule in re.findall(r"([^{}]+)\{", css) if (".lit" in rule or ".done" in rule) and ".web" not in rule]
    assert len(unlit) >= 4 and all(".playing" in rule for rule in unlit)


def test_reduced_motion_is_respected_and_the_wording_of_the_controls_is_in_the_page(built):
    script, css = ((built / name).read_text(encoding="utf-8") for name in ("app.js", "style.css"))
    assert "prefers-reduced-motion: reduce" in script and "transition: none" in css[css.index("@media (prefers-reduced-motion: reduce)"):]
    assert all(f'data-{name}="' in built_page(built) for name in ("ask", "replay", "pause", "resume"))


def test_the_drawings_can_be_read_in_high_contrast_mode(built):
    """Found by looking: Windows high contrast hid the trust boundary, white on white, and the graph labels, black on dark."""
    css = (built / "style.css").read_text(encoding="utf-8")
    kept = re.search(r"@media \(forced-colors: active\) \{\s*([^{]+)\{ forced-color-adjust: none", css)[1]
    assert {".flow", ".loom td", ".hero"} <= {name.strip() for name in kept.split(",")}
    assert ".drawn .graph { background: Canvas; }" in css and "fill: CanvasText" in css


def test_the_six_decisions_each_have_a_reason_and_a_trade_off(built):
    page = built_page(built)
    part = page[page.index('id="decisions"'):page.index('id="run"')]
    rows = re.findall(r"<tr><th scope=.row.>(.*?)</th><td[^>]*>(.+?)</td><td[^>]*>(.+?)</td></tr>", part)
    assert len(rows) == 6 and all(len(cell.split()) >= 4 for row in rows for cell in row[1:])
    assert "What it costs" in part


def test_there_are_three_next_steps_and_all_are_in_our_docs(built):
    page, later = built_page(built), (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8").split("## Not done yet")[1]
    assert page[page.index('id="next"'):].count("<li>") - page[page.index("</main>"):].count("<li>") == 3
    assert "20 or more independent groups" in later and "100,000 bad lines" in later and "password written in two parts" in later
    text = Reader(page).text
    assert "20 independent groups" in text and "100,000 bad lines" in text and "password written in two parts" in text


def test_the_page_is_a_two_minute_read(built):
    main = re.search("<main.*</main>", built_page(built), re.S)[0]
    words = len(Reader(re.sub("<svg.*?</svg>", "", main, flags=re.S)).text.split())
    assert 250 < words <= 500, words


def test_the_running_costs_match_our_docs():
    docs = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    for wanted in ("took 14.8 minutes", "Peak memory was 2.25 GB", "142.4 MB", "| 5.4 seconds | 1.38 GB | 30.4 MB |"):
        assert wanted in docs, wanted
    assert site.COSTS == (("Time", "About 15 minutes", "5.4 seconds"), ("Peak memory", "2.25 GB", "1.38 GB"), ("Database file", "142 MB", "30 MB"))


def test_the_number_of_tests_on_the_page_is_the_real_number(built):
    found = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"], cwd=ROOT, capture_output=True, text=True).stdout
    count = int(re.search(r"(\d+) tests collected", found)[1])
    assert site.TESTS == count and f"{count} automated tests" in Reader(built_page(built)).text


def test_a_family_page_says_what_its_list_leaves_out(built):
    says = "The totals include 36 scripts that were each seen from only one IP. The list of clusters leaves them out."
    assert says in Reader((built / "family/F01.html").read_text(encoding="utf-8")).text
    assert "only one IP" not in (built / "family/F02.html").read_text(encoding="utf-8")                  # nothing is left out there
    made = export()
    one = site.family_page(made, made["families"][0] | {"scripts": 5})
    assert "The totals include 1 script that was seen from only one IP. The list of clusters leaves it out." in Reader(one).text


GAPS = ("useradd -p", "mysql -p", "wget --password", "printf", "chpasswd")


def test_every_masking_claim_allows_for_what_it_misses(built):
    docs = {name: (ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "docs/ARCHITECTURE.md", "docs/adr/0003-mask-before-comparing.md")}
    site_text = {name: Reader((built / name).read_text(encoding="utf-8")).text for name in ("index.html", "built.html", "about.html")}
    for name, text in (docs | site_text).items():
        assert "ommon ways of passing a password" in " ".join(text.split()), name
        assert not re.search(r"keys(?:,| and) passwords (?:become|are|with|in the scripts)|keys and passwords, then", text), name
    for name, text in (docs | {"about.html": site_text["about.html"]}).items():
        assert not [gap for gap in GAPS if gap not in text.replace("`", "")] and "not all" in text, name
    assert all("without http://" in text.replace("`", "") for text in docs.values())
    assert "A download host that isn’t part of a full web link isn’t counted" in site_text["about.html"]            # the leak scan allows no bare http:// on the site


def test_the_env_example_does_not_promise_a_file_nothing_reads():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "Nothing reads a .env file" in text and "in your shell" in text and "Copy to .env" not in text and text.endswith("THREATLOOM_HASH_KEY=\n")


# The README

REPO, LIVE = "https://github.com/Sangamesh-dev/threatloom", "https://sangamesh-dev.github.io/threatloom/"
README_LINKS = {REPO, LIVE, f"{LIVE}explore.html", f"{LIVE}explore.html#G003", "https://www.linkedin.com/in/sangamesh-girish-dandin-553b45247/", *(f"{REPO}/actions/workflows/{name}.yml{end}" for name in ("ci", "pages") for end in ("", "/badge.svg")),
                "https://img.shields.io/badge/license-MIT-3A404B", "https://img.shields.io/badge/python-3.12-3A404B"}


ASSETS = "https://github.com/user-attachments/assets/"
VIDEO = re.compile(rf"^{re.escape(ASSETS)}[\w-]+$", re.M)
COMMENT = "<!-- VIDEO: put the link to the demo video here, alone on its own line. -->"
CLIP = ASSETS + "1b2c3d4e-0000-4000-8000-00000000abcd"


def has_video_or_its_place(text):
    """The comment, or one video link alone on its own line. Not both."""
    return (text.count(COMMENT), text.count(ASSETS), len(VIDEO.findall(text))) in ((1, 0, 0), (0, 1, 1))


@pytest.mark.parametrize("line", [COMMENT, CLIP])
def test_the_readme_takes_the_comment_or_one_video_link(line):
    assert has_video_or_its_place(f"Demo.\n\n{line}\n\n## The problem\n")


@pytest.mark.parametrize("lines", ["", f"{CLIP}\n\n{CLIP}2", f"Watch {CLIP}", f"[Video]({CLIP})", f"{COMMENT}\n\n{CLIP}", CLIP.replace("github.com", "example.org")])
def test_the_readme_takes_nothing_else_in_the_place_of_the_video(lines):
    assert not has_video_or_its_place(f"Demo.\n\n{lines}\n\n## The problem\n")


def test_readme_logo_result_and_links():
    docs = {path: path.read_text(encoding="utf-8") for path in (ROOT / "README.md", *(ROOT / "docs").glob("[AE]*.md"), *(ROOT / "docs/adr").glob("*.md"), *ROOT.glob("SECURITY.md"))}
    for path, words in docs.items():                    # no public doc points at a missing file or heading. test_check_public.py looks for private ones
        local = re.findall(r'(?:src|srcset)="([^"]+)"', words) + [u for u in re.findall(r"\]\(([^)]+)\)", words) if not u.startswith("https://")]
        for name, _, anchor in (link.partition("#") for link in local):
            target = path.parent / name if name else path
            assert target.is_file(), (path.name, name)
            heads = re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M) if anchor else []
            assert not anchor or anchor in {re.sub(r"[^\w -]", "", head.lower()).replace(" ", "-") for head in heads}, (path.name, anchor)
    text = docs[ROOT / "README.md"]
    assert "<picture>" in text and 'alt="ThreatLoom" width="420"' in text and "Every link shows its evidence." in text
    dark = re.findall(r'\(prefers-color-scheme: dark\)" srcset="([^"]+)"', text)
    assert dark[0].endswith("logo-dark.svg") and dark[1].endswith("g003-dark.png") and has_video_or_its_place(text)
    start = "47 of 50 shared pieces of evidence were judged justified (94%). The target was at least 48, so it missed by one."
    assert text.split("## Results")[1].replace("**", "").strip().startswith(start)
    assert f"[Explore the evidence in your browser →]({LIVE}explore.html)" in text and "84% to 98%" in text and "(docs/EVALUATION.md)" in text
    label = "Human review by the project owner. The owner reviewed all 50 pieces and made every decision. An LLM was used only to tidy the wording of the written reasons."
    assert label in " ".join(text.split())
    assert set(re.findall(r'https://[^\s)"<>]+', text)) <= set(site.CREDIT_LINKS) | set(site.OWNER_LINKS) | README_LINKS | set(VIDEO.findall(text))


def test_the_readme_says_which_scripts_the_clusters_leave_out():
    families = json.loads((ROOT / "export/demo.json").read_text(encoding="utf-8"))["families"]
    left = [n for f in families if (n := f["scripts"] - sum(c["versions"] for c in f["clusters"]))]
    line = next(line for line in (ROOT / "README.md").read_text(encoding="utf-8").splitlines() if "121 tooling clusters" in line)
    assert sum(len(f["clusters"]) for f in families) == 121 and min(left) > 0
    assert f"{sum(left)} scripts in {len(left)} families" in line and "only one IP" in line


def test_the_readme_diagram_shows_the_same_parts_and_the_same_trust_boundary():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    drawing = re.search(r"```mermaid\n(.*?)```", text, re.S)[1]
    names = {key: name.replace("<br/>", " ") for key, name in re.findall(r'(\w+)\["([^"]+)"\]', drawing)}
    for part in (*arch.PARTS, arch.PLANNED):
        assert names[part.key].startswith(part.name), part.key
    assert "leak scan" in names["export"] and "Planned, not deployed" in names["honeypot"]
    inside, outside = re.findall(r"subgraph .*?\n(.*?)\n\s*end\n", drawing, re.S)
    hostile = [part.key for part in arch.PARTS if not part.public]
    assert re.findall(r"(\w+)\[", inside) == hostile and re.findall(r"(\w+)\[", outside) == ["site"]
    assert " --> ".join(hostile) in re.sub(r'\["[^"]+"\]', "", inside)
    assert re.findall(r"(\w+) ==>.*? (\w+)\n", drawing) == [("approval", "public")] and "Trust boundary" in drawing
    assert "subgraph public[" in drawing and "flowchart TB" in drawing          # one long row is unreadable on GitHub, and its zoom buttons cover the end
    assert not re.search(r"honeypot\S* *[-=.]+>|> *honeypot", drawing) and "stroke-dasharray" in drawing
    assert all(link in text for link in site.OWNER_LINKS) and "Built by Sangamesh Dandin" in text


# Found by breaking the builder on purpose

def test_a_cut_script_says_so_even_without_a_twin():
    c = {"id": "C001", "ips": 2, "sessions": 2, "versions": 1, "lowest_percent": 100, "programs": [], "script": "ls " + site.CUT, "why": []}
    assert "This script was cut at 1,500 characters." in site.cluster_block(c, ["C001"])
    assert "was cut at" not in site.cluster_block({**c, "script": "ls"}, [])


def test_a_partly_shared_link_never_says_every_ip():
    pieces = [{"name": "File 1", "ips": 15}, {"name": "Host 1", "ips": 13}]
    link = {"a": "File 1", "b": "Host 1", "shared_ips": 12, "smaller_ips": 13}
    assert site.shared({"pieces": pieces}, link) == "12 IPs used both. That is 12 of the 13 IPs that used Host 1."
