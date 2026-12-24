"""The Explore page: one linked group at a time. Made-up export only."""
import re
from math import hypot

import pytest

from test_site import Reader, approve, contrast, export, pages, piece, star
import build_site as site
import explore


def ring(name, count):
    return {**star(count), "id": name}


GROUPS = [ring(f"G{n:03}", count) for n, count in enumerate((2, 3, 4, 5, 9, 10, 37), 1)]
G004 = {"id": "G004", "ips": 6, "sessions": 9, "pieces": [piece("File 1", "file", 6, True), piece("Host 1", "host", 2)],
        "links": [{"a": "File 1", "b": "Host 1", "shared_ips": 2, "smaller_ips": 2}]}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    folder = tmp_path_factory.mktemp("explore")
    site.build(approve(folder, export(groups=[*export()["groups"], G004])), folder / "out", set())
    return folder / "out"


@pytest.fixture(scope="module")
def page(built):
    return pages(built)["explore.html"]


def view(page, group):
    start = page.index(f'id="{group}"')
    return page[start:page.index("</section>", start)]


def drawing(page, group, short=False):
    drawings = re.findall(r'<svg class="web.*?</svg>', view(page, group), re.S)
    return drawings[-1] if short else drawings[0]


def panel(page, key):
    if "-" not in key:                                       # a group's panel is on the page, for people without the script
        return view(page, key)[view(page, key).index("<aside"):]
    start = page.index(f'<template data-for="{key}">')
    return page[start:page.index("</template>", start)]


def curve(path):
    """Points along a line, close enough to see what it runs into."""
    now, points = [0, 0], []
    for step, numbers in re.findall(r"([MCHV])([^MCHV]+)", path):
        to = [float(n) for n in re.findall(r"-?[\d.]+", numbers)]
        a, b, c = (to[:2], to[2:4], to[4:]) if step == "C" else [to if step == "M" else [to[0], now[1]] if step == "H" else [now[0], to[0]]] * 3
        if step == "M":
            now = to
        points += [tuple((1 - t) ** 3 * w + 3 * (1 - t) ** 2 * t * x + 3 * (1 - t) * t * t * y + t ** 3 * z for w, x, y, z in zip(now, a, b, c)) for t in (i / 60 for i in range(61))]
        now = c
    return points


# The layout

@pytest.mark.parametrize("group", GROUPS, ids=lambda g: str(len(g["pieces"])))
def test_the_layout_is_the_same_every_time_and_nothing_touches(group):
    made = explore.place(group)
    assert made == explore.place(group)
    assert made.spots.keys() == {p["name"] for p in group["pieces"]}
    spots = [explore.IPS_X, made.middle], *made.spots.values()
    assert all(explore.NODE + 7 <= x <= made.width - explore.NODE - 7 and explore.NODE + 7 <= y <= made.height - explore.NODE - 7 for x, y in spots)
    for n, a in enumerate(spots):
        assert all(hypot(a[0] - b[0], a[1] - b[1]) >= made.size + (made.size if n else explore.NODE) + 9 for b in spots[n + 1:])


@pytest.mark.parametrize("group", GROUPS, ids=lambda g: str(len(g["pieces"])))
def test_no_line_runs_through_a_piece_it_does_not_join(group):
    made = explore.place(group)
    lines = [(explore.route(made, None, name), {name}) for name in made.spots]
    lines += [(explore.route(made, link["a"], link["b"]), {link["a"], link["b"]}) for link in group["links"]]
    for path, ends in lines:
        for x, y in curve(path):
            for name, (nx, ny) in made.spots.items():
                size = explore.NODE if name == made.hub else made.size
                assert name in ends or abs(x - nx) > size + 1 or abs(y - ny) > size + 1, (path, name)


@pytest.mark.parametrize("group", GROUPS[:5], ids=lambda g: str(len(g["pieces"])))
def test_lines_leave_the_source_ips_and_reach_the_last_piece_at_spots_of_their_own(group):
    made = explore.place(group)
    leave = sorted(curve(explore.route(made, None, name))[0][1] for name in made.spots)
    reach = sorted(curve(explore.route(made, name, made.hub))[-1][1] for name in made.spots if name != made.hub)
    assert curve(explore.route(made, None, made.hub))[-1] == (explore.HUB_X, made.middle + explore.NODE)       # the count's own line comes from below
    for ends, room in ((leave, 24), (reach, explore.NODE)):
        assert all(b - a >= 3 for a, b in zip(ends, ends[1:])) and made.middle - room < ends[0] and ends[-1] < made.middle + room


def test_a_large_group_is_a_compact_grid_with_every_count_in_the_clear():
    made = explore.place(GROUPS[-1])
    assert len({x for x, _ in made.spots.values()}) == explore.COLUMNS + 1
    lines = [curve(explore.route(made, a, name)) for name in made.spots for a in (None, made.hub) if name != made.hub or a is None]
    for name, (x, y) in made.spots.items():
        left, base = explore.words(made, name)
        assert not [p for line in lines for p in line if left <= p[0] <= left + 30 and base - 10 <= p[1] <= base], name


def test_no_line_crosses_the_words_in_a_short_drawing():
    made = explore.place(GROUPS[-1], short=True)
    assert all(abs(x - explore.MIDDLE_X) > 38 or abs(y - made.more + 4) > 10 for name in (made.hub, *made.spots) for x, y in curve(explore.route(made, None, name)))


def test_a_group_that_is_not_one_piece_with_the_rest_around_it_stops_the_build():
    odd = {**star(4), "links": [{"a": "File 1", "b": "SSH key 1"}, {"a": "File 2", "b": "SSH key 1"}, {"a": "File 2", "b": "File 3"}]}
    with pytest.raises(ValueError, match="layout"):
        explore.place(odd)


# The graph

def test_every_linked_group_has_its_own_view_and_no_single_piece_group_does(page):
    assert re.findall(r'<section class="view[^"]*" id="(\w+)"', page) == ["G002", "G003", "G004"]
    assert re.findall(r'<a href="#(\w+)"', page[page.index('<nav class="pick"'):page.index("<section")]) == ["G002", "G003", "G004"]


def test_a_view_only_holds_its_own_group(page):
    for group in ("G002", "G003", "G004"):
        keys = re.findall(r'data-key="(\w+)|data-ends="(\w+)(?:-\w+)? (\w+)|data-show="(\w+)', view(page, group))
        assert keys and {k for found in keys for k in found if k} == {group}


def test_the_source_ips_are_one_count_joined_to_every_piece(page):
    """The export has no single IPs, so none are drawn. The count is the whole group's, and each line says how many of them used the piece."""
    svg = drawing(page, "G004")
    assert svg.count('class="node ips"') == 1 and '<text class="mark" x="44" y="' in svg and ">6</text>" in svg
    assert re.findall(r'class="link[^"]*" data-key="(G004-[ul]\d+)" data-ends="([^"]+)"', svg) == [
        ("G004-u0", "G004 G004-p0"), ("G004-l0", "G004-p0 G004-p1"), ("G004-u1", "G004 G004-p1")]
    assert 'aria-label="Source IPs and File 1: 6 of 6 IPs used it"' in svg and 'aria-label="Source IPs and Host 1: 2 of 6 IPs used it"' in svg


def test_sessions_are_a_count_and_nothing_the_export_lacks_is_promised(page):
    assert "6 source IPs, 9 sessions" in Reader(view(page, "G004")).text
    drawn = page[page.index('<div class="stage'):page.index('id="listed"')]
    assert not re.search("campaign|sensor|signature|command", drawn, re.I)


def test_links_are_thick_and_lines_from_the_source_ips_are_thin_and_quiet(page, built):
    """They mean different things: a link is IPs that used both pieces, the other is only a count."""
    for group in ("G002", "G003", "G004"):
        widths = {kind: {float(w) for w in re.findall(rf'<a class="link{kind}" .*?class="line" [^>]*stroke-width="([\d.]+)"', drawing(page, group), re.S)} for kind in (" count-only", "")}
        assert max(widths[" count-only"]) <= 1.5 and min(widths[""]) >= 3.5, widths
    css = (built / "style.css").read_text(encoding="utf-8")
    assert re.search(r"\.web \.line, \.lines-key path \{[^}]*stroke: var\(--soft\)", css) and re.search(r"\.web \.count-only \.line, \.lines-key \.thin \{ stroke: var\(--control\)", css)


def test_the_legend_explains_both_kinds_of_line(page):
    said = Reader(re.search(r'<ul class="legend">.*?</ul>', view(page, "G002"), re.S)[0]).text
    assert "Thick line, a link: IPs that used both pieces. Thicker: more IPs" in said
    assert "Thin line, only a count: IPs that used that one piece" in said and "Dashed, thick or thin: weak, seen in one script only" in said


def test_a_link_is_thicker_when_more_ips_used_both():
    widths = [explore.thickness(n) for n in (2, 3, 12, 42, 83)]
    assert widths == sorted(set(widths)) and widths[0] >= 1.5 and widths[-1] <= explore.NODE


def test_each_kind_has_its_own_shape_the_same_as_on_the_group_pages(page):
    for group, kind, tag in (("G002", "host", "rect"), ("G002", "file", "path"), ("G003", "SSH key", "circle")):
        nodes = re.findall(rf'<a class="node"[^>]* data-kind="{kind}"[^>]*>(.*?)</a>', drawing(page, group))
        assert nodes and all(f'<{tag} class="kind"' in node for node in nodes), kind
        assert f'<{tag} class="kind"' in site.shape(kind, 0, 0)
    assert '<polygon class="kind"' in re.search(r'<a class="node ips".*?</a>', drawing(page, "G002"))[0]
    legend = re.search(r'<ul class="legend">.*?</ul>', view(page, "G002"), re.S)[0]
    assert all(f"<{tag}" in legend for tag in ("polygon", "rect", "path")) and all(word in legend for word in ("Source IPs", "File", "Host", "Dashed"))


def test_a_line_is_weak_when_either_piece_is_weak_and_looks_it(page, built):
    strength = dict(re.findall(r'class="link[^"]*" data-key="([\w-]+)"[^>]* data-strength="(\w+)"', drawing(page, "G004")))
    assert strength == {"G004-u0": "weak", "G004-l0": "weak", "G004-u1": "stronger"}
    assert re.search(r'\.web \[data-strength="weak"\] \.line \{[^}]*stroke-dasharray', (built / "style.css").read_text(encoding="utf-8"))


def test_a_large_group_starts_small_and_can_be_opened_in_full(page):
    full, short = drawing(page, "G003"), drawing(page, "G003", short=True)
    assert full.count('class="node"') == 37 and short.count('class="node"') == explore.SHORT + 1
    assert " hidden" in short.split(">")[0] and " hidden" not in full.split(">")[0]          # without the script everything shows
    assert "30 more files" in short and 'data-all="Expand to all 37 pieces"' in view(page, "G003")
    assert "data-all" not in view(page, "G002") and view(page, "G002").count("<svg class=\"web") == 1


# Colour

def theme(css, dark):
    root = css[css.index(":root", css.index("prefers-color-scheme: dark")):] if dark else css[css.index(":root"):]
    return dict(re.findall(r"--([\w-]+):\s*(#\w+)", root[:root.index("}")]))


@pytest.mark.parametrize("dark", [False, True])
def test_both_kinds_of_node_read_in_light_and_dark(built, dark):
    css = (built / "style.css").read_text(encoding="utf-8")
    c = {**theme(css, False), **(theme(css, True) if dark else {})}
    assert contrast(c["on-ips"], c["ips"]) >= 4.5 and contrast(c["on-shared"], c["shared"]) >= 4.5
    assert all(contrast(c[name], c["sheet"]) >= 3 for name in ("ips", "shared", "control", "soft", "thread"))


def test_orange_only_marks_what_is_selected_in_the_graph(built):
    css = re.sub(r"/\*.*?\*/", "", (built / "style.css").read_text(encoding="utf-8"), flags=re.S)
    orange = [rule.strip() for rule, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css) if "--thread" in body and re.search(r"\.(web|stage|pick|board|said)\b", rule)]
    assert orange and all(".picked" in rule or "[aria-current]" in rule for rule in orange), orange


# Why linked?

def test_every_piece_line_and_group_has_its_answers_and_the_way_to_its_page(page):
    keys = {key.replace("-u", "-p") for key in re.findall(r'data-key="([\w-]+)"', page)}
    assert len(keys) == 3 + 41 + 38 and {k for k in keys if "-" in k} == set(re.findall(r'data-for="([\w-]+)"', page))
    for key in keys:
        text = panel(page, key)
        assert "Why linked?</h2>" in text and f'href="group/{key.split("-")[0]}.html"' in text
        order = [text.index(part) for part in ('<p class="says">', "<h3>Shared evidence</h3>", "<h3>How rare it is</h3>", "<h3>How strong the claim is</h3>", "<h3>What could make it wrong</h3>")]
        assert order == sorted(order), key
        plain = Reader(re.search(r'<p class="says">.*?</p>', text)[0]).text
        assert plain.count(".") == 1 and plain.endswith("."), plain
        assert "shared artefact" in text


def test_the_panels_give_the_numbers(page):
    link, node = Reader(panel(page, "G002-l0")).text, Reader(panel(page, "G002-p1")).text
    assert "3 source IPs in G002 used both File 1 and Host 1." in link and "That is every IP that used File 1." in link
    assert "File 1: 3 of 21,747 IPs in the data (0.01%)" in link and "Host 1: 5 of 21,747 IPs in the data (0.02%)" in link
    assert "ordinary website" in link and "ordinary output" in link and "SSH keys" not in link
    assert "source IPs in G002 named the same host" in node and "hidden on purpose" in node and "ordinary output" not in node
    weak = Reader(panel(page, "G004-l0")).text
    assert "File 1 was only seen in one script" in weak and "only two IPs" in weak
    assert "only seen in one script" not in link and "only two IPs" not in link


def test_every_line_of_a_piece_can_be_opened_from_its_panel(page):
    assert re.findall(r'data-show="([\w-]+)"', panel(page, "G003-p36")) == [f"G003-l{n}" for n in range(36)]
    assert re.findall(r'data-show="([\w-]+)"', panel(page, "G003-p0")) == ["G003-l0"]
    assert len(re.findall("data-show=", panel(page, "G003"))) == 36


def test_every_piece_and_line_can_be_reached_with_tab(page):
    assert "tabindex" not in "".join(re.findall(r"<svg class=\"web.*?</svg>", page, re.S))
    assert all("aria-label=" in tag for tag in re.findall(r'<a class="(?:node|link)[^>]*>', page))


# The page

def test_one_sentence_says_what_it_shows_and_that_a_link_is_not_a_person(page):
    lead = Reader(re.search(r'<p class="lead">.*?</p>', page)[0]).text
    assert lead.count(".") == 1 and "line" in lead and "doesn’t mean the same person" in lead


def test_a_link_before_the_graph_leads_past_it_to_the_list(page):
    assert page.index('href="#listed"') < page.index("<svg class=\"web") < page.index('id="listed"')


def test_groups_come_first_then_the_graph_then_the_evidence(page):
    """The order on a phone, and the order for a keyboard."""
    assert page.index('<nav class="pick"') < page.index("<section") and all(
        view(page, g).index("<svg class=\"web") < view(page, g).index("<aside") for g in ("G002", "G003", "G004"))


def test_without_the_script_one_group_shows_and_every_other_is_a_link_away(page, built):
    outside = re.sub("<template.*?</template>", "", page, flags=re.S)
    assert not re.search("<button|<select|<input|<form", outside)
    assert not re.search(r'class="[^"]*\b(lit|out|picking|picked|open)\b', outside)
    assert all('href="group/G' in tag for tag in re.findall(r'<a class="(?:node|link)[^>]*>', outside))
    assert len(re.findall(r'<section class="view first"', outside)) == 1
    css = (built / "style.css").read_text(encoding="utf-8")
    assert "@supports selector(:has(a))" in css and ":target" in css                         # an old browser shows them all instead


def test_it_opens_on_the_group_the_owner_chose(page):
    made = site.explore_page(export(groups=[ring("G002", 3), ring(site.START, 3), ring("G099", 3)]))
    assert re.search(r'<section class="view first" id="(\w+)"', made)[1] == site.START
    without = site.explore_page(export(groups=[ring("G002", 3), ring("G099", 3)]))
    assert site.START == "G003" and re.search(r'<section class="view first" id="(\w+)"', without)[1] == "G002"
    assert re.search(r'<section class="view first" id="(\w+)"', page)[1] == "G003"


def test_nothing_fades_until_the_script_says_so(built):
    css = re.sub(r"/\*.*?\*/", "", (built / "style.css").read_text(encoding="utf-8"), flags=re.S)
    rules = [part for rule in re.findall(r"([^{}]+)\{", css) for part in rule.split(",") if ":not(.lit)" in part and ".web" in part]
    assert rules and all(".picking" in part for part in rules)


def test_the_controls_cover_strength_kind_jump_zoom_and_fullscreen(page, built):
    tools = "".join(re.findall('<template class="(?:tools|bar|far|said|none)">.*?</template>', page, flags=re.S))
    assert set(re.findall(r'<option value="([^"]+)"', tools)) == {"file", "host", "SSH key", "weak", "stronger", "G002", "G003", "G004"}
    assert set(re.findall(r'data-move="(\w+)"', tools)) == {"in", "out", "reset", "up", "down", "left", "right"}
    assert all("aria-label=" in tag or "data-move=\"reset\"" in tag for tag in re.findall(r"<button[^>]*data-move[^>]*>", tools))
    assert "<label" in tools and 'role="status"' in tools and "Fullscreen</button>" in tools
    assert 'data-no="This browser didn’t allow fullscreen."' in tools        # a browser may refuse, and the button must not fail in silence
    assert "requestFullscreen().catch(" in (built / "app.js").read_text(encoding="utf-8")
    assert "the filters hide {n} of {m} lines" in tools


def test_the_unapproved_ideas_are_listed_as_not_done_and_not_on_the_page(page):
    later = (site.ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8").split("## Not done yet")[1]
    assert "Timeline view" in later and "PNG and SVG export" in later and "neither approved" in later and not re.search("timeline|download|<animate", page, re.I)


def test_explore_is_in_every_menu_and_the_main_button_on_the_overview(built):
    made = pages(built)
    for name, text in made.items():
        assert re.search(r'<a href="(\.\./)?explore\.html"[^>]*>Explore</a>', text.split("</header>")[0]), name
    top, rest = made["index.html"].split("</header>")[1].split('<ul class="counts"')
    assert re.search(r'<p class="go-line">(.*?)</p>', top)[1] == '<a class="go" href="explore.html">Explore the evidence</a> <a href="group/G003.html">See one link explained</a>'
    assert "families.html" not in top and 'href="families.html"' in rest and rest.count('href="explore.html"') == 1


def test_the_graph_itself_is_not_an_extra_tab_stop(built):
    """Found with real key presses: Chrome makes an SVG focusable as soon as it listens for focus."""
    assert not re.search(r'svg\.addEventListener\("(focus|blur)', (built / "app.js").read_text(encoding="utf-8"))


def test_the_styles_of_this_page_change_no_other_page(built):
    """Found by looking: .board also styled every group page, and .said drew a band where its own template stands."""
    css = re.sub(r"/\*(?! Explore).*?\*/", "", (built / "style.css").read_text(encoding="utf-8"), flags=re.S)
    block = css[css.index("/* Explore"):css.index("figcaption {")]
    made = pages(built)
    taken = {name for page, text in made.items() if page != "explore.html" for names in re.findall(r'class="([^"]*)"', text) for name in names.split()}
    taken |= set(re.findall(r'<template class="(\w+)"', made["explore.html"]))
    first = {re.match(r"\s*\.([\w-]+)", part)[1] for rule in re.findall(r"([^{}]+)\{", re.sub(r"/\*.*?\*/|@supports[^{]*\{", "", block, flags=re.S)) for part in re.split(r",(?![^(]*\))", rule)}
    assert "stage" in first and not first & taken, first & taken


def test_a_line_that_is_lit_lies_over_the_faded_ones(built):
    """Found by looking: near the last piece, faded lines covered the selected one. The copies on top say nothing and catch nothing."""
    assert 'class="over" aria-hidden="true"' in drawing(pages(built)["explore.html"], "G002")
    css = (built / "style.css").read_text(encoding="utf-8")
    assert re.search(r"\.web \.over \{[^}]*pointer-events: none", css)


def test_reduced_motion_and_high_contrast_cover_the_graph(built):
    css = (built / "style.css").read_text(encoding="utf-8")
    assert ".web *" in css[css.index("@media (prefers-reduced-motion: reduce)"):]
    kept = re.search(r"@media \(forced-colors: active\) \{\s*([^{]+)\{ forced-color-adjust: none", css)[1]
    assert ".web" in {name.strip() for name in kept.split(",")}
    forced = css[css.index("@media (forced-colors: active)"):]         # found by looking: a panel with no edge
    assert ".slip { border: 2px solid CanvasText; }" in forced and ".pick a[aria-current] { border-color: Highlight; }" in forced and "GrayText" in forced
    assert forced.index('[aria-pressed="true"] { outline: 2px') < forced.index('.web [aria-pressed="true"] { outline: none; }')      # a cut-off box round a chosen line
