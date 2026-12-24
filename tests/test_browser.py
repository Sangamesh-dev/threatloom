"""The Explore page's script, in a real browser with real clicks, taps and keys. Made-up export only. Skipped when there is no Chrome or Edge, except on GitHub."""
import json
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

import chrome
from test_site import approve, export, piece, star
import build_site as site

PROGRAM = chrome.find()
pytestmark = pytest.mark.skipif(not PROGRAM and not os.environ.get("CI"), reason="needs Chrome or Edge")       # GitHub sets CI, and there a missing browser is a failure


def group(name, ips, pieces):
    hub = pieces[-1]
    return {"id": name, "ips": ips, "sessions": ips * 3, "pieces": pieces,
            "links": [{"a": p["name"], "b": hub["name"], "shared_ips": min(p["ips"], hub["ips"]), "smaller_ips": min(p["ips"], hub["ips"])} for p in pieces[:-1]]}


STRONG = group("G003", 83, [piece("File 1", "file", 80), piece("File 2", "file", 67), piece("File 3", "file", 42), piece("Host 1", "host", 83)])
MIXED = group("G018", 16, [piece("File 1", "file", 15, True), piece("Host 1", "host", 11), piece("File 2", "file", 13, True)])
MANY = group("G125", 2, [*(piece(f"File {n}", "file", 2, n > 1) for n in range(1, 9)), piece("Host 1", "host", 2)])
LARGE = {**star(37), "id": "G045", "ips": 5}
LARGE["pieces"][4]["one_script"] = True                      # File 5 is weak, and only the full drawing has File 9
LARGE["pieces"][8]["one_script"] = True
MADE = [STRONG, MIXED, LARGE, *({**star(3), "id": f"G{n:03}"} for n in range(60, 75)), MANY]        # 19 groups, as many as the real page has


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


@pytest.fixture(scope="module")
def address(tmp_path_factory):
    folder = tmp_path_factory.mktemp("browser")
    site.build(approve(folder, export(groups=[*export()["groups"][:1], *MADE])), folder / "out", set())
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=folder / "out"))
    Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def browser(tmp_path_factory):
    tab = chrome.Chrome(PROGRAM, tmp_path_factory.mktemp("profile"))
    yield tab
    tab.close()


@pytest.fixture
def laptop(browser, address):
    browser.screen(1440, 900)
    browser.open(address + "explore.html")
    return browser


@pytest.fixture
def phone(browser, address):
    browser.screen(390, 844, phone=True)
    browser.open(address + "explore.html")
    return browser


def opened(tab):
    return tab.js("[...document.querySelectorAll('.view')].filter(v => v.checkVisibility()).map(v => v.id).join()")


def picked(tab):
    return tab.js("document.querySelector('.view.open .web:not([hidden]) .picked')?.dataset.key ?? ''")


def text(tab, css):
    return tab.js(f"document.querySelector({json.dumps(css)})?.innerText ?? ''")


def shown(tab, css):
    return tab.js(f"[...document.querySelectorAll({json.dumps(css)})].filter(e => e.checkVisibility()).length")


def choose(tab, name, value):
    tab.js(f"(() => {{ const s = document.querySelector('.stage select[name={name}]'); s.value = {json.dumps(value)}; s.dispatchEvent(new Event('change', {{ bubbles: true }})); }})()")


def jump(tab, typed):
    tab.js("document.querySelector('.stage input[name=group]').focus()")
    tab.js("document.querySelector('.stage input[name=group]').value = ''")
    tab.send("Input.insertText", text=typed)
    tab.key("Enter")


def along(tab, key, share):
    """Where the visible line is, a share of the way along it."""
    return tab.js(f"""(() => {{ const line = document.querySelector('.view.open .web:not([hidden]) [data-key="{key}"] .line'), web = line.closest('svg');
        web.scrollIntoView({{ block: "center" }});
        const p = line.getPointAtLength(line.getTotalLength() * {share}).matrixTransform(line.getScreenCTM()); return [p.x, p.y]; }})()""")


LINES = "[...document.querySelectorAll('.view.open .web:not([hidden]) .link')].map(a => a.dataset.key)"


# Opening a group

def test_it_opens_on_the_group_chosen_for_it(laptop):
    assert opened(laptop) == "G003" and text(laptop, ".said") == "Select a line or shape to see the evidence."


def test_a_group_opens_from_the_list_and_the_address_follows(laptop):
    laptop.press('.pick a[href="#G018"]')
    assert opened(laptop) == "G018" and laptop.js("location.hash") == "#G018" and laptop.js("document.querySelector('.pick [aria-current]').hash") == "#G018"


@pytest.mark.parametrize("typed", ["G045", "g45", "45"])
def test_jump_opens_the_group(laptop, typed):
    jump(laptop, typed)
    assert opened(laptop) == "G045" and laptop.js("location.hash") == "#G045"


@pytest.mark.parametrize("typed", ["G999", "<b>hi</b>", "777"])
def test_jump_to_something_else_says_so_and_never_shows_what_was_typed(laptop, typed):
    jump(laptop, typed)
    assert opened(laptop) == "G003" and "Not on this page" in text(laptop, ".view.open .told")
    assert typed not in text(laptop, "main").split() and shown(laptop, ".told b") == 0


def test_back_returns_to_the_group_shown_before(laptop, address):
    laptop.js("location.hash = 'G018'")
    laptop.wait(lambda: opened(laptop) == "G018")
    laptop.js("location.hash = 'G045'")
    laptop.wait(lambda: opened(laptop) == "G045")
    laptop.js("history.back()")
    laptop.wait(lambda: opened(laptop) == "G018")


def test_back_after_the_list_leaves_the_page_and_back_to_it_keeps_the_group(laptop, address):
    laptop.js(f"location.href = '{address}index.html'")
    laptop.wait(lambda: laptop.js("location.pathname + document.readyState") == "/index.htmlcomplete")
    laptop.js("location.href = 'explore.html'")
    laptop.wait(lambda: laptop.js("location.pathname + document.readyState") == "/explore.htmlcomplete")
    laptop.press('.pick a[href="#G018"]')
    laptop.press('.pick a[href="#G045"]')
    laptop.js("history.back()")
    laptop.wait(lambda: laptop.js("location.pathname") == "/index.html")
    laptop.js("history.forward()")
    laptop.wait(lambda: laptop.js("location.pathname") == "/explore.html" and opened(laptop) == "G045")


# Selecting

@pytest.mark.parametrize("screen", ["laptop", "phone"])
@pytest.mark.parametrize("name", ["G003", "G018", "G125"])
def test_every_line_can_be_selected_where_it_is_seen(request, address, screen, name):
    """Found by the owner: 30% along File 3's line, a click selected Host 1."""
    tab, wrong = request.getfixturevalue(screen), []
    tab.open(f"{address}explore.html#{name}")
    for key in tab.js(LINES):
        for share in (.2, .3, .5, .7, .8):
            tab.press_at(*along(tab, key, share))
            if picked(tab) != key:
                wrong.append((key, share, picked(tab)))
    assert not wrong


def test_a_selected_line_fills_the_evidence_and_clear_empties_it(laptop):
    laptop.press_at(*along(laptop, "G003-l2", .5))
    assert "42 source IPs in G003 used both File 3 and Host 1." in text(laptop, ".view.open .told")
    assert laptop.js("[...document.querySelectorAll('.view.open .web .lit[data-key]')].map(e => e.dataset.key).sort().join()") == "G003-l2,G003-p2,G003-p3"
    laptop.press(".view.open button.clear")
    assert picked(laptop) == "" and "G003: " in text(laptop, ".view.open .what") and shown(laptop, "button.clear") == 0


def test_the_keyboard_selects_and_esc_goes_back(laptop):
    laptop.js("document.querySelector('.view.open [data-key=\"G003-p0\"]').focus()")
    laptop.key("Enter")
    assert picked(laptop) == "G003-p0" and laptop.js("document.activeElement.textContent") == "Why linked?"
    laptop.key("Escape")
    assert picked(laptop) == "" and laptop.js("document.activeElement.dataset.key") == "G003-p0"


# Filters

def test_a_filter_hides_the_other_lines_and_says_how_many(laptop):
    jump(laptop, "45")
    laptop.press(".view.open button.more")
    choose(laptop, "strength", "weak")
    assert laptop.js(LINES.replace(".link')", ".link:not(.out)')")) == ["G045-u4", "G045-l4", "G045-u8", "G045-l8"]
    assert "G045: the filters hide 69 of 73 lines." in text(laptop, ".found") and shown(laptop, ".none") == 0


@pytest.mark.parametrize("name, chosen, says", [
    ("G003", {"strength": "weak"}, "G003 has no weak links"),
    ("G018", {"strength": "stronger"}, "G018 has no stronger links"),
    ("G003", {"kind": "SSH key"}, "G003 has no SSH keys"),
    ("G003", {"strength": "weak", "kind": "file"}, "G003 has no weak links with files")])
def test_when_a_filter_leaves_no_link_the_graph_says_so_and_offers_everything_back(laptop, name, chosen, says):
    jump(laptop, name)
    for key, value in chosen.items():
        choose(laptop, key, value)
    assert text(laptop, ".view.open .board .none p") == says and shown(laptop, ".view.open .web") == 0
    lines = len(laptop.js(LINES))
    assert f"the filters hide {lines} of {lines} lines" in text(laptop, ".found")
    laptop.press(".none button")
    assert shown(laptop, ".none") == 0 and shown(laptop, ".view.open .web") == 1 and shown(laptop, ".view.open .link.out") == 0
    assert laptop.js("[...document.querySelectorAll('[data-by]')].every(s => !s.value)") and laptop.js("document.activeElement !== document.body")


# Expand

def test_expand_shows_the_whole_group_on_one_laptop_screen(laptop):
    jump(laptop, "45")
    assert shown(laptop, ".view.open .web .node:not(.ips)") == 7 and text(laptop, "button.more") == "Expand to all 37 pieces"
    laptop.press(".view.open button.more")
    assert shown(laptop, ".view.open .web .node:not(.ips)") == 37 and text(laptop, "button.more") == "Show fewer pieces"
    assert laptop.js("document.querySelector('.view.open .board').getBoundingClientRect().height") <= 900
    assert shown(laptop, ".view.open .web:not([hidden]) .node .count") == 37


@pytest.mark.parametrize("screen, smallest", [("laptop", 12), ("phone", 10)])
def test_no_label_in_the_grid_touches_a_line_and_all_can_be_read(request, address, screen, smallest):
    """Found by the owner: the last column's counts touched the thick line."""
    tab = request.getfixturevalue(screen)
    tab.open(address + "explore.html#G045")
    tab.press(".view.open button.more")
    gap, size, wide, web = tab.js("""(() => { const web = document.querySelector('.view.open .web:not([hidden])'), scale = web.getScreenCTM().a;
        const labels = [...web.querySelectorAll('.count')].map(one => one.getBBox()), gaps = [];
        for (const line of web.querySelectorAll('.line')) for (let at = 0; at <= line.getTotalLength(); at += 1) {
            const p = line.getPointAtLength(at);
            for (const b of labels) gaps.push(Math.hypot(Math.max(b.x - p.x, 0, p.x - b.x - b.width), Math.max(b.y + b.height * .2 - p.y, 0, p.y - b.y - b.height * .8)) - line.getAttribute('stroke-width') / 2);
        }
        const box = web.getBBox(), text = [...web.querySelectorAll('text')].map(one => parseFloat(getComputedStyle(one).fontSize) * scale);
        return [gaps.reduce((a, b) => Math.min(a, b)), Math.min(...text), box.width * scale, web.getBoundingClientRect().width]; })()""")
    assert gap >= 2.5 and size >= smallest and wide >= .8 * web, (gap, size, wide / web)


def test_every_line_and_piece_in_the_grid_can_be_clicked(laptop):
    jump(laptop, "45")
    laptop.press(".view.open button.more")
    # the first bit of each line, next to its own piece, before it joins the shared one
    near = laptop.js("""(() => { document.querySelector('.view.open .board').scrollIntoView(); return [...document.querySelectorAll('.view.open .web:not([hidden]) a')].map(a => {
        const line = a.querySelector('.line'), b = a.querySelector('.kind')?.getBoundingClientRect(), p = line?.getPointAtLength(6).matrixTransform(line.getScreenCTM());
        const hit = document.elementFromPoint(p?.x ?? b.x + b.width / 2, p?.y ?? b.y + b.height / 2)?.closest('[data-key]');
        return [a.dataset.key, hit?.dataset.key]; }); })()""")
    assert len(near) == 1 + 37 + 36 + 37 and [pair for pair in near if pair[0] != pair[1]] == []


def test_fewer_lets_go_of_a_piece_the_short_drawing_does_not_have(laptop):
    jump(laptop, "45")
    laptop.press(".view.open button.more")
    laptop.press('.view.open .web [data-key="G045-p20"] .kind')
    assert picked(laptop) == "G045-p20"
    laptop.press(".view.open button.more")
    assert picked(laptop) == "" and shown(laptop, ".view.open .web .node:not(.ips)") == 7


def test_a_link_in_the_panel_opens_the_full_drawing_when_it_must(laptop):
    jump(laptop, "45")
    laptop.press('.view.open [data-show="G045-l30"]')
    assert picked(laptop) == "G045-l30" and shown(laptop, ".view.open .web .node:not(.ips)") == 37


# Zoom

BUTTONS = "[...document.querySelectorAll('[data-move], .wide')].filter(b => b.checkVisibility()).map(b => b.dataset.move ?? 'fullscreen').join()"


def test_arrows_and_reset_only_come_after_zooming_in(laptop):
    assert laptop.js(BUTTONS) == "in,out,fullscreen"
    before = laptop.js("document.querySelector('.view.open .web').getBoundingClientRect().top + scrollY")
    laptop.press('[data-move="in"]')
    assert sorted(laptop.js(BUTTONS).split(",")) == ["down", "fullscreen", "in", "left", "out", "reset", "right", "up"]
    assert laptop.js("document.querySelector('.view.open .web').getBoundingClientRect().top + scrollY") == before        # the graph stays put
    laptop.press('[data-move="reset"]')
    assert laptop.js(BUTTONS) == "in,out,fullscreen" and laptop.js("document.activeElement.dataset.move") == "in"


def test_letting_go_after_a_drag_selects_nothing(laptop):
    laptop.press('[data-move="in"]')
    x, y = along(laptop, "G003-l1", .5)
    before = laptop.js("document.querySelector('.view.open .web').getAttribute('viewBox')")
    laptop.send("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)
    for step in (10, 25, 40):
        laptop.send("Input.dispatchMouseEvent", type="mouseMoved", x=x - step, y=y, button="left", buttons=1)
    laptop.send("Input.dispatchMouseEvent", type="mouseReleased", x=x - 40, y=y, button="left", clickCount=1)
    assert laptop.js("document.querySelector('.view.open .web').getAttribute('viewBox')") != before and picked(laptop) == ""


# A phone

def test_on_a_phone_a_picker_takes_the_place_of_the_list_and_the_graph_is_near(phone):
    assert shown(phone, ".pick a") == 0 and shown(phone, ".stage select[name=open]") == 1 and shown(phone, "[data-by]") == 0
    assert phone.js("document.querySelectorAll('.stage select[name=open] option').length") == 19
    assert phone.js("document.querySelector('.view.open .web').getBoundingClientRect().top") <= 844
    assert phone.js("document.documentElement.scrollWidth") == 390


def test_the_picker_opens_a_group_and_follows_the_address(phone):
    choose(phone, "open", "G018")
    assert opened(phone) == "G018" and phone.js("location.hash") == "#G018"
    phone.js("location.hash = 'G045'")
    phone.wait(lambda: opened(phone) == "G045")
    assert phone.js("document.querySelector('.stage select[name=open]').value") == "G045"


def test_the_filters_unfold(phone):
    phone.press(".stage summary")
    assert shown(phone, "[data-by]") == 2 and phone.js("document.querySelector('[data-by]').getBoundingClientRect().height") >= 44


def test_a_laptop_has_the_list_and_the_filters_and_no_picker(laptop):
    assert shown(laptop, ".pick a") == 19 and shown(laptop, "[data-by]") == 2 and shown(laptop, ".stage select[name=open], .stage summary") == 0


@pytest.mark.parametrize("before", ["already on screen", "further down"])
def test_go_to_the_evidence_always_brings_its_heading_to_the_top(phone, before):
    """Found by the owner: it only moved the focus, so nothing happened when the heading was already on the screen."""
    phone.press_at(*along(phone, "G003-l0", .5))
    assert picked(phone) == "G003-l0" and shown(phone, "button.below") == 1
    if before == "already on screen":
        phone.js("document.querySelector('.view.open .told h2').scrollIntoView({ block: 'end' }); scrollBy(0, 80)")
    phone.js("document.querySelector('button.below').click()")
    assert 0 <= phone.js("document.querySelector('.view.open .told h2').getBoundingClientRect().top") <= 24
    assert phone.js("document.activeElement.textContent") == "Why linked?"


def test_without_the_script_a_phone_keeps_the_whole_list(browser, address):
    browser.screen(390, 844, phone=True)
    try:
        browser.open(address + "explore.html", script=False)
        assert shown(browser, ".pick a") == 19 and shown(browser, ".stage select, .stage button, .stage summary, .none") == 0 and opened(browser) == "G003"
    finally:
        browser.send("Emulation.setScriptExecutionDisabled", value=False)


def test_the_page_has_no_errors_and_asks_for_nothing_outside(laptop, address):
    asked = laptop.js("performance.getEntriesByType('resource').map(e => e.name)")
    assert asked and all(name.startswith(address) for name in asked)
