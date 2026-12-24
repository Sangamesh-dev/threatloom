"""The diagram on the "How it's built" page. Its parts and its trust boundary come from one list."""
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import architecture as arch  # noqa: E402
from export import find_leaks  # noqa: E402

NAMES = ["Public dataset", "Validate", "Mask", "DuckDB", "Link", "Evaluate", "Export", "Owner approval", "Static site"]


class Svg(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.words = [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.words.append(data)

    @property
    def text(self):
        return " ".join("".join(self.words).split())


@pytest.fixture(params=[True, False], ids=["wide", "tall"])
def drawing(request):
    return request.param, arch.diagram(request.param)


def boxes(svg):
    return [tuple(float(a[k]) for k in ("x", "y", "width", "height")) for t, a in Svg(svg).tags if t == "rect" and a.get("class") == "box"]


def test_the_parts_are_the_owners_nine_in_order():
    assert [p.name for p in arch.PARTS] == NAMES
    assert [p.name for p in arch.PARTS if p.public] == ["Static site"]


def test_both_drawings_show_every_part_the_boundary_and_the_plan(drawing):
    text = Svg(drawing[1]).text
    where = [text.index(name) for name in NAMES]
    assert where == sorted(where)
    for wanted in ("Hostile data", "Public-safe data", "Trust boundary", "Leak scan", "Live honeypot", "Planned, not deployed", "<ip>", "<url>", "<key>"):
        assert wanted in text, wanted


def test_each_part_is_a_link_to_its_explanation(drawing):
    links = [a for t, a in Svg(drawing[1]).tags if t == "a"]
    assert [a["href"] for a in links] == [f"#part-{p.key}" for p in (*arch.PARTS, arch.PLANNED)]
    assert all(a["aria-describedby"] == a["href"][1:] for a in links)


def test_the_boxes_do_not_touch_and_stay_inside(drawing):
    wide, svg = drawing
    width, height = (float(n) for n in re.search(r'viewBox="0 0 (\S+) (\S+)"', svg).groups())
    made = boxes(svg)
    assert len(made) == 10
    assert all(x >= 8 and y >= 8 and x + w <= width - 8 and y + h <= height - 8 for x, y, w, h in made)
    assert all(ax + aw + 8 <= bx or bx + bw + 8 <= ax or ay + ah + 8 <= by or by + bh + 8 <= ay
               for i, (ax, ay, aw, ah) in enumerate(made) for bx, by, bw, bh in made[i + 1:])
    flow = [(x if wide else y) for x, y, _, _ in made[:9]]
    assert flow == sorted(flow)                             # left to right, or top to bottom


def test_the_only_line_is_one_thread_and_it_never_reaches_the_honeypot(drawing):
    wide, svg = drawing
    threads = [a for t, a in Svg(svg).tags if t == "path" and "thread" in a.get("class", "")]
    assert len(threads) == 1 and threads[0]["pathlength"] == "100"
    x1, y1, x2, y2 = (float(n) for n in re.fullmatch(r"M(\S+) (\S+)L(\S+) (\S+)", threads[0]["d"]).groups())
    made = boxes(svg)
    for x, y, w, h in made[:9]:
        assert (x1 <= x + w and x2 >= x and y <= y1 <= y + h) if wide else (y1 <= y + h and y2 >= y and x <= x1 <= x + w)
    x, y, w, h = made[9]
    assert not (y <= y1 <= y + h) if wide else y > y2


def test_the_parts_light_up_in_order_and_the_stop_is_at_the_boundary(drawing):
    svg = Svg(drawing[1])
    at = [float(a["data-at"]) for t, a in svg.tags if t == "a" and "data-at" in a]
    assert len(at) == 9 and at == sorted(at) and at[0] < 5 and at[-1] > 90
    stop = float(next(a["data-stop"] for t, a in svg.tags if "data-stop" in a))
    assert at[-2] < stop < at[-1]


def test_the_drawing_is_finished_without_any_script(drawing):
    svg = drawing[1]
    assert "playing" not in svg and "hidden" not in svg and "style=" not in svg and "<script" not in svg and "<animate" not in svg
    assert svg.count('class="tick"') == 2


def test_the_sample_words_are_made_up_and_pass_the_leak_scan(drawing):
    assert not find_leaks(Svg(drawing[1]).text, set())
    assert [a["class"] for t, a in Svg(drawing[1]).tags if t == "text" and a.get("class") in ("was", "now")] == ["was", "now"] * 3


def test_every_part_has_one_short_explanation():
    for p in (*arch.PARTS, arch.PLANNED):
        assert 5 <= len(p.does.split()) <= 26 and p.does.endswith("."), p.name
