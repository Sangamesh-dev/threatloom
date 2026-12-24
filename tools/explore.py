"""Where everything stands in one group's drawing on the Explore page. Worked out when the site is built, with no chance in it, so it is the same every time."""
from collections import Counter
from dataclasses import dataclass
from math import sqrt

NODE, SMALL = 17, 16                                        # half the width of a piece, and of one in a grid
WIDTH, IPS_X, MIDDLE_X, HUB_X = 360, 44, 180, 316           # source IPs on the left, pieces in the middle, the piece they all link to on the right
ROW = 68                                                    # from one piece to the next
LARGE, SHORT = 8, 6                                         # more pieces than this in the middle makes a grid, and a short drawing with this many comes first
GRID, GRID_HUB = 460, 416                                   # a grid is wider, with its hub further right
COLUMNS, FIRST_X, ACROSS, DOWN = 6, 101, 50, 72
COUNT_BUS, LINK_BUS = 74, 386                               # where a grid's shared lines run down: thin next to the source IPs, thick next to the hub
THIN = 1.25                                                 # a line that is only a count


@dataclass(frozen=True)
class Drawing:
    spots: dict[str, tuple[float, float]]
    hub: str
    round: bool                                             # the hub is a circle, so lines reach it further in near its top and bottom
    middle: float                                           # how high the source IPs and the hub stand
    more: float                                             # how high the words about the rest are, in a short drawing
    under: float                                            # the free row that the line from the source IPs to the hub takes
    width: float
    height: float
    grid: bool
    size: float                                             # half the width of the pieces around the hub


def thickness(ips: int) -> float:
    """For links. The square root keeps a line of 80 IPs from drowning one of 2, and still puts them in the right order."""
    return round(3 + .55 * sqrt(ips), 1)


def around(group: dict) -> tuple[str, list[str]]:
    """The piece with the most links, and the rest. When two pieces tie, the file goes in the middle."""
    links = Counter(name for link in group["links"] for name in (link["a"], link["b"]))
    hub = max(group["pieces"], key=lambda p: (links[p["name"]], p["kind"] != "file"))["name"]
    # shortcut: every group today is one hub with the rest around it. A group with another shape needs a real layout
    if any(hub not in (link["a"], link["b"]) for link in group["links"]):
        raise ValueError(f"{group['id']} needs another layout: not every link meets at one piece")
    return hub, [p["name"] for p in group["pieces"] if p["name"] != hub]


def place(group: dict, short: bool = False) -> Drawing:
    hub, rest = around(group)
    circle = next(p["kind"] for p in group["pieces"] if p["name"] == hub) == "SSH key"
    if len(rest) > LARGE and not short:
        rows = -(-len(rest) // COLUMNS)
        spots = {name: (FIRST_X + n % COLUMNS * ACROSS, 34 + n // COLUMNS * DOWN) for n, name in enumerate(rest)}
        middle, under = 34 + (rows - 1) * DOWN / 2, 34 + (rows - 1) * DOWN + 50
        return Drawing({**spots, hub: (GRID_HUB, middle)}, hub, circle, middle, 0, under, GRID, under + 8, True, SMALL)
    shown = rest[:SHORT] if short else rest
    top = NODE + 13
    last = top + (len(shown) - 1) * ROW
    middle, under = (top + last) / 2, last + (124 if short else 54)
    return Drawing({**{name: (MIDDLE_X, top + n * ROW) for n, name in enumerate(shown)}, hub: (HUB_X, middle)}, hub, circle, middle, last + 60, under, WIDTH, under + 14, False, NODE)


def fan(names: list[str], name: str, most: float, room: float) -> float:
    """How far above or below the middle a line leaves or arrives, so that every line has its own spot."""
    return (names.index(name) - (len(names) - 1) / 2) * min(most, room / max(len(names) - 1, 1))


def route(made: Drawing, a: str | None, b: str) -> str:
    """A line from the source IPs (None) or a piece to another piece."""
    other = b if a in (None, made.hub) else a
    if made.grid:
        return shared(made, a, other)
    if a is None and b == made.hub:                         # round the outside, from below to below, clear of every other line
        return (f"M{IPS_X} {made.middle + 23:g}C{IPS_X} {made.under:g} {IPS_X + 40} {made.under:g} {MIDDLE_X} {made.under:g}"
                f"C{HUB_X - 40} {made.under:g} {HUB_X} {made.under:g} {HUB_X} {made.middle + NODE:g}")
    row, (x, y) = [name for name in made.spots if name != made.hub], made.spots[other]
    if a is None:
        dy = fan(row, b, 11, 34)
        start = (IPS_X + 20.8 * min(1, (24 - abs(dy)) / 12) - .5, made.middle + dy)      # on the edge of the hexagon
        return f"M{start[0]:g} {start[1]:g}{bend(start, (x - NODE + 2, y))}"
    dy = fan(row, other, 10, 31)
    return f"M{x + NODE - 2:g} {y:g}{bend((x + NODE - 2, y), (HUB_X - (sqrt((NODE + 1) ** 2 - dy * dy) if made.round else NODE) + 1.5, made.middle + dy))}"


def bend(a: tuple[float, float], b: tuple[float, float]) -> str:
    """It leaves and arrives level, so it never cuts a corner off a neighbour."""
    part = (b[0] - a[0]) * .25                              # nearly straight, so lines that start together part early
    return f"C{a[0] + part:g} {a[1]:g} {b[0] - part:g} {b[1]:g} {b[0]:g} {b[1]:g}"


def shared(made: Drawing, a: str | None, name: str) -> str:
    """In a grid, every piece has a short line of its own that joins a shared one: counts above the row, links below it."""
    x, y = made.spots[name]
    if a is None and name == made.hub:
        return f"M{x:g} {y + NODE:g}V{made.under:g}H{COUNT_BUS}V{made.middle:g}H{IPS_X + 20.3:g}"
    if a is None:
        return f"M{x:g} {y - SMALL:g}V{y - 26:g}H{COUNT_BUS}V{made.middle:g}H{IPS_X + 20.3:g}"
    return f"M{x - 9:g} {y + SMALL - 1:g}V{y + 38:g}H{LINK_BUS}V{made.middle:g}H{GRID_HUB - NODE + 2}"


def grab(made: Drawing, a: str | None, b: str) -> str:
    """The part of a line that answers to a click: all of it, or in a grid the part that is the piece's own."""
    path = route(made, a, b)
    return path if not made.grid else path[:path.index("V", path.index("H"))] if a is None and b == made.hub else path[:path.index("H")]


def words(made: Drawing, name: str) -> tuple[float, float]:
    """Where a piece's count goes. In a grid it starts there, next to the piece's own line. Otherwise it is centred there."""
    x, y = made.spots[name]
    if name == made.hub:                                    # the line from the source IPs comes from below
        return (x - 15, y - 26) if made.grid else (x, y - 26)
    return (x - 3, y + 30) if made.grid else (x, y + 38)
