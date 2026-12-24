// Extras only. Every page is complete without this file.
"use strict";

// Sort a list by clicking a column name
for (const table of document.querySelectorAll("table[data-sort]")) {
  const heads = [...table.tHead.rows[0].cells], body = table.tBodies[0];
  const value = (row, i) => { const t = row.cells[i].dataset.value ?? row.cells[i].textContent.trim(); return isNaN(+t) ? t : +t; };
  heads.forEach((head, i) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = head.textContent;
    head.replaceChildren(button);
    button.addEventListener("click", () => {
      const down = head.getAttribute("aria-sort") !== "descending";
      heads.forEach((h) => h.removeAttribute("aria-sort"));
      head.setAttribute("aria-sort", down ? "descending" : "ascending");
      const rows = [...body.rows].sort((a, b) => { const x = value(a, i), y = value(b, i); return (x > y ? 1 : x < y ? -1 : 0) * (down ? -1 : 1); });
      body.append(...rows);
    });
  });
}

// Show groups with two or more pieces of evidence first. The rest are one click away
for (const list of document.querySelectorAll("[data-first]")) {
  const bar = document.createElement("div"), button = document.createElement("button"), said = document.createElement("p");
  const rows = [...list.querySelectorAll("tr[data-pieces]")];
  let all = false;
  const show = () => {
    rows.forEach((row) => { row.hidden = !all && +row.dataset.pieces < 2; });
    button.textContent = all ? list.dataset.few : list.dataset.all;
    said.textContent = list.dataset.said.replace("{n}", rows.filter((row) => !row.hidden).length).replace("{all}", rows.length);
  };
  bar.className = "choice";
  button.type = "button";
  button.className = "press";
  said.setAttribute("role", "status");
  bar.append(said, button);
  list.prepend(bar);
  button.addEventListener("click", () => { all = !all; show(); });
  show();
}

// Light up one link in the drawing
const graphs = [...document.querySelectorAll(".board .graph")];
const picks = graphs.length ? [...document.querySelectorAll("[data-pick] tr[data-link] th")] : [];
if (picks.length > 1) {
  for (const head of picks) {
    const button = document.createElement("button"), link = head.parentElement.dataset.link;
    button.type = "button";
    button.textContent = head.textContent;
    button.setAttribute("aria-pressed", "false");
    head.replaceChildren(button);
    button.addEventListener("click", () => {
      const on = button.getAttribute("aria-pressed") !== "true";
      picks.forEach((h) => h.firstElementChild.setAttribute("aria-pressed", "false"));
      button.setAttribute("aria-pressed", String(on));
      for (const graph of graphs) {
        graph.classList.toggle("picking", on);
        graph.querySelectorAll(".strands").forEach((g) => g.classList.toggle("on", on && g.dataset.link === link));
      }
    });
  }
}

// A link to a cluster opens it and its script, also when the same link is used twice
const open = () => {
  const cluster = location.hash.length > 1 && document.getElementById(location.hash.slice(1))?.closest(".cluster");
  if (!cluster) return;
  cluster.querySelectorAll("details").forEach((part) => { part.open = true; });
  cluster.scrollIntoView();
};
addEventListener("hashchange", open);
document.addEventListener("click", (event) => { if (event.target.closest?.('a[href^="#"]')) setTimeout(open); });
open();

// How it's built. The drawing is already finished, so this only plays it back once: lights off, then on again as the thread arrives
const flow = document.querySelector(".flow");
if (flow) {
  const make = (tag, name, words) => { const made = document.createElement(tag); made.className = name; made.textContent = words; return made; };
  const bar = make("div", "flow-bar", ""), told = make("p", "", flow.dataset.ask);
  const pause = make("button", "press", flow.dataset.pause), replay = make("button", "press", flow.dataset.replay);
  pause.type = replay.type = "button";
  bar.append(pause, replay, told);
  flow.querySelector(".down").after(bar);

  // Click or tab to a part to read what it does
  const parts = [...flow.querySelectorAll(".part")];
  const tell = (event) => {
    const to = event.target.closest(".part")?.getAttribute("href");
    if (!to) return;
    // Enter still follows the link to the full list. A mouse or a finger stays at the drawing
    if (event.type === "click" && event.detail) event.preventDefault();
    // tabbing to a part that the bar covers brings it into view
    if (event.target.matches(":focus-visible") && event.target.getBoundingClientRect().bottom > bar.getBoundingClientRect().top) event.target.scrollIntoView({ block: "center" });
    parts.forEach((part) => part.classList.toggle("told", part.getAttribute("href") === to));
    told.replaceChildren(...[...document.querySelector(to).childNodes].map((node) => node.cloneNode(true)));
  };
  flow.addEventListener("click", tell);
  flow.addEventListener("focusin", tell);

  // Where the thread is at each second: a part's number, the stop at the trust boundary, or the end
  const END = 8, PATH = [[0, 0], [.7, 1], [1.3, 2], [2.9, 2], [3.5, 3], [4, 4], [4.5, 5], [5, 6], [5.5, 7], [5.8, "stop"], [7.1, "stop"], [7.7, 8], [END, "end"]];
  const WORDS = [1.6, 2, 2.4], TICKS = [6.2, 6.8];
  const drawings = [...flow.querySelectorAll(".built")].map((svg) => ({
    thread: svg.querySelector(".thread"), parts: [...svg.querySelectorAll("[data-at]")], words: svg.querySelectorAll(".word"), ticks: svg.querySelectorAll(".tick"),
    places: { ...[...svg.querySelectorAll("[data-at]")].map((part) => +part.dataset.at), stop: +svg.querySelector("[data-stop]").dataset.stop, end: 100 },
  }));
  const draw = (time) => {
    const next = Math.max(1, PATH.findIndex(([when]) => when > time)), [[from, a], [to, b]] = [PATH[next - 1], PATH[next]];
    for (const { thread, parts, words, ticks, places } of drawings) {
      const far = places[a] + (places[b] - places[a]) * (time - from) / (to - from);
      thread.style.strokeDashoffset = 100 - far;
      parts.forEach((part) => part.classList.toggle("lit", far >= +part.dataset.at));
      words.forEach((word, i) => word.classList.toggle("done", time >= WORDS[i]));
      ticks.forEach((tick, i) => tick.classList.toggle("done", time >= TICKS[i]));
    }
  };

  let time = END, last = 0, frame = 0;
  const rest = () => {
    cancelAnimationFrame(frame);
    time = END;
    flow.classList.remove("playing");
    drawings.forEach(({ thread }) => { thread.style.strokeDashoffset = 0; });
    pause.textContent = flow.dataset.pause;
    pause.setAttribute("aria-disabled", "true");
  };
  const step = (now) => {
    // a hidden tab waits instead of jumping ahead
    time += Math.min(now - last, 100) / 1000;
    last = now;
    if (time >= END) return rest();
    draw(time);
    frame = requestAnimationFrame(step);
  };
  const run = () => {
    cancelAnimationFrame(frame);
    draw(time);
    flow.classList.add("playing");
    pause.textContent = flow.dataset.pause;
    pause.removeAttribute("aria-disabled");
    last = performance.now();
    frame = requestAnimationFrame(step);
  };
  let going = false;
  pause.addEventListener("click", () => {
    if (time >= END) return;
    going = !going;
    if (going) return run();
    cancelAnimationFrame(frame);
    pause.textContent = flow.dataset.resume;
  });
  const start = () => { time = 0; going = true; run(); };
  replay.addEventListener("click", start);

  // Plays once, when half of it is in view or it fills half the screen. Never with reduced motion, not even part-way
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const settle = () => { pause.hidden = replay.hidden = calm.matches; if (calm.matches) rest(); };
  calm.addEventListener("change", settle);
  rest();
  settle();
  const seen = new IntersectionObserver((entries) => {
    if (calm.matches || !entries.some((entry) => entry.intersectionRatio >= .5 || entry.intersectionRect.height >= innerHeight / 2)) return;
    seen.disconnect();
    start();
  }, { threshold: [.1, .2, .3, .4, .5] });
  flow.querySelectorAll(".built").forEach((svg) => seen.observe(svg));
}

// Explore. Every graph and every word are already in the page. This shows one group, lights up, filters, moves, and fills the evidence panel
for (const stage of document.querySelectorAll(".stage")) {
  const copy = (name) => document.querySelector(`template${name}`).content.cloneNode(true);
  const [tools, bar, far, said, none, clear] = [".tools", ".bar", ".far", ".said", ".none", ".clear"].map((name) => copy(name).firstElementChild);
  const views = [...stage.querySelectorAll(".view")], left = stage.querySelector(".left"), list = left.querySelector("ul");
  const found = bar.querySelector(".found"), more = bar.querySelector(".more"), wide = bar.querySelector(".wide"), now = said.querySelector(".now");
  const choice = tools.querySelector("[name=open]"), fold = tools.querySelector(".fold");
  const starts = new Map(views.map((one) => [one, [...one.querySelector(".told").childNodes]]));
  const sizes = new Map([...stage.querySelectorAll(".web")].map((one) => [one, [one.viewBox.baseVal.width, one.viewBox.baseVal.height]]));
  stage.classList.add("ready");
  left.append(tools);
  // next to the graph there is room for the list and the filters. Stacked, a picker and a fold take their place
  const stacked = matchMedia("(max-width: 62rem)"), settle = () => { fold.open = !stacked.matches; };
  stacked.addEventListener("change", settle);
  settle();
  stage.querySelectorAll(".web a, [data-show]").forEach((one) => one.setAttribute("role", "button"));
  let view, svg, told, all = [], links = [], nodes = [], picked = "", over = "", from = null;

  // The line from the source IPs to a piece says the same as the piece
  const panel = (key) => copy(`[data-for="${key.replace("-u", "-p")}"]`);
  const plain = (key) => (key.includes("-") ? panel(key).querySelector(".says") : starts.get(view).find((one) => one.className === "says")).textContent;
  const ends = (link) => link.dataset.ends.split(" ");

  // What belongs together: a node with its lines and their other ends, a line with its two ends
  const paint = () => {
    const key = over || picked, kin = new Set(key && [key]);
    for (const link of links) if (link.dataset.key === key || ends(link).includes(key)) [link.dataset.key, ...ends(link)].forEach((one) => kin.add(one));
    svg.classList.toggle("picking", !!key);
    all.forEach((one) => {
      one.classList.toggle("lit", kin.has(one.dataset.key));
      one.classList.toggle("picked", one.dataset.key === picked);
      one.setAttribute("aria-pressed", String(one.dataset.key === picked));
    });
    // copies of the lit lines, on top of the faded ones. Moving the lines themselves would change the order for Tab
    svg.querySelector(".over").replaceChildren(...(key ? links.filter((link) => link.matches(".lit:not(.out)")) : []).map((link) => {
      const copied = document.createElementNS(svg.namespaceURI, "g");
      copied.setAttribute("class", link.getAttribute("class"));
      copied.dataset.strength = link.dataset.strength;
      copied.append(link.querySelector(".line").cloneNode());
      return copied;
    }));
    now.textContent = key ? plain(key) : "";
    said.classList.toggle("on", !!key);
    said.classList.toggle("kept", !!picked);
  };
  const tell = (parts, keyboard, closable = true) => {
    told.replaceChildren(...parts);
    told.querySelectorAll("[data-show]").forEach((one) => one.setAttribute("role", "button"));
    told.parentElement.scrollTop = 0;
    clear.hidden = !closable;
    // someone using the keyboard goes to the answer, and Esc brings them back
    if (keyboard) told.querySelector("h2").focus();
  };
  const pick = (key, keyboard) => {
    if (!all.some((one) => one.dataset.key === key)) draw(true);
    picked = key;
    over = "";
    paint();
    tell(key.includes("-") ? panel(key).childNodes : starts.get(view), keyboard);
  };
  const drop = () => {
    const back = from?.isConnected && from.checkVisibility() ? from : svg.querySelector(`[data-key="${picked}"]`);
    picked = "";
    from = null;
    tell(starts.get(view), false, false);
    back?.focus({ preventScroll: true });
    over = "";
    paint();
  };

  // Filters hide lines, and a piece goes with its last line
  const by = [...tools.querySelectorAll("[data-by]")];
  const filter = () => {
    links.forEach((link) => link.classList.toggle("out", by.some((one) => one.value && !link.dataset[one.dataset.by].split(",").includes(one.value))));
    const seen = links.filter((link) => !link.matches(".out")), kept = new Set(seen.flatMap(ends));
    nodes.forEach((node) => node.classList.toggle("out", !node.matches(".ips") && !kept.has(node.dataset.key)));
    // counts alone are no links, so then the graph says what is missing
    const empty = !seen.some((link) => !link.matches(".count-only"));
    found.textContent = (by.some((one) => one.value) ? found.dataset.said : found.dataset.all)
      .replace("{id}", view.id).replace("{n}", links.length - (empty ? 0 : seen.length)).replace("{m}", links.length);
    const [a, b] = by.map((one) => one.selectedOptions[0].dataset.none).filter(Boolean);
    svg.classList.toggle("blank", empty);
    if (empty) {
      none.querySelector("p").textContent = (b ? none.dataset.both : none.dataset.one).replace("{id}", view.id).replace("{a}", a).replace("{b}", b);
      svg.after(none);
    } else none.remove();
  };
  none.querySelector("button").addEventListener("click", () => {
    const back = by.find((one) => one.value);
    by.forEach((one) => { one.value = ""; });
    filter();
    // the button is gone, so the focus goes back to the filter, or to what it is folded in
    (fold.open ? back : fold.querySelector("summary")).focus({ preventScroll: true });
  });
  by.forEach((choice) => choice.addEventListener("change", () => {
    picked = over = "";
    from = null;
    tell(starts.get(view), false, false);
    filter();
    paint();
  }));

  // Zoom and move: only the window onto the drawing changes
  const MOST = 6, within = (low, value, high) => Math.min(Math.max(value, low), high), spot = { x: 0, y: 0, zoom: 1 }, moves = [bar, far].flatMap((one) => [...one.querySelectorAll("[data-move]")]);
  const look = (x, y, zoom = spot.zoom) => {
    const [width, height] = sizes.get(svg);
    spot.zoom = within(1, zoom, MOST);
    const w = width / spot.zoom, h = height / spot.zoom;
    spot.x = within(0, x, width - w);
    spot.y = within(0, y, height - h);
    svg.setAttribute("viewBox", `${spot.x} ${spot.y} ${w} ${h}`);
    svg.classList.toggle("near", spot.zoom > 1);
    const stuck = { in: spot.zoom >= MOST, out: spot.zoom <= 1, reset: spot.zoom <= 1, left: spot.x <= 0, right: spot.x >= width - w, up: spot.y <= 0, down: spot.y >= height - h };
    moves.forEach((button) => button.setAttribute("aria-disabled", String(stuck[button.dataset.move])));
    // there is nowhere to move until it is zoomed in. Below the graph, so the graph stays where it is
    const lost = far.contains(document.activeElement) && spot.zoom === 1;
    far.hidden = spot.zoom === 1;
    if (lost) moves[0].focus({ preventScroll: true });
  };
  const zoom = (by, x = spot.x + sizes.get(svg)[0] / spot.zoom / 2, y = spot.y + sizes.get(svg)[1] / spot.zoom / 2) => {
    const to = within(1, spot.zoom * by, MOST), same = spot.zoom / to;
    look(x - (x - spot.x) * same, y - (y - spot.y) * same, to);
  };
  const at = (x, y) => { const point = new DOMPoint(x, y).matrixTransform(svg.getScreenCTM().inverse()); return [point.x, point.y]; };
  const STEP = { left: [-1, 0], right: [1, 0], up: [0, -1], down: [0, 1] };
  for (const row of [bar, far]) row.addEventListener("click", (event) => {
    const move = event.target.closest("[data-move]")?.dataset.move, [width, height] = sizes.get(svg);
    if (move === "in") zoom(1.5);
    else if (move === "out") zoom(1 / 1.5);
    else if (move === "reset") look(0, 0, 1);
    else if (move) look(spot.x + STEP[move][0] * width / spot.zoom / 3, spot.y + STEP[move][1] * height / spot.zoom / 3);
  });

  // A large group has two drawings: a short one first, and all of it after Expand
  function draw(whole) {
    const drawings = [...view.querySelectorAll(".web")];
    svg = whole ? drawings[0] : drawings.at(-1);
    drawings.forEach((one) => { one.toggleAttribute("hidden", one !== svg); });
    all = [...svg.querySelectorAll("[data-key]")];
    links = all.filter((one) => one.matches(".link"));
    nodes = all.filter((one) => one.matches(".node"));
    more.hidden = drawings.length < 2;
    more.textContent = whole ? view.dataset.few : view.dataset.all;
    look(0, 0, 1);
    filter();
    paint();
  }
  more.addEventListener("click", () => {
    const whole = svg !== view.querySelector(".web");
    draw(whole);
    // the short drawing may not hold what was selected
    if (picked && !all.some((one) => one.dataset.key === picked)) { picked = ""; from = null; tell(starts.get(view), false, false); paint(); }
  });
  const open = (one, asked) => {
    if (view) told.replaceChildren(...starts.get(view));
    view = one;
    told = view.querySelector(".told");
    views.forEach((other) => other.classList.toggle("open", other === view));
    list.querySelectorAll("a").forEach((link) => {
      const here = link.hash === `#${view.id}`;
      if (here) link.setAttribute("aria-current", "true"); else link.removeAttribute("aria-current");
      if (here && list.scrollHeight > list.clientHeight) list.scrollTop = link.offsetTop - list.offsetTop - list.clientHeight / 2;
    });
    view.querySelector(".web").before(bar);
    view.querySelector(".legend").before(far, said);
    choice.value = view.id;
    told.after(clear);
    picked = over = "";
    from = null;
    tell(starts.get(view), false, false);
    draw(false);
    // stacked on a phone, the graph is further down
    if (asked && view.getBoundingClientRect().top >= left.getBoundingClientRect().bottom) view.scrollIntoView();
  };
  const named = (id) => views.find((one) => one.id === id);
  const go = (one) => { history.replaceState(null, "", `#${one.id}`); open(one, true); };
  list.addEventListener("click", (event) => {
    const one = named(event.target.closest("a")?.hash.slice(1));
    if (!one || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    go(one);
  });
  choice.addEventListener("change", () => go(named(choice.value)));
  addEventListener("hashchange", () => { const one = named(location.hash.slice(1)); if (one) open(one, true); });
  open(named(location.hash.slice(1)) ?? stage.querySelector(".first"));

  clear.addEventListener("click", drop);
  said.querySelector(".below").addEventListener("click", () => {
    const title = told.querySelector("h2");
    title.focus({ preventScroll: true });
    title.scrollIntoView();
  });
  if (!document.fullscreenEnabled) wide.hidden = true;
  wide.addEventListener("click", () => { if (document.fullscreenElement) document.exitFullscreen(); else stage.requestFullscreen().catch(() => { found.textContent = wide.dataset.no; }); });
  document.addEventListener("fullscreenchange", () => wide.setAttribute("aria-pressed", String(!!document.fullscreenElement)));
  stage.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !clear.hidden) drop();
    const link = event.key === " " && event.target.closest("a[role=button]");
    if (link) { event.preventDefault(); link.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true })); }
  });

  // Point or tab to look, click, tap or press Enter to keep it. The first sentence is the same either way
  const target = (event) => event.target.closest?.(".web [data-key]");
  stage.addEventListener("pointerover", (event) => { if (event.pointerType === "mouse") { const key = target(event)?.dataset.key ?? ""; if (key !== over) { over = key; paint(); } } });
  stage.addEventListener("pointerleave", () => { over = ""; paint(); });
  // on the stage, because Chrome gives an SVG that listens for focus a tab stop of its own
  stage.addEventListener("focusin", (event) => {
    if (!target(event)?.matches(":focus-visible")) return;
    over = target(event).dataset.key;
    paint();
    // the sentence under the graph sticks to the bottom of the window, and must not cover what has the focus
    if (event.target.getBoundingClientRect().bottom > said.getBoundingClientRect().top) event.target.scrollIntoView({ block: "center" });
  });
  stage.addEventListener("focusout", (event) => { if (target(event)) { over = ""; paint(); } });
  let dragged = false;
  stage.addEventListener("click", (event) => {
    const one = target(event), key = one?.dataset.key ?? event.target.closest(".slip [data-show]")?.dataset.show;
    // with Ctrl or Cmd it is still a link to the group's page
    if (!key || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    if (one && dragged && event.detail) return;
    if (one) from = one;
    pick(key, !event.detail);
  });

  const held = new Map();
  for (const web of sizes.keys()) {
    // Scrolling the page past the graph must not zoom it, so the wheel needs Ctrl. A trackpad pinch arrives the same way
    web.addEventListener("wheel", (event) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      zoom(Math.exp(within(-50, -event.deltaY, 50) * .008), ...at(event.clientX, event.clientY));
    }, { passive: false });
    web.addEventListener("dragstart", (event) => event.preventDefault());
    web.addEventListener("pointerdown", (event) => {
      if (event.button) return;
      if (!held.size) dragged = false;
      held.set(event.pointerId, [event.clientX, event.clientY]);
    });
    web.addEventListener("pointermove", (event) => {
      const was = held.get(event.pointerId), to = [event.clientX, event.clientY];
      if (!was) return;
      if (held.size > 1) {
        const other = [...held].find(([id]) => id !== event.pointerId)[1], far = (a) => Math.hypot(a[0] - other[0], a[1] - other[1]);
        const middle = (a) => at((a[0] + other[0]) / 2, (a[1] + other[1]) / 2), [x, y] = middle(to), [oldX, oldY] = middle(was);
        dragged = true;
        zoom(far(to) / (far(was) || 1), x, y);
        look(spot.x + oldX - x, spot.y + oldY - y);
      } else {
        if (spot.zoom === 1 || !dragged && Math.hypot(to[0] - was[0], to[1] - was[1]) < 5) return;
        dragged = true;
        web.setPointerCapture(event.pointerId);
        const [x, y] = at(...to), [oldX, oldY] = at(...was);
        look(spot.x + oldX - x, spot.y + oldY - y);
      }
      held.set(event.pointerId, to);
    });
  }
  for (const end of ["pointerup", "pointercancel"]) addEventListener(end, (event) => held.delete(event.pointerId));

  // Jump to a group: "G003", "g3" and "3" all work. What was typed is only compared, never shown
  tools.querySelector("form").addEventListener("submit", (event) => {
    event.preventDefault();
    const input = event.target.querySelector("input"), typed = input.value.trim().match(/^g?0*(\d{1,3})$/i), one = typed && named(`G${typed[1].padStart(3, "0")}`);
    if (one) return go(one);
    picked = over = "";
    paint();
    from = input;
    tell(copy(".nothing").childNodes, true);
  });
}
