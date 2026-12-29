/* The drawings every surface shares: one insect per kind of tracker, and where they land on the sheet.
 * "Web bug" is the old name for a tracking pixel. A blocked one is stuck; one that got through is still flying.
 * The same file ships in the extension and the Mac dashboard (tests keep the copies identical). */
(function (root) {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const INK = "#23140a", BODY = "#33200f", SHEEN = "#8a5a26";
  const KIND = Object.freeze({
    ads: "fly", tracking: "mosquito", recording: "moth", threat: "wasp", other: "beetle",
  });
  const MEANING = Object.freeze({ads: "Advertising", tracking: "Tracking", recording: "Session recording and fingerprinting", threat: "Malware and phishing", other: "Other"});

  function rng(seed) {
    let h = 2166136261;
    for (const c of String(seed)) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
    return () => {
      h += 0x6d2b79f5;
      let t = Math.imul(h ^ (h >>> 15), 1 | h);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function s(tag, attrs, ...children) {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    n.append(...children.filter(Boolean));
    return n;
  }
  const ell = (cx, cy, rx, ry, fill, more) => s("ellipse", {cx, cy, rx, ry, fill, ...more});
  const path = (d, fill, more) => s("path", {d, fill: fill || "none", ...more});
  const line = (d, width, colour = INK, more) => path(d, "none", {stroke: colour, "stroke-width": width, "stroke-linecap": "round", "stroke-linejoin": "round", ...more});
  /** Both sides of the insect from one half. The mirror gets its own wobble so no two sides match exactly. */
  const both = (draw) => [draw(), s("g", {transform: "matrix(-1 0 0 1 100 0)"}, ...[].concat(draw()))].flat();

  /** Three jointed pairs. Points are for the left side; the last joint moves a little on every insect. */
  function legs(pairs, wobble, width) {
    const g = s("g", {});
    for (const side of [0, 1]) {
      const half = s("g", side ? {transform: "matrix(-1 0 0 1 100 0)"} : {});
      for (const joints of pairs) {
        const p = joints.map(([x, y], i) => [x + (i ? (wobble() - .5) * i * 4 : 0), y + (i ? (wobble() - .5) * i * 4 : 0)]);
        half.append(line(`M${p[0]}L${p[1]}`, width * 1.5), line("M" + p.slice(1).map((q) => q.map((v) => v.toFixed(1))).join("L"), width));
      }
      g.append(half);
    }
    return g;
  }
  const WING = {fill: "#fff3d6", "fill-opacity": ".5", stroke: INK, "stroke-width": ".9", "stroke-opacity": ".75", "stroke-linejoin": "round"};
  const vein = (d) => line(d, .6, INK, {"stroke-opacity": ".55"});

  const DRAW = {
    fly(w) {
      return [
        legs([[[43, 38], [29, 31], [23, 18], [27, 10]], [[41, 45], [22, 46], [9, 56], [3, 66]], [[43, 51], [30, 68], [27, 87], [19, 96]]], w, 1.3),
        ell(50, 66, 12, 17, BODY), path("M39.500 60Q50 65 60.500 60M38.500 67Q50 72 61.500 67M40.500 74Q50 79 59.500 74", "none", {stroke: SHEEN, "stroke-width": 1.5, "stroke-opacity": ".8"}),
        ...both(() => s("g", {}, s("path", {d: "M46 40C31 43 9 64 11 84C13 95 31 90 40 74C45 64 48 52 47 43Z", ...WING}),
          vein("M45 43C35 52 21 68 15 86M45 44C39 56 32 72 26 88M46 46C44 56 41 66 36 78M31 56L38 59M24 65L34 70"))),
        ell(50, 43, 11.500, 12.500, INK), path("M45.500 34V51M50 33V53M54.500 34V51", "none", {stroke: SHEEN, "stroke-width": 1.1, "stroke-opacity": ".75"}),
        ell(50, 27, 9, 6.500, INK),
        ...both(() => s("g", {}, ell(41.500, 26, 6, 7.500, "#8c1f12"), ell(40, 23.500, 1.800, 2.600, "#ffd9b8", {"fill-opacity": ".75"}))),
        line("M48.500 21L46.500 16.500M51.500 21L53.500 16.500", .9),
        line("M41 55L37 53M59 55L63 53M42 80L39 84M58 80L61 84M50 83V88", .7),
      ];
    },
    mosquito(w) {
      return [
        legs([[[47, 37], [28, 27], [15, 12], [12, 3]], [[46, 41], [21, 38], [6, 54], [2, 70]], [[47, 45], [25, 56], [21, 84], [10, 97]]], w, .95),
        ...both(() => s("g", {}, s("path", {d: "M48 40C40 46 27 68 27 84C29 91 38 84 43 70C47 58 49 48 49 42Z", ...WING}), vein("M47 43C41 55 34 70 30 86M48 45C45 57 41 70 36 82"))),
        path("M46.500 46C44.500 58 45 76 50 88C55 76 55.500 58 53.500 46Z", BODY),
        path("M45.600 53H54.400M45.300 60H54.700M45.600 67H54.400M46.400 74H53.600M47.600 80H52.400", "none", {stroke: "#e9c27c", "stroke-width": 1.7}),
        ell(50, 40, 6, 8, INK), ell(50, 29, 4.200, 4.200, INK), ...both(() => ell(47, 28.500, 1.900, 2.500, "#8c1f12")),
        line("M50 26V7", 1.3), ...both(() => line("M48.500 26C46 20 43 16 38 13M46.800 21.500L42.500 22M45.300 18.800L41.500 18.500M46 20L45.800 15.500M43.500 16.500L43 12.500", .7)),
      ];
    },
    moth(w) {
      const wing = "#6b4320", pale = "#d9ac68";
      return [
        legs([[[46, 34], [36, 24], [33, 15]]], w, 1),
        ...both(() => s("g", {},
          path("M47 48C34 50 19 60 19 74C21 88 35 91 43 80C47 72 49 60 49 50Z", "#7d5229", {stroke: INK, "stroke-width": .9}),
          ell(31, 73, 6, 6, pale), ell(31, 73, 3.600, 3.600, INK), ell(29.800, 71.800, 1.100, 1.100, "#fff3d6"),
          path("M24 83Q34 89 42 78", "none", {stroke: pale, "stroke-width": 1.200, "stroke-opacity": ".8"}),
          path("M48 36C36 24 14 14 3 20C1 34 13 53 30 57C40 58 47 54 49 48Z", wing, {stroke: INK, "stroke-width": .9}),
          path("M4 24C8 38 19 50 33 54M9 21C15 34 25 44 40 50", "none", {stroke: pale, "stroke-width": 1.300, "stroke-opacity": ".75"}),
          ell(23, 34, 7, 7, pale), ell(23, 34, 4.400, 4.400, INK), ell(21.500, 32.400, 1.400, 1.400, "#fff3d6"),
          line("M48 27C43 21 37 15 28 11M45 23.500L40 23M42 20.300L36.500 20M38.500 17L33 17.200M44.500 22.500L44.500 17M41 18.800L41.500 13.500M36.500 15L37 10.500", .8))),
        path("M44.500 45C43 60 45 76 50 84C55 76 57 60 55.500 45Z", BODY), path("M44.700 54H55.300M44.900 61H55.100M45.800 68H54.200M47.300 75H52.700", "none", {stroke: "#a87338", "stroke-width": 1.600}),
        ell(50, 40, 8, 9.500, "#4a2d14"), line("M43 35L41 33M43 41L40 41M44 47L41 49M57 35L59 33M57 41L60 41M56 47L59 49M47 33L46 30M53 33L54 30", 1.100, "#8a5a26"),
        ell(50, 29, 4.500, 4, INK),
      ];
    },
    wasp(w) {
      const band = "#ffc928";
      return [
        legs([[[45, 33], [31, 27], [22, 15], [25, 7]], [[44, 38], [26, 41], [13, 53], [8, 64]], [[45, 42], [31, 57], [25, 77], [16, 90]]], w, 1.4),
        path("M50 47C61 51 63 65 58 78Q54 88 50 95Q46 88 42 78C37 65 39 51 50 47Z", INK),
        path("M41 56Q50 61 59 56L60 60.500Q50 66 40 60.500ZM40 66Q50 72 60 66L59.300 70.500Q50 77 40.700 70.500ZM42.500 76Q50 82 57.500 76L56 80.500Q50 85 44 80.500Z", band),
        line("M50 93V99", 1.300),
        ...both(() => s("g", {}, s("path", {d: "M46 36C36 39 14 53 8 70C9 78 22 75 33 63C41 54 46 45 47 39Z", ...WING, "fill-opacity": ".62"}), vein("M45 38C33 46 19 58 11 73M45 40C37 50 29 60 20 69"))),
        ell(50, 37, 9, 10.500, INK), path("M44 30Q50 34 56 30", "none", {stroke: band, "stroke-width": 2.200}), ell(50, 47, 2.500, 3, INK),
        path("M41 22Q41 14 50 14Q59 14 59 22Q57 28 50 28Q43 28 41 22Z", band, {stroke: INK, "stroke-width": 1}),
        ...both(() => s("g", {}, ell(42.500, 20.500, 3, 5, INK), line("M47.500 15C44 9 38 6 32 7", 1.300))), line("M47 28L50 25L53 28", 1.200),
      ];
    },
    beetle(w) {
      return [
        legs([[[42, 38], [28, 30], [23, 18], [28, 12]], [[38, 52], [20, 52], [10, 62], [4, 70]], [[40, 64], [25, 74], [22, 90], [14, 96]]], w, 1.700),
        path("M50 38C67 38 70 54 67 68C64 82 56 89 50 89C44 89 36 82 33 68C30 54 33 38 50 38Z", "#2b1a0e"),
        line("M50 39V88", 1.100, "#8a5a26"), path("M42 45C37 54 37 70 43 81M45.500 43C42.500 54 42.500 72 46.500 84M58 45C63 54 63 70 57 81M54.500 43C57.500 54 57.500 72 53.500 84", "none", {stroke: "#6b4320", "stroke-width": .9}),
        path("M37 50C35 58 36 66 38 71", "none", {stroke: "#ffe2a8", "stroke-width": 2, "stroke-opacity": ".6", "stroke-linecap": "round"}),
        path("M37 38Q38 26 50 26Q62 26 63 38Q50 43 37 38Z", INK), path("M43 27Q43 18 50 18Q57 18 57 27Z", INK),
        ...both(() => line("M46 19C42 13 37 11 31 12", 1.200)),
      ];
    },
  };

  /** One insect, head up, in a 100 by 100 box. Decorative: the words beside it carry the meaning. */
  function drawing(purpose, seed) {
    return s("g", {}, ...DRAW[KIND[purpose] || "beetle"](rng(seed ?? purpose)));
  }
  function icon(purpose, size = 24, seed) {
    const svg = s("svg", {viewBox: "0 0 100 100", width: size, height: size, class: "bug-icon", "aria-hidden": "true"});
    svg.append(drawing(purpose, seed));
    return svg;
  }

  /** Dart-throwing with the best of many candidates, so insects spread out without a grid. Boxes in `avoid` stay clear. */
  function scatter(items, {width, height, avoid = [], seed = "sheet", margin = 4}) {
    const next = rng(seed), placed = [];
    for (const item of [...items].sort((a, b) => b.size - a.size)) {
      const r = item.size / 2;
      let best = null;
      for (let i = 0; i < 90; i++) {
        const x = margin + r + next() * Math.max(0, width - 2 * (r + margin)), y = margin + r + next() * Math.max(0, height - 2 * (r + margin));
        if (avoid.some((b) => x + r * .8 > b.x && x - r * .8 < b.x + b.w && y + r * .8 > b.y && y - r * .8 < b.y + b.h)) continue;
        let gap = Math.min(40, x - r, y - r, width - x - r, height - y - r) + 14;
        for (const p of placed) gap = Math.min(gap, Math.hypot(p.x - x, p.y - y) - (p.size / 2 + r) * .82);
        if (!best || gap > best.gap) best = {gap, x, y};
      }
      if (!best || best.gap < -item.size * .35) continue;
      placed.push({...item, x: best.x, y: best.y, turn: Math.round(next() * 360)});
    }
    return placed;
  }

  /** The glue creeps up every leg and wing it touches, so its edge is the insect's own outline, swollen. */
  function glue(purpose, seed) {
    const g = drawing(purpose, seed);
    for (const n of g.querySelectorAll("path,ellipse")) {
      if (n.getAttribute("fill") !== "none") n.setAttribute("fill", "currentColor");
      n.setAttribute("stroke", "currentColor");
      n.setAttribute("stroke-width", Number(n.getAttribute("stroke-width") || 0) + 7);
      for (const k of ["fill-opacity", "stroke-opacity"]) n.removeAttribute(k);
      n.setAttribute("stroke-linejoin", "round");
    }
    return g;
  }
  /** A stuck insect: shadow in the glue on the lower side, shine on the upper side. */
  function stuck({purpose, seed, x, y, size, turn}) {
    const k = (size / 100).toFixed(3), rad = -turn * Math.PI / 180;
    const place = (dx, dy) => `translate(${(dx * Math.cos(rad) - dy * Math.sin(rad)).toFixed(1)} ${(dx * Math.sin(rad) + dy * Math.cos(rad)).toFixed(1)})`;
    return s("g", {class: "bug stuck", transform: `translate(${x.toFixed(1)} ${y.toFixed(1)}) rotate(${turn}) scale(${k}) translate(-50 -50)`},
      s("g", {transform: place(-1.5, -2.5), color: "#ffe9a6", opacity: ".36"}, glue(purpose, seed)),
      s("g", {transform: place(2, 4), color: "#a35a00", opacity: ".55"}, glue(purpose, seed)),
      drawing(purpose, seed));
  }

  /** One that got through: still in the air, with the loop it flew. */
  function loose({purpose, seed, x, y, size, turn}, trail = true) {
    const k = size / 100, r = rng("loop" + seed), a = size * (1.1 + r() * .5), up = size * (.5 + r() * .5);
    const g = s("g", {class: "bug loose", transform: `translate(${x.toFixed(1)} ${y.toFixed(1)}) rotate(${turn})`});
    if (trail) g.append(s("path", {class: "flight", d: `M0 ${size * .5}C${-a * .2} ${size * .5 + up} ${a * .9} ${size * .7 + up} ${a * .7} ${size * .5 + up * .4}C${a * .5} ${size * .2 + up * .2} ${-a * .1} ${size * .6 + up} ${-a * .5} ${size * .9 + up * 1.5}`, fill: "none"}));
    g.append(s("g", {class: "wings", transform: `scale(${k.toFixed(3)}) translate(-50 -50)`}, drawing(purpose, seed)));
    return g;
  }
  function canvas(width, height, label) {
    const svg = s("svg", {viewBox: `0 0 ${width} ${height}`, width, height, class: "bugs"});
    if (label) { svg.setAttribute("role", "img"); svg.setAttribute("aria-label", label); } else svg.setAttribute("aria-hidden", "true");
    return svg;
  }

  root.WebBugs = Object.freeze({KIND, MEANING, icon, scatter, stuck, loose, canvas, drawing, rng, svg: s});
})(globalThis);
