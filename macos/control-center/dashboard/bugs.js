/* The one ASCII accent: an insect set in type. "Web bug" is the old name for a tracking pixel.
 * Each insect is typeset from the text of what it stands for, such as the blocked address. Its colour and size come from
 * the page's CSS (.type-art in tokens.css). Use one per view, in a picture slot, never as interface.
 * The same file ships in the extension and the Mac dashboard. Maps come from docs/design/review/ascii. */
(function (root) {
  "use strict";
  const KIND = Object.freeze({ads: "fly", tracking: "mosquito", recording: "moth", threat: "wasp", other: "beetle"});
  const MEANING = Object.freeze({ads: "Advertising", tracking: "Tracking", recording: "Session recording and fingerprinting", threat: "Malware and phishing", other: "Other"});
  const CELL = 0.6;   // width over height of one character of .type-art, which sets the line height to the type size
  /* BAKED */
  const N = 72;
  const BAKED = {
    fly: {map: "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv?8X8vvXGNGvvIQDQvvD)/=:=/)vv?.4o4.vv:.4o4.vv:./y/.vv:y[vv:y[vv:y[vv?yQvvDyQvvIyGvvSy=vvv[vvv5.%=%.vvv+3%=%3vvv!8%=%8vvv8%=%8vvq=%=%=vvg\"=%=%=\"vvX,=%=%=,vvD6=%=%=6vv0@=%=%=@vv!E=%=%=EvlO=%=%=Ov]T#8%=%8#TvST(8%=%8(TvIT('3%=%3'(Tv?T(1.%=%.1(Tv5T-1e1-Tv+T-1o1-Tv&T(6o6(Tv!T(;o;(TqT(;y;(TgT-;y;-TbT(;*o*;(T]T(@>G>@(TXO-@)p)@-OST(EB>BE(TNO(Jy)J(OIT(E#y)#E(TDO(J#%y%#J(ODO(E(4[4(E(O?O(J(\"z\"(J(O:O(E('.~.'(E(O:J(J('y'(J(J:J(E(,y,(E(J5J(E-1o1(J(J0J(E(6*[*6(E(J0J(@-1!9=9!1-@(J0E(E(1+$~$+1(E(E0E(@(1534351(@(E0E(@(,?Q?,(@(E5;(@(,IGI,(@(;:;(E#\"X=X\"#E(;?6(EvlE(6I1#@vv&;(1X@vvD@vvvvvvvvvvvvvvvvvvvv?",
      legs: [[[40,35],[27,28],[20,14],[26,4]],[[38,43],[17,43],[4,54],[0,66]],[[42,54],[28,72],[27,90],[18,100]],[[60,35],[73,28],[80,14],[74,4]],[[62,43],[83,43],[96,54],[100,66]],[[58,54],[72,72],[73,90],[82,100]]]},
    mosquito: {map: "vvvvvvvvvq)vvvl)vvvl)vvvl)vvvl)vvvl)vvvl)vvvl)vvvl)vvvl)vvvl)vvvl)vvvb=vvvSGvvvNGvvvIQvvvDQvvvIGvvvNGvvvS=vvvSGvvvIQvvvDQvvv?[vvv:[vvv:[vvv:[vvv?Qvvv?\"Q\"vvv5'Q'vvv+1G1vvv!1#G#1vvq6#G#6vvl1(G(1vvg6(G(6vv]6(\"G\"(6vvX6(\"G\"(6vvS6(~(6vvI;(~(;vvD6(,G,(6vv?;(,G,(;vv:6(1G1(6vv5;('~'(;vv06-'~'(;vv+;(6G6(;vv&;(6G6(;vv!;(;G;(;vv;(;G;(;vv6-1~1-6vq;(6~6(;vl;(;!G!;(;vl6(@!G!@(6vg;(@&=&@(;vb;(;+=+;(;vb6(;!~!;(6vb6(;!~!;(6vb6(65=56(6v];(1:=:1(;vX6(6:=:6(6vX6(1D3D1(6vX6(,5~5,(6vX1(,:~:,(1v],(\"X3X\"(,vg,g)g,vvl)vvvl)vvvvvvvvvvvvvvvvvq",
      legs: [[[45,35],[27,25],[13,10],[11,0]],[[44,40],[20,36],[4,53],[0,72]],[[45,46],[22,56],[15,84],[4,99]],[[47,22],[40,13],[34,11]],[[55,35],[73,25],[87,10],[89,0]],[[56,40],[80,36],[96,53],[100,72]],[[55,46],[78,56],[85,84],[96,99]],[[53,22],[60,13],[66,11]]]},
    moth: {map: "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv&EvvlE&cvvDw^vv&ww\"vbww;X3Xw6#w1DGDw1#'(J<@?G?@<J('(EK@5G5@KE(\"!\"(;2)7@0G0@7)2;(\"&\"(6-=-J&G&J-=-6(\"&\"-1($/3-J!G!J-3/$(1-\"&'(,-$/3-JQJ-3/$-,('+\"-'-)*8(E[E(8*)-'-\"0'('-G-E[E-G-'('0,(\"-G-E[E-G-\"(,5'('-B-@e@-B-\"-':,(\"28-EeE-82\"(,?,(\"PJeJP\"(,D,-\"FOeOF\"-,I,-'2^[^2'-,S,-w[w-,X1-r[r-1]1-rQr-1g1-mQm-1q1-hQh-1v!6-^Q^-6v+62TQT26v5;2JQJ2;vD;71f17;vX;-1f1-;vgcQcvghQhv]mQmvSrQrvNhfhvImfmv?w\"Qw\"v:w\"Qw\"v5w'Qw'v0@A;Q;A@v0;K,f,K;v+;2.2,~,2.-@v&;-8-6G6-8-;v&;(B(6G6(B(;v&;(B-1G1-B(;v&;(B(6G6(B(;v&;-8-1R1-8-;v+;-.21R12.-;v0;K6&=&6K;v5@<;+3+;<@v:w030wv?m:):mvIc?)?cvXOv&Ovq1vD1vvvvvvvvvvvvvvvvvvvvvvvvv!",
      legs: [[[48,23],[42,14],[33,7],[27,6]],[[52,23],[58,14],[67,7],[73,6]]]},
    wasp: {map: "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvg=vvvNQvvv?[vvv5.%=%.vvv+./3/)vvv+./3/.vvv&./3/.vvv&./3/.vvv+.%=%.vvv0evvv5[vvv?QvvvDQvvv?[vvv:[vvv5evvv0evvv+ovvv&ovvv!\"o\"vvl,o,vvX6o6vvI@e@vv:E#e#Evv&J(e(JvqE2\"[\"2EvgE-1Q1-EvXJ-;G;-JvIJ-E!3!E-Jv?J-EGE-Jv5E-JQJ-Ev+E-J[J-Ev!E-JeJ-EqE-OeO-ElE(OoO(EgE(ToT(E]E(J/o/J(ESE-JCGCJ-EN@-Oz4O-@I@-^z^-@D@(^!3R3!^(@?@(^&y&^(@:;-Y&y)&Y-;5@(Y&/o/&Y(@0;-T+>Q>+T-;0;(T0z40T(;06-JDzDJ-606(JI.~.IJ(65^XoX^?JgogJS'v*e*v'vg9Q9vvlz*vvqzvvv+~vvv:[vvv?QvvvDQvvvIGvvvS=vvvX=vvv]3vvvb3vvvg)vvvvvq",
      legs: [[[42,33],[29,26],[19,14],[22,4]],[[41,39],[22,41],[8,52],[3,64]],[[43,45],[28,60],[24,82],[14,94]],[[47,12],[42,4],[33,2]],[[58,33],[71,26],[81,14],[78,4]],[[59,39],[78,41],[92,52],[97,64]],[[57,45],[72,60],[76,82],[86,94]],[[53,12],[58,4],[67,2]]]},
    beetle: {map: "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvg=vvvNQvvv?[vvv:[vvv5evvv0evvv0evvvvvvv:Qvvv:evvv&yvvqy)vvly)vvgy3vvby3vv]y=vvXy=vvXy=vvXy=vvS/y)/vvNMGMvv]z*vvl=H=vvgQ*Qvv]V*VvvS=%8*8%=vvI=*8*8*=vvD=%=*=%=vvD8*=*=*8vv?=*=*=*=vv:=%B*B%=vv:=%B*B%=vv:8*B*B*8vv:8*B*B*8vv:8*B*B*8vv:8*B*B*8vv:8*B*B*8vv:8%G*G%8vv:8%G*G%8vv:8*B*B*8vv:8*B*B*8vv:8*B*B*8vv:8*B*B*8vv?3*B*B*3vvD3*B*B*3vvD8%B*B%8vvD8%B*B%8vvI3%B*B%3vvN3*=*=*3vvN3*=*=*3vvS3%=*=%3vvX3*8*8*3vv].*8*8*.vvb3%8*8%3vvg.*3*3*.vvq.%3*3%.vvv.%3*3%.vvv!B*Bvvv+=*=vvv:3*3vvvN)*)vvvvvvvvvvvvvg",
      legs: [[[36,36],[22,28],[17,14],[22,5]],[[31,54],[14,53],[4,64],[0,76]],[[34,72],[20,80],[17,93],[8,100]],[[45,12],[40,4],[30,2]],[[64,36],[78,28],[83,14],[78,5]],[[69,54],[86,53],[96,64],[100,76]],[[66,72],[80,80],[83,93],[92,100]],[[55,12],[60,4],[70,2]]]},
  };
  /* END */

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

  // Map classes. A vein is a gap in the wing and a band is a gap in the body, so both print as empty cells.
  const EMPTY = 0, WING = 1, VEIN = 2, BODY = 3;
  const maps = {};
  function mapOf(name) {
    if (maps[name]) return maps[name];
    const cells = new Uint8Array(N * N);
    let i = 0;
    for (const ch of BAKED[name].map) {
      const v = (ch === "~" ? 92 : ch.charCodeAt(0)) - 33;
      for (let k = Math.floor(v / 5) + 1; k > 0; k--) cells[i++] = v % 5;
    }
    return (maps[name] = cells);
  }

  /** A grid of character cells. `ink` says how a cell is set: b body, w wing, l leg, h kept empty. */
  function grid(cols, rows, aspect = CELL) {
    return {cols, rows, aspect, ch: new Array(cols * rows).fill(" "), ink: new Array(cols * rows).fill("")};
  }
  const put = (g, c, r, ch, ink) => { if (c >= 0 && r >= 0 && c < g.cols && r < g.rows) { const i = r * g.cols + c; g.ch[i] = ch; g.ink[i] = ink; } };

  /** Endless text, one character at a time, single-spaced. */
  function stream(text) {
    const t = `${String(text).replace(/\s+/g, " ").trim()} `;
    let i = 0;
    return () => t[i++ % t.length];
  }

  /** The character that lies along a stroke: by its slope, and by where in the cell a flat one falls. */
  function strokeChar(dx, dy, y) {
    const a = Math.atan2(Math.abs(dy), Math.abs(dx)) * 180 / Math.PI;
    if (a > 68) return "|";
    if (a > 24) return dx * dy > 0 ? "\\" : "/";
    const f = y - Math.floor(y);
    return f < 0.34 ? "'" : f < 0.7 ? "-" : "_";
  }

  /** One thin line: a character per row when steep, a character per column when flat. */
  function stroke(g, [x0, y0], [x1, y1]) {
    const dx = x1 - x0, dy = y1 - y0, steep = Math.abs(dy) > Math.abs(dx) * g.aspect * 0.8;
    const n = Math.max(1, Math.ceil(steep ? Math.abs(dy) : Math.abs(dx)));
    for (let s = 0; s <= n; s++) { const x = x0 + dx * s / n, y = y0 + dy * s / n; put(g, Math.floor(x), Math.floor(y), strokeChar(dx * g.aspect, dy, y), "l"); }
  }

  /**
   * Set one insect into the grid. col and row are its centre, size its height in rows, turn in degrees clockwise.
   * Every inked cell takes the next character of its own text.
   */
  function insect(g, {purpose, text, col, row, size, turn = 0, seed = text}) {
    const name = KIND[purpose] || "beetle", map = mapOf(name), next = stream(text), wobble = rng(seed);
    const rad = turn * Math.PI / 180, cos = Math.cos(rad), sin = Math.sin(rad), k = size / 100;
    const reach = Math.ceil(size * 0.75), wide = Math.ceil(reach / g.aspect);
    // Legs first, so the body sits on top of them.
    const at = ([x, y]) => { const u = (x - 50) * k, v = (y - 50) * k; return [col + (u * cos - v * sin) / g.aspect, row + u * sin + v * cos]; };
    for (const joints of BAKED[name].legs) {
      const p = joints.map(([x, y], i) => at([x + (i > 1 ? (wobble() - 0.5) * 6 : 0), y + (i > 1 ? (wobble() - 0.5) * 6 : 0)]));
      for (let i = 1; i < p.length; i++) stroke(g, p[i - 1], p[i]);
    }
    for (let r = Math.floor(row) - reach; r <= row + reach; r++) for (let c = Math.floor(col) - wide; c <= col + wide; c++) {
      if (c < 0 || r < 0 || c >= g.cols || r >= g.rows) continue;
      const n = [0, 0, 0, 0, 0];
      for (let b = 0; b < 4; b++) for (let a = 0; a < 3; a++) {
        const u = (c + (a + 0.5) / 3 - col) * g.aspect / k, v = (r + (b + 0.5) / 4 - row) / k;
        const x = Math.floor((u * cos + v * sin + 50) * N / 100), y = Math.floor((v * cos - u * sin + 50) * N / 100);
        n[x < 0 || y < 0 || x >= N || y >= N ? EMPTY : map[y * N + x]]++;
      }
      if (n[EMPTY] > 6) continue;
      let cls = EMPTY + 1;
      for (let i = 2; i < 5; i++) if (n[i] > n[cls]) cls = i;
      if (cls === WING) put(g, c, r, next(), "w");
      else if (cls === BODY) put(g, c, r, next(), "b");
      else put(g, c, r, " ", "h");
    }
  }

  /** The grid as one <pre>, hidden from screen readers: the words beside it carry the meaning. */
  function print(g, cls = "type-art") {
    const pre = document.createElement("pre");
    pre.className = cls;
    pre.setAttribute("aria-hidden", "true");
    const TAG = {b: "b"};
    for (let r = 0; r < g.rows; r++) {
      let run = "", tag = "";
      const flush = () => {
        if (!run) return;
        if (tag) { const n = document.createElement(tag); n.textContent = run; pre.append(n); } else pre.append(document.createTextNode(run));
        run = "";
      };
      for (let c = 0; c < g.cols; c++) {
        const i = r * g.cols + c, t = TAG[g.ink[i]] || "";
        if (t !== tag) { flush(); tag = t; }
        run += g.ch[i];
      }
      flush();
      if (r < g.rows - 1) pre.append(document.createTextNode("\n"));
    }
    return pre;
  }

  /** One insect, `rows` lines high, as an element to put in a picture slot. */
  function figure(purpose, text, {rows = 24, turn = 0} = {}) {
    const g = grid(Math.ceil(rows * 1.1 / CELL), rows, CELL);
    insect(g, {purpose, text: text || MEANING[purpose] || MEANING.other, col: g.cols / 2, row: rows / 2, size: rows * 0.94, turn});
    return print(g);
  }

  root.WebBugs = Object.freeze({KIND, MEANING, grid, insect, print, figure});
})(globalThis);
