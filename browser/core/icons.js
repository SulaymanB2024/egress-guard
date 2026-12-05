/* One icon set for the companion pages: 24-unit grid, 1.75 stroke, round caps and joins, drawn in currentColor.
 * Built with DOM calls (no markup strings). Decorative: every icon sits next to words that say the same thing. */
(function (root) {
  "use strict";
  const PATHS = {
    shield: ["M12 3 5 6v5.5c0 4.3 3 8 7 9.5 4-1.5 7-5.2 7-9.5V6l-7-3Z", "m9 12 2 2 4-4"],
    threat: ["M12 3 5 6v5.5c0 4.3 3 8 7 9.5 4-1.5 7-5.2 7-9.5V6l-7-3Z", "M12 8v4.5", "M12 16h.01"],
    link: ["M10 14a4 4 0 0 0 5.66 0l2.83-2.83a4 4 0 0 0-5.66-5.66l-1 1", "M14 10a4 4 0 0 0-5.66 0l-2.83 2.83a4 4 0 0 0 5.66 5.66l1-1"],
    cookie: ["M20.5 12.5A8.5 8.5 0 1 1 11.5 3.5a3 3 0 0 0 4 4 3 3 0 0 0 5 5Z", "M8.5 10h.01", "M12 15h.01", "M8 15.5h.01", "M15.5 14h.01"],
    consent: ["M4 6.5A2.5 2.5 0 0 1 6.5 4h11A2.5 2.5 0 0 1 20 6.5v7a2.5 2.5 0 0 1-2.5 2.5H10l-4 4v-4h0A2 2 0 0 1 4 14Z", "m10 8 4 4", "m14 8-4 4"],
    mail: ["M4 6.5A2.5 2.5 0 0 1 6.5 4h11A2.5 2.5 0 0 1 20 6.5v11a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 17.5Z", "m4.5 7 7.5 6 7.5-6"],
    eye: ["M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z", "M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z"],
    scissors: ["M6 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z", "M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z", "M8.2 7.8 20 18", "M8.2 16.2 20 6"],
    block: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "m5.6 5.6 12.8 12.8"],
    chart: ["M4 20h16", "M7 16v-5", "M12 16V7", "M17 16v-3"],
    pin: ["M9 4h6l-1 6 3 3H7l3-3-1-6Z", "M12 13v7"],
    arrow: ["M5 12h14", "m13 6 6 6-6 6"],
  };
  const NS = "http://www.w3.org/2000/svg";
  /** An <svg class="icon"> for `name`, or null. */
  function icon(name, doc = root.document) {
    const d = PATHS[name];
    if (!d) return null;
    if (typeof doc.createElementNS !== "function") {   // non-SVG documents (tests): an empty, decorative placeholder
      const span = doc.createElement("span");
      span.className = "icon";
      span.setAttribute("aria-hidden", "true");
      return span;
    }
    const svg = doc.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const p of d) {
      const path = doc.createElementNS(NS, "path");
      path.setAttribute("d", p);
      svg.append(path);
    }
    return svg;
  }
  const api = Object.freeze({icon, names: Object.keys(PATHS)});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGIcons = api;
})(globalThis);
