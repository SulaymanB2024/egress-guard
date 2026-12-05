/* Import-only cosmetic compiler. Manual selectors retain the strictly smaller
 * core/selectors.js grammar. A procedural program is data: bounded native CSS
 * seeds, read-only DOM predicates, and (optionally) one ancestor projection.
 * It never executes list-provided JS, writes CSS, clicks, or removes a node. */
(function (root) {
  "use strict";
  const base = typeof module !== "undefined" && module.exports ? require("./selectors.js") : root.EGSelectors;
  const MAX_HAS = 2, MAX_RELATIVE_PARTS = 3, MAX_RELATIVE_ALTERNATIVES = 2, MAX_ARGUMENT = 160;
  const MAX_PROGRAM_LENGTH = 768, MAX_STEPS = 8, MAX_PROGRAM_HAS = 3, MAX_REL_DEPTH = 2, MAX_UPWARD = 5;
  const MAX_PATTERN = 384, MAX_RX_BRANCHES = 64, MAX_RX_ATOMS = 768, MAX_RX_REPEAT = 8, MAX_CLASS = 128;
  const MAX_CANDIDATES = 128, MAX_MATCHES = 25, MAX_DOM_VISITS = 2048, MAX_DOM_DEPTH = 32;
  const MAX_TEXT = 2048, MAX_TEXT_NODES = 128, MAX_WORK = 65536, MAX_STYLE_READS = 16;
  const SIMPLE = /^([.#])(-?[A-Za-z_][A-Za-z0-9_-]{0,79})$/;
  const TEXT_CALLS = new Set(["has-text", "contains"]);
  const PROCEDURAL = new Set([...TEXT_CALLS, "if", "upward", "remove", "matches-css", "min-text-length"]);
  const STEPS = new Set([...PROCEDURAL, "has"]);
  // Reading layout-dependent geometry can force layout; display is deliberately
  // excluded too because our own reversible hide changes its computed value.
  const STYLE_PROPERTIES = new Set(["position", "visibility", "opacity", "z-index", "color", "background-color",
    "overflow", "overflow-x", "overflow-y", "pointer-events", "float", "text-align", "font-weight"]);
  const NO_READ = new Set(["head", "script", "style", "template", "noscript", "title", "meta", "link", "base"]);
  const NO_TARGET = new Set([...NO_READ, "html", "body", "main", "nav", "header", "footer", "form", "video", "audio", "dialog",
    "button", "input", "textarea", "select", "iframe", "frame", "frameset", "object", "embed"]);
  const fail = message => { throw new Error(message); };
  const rejected = error => ({ok: false, error: String(error && error.message || error)});

  function simpleToken(selector) {
    if (typeof selector !== "string") return null;
    const m = SIMPLE.exec(selector);
    return m && base.validateSelector(selector).ok ? {kind: m[1] === "#" ? "id" : "class", value: m[2]} : null;
  }

  // Scan native CSS syntax without confusing a quoted attribute, escaped
  // utility-class name, or regex's parentheses with a procedural call.
  function quotedEnd(text, at) {
    const quote = text[at++];
    for (; at < text.length; at++) {
      if (text[at] === "\\") at++;
      else if (text[at] === quote) return at + 1;
    }
    fail("Unterminated quoted argument.");
  }
  function bracketEnd(text, at) {
    for (at++; at < text.length; at++) {
      if (text[at] === "\\") at++;
      else if (text[at] === '"' || text[at] === "'") at = quotedEnd(text, at) - 1;
      else if (text[at] === "]") return at + 1;
      else if (text[at] === "[") fail("Nested attribute selector.");
    }
    fail("Unterminated attribute selector.");
  }
  function regexEnd(text, at) {
    let inClass = false;
    for (at++; at < text.length; at++) {
      if (text[at] === "\\") at++;
      else if (text[at] === "[") inClass = true;
      else if (text[at] === "]") inClass = false;
      else if (text[at] === "/" && !inClass) return at;
    }
    fail("Unterminated text regex.");
  }
  function textEnd(text, start) {
    let at = start;
    while (text[at] === " ") at++;
    if (text[at] === "/" || text[at] === '"' || text[at] === "'") {
      if (text[at] === "/") {
        at = regexEnd(text, at) + 1;
        while (/^[A-Za-z]$/.test(text[at] || "")) at++;
      } else at = quotedEnd(text, at);
      while (text[at] === " ") at++;
      if (text[at] !== ")") fail("Unexpected text after a quoted or regex argument.");
      return at;
    }
    let depth = 0;
    for (; at < text.length; at++) {
      if (text[at] === "\\") at++;
      else if (text[at] === "(" && ++depth > 3) fail("Text argument is nested too deeply.");
      else if (text[at] === ")" && depth-- === 0) return at;
    }
    fail("Unterminated text argument.");
  }
  function scan(text, start = 0, depth = 0) {
    if (depth > 5) fail("Selector is nested too deeply.");
    const calls = [], commas = [];
    for (let at = start; at < text.length; at++) {
      const ch = text[at];
      if (ch === "\\") { at++; continue; }
      if (ch === "[") { at = bracketEnd(text, at) - 1; continue; }
      if (ch === ":") {
        const m = /^:([a-z-]{1,24})\(/.exec(text.slice(at));
        if (m) {
          const name = m[1], open = at + m[0].length;
          let close, children = [];
          if (TEXT_CALLS.has(name)) close = textEnd(text, open);
          else if (name === "matches-css") {
            const prefix = /^ *[a-z-]+: */.exec(text.slice(open));
            if (!prefix) fail("Expected a CSS property and value.");
            close = textEnd(text, open + prefix[0].length);
          } else {
            const inner = scan(text, open, depth + 1);
            close = inner.end; children = inner.calls;
          }
          calls.push({name, start: at, end: close + 1, arg: text.slice(open, close), children});
          at = close; continue;
        }
      }
      if (ch === ")" && depth) return {calls, commas, end: at};
      if (ch === ",") commas.push(at);
      else if (ch === "(" || ch === ")" || ch === '"' || ch === "'") fail("Unexpected selector delimiter.");
    }
    if (depth) fail("Unterminated pseudo-class.");
    return {calls, commas, end: text.length};
  }
  function relativeParts(text) {
    const ast = base.parseImportedSelector(text, true);
    if (ast.length !== 1 || ast[0].length > MAX_RELATIVE_PARTS) fail("Relative selector is nested too deeply.");
    return ast[0].map(({combinator, source}) => ({combinator, css: source}));
  }
  function alternatives(text, commas) {
    const parts = [];
    let start = 0;
    for (const at of [...commas, text.length]) { parts.push(text.slice(start, at).trim()); start = at + 1; }
    if (parts.length > MAX_RELATIVE_ALTERNATIVES || parts.some(part => !part)) fail("Too many or empty relative alternatives.");
    return parts;
  }

  /** Compatibility API: native CSS only. Procedural rules cannot pass manual
   * validation, and do not become native CSS when this API is used. */
  function validateSelector(selector) {
    if (!base || typeof selector !== "string" || selector.length > base.MAX_LENGTH) return {ok: false, error: "Imported selector is missing or too long."};
    try {
      const {calls} = scan(selector);
      let masked = "", start = 0, count = 0;
      for (const call of calls) if (call.name === "has") {
        if (++count > MAX_HAS || call.arg.length > MAX_ARGUMENT) fail("Too many or oversized :has() conditions.");
        for (const relative of alternatives(call.arg, scan(call.arg).commas)) relativeParts(relative);
        // Preserve its syntactic position without adding target specificity.
        masked += selector.slice(start, call.start) + ":not(a)"; start = call.end;
      }
      masked += selector.slice(start);
      // Removing :has must leave a specific target, not div/body/:has(...).
      base.parseImportedSelector(masked);
      return {ok: true, relational: count > 0, hasCount: count};
    } catch (error) { return rejected(error); }
  }

  /* Regexes are lowered at build time to a finite language of bounded token
   * sequences. At runtime only literal searching and explicit character tests
   * are used. No backtracking RegExp receives page text. Supported: literals,
   * alternation/grouping, positive character classes, ^/$, ?, small {m,n},
   * dot, basic escapes, and i. No lookaround, backrefs, unbounded repeats or
   * empty arms. An explicit zero-width character class followed by *$ is a
   * special terminal run (used by disclosure labels); it scans once within
   * the same text and operation budgets, not a general repetition engine. */
  function foldChar(char) {
    const upper = char.toUpperCase();
    // Legacy JS /i folding (no u): don't expand multi-unit uppercase or fold
    // a non-ASCII character into an ASCII one.
    return upper.length === 1 && !(char.charCodeAt(0) >= 128 && upper.charCodeAt(0) < 128) ? upper : char;
  }
  const fold = value => value.split("").map(foldChar).join("");
  const CHAR_SETS = Object.freeze({d: "0123456789", w: "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_",
    s: "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"});
  const zeroWidthTail = value => typeof value === "string" && /^[\u200b-\u200d\ufeff]{1,4}$/.test(value);
  function regexMatcher(source, flags) {
    if (!source.length || source.length > MAX_PATTERN || !/^(?:i)?$/.test(flags)) fail("Unsupported or oversized text regex.");
    let at = 0;
    const bounded = variants => {
      if (variants.length > MAX_RX_BRANCHES || variants.reduce((sum, arm) => sum + arm.length, 0) > MAX_RX_ATOMS) fail("Text regex expansion exceeds its budget.");
      return variants;
    };
    function combine(left, right) {
      if (left.length * right.length > MAX_RX_BRANCHES) fail("Too many text regex alternatives.");
      return bounded(left.flatMap(a => right.map(b => a.concat(b))));
    }
    function escaped() {
      const ch = source[at++];
      if (Object.hasOwn(CHAR_SETS, ch)) return {set: CHAR_SETS[ch]};
      if (ch === "u" || ch === "x") {
        const n = ch === "u" ? 4 : 2, hex = source.slice(at, at + n);
        if (hex.length !== n || !/^[a-fA-F0-9]+$/.test(hex)) fail("Malformed text regex escape.");
        at += n; return String.fromCharCode(parseInt(hex, 16));
      }
      const controls = {n: "\n", r: "\r", t: "\t", v: "\v", f: "\f"};
      if (Object.hasOwn(controls, ch)) return controls[ch];
      if (ch && "\\/.-^$|?*+()[]{}".includes(ch)) return ch;
      fail("Unsupported text regex escape.");
    }
    function charClass() {
      if (source[at] === "^") fail("Negated character classes are unsupported.");
      let value = "";
      const item = () => {
        const ch = source[at++];
        if (ch === "\\") return escaped();
        if (!ch || ch === "[" || ch === "]") fail("Malformed character class.");
        return ch;
      };
      while (at < source.length && source[at] !== "]") {
        const first = item();
        if (source[at] === "-" && source[at + 1] !== "]") {
          at++; const last = item();
          if (typeof first !== "string" || typeof last !== "string" || last.charCodeAt(0) < first.charCodeAt(0) || last.charCodeAt(0) - first.charCodeAt(0) >= MAX_CLASS) fail("Unsupported character range.");
          for (let ch = first.charCodeAt(0); ch <= last.charCodeAt(0); ch++) value += String.fromCharCode(ch);
        } else value += typeof first === "string" ? first : first.set;
        if (value.length > MAX_CLASS) fail("Character class is too large.");
      }
      if (!value || source[at++] !== "]") fail("Unterminated or empty character class.");
      return {set: [...new Set(value.split(""))].join("")};
    }
    function expression(depth) {
      if (depth > 2) fail("Text regex is nested too deeply.");
      let result = [];
      do {
        if (result.length) at++; // |
        let arms = [[]], parts = 0;
        while (at < source.length && source[at] !== "|" && source[at] !== ")") {
          const ch = source[at++];
          let choices, atom;
          if (ch === "(") {
            if (source.slice(at, at + 2) === "?:") at += 2;
            else if (source[at] === "?") fail("Unsupported text regex group.");
            choices = expression(depth + 1);
            if (source[at++] !== ")") fail("Unterminated text regex group.");
          } else {
            if (ch === "\\") atom = escaped();
            else if (ch === "[") atom = charClass();
            else if (ch === ".") atom = {any: true};
            else if (ch === "^" || ch === "$") atom = {anchor: ch};
            else if ("?*+{}]".includes(ch)) fail("Unbounded or malformed text regex.");
            else atom = ch;
            choices = [[atom]];
          }
          let min, max;
          if (source[at] === "?") { at++; min = 0; max = 1; }
          else if (!depth && source.slice(at) === "*$" && zeroWidthTail(atom?.set)) { at++; choices = [[{tailSet: atom.set}]]; }
          else if (source[at] === "{") {
            const m = /^\{(\d{1,2})(?:,(\d{1,2}))?\}/.exec(source.slice(at));
            if (!m) fail("Text regex repeat must have a small finite bound.");
            min = Number(m[1]); max = m[2] === undefined ? min : Number(m[2]); at += m[0].length;
          }
          if (min !== undefined) {
            if (atom === undefined || (typeof atom !== "string" && atom.anchor) || max < min || max > MAX_RX_REPEAT) fail("Unsupported text regex quantifier.");
            choices = Array.from({length: max - min + 1}, (_, i) => Array(min + i).fill(atom));
          }
          arms = combine(arms, choices); parts++;
        }
        if (!parts) fail("Empty text regex alternative.");
        result = bounded(result.concat(arms));
      } while (source[at] === "|");
      return result;
    }
    const arms = expression(0), ignoreCase = flags === "i";
    if (at !== source.length) fail("Malformed text regex.");
    return {kind: "regex", ignoreCase, alternatives: arms.map(arm => {
      const start = typeof arm[0] === "object" && arm[0].anchor === "^", end = typeof arm[arm.length - 1] === "object" && arm[arm.length - 1].anchor === "$";
      const tailSet = end && arm[arm.length - 2]?.tailSet;
      const tokens = [];
      for (let i = start ? 1 : 0; i < arm.length - (end ? 1 : 0) - (tailSet ? 1 : 0); i++) {
        const token = arm[i];
        if (typeof token !== "string" && token.anchor) fail("Regex anchors must be at the edges of an alternative.");
        if (typeof token === "string") {
          const value = ignoreCase ? fold(token) : token;
          if (typeof tokens[tokens.length - 1] === "string") tokens[tokens.length - 1] += value; else tokens.push(value);
        } else if (token.set) tokens.push({set: ignoreCase ? fold(token.set) : token.set});
        else tokens.push(token);
      }
      // No empty/wildcard-only alternatives that would succeed on ordinary text.
      if (!tokens.some(token => typeof token === "string" && token.trim())) fail("Text regex needs a literal discriminator in each alternative.");
      return {start, end, tokens, ...(tailSet ? {tailSet} : {})};
    })};
  }
  function argumentMatcher(arg, trim = false) {
    const syntax = arg.trim();
    if (!syntax || syntax.length > MAX_PATTERN) fail("Missing or oversized text argument.");
    if (syntax[0] === "/") {
      const close = regexEnd(syntax, 0);
      return regexMatcher(syntax.slice(1, close), syntax.slice(close + 1));
    }
    let value = trim ? syntax : arg;
    if (syntax[0] === '"' || syntax[0] === "'") {
      if (quotedEnd(syntax, 0) !== syntax.length) fail("Malformed quoted text argument.");
      value = syntax.slice(1, -1);
    }
    if (/\\[^\\()"']|\\$/.test(value)) fail("Unsupported text escape.");
    value = value.replace(/\\([\\()"'])/g, "$1");
    if (!value.trim() || value.length > MAX_PATTERN || /[\x00-\x1f\x7f]/.test(value)) fail("Missing or malformed text argument.");
    return {kind: "literal", value};
  }

  function singleTarget(selector, compoundOnly = false) {
    const ast = base.parseImportedSelector(selector);
    if (ast.length !== 1 || (compoundOnly && ast[0].length !== 1)) fail("Expected one specific target selector.");
  }
  function compileTail(text, depth, state) {
    const {calls, commas} = scan(text);
    if (commas.length) fail("Procedural targets cannot be selector lists.");
    const first = calls.findIndex(call => STEPS.has(call.name));
    const seed = first < 0 ? text : text.slice(0, calls[first].start);
    if (!seed || /\s$/.test(seed)) fail("Procedural step needs an explicit target.");
    const steps = [];
    let at = seed.length;
    for (const call of first < 0 ? [] : calls.slice(first)) {
      if (call.start !== at || !STEPS.has(call.name) || ++state.steps > MAX_STEPS) fail("Unsupported, misplaced or excessive procedural steps.");
      const {name, arg} = call;
      if (TEXT_CALLS.has(name)) steps.push({op: "text", matcher: argumentMatcher(arg)});
      else if (name === "min-text-length") {
        if (!/^\d{1,4}$/.test(arg.trim()) || +arg < 1 || +arg > MAX_TEXT) fail("Text length must be bounded.");
        steps.push({op: "min-text", length: +arg});
      } else if (name === "matches-css") {
        const m = /^ *([a-z-]+): *(.*)$/.exec(arg);
        if (!m || !STYLE_PROPERTIES.has(m[1])) fail("Unsupported computed-style property.");
        steps.push({op: "css", property: m[1], matcher: argumentMatcher(m[2], true)});
      } else if (name === "has" || name === "if") {
        if (depth >= MAX_REL_DEPTH || ++state.has > MAX_PROGRAM_HAS || arg.length > MAX_PROGRAM_LENGTH - 32) fail("Too many or oversized procedural relations.");
        const choices = alternatives(arg, scan(arg).commas).map(relative => compileTail(relative, depth + 1, state));
        steps.push({op: "has", alternatives: choices});
      } else if (name === "upward") {
        if (depth || ++state.upward > 1) fail("Only one outer ancestor projection is supported.");
        const target = arg.trim();
        if (/^\d+$/.test(target)) {
          if (+target < 1 || +target > MAX_UPWARD) fail("Ancestor distance is too large or empty.");
          steps.push({op: "upward", distance: +target});
        } else { singleTarget(target, true); steps.push({op: "upward", selector: target}); }
      } else if (name === "remove") {
        if (depth || arg.trim() || call.end !== text.length) fail(":remove() is an outer terminal visual action only.");
        steps.push({op: "remove"});
      }
      at = call.end;
    }
    if (at !== text.length) fail("Procedural steps must be a suffix of the target selector.");
    if (depth) return {parts: relativeParts(seed), steps};
    singleTarget(seed);
    return {version: 1, seed, steps};
  }
  const hasProcedure = calls => calls.some(call => PROCEDURAL.has(call.name) || hasProcedure(call.children));

  function compileSelector(selector) {
    const native = validateSelector(selector);
    if (native.ok) return native;
    if (typeof selector !== "string" || selector.length > MAX_PROGRAM_LENGTH || /[\x00-\x1f\x7f]/.test(selector)) return native;
    try {
      const text = selector.trim();
      if (!hasProcedure(scan(text).calls)) return native;
      const program = compileTail(text, 0, {steps: 0, has: 0, upward: 0});
      if (!validProgram(program)) fail("Invalid compiled cosmetic program.");
      return {ok: true, relational: true, program};
    } catch (error) { return rejected(error); }
  }

  // The build emits JSON, not source code. Validate and freeze its exact shape
  // once per received program; do not parse procedural syntax during scans.
  const admitted = new WeakSet();
  const shape = (value, keys) => value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
  function list(value, min, max) {
    if (!Array.isArray(value) || value.length < min || value.length > max || Object.keys(value).length !== value.length) return false;
    for (let i = 0; i < value.length; i++) if (!Object.hasOwn(value, i)) return false;
    return true;
  }
  function validMatcher(matcher) {
    if (shape(matcher, ["kind", "value"]) && matcher.kind === "literal") return typeof matcher.value === "string" &&
      matcher.value.length <= MAX_PATTERN && matcher.value.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(matcher.value);
    if (!shape(matcher, ["kind", "ignoreCase", "alternatives"]) || matcher.kind !== "regex" || typeof matcher.ignoreCase !== "boolean" ||
      !list(matcher.alternatives, 1, MAX_RX_BRANCHES)) return false;
    let atoms = 0;
    return matcher.alternatives.every(arm => (shape(arm, ["start", "end", "tokens"]) || (shape(arm, ["start", "end", "tokens", "tailSet"]) && arm.end === true && zeroWidthTail(arm.tailSet))) && typeof arm.start === "boolean" && typeof arm.end === "boolean" &&
      list(arm.tokens, 1, MAX_RX_ATOMS) && arm.tokens.some(t => typeof t === "string" && t.length <= MAX_RX_ATOMS && t.trim()) &&
      arm.tokens.every(t => {
        if (typeof t === "string") { atoms += t.length; return t.length > 0 && atoms <= MAX_RX_ATOMS; }
        return ++atoms <= MAX_RX_ATOMS && ((shape(t, ["set"]) && typeof t.set === "string" && t.set.length > 0 && t.set.length <= MAX_CLASS) || (shape(t, ["any"]) && t.any === true));
      }));
  }
  function validSteps(steps, depth, state) {
    if (!list(steps, depth ? 0 : 1, MAX_STEPS)) return false;
    return steps.every((step, i) => {
      if (!step || ++state.steps > MAX_STEPS) return false;
      if (step.op === "text") return shape(step, ["op", "matcher"]) && validMatcher(step.matcher);
      if (step.op === "min-text") return shape(step, ["op", "length"]) && Number.isInteger(step.length) && step.length >= 1 && step.length <= MAX_TEXT;
      if (step.op === "css") return shape(step, ["op", "property", "matcher"]) && STYLE_PROPERTIES.has(step.property) && validMatcher(step.matcher);
      if (step.op === "remove") return !depth && i === steps.length - 1 && shape(step, ["op"]);
      if (step.op === "upward") {
        if (depth || ++state.upward > 1) return false;
        if (shape(step, ["op", "distance"])) return Number.isInteger(step.distance) && step.distance >= 1 && step.distance <= MAX_UPWARD;
        if (!shape(step, ["op", "selector"])) return false;
        singleTarget(step.selector, true); return true;
      }
      if (step.op !== "has" || depth >= MAX_REL_DEPTH || ++state.has > MAX_PROGRAM_HAS || !shape(step, ["op", "alternatives"]) ||
        !list(step.alternatives, 1, MAX_RELATIVE_ALTERNATIVES)) return false;
      return step.alternatives.every(alt => shape(alt, ["parts", "steps"]) && list(alt.parts, 1, MAX_RELATIVE_PARTS) &&
        alt.parts.every(part => {
          if (!shape(part, ["combinator", "css"]) || ![" ", ">", "+", "~"].includes(part.combinator)) return false;
          const parts = relativeParts(part.css);
          return parts.length === 1 && parts[0].combinator === " " && parts[0].css === part.css;
        }) && validSteps(alt.steps, depth + 1, state));
    });
  }
  function freeze(value) {
    if (value && typeof value === "object") { for (const child of Object.values(value)) freeze(child); if (!Object.isFrozen(value)) Object.freeze(value); }
  }
  function validProgram(program) {
    if (admitted.has(program)) return true;
    try {
      if (!shape(program, ["version", "seed", "steps"]) || program.version !== 1) return false;
      singleTarget(program.seed);
      if (!validSteps(program.steps, 0, {steps: 0, has: 0, upward: 0})) return false;
      freeze(program); admitted.add(program); return true;
    } catch { return false; }
  }

  function budget() { return {remaining: MAX_WORK, visits: 0, style: 0, exceeded: false}; }
  const exhaust = work => { work.exceeded = true; return false; };
  function charge(work, amount = 1) { if (work.exceeded || amount > work.remaining) return exhaust(work); work.remaining -= amount; return true; }
  const visit = work => ++work.visits > MAX_DOM_VISITS ? exhaust(work) : charge(work);
  const readable = node => node && !NO_READ.has(node.localName) && !node.hasAttribute?.("data-eg-page-ui");
  const targetable = node => node && node.nodeType === 1 && node.isConnected !== false && !NO_TARGET.has(node.localName) && readable(node);
  function nativeMatches(node, css, work) {
    if (!charge(work)) return false;
    try { return /^[a-z][a-z0-9-]*$/.test(css) ? node.localName === css : node.matches(css); }
    catch { return exhaust(work); }
  }

  // Iterate actual node lists incrementally; never use unbounded textContent,
  // spread large child lists, recurse into shadow roots, or inspect frame DOM.
  function* descendants(anchor, direct, work) {
    const stack = [{node: anchor, at: 0}];
    while (stack.length && !work.exceeded) {
      const top = stack[stack.length - 1], children = top.node.childNodes;
      if (!children || top.at >= children.length) { stack.pop(); continue; }
      const node = children[top.at++];
      if (!visit(work)) return;
      if (node.nodeType !== 1 || !readable(node)) continue;
      yield node;
      if (!direct && node.childNodes?.length) {
        if (stack.length >= MAX_DOM_DEPTH) { exhaust(work); return; }
        stack.push({node, at: 0});
      }
    }
  }
  function* siblings(anchor, adjacent, work) {
    if ("nextSibling" in anchor) {
      for (let node = anchor.nextSibling; node; node = node.nextSibling) {
        if (!visit(work)) return;
        if (node.nodeType !== 1) continue;
        if (readable(node)) yield node;
        if (adjacent) return;
      }
    } else { // Small DOM fixtures may omit nextSibling.
      const children = anchor.parentNode?.childNodes || [];
      let found = false;
      for (let i = 0; i < children.length; i++) {
        if (!visit(work)) return;
        const node = children[i];
        if (!found) { found = node === anchor; continue; }
        if (node.nodeType !== 1) continue;
        if (readable(node)) yield node;
        if (adjacent) return;
      }
    }
  }
  function readText(anchor, work) {
    let text = "", count = 0;
    const stack = [{node: anchor, at: -1}];
    while (stack.length) {
      const top = stack[stack.length - 1], node = top.node;
      if (top.at === -1) {
        top.at = 0;
        if (++count > MAX_TEXT_NODES || !visit(work)) { exhaust(work); return null; }
        if (node.nodeType === 3 || node.nodeType === 4) {
          if (node.length > MAX_TEXT - text.length) { exhaust(work); return null; }
          const value = node.data;
          if (typeof value !== "string" || text.length + value.length > MAX_TEXT || !charge(work, value.length)) { exhaust(work); return null; }
          text += value; stack.pop(); continue;
        }
        // Dropping a script/style subtree from a text test could turn an
        // anchored regex into a false positive. Refuse that candidate instead.
        if (node.nodeType === 1 && !readable(node)) { exhaust(work); return null; }
      }
      const children = node.childNodes;
      if (!children || top.at >= children.length) { stack.pop(); continue; }
      if (stack.length >= MAX_DOM_DEPTH) { exhaust(work); return null; }
      stack.push({node: children[top.at++], at: -1});
    }
    return text;
  }
  function testMatcher(matcher, value, work, exact = false) {
    if (matcher.kind === "literal") return charge(work, value.length + matcher.value.length) && (exact ? value === matcher.value : value.includes(matcher.value));
    if (matcher.ignoreCase) { if (!charge(work, value.length)) return false; value = fold(value); }
    for (const {start, end, tokens, tailSet} of matcher.alternatives) {
      const width = tokens.reduce((sum, t) => sum + (typeof t === "string" ? t.length : 1), 0);
      let endFloor = value.length;
      while (tailSet && endFloor > 0 && tailSet.includes(value[endFloor - 1])) { if (!charge(work)) return false; endFloor--; }
      if (width > value.length || (start && end && width < endFloor)) continue;
      if (!tailSet && tokens.length === 1 && typeof tokens[0] === "string") {
        if (!charge(work, value.length + width)) return false;
        if (start ? value.startsWith(tokens[0]) : end ? value.endsWith(tokens[0]) : value.includes(tokens[0])) return true;
        continue;
      }
      const first = end ? Math.max(0, endFloor - width) : 0, last = start ? 0 : value.length - width;
      for (let offset = first; offset <= last; offset++) {
        let pos = offset, matched = true;
        for (const token of tokens) {
          if (typeof token === "string") {
            if (!charge(work, token.length)) return false;
            if (!value.startsWith(token, pos)) { matched = false; break; }
            pos += token.length;
          } else {
            if (!charge(work, token.set ? token.set.length : 1)) return false;
            const char = value[pos++];
            if (token.set ? !token.set.includes(char) : /[\n\r\u2028\u2029]/.test(char)) { matched = false; break; }
          }
        }
        if (matched) return true;
      }
    }
    return false;
  }
  function relativeMatch(anchor, alt, index, work) {
    const {combinator, css} = alt.parts[index];
    const nodes = combinator === "+" || combinator === "~" ? siblings(anchor, combinator === "+", work) : descendants(anchor, combinator === ">", work);
    for (const node of nodes) {
      if (nativeMatches(node, css, work) && (index + 1 === alt.parts.length ? runSteps(node, alt.steps, work) : relativeMatch(node, alt, index + 1, work))) return true;
      if (work.exceeded) return false;
    }
    return false;
  }
  function runSteps(seed, steps, work) {
    let node = seed;
    for (const step of steps) {
      if (!charge(work)) return null;
      if (step.op === "text" || step.op === "min-text") {
        const text = readText(node, work);
        if (text === null || (step.op === "text" ? !testMatcher(step.matcher, text, work) : text.length < step.length)) return null;
      } else if (step.op === "has") {
        if (!step.alternatives.some(alt => relativeMatch(node, alt, 0, work))) return null;
      } else if (step.op === "upward") {
        let target = null;
        for (let i = 1, parent = node.parentElement; i <= MAX_UPWARD && parent; i++, parent = parent.parentElement) {
          if (!visit(work) || !targetable(parent)) break;
          if (step.distance ? i === step.distance : nativeMatches(parent, step.selector, work)) { target = parent; break; }
        }
        if (!target) return null;
        node = target;
      } else if (step.op === "css") {
        if (++work.style > MAX_STYLE_READS) { exhaust(work); return null; }
        const view = node.ownerDocument?.defaultView || root;
        const value = view.getComputedStyle?.(node)?.getPropertyValue(step.property);
        if (typeof value !== "string" || value.length > MAX_TEXT) { exhaust(work); return null; }
        if (!testMatcher(step.matcher, value.trim(), work, true)) return null;
      }
      // remove is only the reversible visual target marker; no DOM mutation.
    }
    return work.exceeded ? null : node;
  }
  function evaluate(seed, program, work, checkSeed) {
    if (!targetable(seed) || (checkSeed && !nativeMatches(seed, program.seed, work))) return null;
    const node = runSteps(seed, program.steps, work);
    return targetable(node) ? node : null;
  }

  function matchProgram(seed, program) {
    if (!validProgram(program)) return null;
    try { return evaluate(seed, program, budget(), true); } catch { return null; }
  }
  function queryProgram(scope, program, limit = MAX_MATCHES) {
    const empty = overflow => ({matches: [], overflow});
    if (!validProgram(program) || !scope?.querySelectorAll || !Number.isInteger(limit) || limit < 1) return empty(true);
    limit = Math.min(limit, MAX_MATCHES);
    const work = budget(), matches = [], seen = new Set();
    try {
      const seeds = scope.querySelectorAll(program.seed), self = scope.nodeType === 1 && nativeMatches(scope, program.seed, work);
      if (work.exceeded || seeds.length + Number(self) > MAX_CANDIDATES) return empty(true);
      for (let i = self ? -1 : 0; i < seeds.length; i++) {
        const seed = i < 0 ? scope : seeds[i], node = evaluate(seed, program, work, false);
        if (work.exceeded) return empty(true);
        if (node && !seen.has(node)) {
          if (matches.length >= limit) return empty(true);
          seen.add(node); matches.push({node, seed});
        }
      }
      return {matches, overflow: false};
    } catch { return empty(true); }
  }

  const api = Object.freeze({validateSelector, compileSelector, validProgram, queryProgram, matchProgram, simpleToken,
    MAX_HAS, MAX_RELATIVE_PARTS, MAX_RELATIVE_ALTERNATIVES, MAX_PROGRAM_LENGTH, MAX_CANDIDATES, MAX_TEXT, MAX_DOM_VISITS});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGCosmeticSelectors = api;
})(globalThis);
