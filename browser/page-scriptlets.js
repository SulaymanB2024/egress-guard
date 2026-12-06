/* MIT. Clean-room, bounded page-content filters. Behaviour reference (not implementation):
 * https://github.com/gorhill/uBlock/wiki/Resources-Library
 * https://adguard.com/kb/general/ad-filtering/create-own-filters/#scriptlet-rules
 * The builder invokes this function expression with reviewed, site-scoped data. No exports,
 * page globals, dynamic code evaluation, remote loading or instrumentation on other sites.
 * validateOnly is the build-time admission grammar; it installs nothing. */
(function installScriptlets(specs, env, rewriteMedia, validateOnly) {
  "use strict";
  env = env || globalThis;
  // JS regexes are deliberately much narrower than general filter regexes. No backreferences,
  // group nesting, lookaround, multiple quantifiers, or unanchored internal unbounded repeats.
  // Input length is additionally capped at the call site. Unsupported inputs are not approximated.
  const MAX_PATTERN = 160, MAX_URL = 2048, MAX_SCRIPT = 16384;
  const MAX_SPECS = 64, MAX_PATHS = 16, MAX_DEPTH = 16, MAX_WALK = 8000, MAX_BODY = 4 * 1024 * 1024, MAX_READ_MS = 2000;
  const MAX_DOM_NODES = 200, MAX_MUTATIONS = 128, MAX_DOM_MS = 60000;
  const blockedKey = /^(?:__proto__|prototype|constructor|caller|callee|arguments)$/;
  const protectedName = /(?:pass(?:word|key)|webauthn|captcha|(?:sign|log)[-_]?(?:in|up)|payment|checkout|oauth|csrf|bot[-_]?check|credentials?|authentication)/i;
  const nativeRoot = /^(?:window|self|globalThis|top|parent|frames|opener|document|navigator|location|history|screen|performance|crypto|console|chrome|localStorage|sessionStorage|indexedDB|caches|trustedTypes|Object|Array|Function|String|Number|Boolean|BigInt|Symbol|Math|Date|RegExp|JSON|Promise|Reflect|Proxy|Intl|Error|EvalError|ReferenceError|TypeError|RangeError|SyntaxError|URIError|Map|Set|WeakMap|WeakSet|WeakRef|FinalizationRegistry|Atomics|WebAssembly|ArrayBuffer|SharedArrayBuffer|DataView|URL|URLSearchParams|Request|Response|Headers|XMLHttpRequest|fetch|eval|setTimeout|setInterval|clearTimeout|clearInterval|queueMicrotask|requestAnimationFrame|cancelAnimationFrame|postMessage|addEventListener|removeEventListener|dispatchEvent|matchMedia|open|close|alert|confirm|prompt|atob|btoa|undefined|NaN|Infinity)$/;
  const keyPattern = /^[a-zA-Z0-9_$:-]{1,80}$/;
  const own = (o, k) => Object.getOwnPropertyDescriptor(o, k);
  const object = v => v !== null && typeof v === "object";
  const holder = v => object(v) || typeof v === "function";
  function propertyPath(raw) {
    const tokens = raw.split(".");
    if (["window", "self", "globalThis"].includes(tokens[0])) tokens.shift();
    if (!tokens.length || tokens.length > MAX_DEPTH || nativeRoot.test(tokens[0]) || !/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(tokens[0])) return null;
    return tokens.every(k => keyPattern.test(k) && !blockedKey.test(k) && !protectedName.test(k)) ? tokens : null;
  }
  function jsonPaths(raw, pruning) {
    if (!raw.trim()) return pruning ? null : [];
    const paths = raw.trim().split(/\s+/).map(p => p.split("."));
    if (paths.length > MAX_PATHS) return null;
    for (const p of paths) {
      if (p.length > MAX_DEPTH || !p.length || p.filter(k => k === "[-]" || k === "{-}").length > 1) return null;
      for (let i = 0; i < p.length; i++) {
        const k = p[i], special = ["*", "[]", "[-]", "{-}"].includes(k);
        if (special) {
          if (i === p.length - 1 || (!pruning && (k === "[-]" || k === "{-}"))) return null;
        } else if (!keyPattern.test(k) || blockedKey.test(k) || protectedName.test(k)) return null;
      }
    }
    return paths;
  }
  function regexMatcher(body, flags) {
    if (!body || body.length > MAX_PATTERN || !/^(?:i|)$/.test(flags)) return null;
    let alternatives = 1, quantifiers = 0, prior = false, literalRun = 0, maxLiteralRun = 0, branchStart = 0;
    const finish = () => { maxLiteralRun = Math.max(maxLiteralRun, literalRun); literalRun = 0; };
    for (let i = 0; i < body.length; i++) {
      const ch = body[i];
      if (ch === "\\") {
        const n = body[++i];
        if (!n || /[0-9kpPuUx]/.test(n) || !/[a-zA-Z\\/.[\]{}^$|*+?()\-]/.test(n)) return null;
        if (/[a-zA-Z]/.test(n)) finish(); else { literalRun++; }
        prior = !/[bB]/.test(n); continue;
      }
      if (ch === "[") {
        finish(); let found = false;
        for (i++; i < body.length; i++) {
          if (body[i] === "\\") {
            if (!body[++i] || /[0-9kpPuUx]/.test(body[i])) return null;
          } else if (body[i] === "]") { found = true; break; }
          else if (body[i] === "[") return null;
        }
        if (!found) return null;
        prior = true; continue;
      }
      if (ch === "|") {
        finish();
        if (maxLiteralRun < 3 || ++alternatives > 8) return null;
        maxLiteralRun = 0; prior = false; branchStart = i + 1; continue;
      }
      if (ch === "(" || ch === ")" || ch === "{" || ch === "}" || ch === "]") return null;
      if (ch === "*" || ch === "+" || ch === "?") {
        if (!prior || ++quantifiers > 1) return null;
        if (ch !== "?" && body[branchStart] !== "^" && !/^(?:\||$)/.test(body.slice(i + 1))) return null;
        finish(); prior = false; continue;
      }
      if (ch === "." || ch === "^" || ch === "$") { finish(); prior = ch === "."; continue; }
      if (ch.charCodeAt(0) < 32) return null;
      literalRun++; prior = true;
    }
    finish();
    if (maxLiteralRun < 3) return null;
    try { const regex = new RegExp(body, flags); return text => regex.test(text); } catch { return null; }
  }
  function pattern(raw) {
    if (!raw || raw.length > MAX_PATTERN || raw.startsWith("!")) return null;
    const end = raw.lastIndexOf("/");
    if (raw.startsWith("/") && end > 0 && /^(?:i|)$/.test(raw.slice(end + 1))) return regexMatcher(raw.slice(1, end), raw.slice(end + 1));
    return /[a-zA-Z0-9]{3}/.test(raw) ? text => text.includes(raw) : null;
  }
  function requestPattern(raw) {
    const tokens = raw.trim().split(/\s+/);
    if (!tokens.length || tokens.length > 2) return null;
    let url = null, method = null;
    for (const t of tokens) {
      if (t.startsWith("method:")) {
        if (method || !["GET", "HEAD"].includes(t.slice(7))) return null;
        method = t.slice(7); continue;
      }
      if (url || (/^[\w-]+:/.test(t) && !/^(?:url:|https?:\/\/)/.test(t))) return null;
      url = pattern(t.startsWith("url:") ? t.slice(4) : t);
      if (!url) return null;
    }
    return url ? req => (!method || method === req.method) && url(req.url) : null;
  }
  function constant(raw) {
    // Functions and empty containers are allocated per page, not shared with the compiler.
    switch (raw) {
      case "undefined": return {value: undefined};
      case "null": return {value: null};
      case "true": return {value: true};
      case "false": return {value: false};
      case "noopFunc": return {value: function () {}};
      case "trueFunc": return {value: function () { return true; }};
      case "falseFunc": return {value: function () { return false; }};
      case "''": return {value: ""};
      case "{}": case "emptyObj": return {value: {}};
      case "[]": case "emptyArr": return {value: []};
      default: return /^\d{1,5}$/.test(raw) && Number(raw) <= 32767 ? {value: Number(raw)} : null;
    }
  }
  // A string return is a drop reason, never executable code. Used by the compiler and at injection.
  function prepare(spec) {
    const name = spec?.name, args = spec?.args;
    if (!Array.isArray(args) || args.length > 4 || args.some(a => typeof a !== "string" || a.length > 2048 || /[\0\r\n]/.test(a))) return "invalid argument list";
    if (["set-constant", "abort-on-property-read", "abort-on-property-write", "abort-current-inline-script"].includes(name)) {
      if (name === "abort-current-inline-script") {
        // These two source-reviewed cases are narrow enough to trap a native DOM
        // method read. They never modify the shared Document prototype. No general
        // native target or omitted text predicate is admitted.
        if (args.length === 2 && (args[0] === "document.createElement" && args[1] === "admiral" || args[0] === "document.getElementsByTagName" && args[1] === ".pubads")) {
          return {name, nativeMethod: args[0].slice(9), match: text => text.includes(args[1])};
        }
        if (args.length === 1 && args[0] === "admiral") return {name, path: ["admiral"], match: () => true};
      }
      const two = name === "set-constant" || name === "abort-current-inline-script";
      if (args.length !== (two ? 2 : 1)) return "unsupported property arguments";
      const path = propertyPath(args[0]);
      if (!path) return "protected or unsupported property path";
      if (name === "set-constant") {
        const c = constant(args[1]); return c ? {name, path, value: c.value, constantKey: args[1]} : "unsupported constant";
      }
      if (name === "abort-current-inline-script") {
        const match = pattern(args[1]); return match ? {name, path, match} : "missing or unsafe inline pattern";
      }
      return {name, path};
    }
    if (["json-prune", "json-prune-fetch-response", "json-prune-xhr-response"].includes(name)) {
      if (name === "json-prune" ? args.length < 1 || args.length > 2 : args.length !== 4 || args[2] !== "propsToMatch") return "unsupported JSON arguments";
      const paths = jsonPaths(args[0], true), needles = jsonPaths(args[1] || "", false);
      if (!paths || !needles) return "unsupported JSON path";
      if (name === "json-prune") return {name, paths, needles};
      const match = requestPattern(args[3]);
      return match ? {name, paths, needles, match} : "missing or unsafe URL condition";
    }
    if (name === "prevent-fetch") {
      if (args.length < 1 || args.length > 2) return "unsupported fetch arguments";
      const match = requestPattern(args[0]);
      const body = new Map([["", ""], ["emptyStr", ""], ["emptyObj", "{}"], ["emptyArr", "[]"]]).get(args[1] || "");
      return match && body !== undefined ? {name, match, body} : "unsafe URL condition or response directive";
    }
    if (name === "rewrite-hls" || name === "rewrite-dash") {
      if (args.length !== 1 || args[0].length > MAX_URL || !/^https?:\/\/[^\s]+$/.test(args[0])) return "media URL must be exact";
      let u; try { u = new env.URL(args[0]); } catch { return "invalid media URL"; }
      if (u.username || u.password || u.hash || u.href !== args[0]) return "noncanonical media URL";
      return {name, match: req => req.method === "GET" && req.url === args[0]};
    }
    if (name === "remove-attr" || name === "remove-class") {
      if (args.length < 2 || args.length > 3) return "DOM selector is required";
      const names = args[0].split("|"), selector = args[1], opts = new Set(args[2] ? args[2].split(/\s+/) : []);
      const safeName = name === "remove-attr" ? k => /^(?:class|style|data-[a-zA-Z0-9_-]{1,64})$/.test(k) : k => /^[a-zA-Z0-9_-]{1,80}$/.test(k);
      if (!names.length || names.length > 8 || !names.every(safeName)) return "unsafe DOM attribute or class";
      if (!selector.trim() || selector.length > 256 || selector.toLowerCase().includes(":has(") || selector.includes(">>>") || selector.trim() === "*" || [...opts].some(o => !["asap", "stay", "complete"].includes(o)) || opts.has("asap") && opts.has("complete")) return "unsafe DOM selector or timing";
      return {name, names, selector, opts};
    }
    return "unsupported scriptlet";
  }

  if (!Array.isArray(specs) || !specs.length) return validateOnly ? [] : undefined;
  const prepared = specs.map(s => { try { return prepare(s); } catch { return "invalid spec"; } });
  if (validateOnly) return prepared.map(s => typeof s === "string" ? {ok: false, reason: s} : {ok: true});
  const admitted = prepared.filter(s => typeof s !== "string");
  if (!admitted.length || admitted.length > MAX_SPECS) return;

  // Leave sensitive top-level pages and protected requests alone, including SPA route changes.
  const sensitiveHost = /(?:^|\.)(?:accounts?|auth|login|signin|sso|pay|payment|payments|checkout|captcha|challenge|identity|wallet)(?:\.|$)/i;
  const sensitivePath = /(?:^|[\/_\-.])(?:accounts?|login|logout|sign[-_]?in|sign[-_]?up|register|auth(?:enticate|orize)?|oauth2?|sso|payment|payments|checkout|captcha|challenge|verify|webauthn|passkey|password|credential|bot[-_]?check|wallet)(?:[\/_\-.?&#=]|$)/i;
  function safeURL(raw) {
    if (typeof raw !== "string" || raw.length > MAX_URL) return null;
    try {
      const u = new env.URL(raw, env.location?.href);
      if (!/^https?:$/.test(u.protocol) || u.username || u.password || sensitiveHost.test(u.hostname) || sensitivePath.test(decodeURIComponent(u.pathname)) || sensitivePath.test(decodeURIComponent(u.hash)) || /(?:^|[?&])(?:oauth|code|access_token|id_token|client_secret|password|payment_id|captcha|challenge)=/i.test(u.search)) return null;
      return u.href;
    } catch { return null; }
  }
  let lastLocation, lastActive;
  const active = () => {
    const href = env.location?.href;
    if (href !== lastLocation) { lastLocation = href; lastActive = Boolean(safeURL(href)); }
    return lastActive;
  };
  if (!active()) return;
  const apply = Reflect.apply, data = d => d && Object.prototype.hasOwnProperty.call(d, "value");
  const compatible = (a, b) => a == null || b == null || typeof a === typeof b;
  const parse = env.JSON?.parse, stringify = env.JSON?.stringify;
  function replaceMethod(owner, name, handler) {
    try {
      const d = own(owner, name);
      if (!data(d) || !d.configurable || typeof d.value !== "function") return false;
      Object.defineProperty(owner, name, {...d, value: new Proxy(d.value, {apply: handler})});
      return true;
    } catch { return false; }
  }

  function checkInline(rule) {
    try {
      const s = env.document?.currentScript;
      if (!s || s.src || s.hasAttribute("src")) return false;
      const text = s.textContent;
      return typeof text === "string" && text.length <= MAX_SCRIPT && rule.match(text);
    } catch { return false; }
  }
  const abortProperty = () => { throw new ReferenceError("Blocked site script property"); };
  function nativeInlineTrap(rule) {
    const doc = env.document, key = rule.nativeMethod;
    if (!doc) return;
    try {
      const existing = own(doc, key);
      let d = existing, owner = doc;
      for (let depth = 0; !d && depth < MAX_DEPTH; depth++) {
        owner = Object.getPrototypeOf(owner);
        if (!owner) return;
        d = own(owner, key);
      }
      if (!data(d) || !d.writable || typeof d.value !== "function" || existing && !d.configurable) return;
      const original = d.value;
      Object.defineProperty(doc, key, {configurable: true, enumerable: existing ? d.enumerable : false,
        get() { if (active() && checkInline(rule)) abortProperty(); return original; },
        set(value) {
          if (active() && checkInline(rule)) abortProperty();
          // A legitimate page override takes precedence over the trap, exactly
          // as an inherited writable method assignment creates an own value.
          Object.defineProperty(doc, key, {value, configurable: true, enumerable: existing ? d.enumerable : true, writable: true});
        }
      });
    } catch { /* fixed/unavailable DOM method */ }
  }
  for (const r of admitted) if (r.nativeMethod) nativeInlineTrap(r);

  // A single property tree prevents two sibling traps racing to redefine their common parent.
  // Never write native prototype chains, call page getters, or overwrite fixed descriptors.
  function propertyTree(rules) {
    const root = new Map();
    for (const rule of rules) {
      let level = root, node;
      for (const key of rule.path) {
        if (!level.has(key)) level.set(key, {children: new Map(), rules: []});
        node = level.get(key); level = node.children;
      }
      node.rules.push(rule);
    }
    const installed = new WeakMap();
    const isNativeFunction = v => typeof v === "function" && /\{\s*\[native code\]\s*\}/.test(Function.prototype.toString.call(v));
    function allowedOwner(v) {
      if (!holder(v) || v === env || v === env.document || v === env.JSON || v === env.Math || v === env.Reflect || isNativeFunction(v)) return false;
      const proto = Object.getPrototypeOf(v);
      return v !== Object.prototype && v !== Array.prototype && v !== Function.prototype && (proto === null || proto === Object.prototype || proto === Array.prototype || proto === Function.prototype);
    }
    function descend(value, children) {
      if (!children.size) return;
      try { if (allowedOwner(value)) for (const [key, node] of children) attach(value, key, node); } catch { /* opaque owner */ }
    }
    function attach(owner, key, node) {
      let installedNodes = installed.get(owner);
      if (!installedNodes) installed.set(owner, installedNodes = new Set());
      if (installedNodes.has(node)) return;
      installedNodes.add(node);
      try {
        const d = own(owner, key);
        // A page-defined accessor/inherited property has its own semantics. Don't replace it.
        if ((!d && key in owner) || (d && !data(d))) return;
        let value = d?.value;
        if (isNativeFunction(value)) return;
        descend(value, node.children);
        if (d && (!d.configurable || !d.writable)) return;
        const constants = node.rules.filter(r => r.name === "set-constant");
        // A single property cannot have two different constants. Retain compatible
        // identical rows and independent abort patterns; do not pick a conflicting value.
        const leaf = constants.length && constants.every(r => r.constantKey === constants[0].constantKey) ? constants[0] : null;
        const onRead = node.rules.some(r => r.name === "abort-on-property-read");
        const onWrite = node.rules.some(r => r.name === "abort-on-property-write");
        const inline = node.rules.filter(r => r.name === "abort-current-inline-script");
        const aborts = onRead || onWrite || inline.length !== 0;
        let fixed = leaf && compatible(value, leaf.value);
        if (!fixed && !aborts && !node.children.size) return;
        Object.defineProperty(owner, key, {configurable: true, enumerable: d ? d.enumerable : true,
          get() {
            if ((aborts || fixed) && active()) {
              if (onRead || inline.some(checkInline)) abortProperty();
              if (fixed) return leaf.value;
            }
            return value;
          },
          set(next) {
            const on = (aborts || fixed) && active();
            if (on && (onWrite || inline.some(checkInline))) abortProperty();
            if (on && onRead) return;
            value = next;
            if (fixed && !compatible(next, leaf.value)) {
              fixed = false;
              if (!aborts && !node.children.size) { Object.defineProperty(owner, key, {value: next, configurable: true, enumerable: d ? d.enumerable : true, writable: true}); return; }
            }
            descend(next, node.children);
          }
        });
      } catch { /* frozen owner, conflicting site property */ }
    }
    for (const [key, node] of root) attach(env, key, node);
  }
  const propertyRules = admitted.filter(s => s.path);
  if (propertyRules.length) propertyTree(propertyRules);

  // Plan each prune before mutating, with a budget shared by all paths and prerequisites.
  // Data descriptors only: no inherited keys, getters, coercion or arbitrary recursion.
  function prune(root, rules) {
    if (!object(root) || !rules.length) return false;
    let changed = false, visits = MAX_WALK;
    const budget = {};
    for (const rule of rules) {
      const tick = () => { if (--visits < 0) throw budget; };
      function keys(o, arraysOnly) {
        if (arraysOnly && !Array.isArray(o)) return [];
        const ks = Object.keys(o);
        if (ks.length > visits) throw budget;
        return arraysOnly ? ks.filter(k => /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < o.length) : ks;
      }
      function next(o, k) {
        const d = own(o, k);
        return data(d) ? d : null;
      }
      function exists(o, p, i) {
        tick(); if (!object(o)) return false;
        const k = p[i];
        if (k === "*" || k === "[]") return keys(o, k === "[]").some(n => { const d = next(o, n); return d && exists(d.value, p, i + 1); });
        const d = next(o, k);
        return Boolean(d && (i === p.length - 1 || exists(d.value, p, i + 1)));
      }
      const deletes = new Map(), splices = new Map();
      function mark(map, o, k) {
        if (!map.has(o)) map.set(o, new Set());
        map.get(o).add(k);
      }
      function plan(o, p, i) {
        tick(); if (!object(o)) return;
        const k = p[i];
        if (k === "*" || k === "[]") {
          for (const n of keys(o, k === "[]")) { const d = next(o, n); if (d) plan(d.value, p, i + 1); }
        } else if (k === "[-]" || k === "{-}") {
          const array = k === "[-]";
          if (array !== Array.isArray(o)) return;
          for (const n of keys(o, array)) {
            const d = next(o, n);
            if (d?.configurable && exists(d.value, p, i + 1)) mark(array ? splices : deletes, o, array ? Number(n) : n);
          }
        } else {
          const d = next(o, k);
          if (!d) return;
          if (i === p.length - 1) {
            if (d.configurable) {
              const index = Array.isArray(o) && /^(?:0|[1-9]\d*)$/.test(k) && Number(k) < o.length;
              mark(index ? splices : deletes, o, index ? Number(k) : k);
            }
          } else plan(d.value, p, i + 1);
        }
      }
      try {
        if (!rule.needles.every(p => exists(root, p, 0))) continue;
        for (const p of rule.paths) plan(root, p, 0);
        // Arrays produced by a JSON parser are dense ordinary data arrays. Never splice a
        // custom/frozen array (for example a page-defined reviver result).
        for (const [o] of splices) {
          if (o.length > MAX_WALK || Object.getPrototypeOf(o) !== Array.prototype || !own(o, "length")?.writable) throw budget;
          for (let i = 0; i < o.length; i++) {
            tick(); const d = next(o, String(i));
            if (!d?.writable || !d.configurable) throw budget;
          }
        }
        for (const [o, set] of deletes) for (const k of set) if (Reflect.deleteProperty(o, k)) changed = true;
        for (const [o, set] of splices) {
          let write = 0;
          for (let i = 0; i < o.length; i++) if (!set.has(i)) { if (write !== i) o[write] = o[i]; write++; }
          o.length = write; changed = true;
        }
      } catch (error) { if (error === budget) break; /* unrepresentable result */ }
    }
    return changed;
  }
  const jsonRules = admitted.filter(s => s.name === "json-prune");
  if (jsonRules.length) {
    replaceMethod(env.JSON, "parse", (target, self, args) => {
      const out = apply(target, self, args);
      // A reviver can return custom objects, including ones with getters/proxies. Leave those calls alone.
      if (active() && typeof args[0] === "string" && args[0].length <= MAX_BODY && typeof args[1] !== "function") prune(out, jsonRules);
      return out;
    });
    if (env.Response?.prototype) replaceMethod(env.Response.prototype, "json", (target, self, args) => {
      const result = apply(target, self, args);
      try {
        if (!active() || self.url && !safeURL(self.url)) return result;
        return result.then(out => { if (active()) prune(out, jsonRules); return out; });
      } catch { return result; }
    });
  }

  // Match only strings/real URL or Request inputs and simple request dictionaries; avoid
  // re-coercing arbitrary page objects or interpreting inherited/side-effectful init fields.
  function inputURL(x) {
    if (typeof x === "string") return x;
    if (env.URL && x instanceof env.URL && Object.getPrototypeOf(x) === env.URL.prototype) return x.href;
    return null;
  }
  function request(raw, init) {
    try {
      const req = env.Request && raw instanceof env.Request && Object.getPrototypeOf(raw) === env.Request.prototype ? raw : null;
      let method = req?.method || "GET", mode = req?.mode, signal = req?.signal;
      if (init != null) {
        if (!holder(init) || ![null, Object.prototype].includes(Object.getPrototypeOf(init))) return null;
        for (const k of ["method", "mode", "signal", "body"]) {
          const d = own(init, k);
          if (d && !data(d) || !d && k in init) return null;
          if (!d || d.value === undefined) continue;
          if (k === "method") method = d.value;
          if (k === "mode") mode = d.value;
          if (k === "signal") signal = d.value;
          if (k === "body" && d.value !== null) return null;
        }
      }
      if (typeof method !== "string" || !["GET", "HEAD"].includes(method.toUpperCase()) || mode === "no-cors" || signal && env.AbortSignal && !(signal instanceof env.AbortSignal) || signal?.aborted) return null;
      const url = safeURL(req ? req.url : inputURL(raw));
      return url ? {method: method.toUpperCase(), url, signal} : null;
    } catch { return null; }
  }
  function mime(type) { return (type || "").split(";")[0].trim().toLowerCase(); }
  function matchingMime(type, rule) {
    const m = mime(type);
    if (rule.name === "rewrite-hls") return ["application/vnd.apple.mpegurl", "application/x-mpegurl", "audio/mpegurl", "audio/x-mpegurl"].includes(m);
    if (rule.name === "rewrite-dash") return m === "application/dash+xml";
    return /^(?:application\/(?:[a-z0-9.+-]+\+)?json|text\/json)$/.test(m);
  }
  function transformText(text, rules) {
    if (typeof text !== "string" || text.length > MAX_BODY) return text;
    const media = rules.find(s => s.name === "rewrite-hls" || s.name === "rewrite-dash");
    if (media) {
      if (typeof rewriteMedia !== "function" || rules.length !== 1) return text;
      try {
        const out = rewriteMedia(text, media.name === "rewrite-hls" ? "hls" : "dash");
        return typeof out === "string" && out.length <= MAX_BODY ? out : text;
      } catch { return text; }
    }
    try {
      const json = apply(parse, env.JSON, [text]);
      return prune(json, rules) ? apply(stringify, env.JSON, [json]) : text;
    } catch { return text; }
  }
  async function boundedText(response) {
    try {
      const length = response.headers.get("content-length");
      if (length !== null && (/^\d+$/.test(length) === false || Number(length) > MAX_BODY)) return null;
      const reader = response.clone().body?.getReader();
      if (!reader) return null;
      let size = 0, result = "", done = false, expired = false, timer, unschedule;
      try {
        const decoder = new env.TextDecoder("utf-8", {fatal: true});
        const schedule = typeof env.setTimeout === "function" ? env.setTimeout.bind(env) : setTimeout;
        unschedule = typeof env.clearTimeout === "function" ? env.clearTimeout.bind(env) : clearTimeout;
        // A fetch promise normally resolves at headers, not end-of-body. A stalled
        // matched server must not indefinitely withhold the untouched response.
        timer = schedule(() => { expired = true; reader.cancel().catch(() => {}); }, MAX_READ_MS);
        while (true) {
          const chunk = await reader.read();
          if (expired) return null;
          if (chunk.done) { done = true; return result + decoder.decode(); }
          size += chunk.value.byteLength;
          if (size > MAX_BODY) return null;
          result += decoder.decode(chunk.value, {stream: true});
        }
      } finally {
        if (timer !== undefined && unschedule) unschedule(timer);
        // Waiting for cancellation of one tee branch can wait for its sibling forever.
        if (!done && !expired) reader.cancel().catch(() => {});
        reader.releaseLock();
      }
    } catch { return null; }
  }
  function changedResponse(original, text) {
    const headers = new env.Headers(original.headers);
    for (const k of ["content-length", "content-encoding", "transfer-encoding", "content-range", "accept-ranges", "etag", "content-md5", "content-digest", "digest"]) headers.delete(k);
    const response = new env.Response(text, {status: original.status, statusText: original.statusText, headers});
    // Body-relative consumers (notably media players) need the actual final URL. Preserve
    // factual metadata on this replacement only; leave all unchanged responses native.
    const meta = {url: original.url, type: original.type, redirected: original.redirected};
    const clone = env.Response.prototype.clone;
    function annotate(r) {
      for (const [key, value] of Object.entries(meta)) Object.defineProperty(r, key, {value, configurable: true});
      Object.defineProperty(r, "clone", {configurable: true, writable: true, value: function () { return annotate(apply(clone, this, [])); }});
      return r;
    }
    return annotate(response);
  }
  const mediaRules = typeof rewriteMedia === "function" ? admitted.filter(s => s.name === "rewrite-hls" || s.name === "rewrite-dash") : [];
  const fetchPrunes = [...admitted.filter(s => s.name === "json-prune-fetch-response"), ...mediaRules];
  const prevent = admitted.filter(s => s.name === "prevent-fetch");
  if ((fetchPrunes.length || prevent.length) && env.Response) replaceMethod(env, "fetch", (target, self, args) => {
    let req, matches;
    try {
      req = active() ? request(args[0], args[1]) : null;
      if (req && self !== env && self !== undefined && self !== null) req = null;
      const block = req && prevent.find(s => s.match(req));
      if (block) {
        // Validate ordinary RequestInit without sending the request. No fake success for
        // an invalid method/body/mode, or an abort that native fetch must report.
        if (args[1] == null || Object.values(Object.getOwnPropertyDescriptors(args[1])).every(data)) {
          const validated = new env.Request(typeof args[0] === "string" ? req.url : args[0], args[1]);
          if (!validated.signal.aborted) return Promise.resolve(new env.Response(req.method === "HEAD" ? null : block.body, {status: 200, headers: {"content-type": block.body ? "application/json" : "text/plain"}}));
        }
      }
      matches = req && req.method === "GET" ? fetchPrunes.filter(s => s.match(req)) : [];
    } catch { matches = []; }
    const result = apply(target, self, args);
    if (!matches.length) return result;
    return result.then(async original => {
      try {
        if (!active() || req.signal?.aborted || original.status !== 200 || original.bodyUsed || !["basic", "cors", "default"].includes(original.type)) return original;
        const url = safeURL(original.url);
        const rules = url ? matches.filter(s => s.match({...req, url}) && matchingMime(original.headers.get("content-type"), s)) : [];
        if (!rules.length) return original;
        const text = await boundedText(original);
        if (text === null || !active() || req.signal?.aborted) return original;
        const changed = transformText(text, rules);
        return changed !== text ? changedResponse(original, changed) : original;
      } catch { return original; }
    });
  });

  const xhrRules = [...admitted.filter(s => s.name === "json-prune-xhr-response"), ...mediaRules];
  if (xhrRules.length && env.XMLHttpRequest?.prototype) {
    const proto = env.XMLHttpRequest.prototype, state = new WeakMap();
    function filtered(xhr, original, json) {
      const s = state.get(xhr);
      if (!s || !active()) return original;
      try {
        if (xhr.readyState !== 4 || xhr.status !== 200) return original;
        const url = safeURL(xhr.responseURL);
        const rules = url ? s.rules.filter(r => r.match({...s.req, url}) && matchingMime(xhr.getResponseHeader("content-type"), r)) : [];
        if (!rules.length) return original;
        if (s.done) return s.result;
        s.done = true;
        if (json) { prune(original, rules.filter(r => r.paths)); s.result = original; }
        else s.result = transformText(original, rules);
        return s.result;
      } catch { return original; }
    }
    // Native open still performs validation, sends events, and owns the actual network operation.
    const open = replaceMethod(proto, "open", (target, self, args) => {
      if (!holder(self)) return apply(target, self, args);
      const pending = {};
      state.set(self, pending);
      let out;
      try { out = apply(target, self, args); } catch (e) { if (state.get(self) === pending) state.delete(self); throw e; }
      if (state.get(self) !== pending) return out;
      state.delete(self);
      try {
        if (args[3] != null || args[4] != null) return out;
        const method = typeof args[0] === "string" ? args[0].toUpperCase() : "", url = active() ? safeURL(inputURL(args[1])) : null;
        const req = {method, url};
        const rules = method === "GET" && url ? xhrRules.filter(r => r.match(req)) : [];
        if (rules.length) state.set(self, {req, rules, done: false});
      } catch { /* no modification */ }
      return out;
    });
    if (open) for (const name of ["response", "responseText"]) {
      try {
        const d = own(proto, name);
        if (!d?.configurable || typeof d.get !== "function") continue;
        Object.defineProperty(proto, name, {...d, get: new Proxy(d.get, {apply(target, self, args) {
          const original = apply(target, self, args); // Preserve native type/readyState exceptions.
          if (!state.has(self)) return original;
          const type = self.responseType;
          if (name === "response" && type === "json") return filtered(self, original, true);
          if (type === "" || type === "text") return filtered(self, original, false);
          return original;
        }})});
      } catch { /* fixed descriptor */ }
    }
  }

  // DOM changes are explicit selector + attribute/class operations. The observer runs only
  // for filters requesting early/repeated application, on bounded subtrees, and then quits.
  const doc = env.document;
  function domFilter(rule) {
    if (!doc?.querySelectorAll) return;
    let observer = null, callbacks = 0, stopped = false, timer;
    function stop() { stopped = true; observer?.disconnect(); if (timer !== undefined) env.clearTimeout(timer); }
    function clear(node) {
      if (node.closest?.("form,input,button,select,textarea,label")) return;
      for (const k of rule.names) {
        if (rule.name === "remove-attr") { if (node.hasAttribute(k)) node.removeAttribute(k); }
        else if (node.classList.contains(k)) node.classList.remove(k);
      }
    }
    function scan(root, limit) {
      if (limit < 0 || stopped || !active()) { stop(); return 0; }
      try {
        const nodes = root.querySelectorAll?.(rule.selector) || [];
        const self = root.matches?.(rule.selector) ? 1 : 0;
        if (nodes.length + self > limit) { stop(); return 0; }
        if (self) clear(root);
        for (const node of nodes) clear(node);
        return nodes.length + self;
      } catch { stop(); return 0; }
    }
    function observe() {
      if (stopped || typeof env.MutationObserver !== "function") return;
      try {
        observer = new env.MutationObserver(records => {
          if (stopped || ++callbacks > MAX_MUTATIONS || records.length > MAX_DOM_NODES) { stop(); return; }
          let left = MAX_DOM_NODES;
          for (const r of records) {
            if (r.type === "attributes") left -= 1 + scan(r.target, left - 1);
            else for (const node of r.addedNodes) {
              if (--left < 0 || stopped) { stop(); return; }
              left -= scan(node, left);
            }
            if (left < 0 || stopped) { stop(); return; }
          }
        });
        const attributeFilter = [...new Set(["class", "id", ...(rule.name === "remove-attr" ? rule.names : [])])];
        observer.observe(doc, {childList: true, subtree: true, attributes: true, attributeFilter});
        timer = env.setTimeout(stop, MAX_DOM_MS);
      } catch { stop(); }
    }
    function begin() { scan(doc, MAX_DOM_NODES); if (rule.opts.has("stay")) observe(); }
    if (rule.opts.has("asap")) {
      scan(doc, MAX_DOM_NODES);
      if (rule.opts.has("stay") || doc.readyState === "loading") observe();
      if (!rule.opts.has("stay") && doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", () => { scan(doc, MAX_DOM_NODES); stop(); }, {once: true});
    } else if (rule.opts.has("complete") && doc.readyState !== "complete") env.addEventListener("load", begin, {once: true});
    else if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", begin, {once: true});
    else begin();
  }
  for (const s of admitted) if (s.names) { try { domFilter(s); } catch { /* unsupported DOM */ } }
})
