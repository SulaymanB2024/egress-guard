/* A deliberately small CSS selector grammar for cosmetic rules.
 * Anything outside it is refused. Parsing returns an AST so tests (and a future
 * DNR/cosmetic compiler) can reason about selectors without a browser.
 *
 *   list     := complex ("," complex){0,3}
 *   complex  := compound (combinator compound){0,5}      combinator: " " ">" "+" "~"
 *   compound := [tag] (#id | .class | [attr] | [attr op "value"] | pseudo)*
 *   pseudo   := :first-child :last-child :only-child :first-of-type :last-of-type
 *               :only-of-type :nth-child(An+B) :nth-of-type(An+B) :not(compound)
 */
(function (root) {
  "use strict";
  const MAX_LENGTH = 300;
  const IDENT = /^-?[A-Za-z_][A-Za-z0-9_-]{0,79}/;
  const TAG = /^[a-z][a-z0-9-]{0,39}/;
  const ATTR_NAME = /^[a-z][a-z0-9_:-]{0,39}/;
  const ATTR_OPS = ["~=", "^=", "$=", "*=", "|=", "="];
  const SIMPLE_PSEUDO = new Set(["first-child", "last-child", "only-child", "first-of-type", "last-of-type", "only-of-type"]);
  const NTH = /^(?:odd|even|[+-]?\d{0,3}n(?:\s*[+-]\s*\d{1,3})?|[+-]?\d{1,3})$/;
  // Targets that hide the page, its structure or its primary content.
  const FORBIDDEN_TARGET_TAGS = new Set(["html", "head", "body", "main", "script", "style", "link", "meta", "title", "base", "iframe", "frame", "frameset", "object", "embed"]);
  const IMPORT_PROTECTED_TAGS = new Set(["nav", "header", "footer", "form", "video", "audio", "dialog", "input", "textarea", "select", "button"]);
  const NEVER_IN_CHAIN = new Set(["head", "script", "style", "template", "noscript", "title", "meta", "link"]);
  const SCRIPTY = /javascript:|vbscript:|data:|expression\s*\(|url\s*\(|<|\\|\/\*|@|\{|\}|;|`/i;
  const IMPORT_LITERAL_UNSAFE = /javascript:|vbscript:|data:|expression\s*\(|url\s*\(|<|[\x00-\x1f\x7f]|\/\*|`/i;
  const IDENT_ESCAPE = /^[!:./\[\]()%#,+@&-]$/;

  class SelectorError extends Error {}

  function fail(message) { throw new SelectorError(message); }

  // Import-only lexical escapes. The manual grammar still rejects every
  // backslash. Accept selected CSS identifier punctuation (e.g. Tailwind's
  // md\:block, h-\[250px\]), and explicit, space-terminated ASCII hex
  // escapes such as \30 . Never accept escaped whitespace or delimiters
  // that could turn into a rule or a different selector.
  function importEscape(src, pos, quoted) {
    const next = src[pos + 1];
    if (!next) fail("Unterminated CSS escape.");
    if (/[a-fA-F0-9]/.test(next)) {
      const m = /^\\([a-fA-F0-9]{1,6}) /.exec(src.slice(pos));
      if (!m) fail("Use a space-terminated ASCII CSS escape.");
      const code = parseInt(m[1], 16), value = String.fromCharCode(code);
      if (code > 126 || code < 33 || (!/^[A-Za-z0-9_-]$/.test(value) && !IDENT_ESCAPE.test(value) && !(quoted && /["'\\]/.test(value)))) fail("Unsupported CSS escape.");
      return {value, pos: pos + m[0].length};
    }
    if (!IDENT_ESCAPE.test(next) && !(quoted && /["'\\]/.test(next))) fail("Unsupported CSS escape.");
    return {value: next, pos: pos + 2};
  }

  function importIdent(src, pos) {
    const start = pos;
    let value = "";
    if (src[pos] === "-") { value = "-"; pos++; }
    if (src[pos] !== "\\" && !/^[-A-Za-z_]$/.test(src[pos] || "")) fail("Expected a CSS identifier.");
    while (pos < src.length) {
      const char = src[pos];
      if (char === "\\") { const escape = importEscape(src, pos, false); value += escape.value; pos = escape.pos; }
      else if (/[A-Za-z0-9_-]/.test(char)) { value += char; pos++; }
      else break;
      if (value.length > 80 || pos - start > 160) fail("CSS identifier is too long.");
    }
    return {value, pos};
  }

  function importValue(src, pos) {
    const quote = src[pos++];
    if (quote !== '"' && quote !== "'") fail("Attribute values must be quoted.");
    let value = "";
    for (; pos < src.length;) {
      const char = src[pos];
      if (char === quote) {
        if (IMPORT_LITERAL_UNSAFE.test(value)) fail("Unsupported attribute value.");
        return {value, pos: pos + 1};
      }
      if (char === "\\") { const escape = importEscape(src, pos, true); value += escape.value; pos = escape.pos; }
      else { value += char; pos++; }
      if (value.length > 100) fail("Attribute value is too long.");
    }
    fail("Unterminated attribute value.");
  }

  // The only parenthesized native pseudos in this grammar take an integer
  // formula or a single non-nested compound. Quoted attribute values may
  // contain a ')' without ending :not().
  function pseudoClose(src, pos, imported) {
    if (!imported) return src.indexOf(")", pos);
    let quote = null, bracket = false;
    for (let i = pos + 1; i < src.length; i++) {
      const char = src[i];
      if (char === "\\") { i = importEscape(src, i, Boolean(quote)).pos - 1; continue; }
      if (quote) { if (char === quote) quote = null; continue; }
      if (bracket && (char === '"' || char === "'")) { quote = char; continue; }
      if (char === "[") bracket = true;
      else if (char === "]") bracket = false;
      else if (!bracket && char === ")") return i;
      else if (!bracket && char === "(") fail("Nested native pseudo-class is unsupported.");
    }
    return -1;
  }

  function parseCompound(src, pos, nested, imported) {
    const compound = {tag: null, ids: [], classes: [], attrs: [], pseudos: []};
    let m;
    if ((m = TAG.exec(src.slice(pos)))) { compound.tag = m[0]; pos += m[0].length; }
    else if (src[pos] === "*") fail("The universal selector * is too broad.");
    for (;;) {
      const ch = src[pos];
      if (ch === "#" || ch === ".") {
        const names = ch === "#" ? compound.ids : compound.classes;
        if (imported) { const parsed = importIdent(src, pos + 1); names.push(parsed.value); pos = parsed.pos; }
        else {
          m = IDENT.exec(src.slice(pos + 1));
          if (!m) fail(`Expected a name after "${ch}".`);
          names.push(m[0]);
          pos += 1 + m[0].length;
        }
      } else if (ch === "[") {
        pos++;
        m = ATTR_NAME.exec(src.slice(pos));
        if (!m) fail("Expected an attribute name.");
        const name = m[0];
        if (/^on/.test(name) || name === "style") fail(`Attribute "${name}" is not allowed in rules.`);
        pos += name.length;
        const op = ATTR_OPS.find((item) => src.startsWith(item, pos));
        let value = null;
        if (op) {
          pos += op.length;
          if (imported) { const parsed = importValue(src, pos); value = parsed.value; pos = parsed.pos; }
          else {
            if (src[pos] !== '"') fail("Attribute values must be double-quoted.");
            const end = src.indexOf('"', pos + 1);
            if (end < 0) fail("Unterminated attribute value.");
            value = src.slice(pos + 1, end);
            if (value.length > 100 || /[\n\r"]/.test(value)) fail("Attribute value is too long or malformed.");
            pos = end + 1;
          }
        }
        if (src[pos] !== "]") fail("Expected ].");
        pos++;
        compound.attrs.push({name, op: op || null, value});
      } else if (ch === ":") {
        if (src[pos + 1] === ":") fail("Pseudo-elements are not allowed.");
        m = /^[a-z-]{1,20}/.exec(src.slice(pos + 1));
        if (!m) fail("Expected a pseudo-class name.");
        const name = m[0];
        pos += 1 + name.length;
        if (SIMPLE_PSEUDO.has(name)) { compound.pseudos.push({name}); continue; }
        if (src[pos] !== "(") fail(`Pseudo-class :${name} is not allowed.`);
        const close = pseudoClose(src, pos, imported);
        if (close < 0) fail("Unterminated pseudo-class.");
        const inner = src.slice(pos + 1, close).trim();
        if (name === "nth-child" || name === "nth-of-type") {
          if (!NTH.test(inner)) fail(`Invalid :${name} argument.`);
          compound.pseudos.push({name, arg: inner.replace(/\s+/g, "")});
        } else if (name === "not" && !nested) {
          const parsed = parseCompound(inner, 0, true, imported);
          if (parsed.pos !== inner.length || isEmpty(parsed.compound)) fail("Invalid :not() argument.");
          compound.pseudos.push({name, arg: parsed.compound});
        } else fail(`Pseudo-class :${name} is not allowed.`);
        pos = close + 1;
      } else break;
    }
    return {compound, pos};
  }

  function isEmpty(compound) {
    return !compound.tag && !compound.ids.length && !compound.classes.length && !compound.attrs.length && !compound.pseudos.length;
  }

  function parse(text, imported, relative) {
    if (typeof text !== "string") fail("Selector must be text.");
    const src = text.trim();
    if (!src || src.length > MAX_LENGTH) fail(`Selector must be 1-${MAX_LENGTH} characters.`);
    if (imported ? /[\x00-\x1f\x7f]/.test(src) : SCRIPTY.test(src)) fail("Selector contains characters or text that are not allowed.");
    const list = [];
    let pos = 0;
    for (;;) {
      const complex = [];
      let combinator = relative ? " " : null;
      if (relative && ">+~".includes(src[pos]) && pos < src.length) { combinator = src[pos++]; pos += /^\s*/.exec(src.slice(pos))[0].length; }
      for (;;) {
        const {compound, pos: next} = parseCompound(src, pos, false, imported);
        if (isEmpty(compound)) fail("Empty or unsupported selector part.");
        complex.push({combinator, compound, ...(imported ? {source: src.slice(pos, next)} : {})});
        pos = next;
        const ws = /^\s*/.exec(src.slice(pos))[0];
        pos += ws.length;
        if (pos >= src.length || src[pos] === ",") break;
        if (">+~".includes(src[pos])) { combinator = src[pos]; pos++; pos += /^\s*/.exec(src.slice(pos))[0].length; }
        else if (ws) combinator = " ";
        else fail(`Unexpected "${src[pos]}".`);
        if (complex.length >= 6) fail("Selector is nested too deeply.");
      }
      if (relative) {
        // Read-only relative criteria may use bare tags, including iframe.
        // No script, stylesheet or document-internal chain is admitted.
        for (const {compound} of complex) if (compound.tag && (NEVER_IN_CHAIN.has(compound.tag) || ["html", "body", "base"].includes(compound.tag))) fail("Unsupported relative selector tag.");
      } else checkBreadth(complex, imported);
      list.push(complex);
      if (pos >= src.length) break;
      pos++; // ","
      pos += /^\s*/.exec(src.slice(pos))[0].length;
      if (list.length >= 4) fail("At most four comma-separated selectors.");
    }
    return list;
  }

  /** Manual rule grammar. Do not widen it when adding imported syntax. */
  function parseSelector(text) { return parse(text, false, false); }
  /** Import-only CSS grammar. `relative` is for read-only :has() criteria. */
  function parseImportedSelector(text, relative = false) { return parse(text, true, relative === true); }

  function checkBreadth(complex, imported) {
    const target = complex[complex.length - 1].compound;
    if (target.tag && (FORBIDDEN_TARGET_TAGS.has(target.tag) || (imported && IMPORT_PROTECTED_TAGS.has(target.tag)))) fail(`Hiding <${target.tag}> is not allowed.`);
    for (const {compound} of complex) if (compound.tag && NEVER_IN_CHAIN.has(compound.tag)) fail(`<${compound.tag}> is not allowed in rules.`);
    // A position under an element with an id is specific ("#feed > article:nth-of-type(2)").
    const positional = target.pseudos.some((p) => p.name === "nth-child" || p.name === "nth-of-type") &&
      complex.slice(0, -1).some(({compound}) => compound.ids.length);
    // Otherwise the hidden element needs something specific: an id, a class or an attribute.
    if (!positional && !target.ids.length && !target.classes.length && !target.attrs.length) {
      fail("Selector is too broad: the hidden element needs an id, class or attribute.");
    }
    // A bare presence test of a ubiquitous attribute is still everything.
    if (!positional && !target.ids.length && !target.classes.length && target.attrs.every((a) => a.op === null && ["class", "id", "href", "src", "lang", "dir"].includes(a.name))) {
      fail("Selector is too broad.");
    }
  }

  function validateSelector(text) {
    try { parseSelector(text); return {ok: true}; } catch (error) {
      if (error instanceof SelectorError) return {ok: false, error: error.message};
      throw error;
    }
  }

  const api = Object.freeze({parseSelector, parseImportedSelector, validateSelector, SelectorError, MAX_LENGTH});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGSelectors = api;
})(globalThis);
