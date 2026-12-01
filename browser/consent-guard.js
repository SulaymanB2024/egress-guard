/* Never consent by script (Chrome, every frame, isolated world, document_start).
 *
 * The consent automation (vendor/autoconsent) only ever runs reject steps, but about one rule in ten clicks a button
 * whose name contains "accept" (usually "Accept selected" after unticking everything), and a few notice-only banners
 * are dismissed with "OK", which some sites record as consent. This listener is the backstop: a scripted click
 * (event.isTrusted false) on an accept-like control inside a consent prompt is cancelled before the page sees it,
 * unless the control also says reject, necessary, only, save, selection or similar. The user's own clicks are never
 * touched. A cancelled click is reported to the worker so the popup can say the prompt needed a veto. */
(function () {
  "use strict";
  const B = globalThis.chrome;
  if (!B || !B.runtime || typeof document === "undefined") return;

  const ACCEPT = /\b(accept|agree|allow|consent|ok|okay|got it|understood|i understand|continue|yes|sounds good|akzeptieren|zustimmen|einverstanden|accepter|j'accepte|aceptar|acepto|accetta|accetto|aceitar|godta|acceptera|tillåt)\b/i;
  const SAFE = /\b(reject|decline|deny|refuse|disagree|object|necessary|essential|required|strictly|only|selected|selection|save|confirm|choices|preferences|settings|manage|customi[sz]e|options|without|opt.?out|do not|don't|dont|ablehnen|notwendig|refuser|nécessaires|rechazar|necesarias|rifiuta|necessari|recusar)\b/i;
  const PROMPT = /consent|cookie|gdpr|ccpa|privacy|onetrust|optanon|cybot|cookiebot|didomi|truste|trustarc|usercentrics|\buc-|qc-cmp|sp_message|osano|termly|cky-|cookieyes|iubenda|ketch|\bcmp|cc-window|cc-banner|klaro|cmplz|fc-consent|evidon|borlabs|axeptio|moove_gdpr|cookielaw|cookie-law/i;
  const CONTROL = "button, a, input[type=button], input[type=submit], [role=button], [role=link]";

  const describe = (el) => [el.textContent || "", el.value || "", el.getAttribute("aria-label") || "", el.getAttribute("title") || "", el.id || "",
    typeof el.className === "string" ? el.className : ""].join(" ").replace(/\s+/g, " ").slice(0, 240);
  const marker = (el) => `${el.id || ""} ${typeof el.className === "string" ? el.className : ""} ${el.getAttribute("aria-label") || ""} ${el.getAttribute("data-testid") || ""}`;

  function veto(event) {
    if (event.isTrusted) return;                       // the user's own click
    const path = typeof event.composedPath === "function" ? event.composedPath() : [event.target];
    const elements = path.filter((n) => n && n.nodeType === 1);
    const control = elements.find((n) => n.matches && n.matches(CONTROL)) || elements[0];
    if (!control) return;
    const text = describe(control);
    if (!ACCEPT.test(text) || SAFE.test(text)) return;
    if (!elements.some((n) => PROMPT.test(marker(n)))) return;  // only inside a consent prompt
    event.preventDefault();
    event.stopImmediatePropagation();
    try { B.runtime.sendMessage({type: "eg-consent-veto"}).catch(() => {}); } catch { /* worker asleep or extension reloaded */ }
  }
  document.addEventListener("click", veto, true);
})();
