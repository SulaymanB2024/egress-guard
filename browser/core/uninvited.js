/* What a full-page box says, and whether that makes it one the person did not ask for. No browser APIs, network or
 * storage. browser/page-uninvited.js finds the box, knows whether a click opened it, and owns the only two actions.
 *
 * Hiding a real page is worse than missing a box, so silence is the default: a box is closed only when its own words
 * say it is a sign-up, newsletter, app, survey, donation, offer or ad-blocker request (or terms with nothing but an
 * "Agree"), and nothing in it says otherwise. Other languages, unreadable frames and anything unclear are left alone. */
(function (root) {
  "use strict";
  const KEY = "egressGuardUninvited";   // storage.local {on: boolean, sites: [site the person put a box back on]}
  const DEFAULT_ON = false;             // off until the real-site run has shown zero wrong removals
  const MAX_SITES = 300, MAX_TEXT = 1800, MAX_FIELDS = 4, MAX_LINKS = 25;

  const tidy = (s) => String(s || "").replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/\s+/g, " ").trim();

  // ---- pages this never runs on: the address already says a box here is probably the point of the visit -------------
  const PURPOSE = /(?:^|[/._\-?&=#])(?:log-?in|log-?on|sign-?in|sign-?up|register|registration|join|auth|oauth2?|sso|account|accounts|password|verify|verification|checkout|cart|basket|bag|billing|payments?|pay|orders?|subscribe|subscription|unsubscribe|newsletters?|donate|donation|survey|consent)(?:$|[/._\-?&=#])/i;
  function purposeful(href) {
    try { const u = new URL(href); return PURPOSE.test(u.pathname + u.search + u.hash) || /^(?:login|signin|auth|accounts?|id|sso|checkout|pay|secure|billing)\./i.test(u.hostname); } catch { return true; }
  }

  // ---- reasons to leave a box alone; the first that matches is reported -----------------------------------------------
  const LEAVE = [
    ["captcha", /captcha|recaptcha|turnstile|challenges\.cloudflare|arkose|funcaptcha|datadome|perimeterx|px-block|(?:you(?:'| a)re|are you|you are|is) (?:not )?(?:a )?(?:human|robot|bot)\b|checking your browser|press (?:and|&) hold|unusual (?:traffic|activity)|security check/i],
    ["paywall", /already (?:a |have a |an? )?(?:subscriber|subscribed|subscription|member\b)|(?:subscribe|sign up|sign in|log in|register|create .{0,20}account) (?:now )?to (?:continue|keep|finish|read|unlock)|(?:continue|keep|finish) reading|read (?:the )?(?:full|rest of)|article limit|(?:reached|used) (?:your|all)\b.{0,40}(?:limit|articles?|stories)|free (?:articles?|stories)|unlimited (?:digital )?access|subscribers?[- ]only|for subscribers|paywall|\btp-modal|tinypass|piano-/i],
    ["age check", /\b(?:18|19|21)\s*(?:\+|years|or older|or over|and over)|date of birth|birth ?date|\bof legal\b|legal (?:drinking )?age|age[- ](?:verification|gate|check|restricted)|are you (?:over|at least|old enough)|adults? only|mature content/i],
    ["legal check", /(?:i am|are you|you are|you're) an? .{0,40}(?:professional|investor|resident|patient|physician)|accredited|jurisdiction|court order|recall notice|we(?:'ve| have) (?:updated|changed) our (?:terms|privacy|user)|(?:updated|new) (?:terms|privacy policy|user agreement)/i],
    ["payment", /card number|cvv|cvc\b|security code|billing|place (?:your )?order|order (?:summary|total)|subtotal|checkout|check out|pay now|payment|your (?:cart|bag|basket)|js\.stripe|stripe\.com|paypal|braintree|adyen|klarna|3ds|checkoutshopper/i],
    ["security or session", /two-factor|2fa\b|one-time (?:code|pass)|verification code|verify your|authenticat|session (?:is |has |will |about )|signed (?:you )?out|logged (?:you )?out|(?:inactiv|still there|stay signed in|keep me signed in to)|new device|suspicious|password (?:has|was|must|expired)|reset your password|recovery/i],
    ["your work", /unsaved|discard|are you sure|\bdelete\b|\bremove\b|can(?:'t|not) be undone|leave (?:this )?(?:page|site)|save (?:your )?(?:changes|draft)|\bdraft\b|\brestore\b|\bconfirm\b|required to continue|error\b|went wrong|try again|offline|permission/i],
    ["safety notice", /emergency|evacuat|safety (?:notice|alert|recall)|988|crisis|suicid|scheduled maintenance|out of service|outage/i],
  ];
  // A cookie prompt belongs to the consent automation and browser/consent-guard.js, by its tool's own names or by its choices.
  const COOKIE_TOOL = /consent|cookie|gdpr|ccpa|onetrust|optanon|cybot|didomi|truste|trustarc|usercentrics|\buc-|qc-cmp|sp_message|osano|termly|cky-|iubenda|ketch|\bcmp\b|cmpbox|cc-window|cc-banner|klaro|cmplz|evidon|borlabs|axeptio/i;
  const COOKIE_WORDS = /cookies?\b|similar technologies|your privacy|personal data|legitimate interest/i;
  const COOKIE_CHOICE = /\b(?:reject|decline|deny|refuse|manage|customi[sz]e|preferences|necessary|essential|settings|options|opt.?out|do not sell)\b/i;

  // ---- what makes it one the person did not ask for -------------------------------------------------------------------
  const ASK = [
    ["newsletter", /newsletter|\b(?:mailing|email|our) list\b|(?:to|in) your inbox|by email|(?:enter|your) (?:your )?e-?mail (?:address|to|for|and)|(?:email|get|receive|free) .{0,40}(?:updates|alerts|digest|briefing)\b|sign up (?:for|to (?:get|receive|our))|stay (?:in the (?:know|loop)|informed|up to date|connected|in touch)|never miss|don't miss (?:out|a)/i],
    ["sign-up", /(?:(?:log|sign) ?in|sign up|join|create an? (?:free )?account|register)(?: or .{0,24})? (?:to|and) (?:see|view|discover|explore|browse|get|save|follow|find|enjoy|start)|new to .{0,30}\? ?(?:join|sign up|create)|see more (?:from|on|of|by) |become a (?:free )?member|(?:log|sign) ?in with .{0,20} or /i],
    ["app", /(?:get|download|open|try|use|install|better (?:in|on)|switch to|continue (?:in|on)|see .{0,20} in) (?:the |our |it (?:in|on) )?(?:.{0,24} )?app\b|app store|google play/i],
    ["ad blocker", /ad[- ]?block(?:er|ing|ers)?\b|disable .{0,24}block|allow ads|whitelist|turn off .{0,24}block/i],
    ["offer", /\b\d{1,2} ?% off|\boff your (?:first|next)|(?:exclusive|special|limited|holiday|welcome) (?:time )?(?:offers?|deals?|savings|discounts?)|unlock .{0,30}(?:off|discount|savings)|before you go|wait,? (?:don't|before)|free (?:shipping|gift) (?:on|with)|spin (?:the wheel|to win)|chance to win|promo code/i],
    ["donation", /\bdonat(?:e|ion|ions|ing)\b|make (?:a|your) .{0,24}(?:gift|contribution)|support (?:our|public|independent|local) .{0,24}(?:journalism|news|media|work|mission|press)|chip in/i],
    ["survey", /(?:quick|short|brief|\d.minute) (?:survey|question|poll)|take (?:our|a|this) .{0,16}survey|how (?:are we doing|likely are you)|(?:give|share|send) (?:us )?(?:your )?feedback|help us improve/i],
    ["notifications", /(?:enable|turn on|get|allow|subscribe to|send you) .{0,24}(?:notifications|breaking news|alerts)/i],
  ];
  const TERMS = /by (?:clicking|continuing|using|selecting).{0,80}(?:you )?(?:agree|accept|consent)|legal terms|terms of (?:use|service)/i;
  const AGREE = /^(?:i )?(?:agree|accept|ok|okay|got it|continue|i understand)(?: (?:and|&) (?:continue|close))?$/i;

  const ENGLISH = new Set(["the", "you", "your", "and", "our", "with", "of", "by", "we", "this", "to", "for", "us", "it", "from", "more", "off"]);
  /** Whether the box reads as English. Judging another language by these words would be guessing. */
  function english(text, lang) {
    if (lang && !/^en(?:$|[-_])/i.test(lang.trim())) return false;
    const words = tidy(text).toLowerCase().match(/[\p{L}']+/gu) || [];
    const known = new Set(words.filter((w) => ENGLISH.has(w))).size;
    return words.length < 14 ? known >= 1 : known >= 3;
  }

  /**
   * @param {{text: string, marks?: string, buttons?: string[], lang?: string, fields?: number, links?: number, editor?: boolean}} box
   *   text shown in the box; marks: ids, classes, titles and addresses of it and its frames; buttons: their labels.
   * @returns {{ask: string}|{leave: string}} why it is asking, or why it is left alone.
   */
  function judge({text, marks = "", buttons = [], lang = "", fields = 0, links = 0, editor = false}) {
    const said = tidy(text), all = `${said} ${tidy(marks)}`;
    if (said.length > MAX_TEXT || links > MAX_LINKS) return {leave: "it is content"};
    if (editor || fields > MAX_FIELDS) return {leave: "it is a form"};
    for (const [why, words] of LEAVE) if (words.test(all)) return {leave: why};
    const labels = buttons.map(tidy).filter(Boolean);
    if (COOKIE_TOOL.test(marks) || (COOKIE_WORDS.test(said) && labels.some((b) => COOKIE_CHOICE.test(b)))) return {leave: "cookie prompt"};
    if (!said) return {leave: "nothing readable"};
    if (!english(said, lang)) return {leave: "not in English"};
    for (const [ask, words] of ASK) if (words.test(said)) return {ask};
    if (TERMS.test(said) && labels.length && labels.every((b) => AGREE.test(b))) return {ask: "terms"};
    return {leave: "unclear"};
  }

  // ---- the box's own way out ------------------------------------------------------------------------------------------
  const THING = "(?: (?:this|the|modal|dialog|pop-?up|window|banner|overlay|message|box|ad|button|icon|and continue(?: browsing)?|to (?:site|page|content)))*";
  const CLOSE = new RegExp(`^(?:(?:close|dismiss|hide)${THING}|×|✕|✖|⨯|╳|&times;)$`, "i");
  const DECLINE = /^(?:skip(?: for now)?|not (?:now|today|right now|yet)|maybe later|later|remind me later|no,? ?thanks?(?: you)?\b.{0,40}|no thank you|continue (?:to (?:the )?(?:site|page|article)|browsing|without (?:signing in|an account|supporting|disabling)))$/i;
  const NEVER = /accept|agree|allow|consent|subscri|sign ?-?up|(?:log|sign) ?-?in\b(?!g)|register|join|buy|order|pay|donat|install|download|enable|turn on|continue with|delete|cancel|account|session|yes\b/i;
  /** 2 for a plain close control, 1 for a polite refusal, 0 for anything that must not be pressed. */
  function way(label) {
    const own = tidy(label);
    if (!own || own.length > 60 || NEVER.test(own.replace(/without (?:signing in|an account)/i, ""))) return 0;
    return CLOSE.test(own) ? 2 : DECLINE.test(own) ? 1 : 0;
  }
  /** An unlabelled icon button is a close control only when its own name says so. */
  const namedClose = (names) => /(?:^|[-_ ])(?:close|dismiss)(?:[-_ ]?(?:btn|button|icon|modal|popup|x))?(?:[-_ ]|$)/i.test(names) && !NEVER.test(names);

  // ---- the setting ----------------------------------------------------------------------------------------------------
  function settings(raw) {
    const s = raw && typeof raw === "object" ? raw : {};
    return {on: typeof s.on === "boolean" ? s.on : DEFAULT_ON, sites: Array.isArray(s.sites) ? s.sites.filter((x) => typeof x === "string").slice(-MAX_SITES) : []};
  }
  /** Leave a site alone from now on (after an undo), or act there again. */
  function withSite(raw, site, leave = true) {
    const s = settings(raw), sites = s.sites.filter((x) => x !== site);
    if (leave && site) sites.push(site);
    return {...s, sites: sites.slice(-MAX_SITES)};
  }

  const api = Object.freeze({KEY, DEFAULT_ON, judge, english, purposeful, way, namedClose, settings, withSite, tidy});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGUninvited = api;
})(globalThis);
