/* Link cleaning: which query parameters are tracking, and a cleaner that removes them. Pure: no browser APIs.
 *
 * The same data drives two layers. The builder compiles it into top-level GET navigation redirects,
 * including links opened from other apps, and page-guard.js rewrites a link's href at
 * click time, so "Copy link address" and middle-click get the clean address too.
 *
 * Built from first principles (what each vendor documents its parameters for) and checked for coverage against
 * ClearURLs, Brave's and Firefox's query stripping and AdGuard's URL tracking filter; names only, no data copied.
 * Generic parameters are global. Ambiguous names (ref, source, src, tag, cid, si, s, t) are removed only on the sites
 * where they are known to be tracking. Never removed anywhere: authentication, OAuth and payment parameters, the
 * unsubscribe tokens in KEPT, pagination and search queries. */
(function (root) {
  "use strict";
  const importedData = typeof module !== "undefined" && module.exports ? require("./param-data.js") : root.EGParamData;
  const policy = typeof module !== "undefined" && module.exports ? require("./param-policy.js") : root.EGParamPolicy;

  const GLOBAL = Object.freeze([
    // Campaign tags: Google Analytics / Ads, Matomo / Piwik, Adobe, Webtrends, Yandex, HubSpot ads
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id", "utm_name", "utm_cid", "utm_reader", "utm_referrer",
    "utm_social", "utm_social-type", "utm_brand", "utm_place", "utm_pubreferrer", "utm_swu", "utm_source_platform", "utm_creative_format",
    "utm_marketing_tactic", "utm_campaign_id", "utm_viz_id", "utm_keyword", "utm_matchtype", "utm_device", "utm_adgroup",
    "pk_campaign", "pk_kwd", "pk_keyword", "pk_source", "pk_medium", "pk_content", "pk_cid",
    "piwik_campaign", "piwik_kwd", "piwik_keyword",
    "mtm_campaign", "mtm_keyword", "mtm_kwd", "mtm_source", "mtm_medium", "mtm_content", "mtm_cid", "mtm_group", "mtm_placement",
    "hsa_acc", "hsa_cam", "hsa_grp", "hsa_ad", "hsa_src", "hsa_tgt", "hsa_kw", "hsa_mt", "hsa_net", "hsa_ver", "hsa_la", "hsa_ol",
    "s_cid", "s_kwcid", "ef_id", "WT.mc_id", "WT.tsrc", "_openstat", "yclid", "ysclid",
    // Click ids: Google, Microsoft, Meta, X, TikTok, LinkedIn, Snapchat, Reddit, Pinterest, Impact, Taboola, Outbrain, Branch
    "gclid", "gclsrc", "gbraid", "wbraid", "dclid", "gad_source", "gad_campaignid", "srsltid", "_gl", "_ga", "_gac",
    "msclkid", "fbclid", "twclid", "ttclid", "li_fat_id", "igshid", "igsh", "epik", "_derived_epik", "ScCid", "sccid", "rdt_cid",
    "irclickid", "irgwc", "ndclid", "tblci", "dicbo", "obOrigUrl", "rb_clickid", "wickedid", "_branch_match_id", "_branch_referrer",
    "mibextid", "fb_action_ids", "fb_action_types", "fb_ref", "fb_source", "action_object_map", "action_type_map", "action_ref_map",
    "__tn__", "__cft__[0]", "__xts__[0]",
    // OpenAI Ads landing attribution: https://developers.openai.com/ads/measurement-pixel
    "oppref",
    // Email platforms' subscriber and campaign ids (they identify the reader on the landing page). Not the ones that
    // double as the recipient's credential on preference and unsubscribe pages (ConvertKit ck_subscriber_id, MailerLite
    // ml_subscriber(_hash), Eloqua elq / elqTrackId): those are in KEPT.
    "mc_cid", "mc_eid", "oly_anon_id", "oly_enc_id", "vero_id", "vero_conv", "_kx", "__s", "vgo_ee",
    "_bhlid", "_bta_tid", "_bta_c", "dm_i", "sms_source", "sms_click", "sms_uph", "spReportId",
    "spJobID", "spUserID", "spMailingID", "elqTrack", "elqaid", "elqat", "elqCampaignId", "nr_email_referer",
    "trk_contact", "trk_msg", "trk_module", "trk_sid", "et_rid", "et_cid", "sc_cid", "cvosrc", "cvo_campaign", "rtid",
    // HubSpot analytics cookies passed in links (not _hsenc / _hsmi: see KEPT)
    "__hstc", "__hssc", "__hsfp", "hsCtaTracking",
  ]);

  const GOOGLE = ["google.com", "google.co.uk", "google.de", "google.fr", "google.ca", "google.com.au", "google.co.in", "google.es", "google.it", "google.nl",
    "google.co.jp", "google.com.br", "google.com.mx", "google.ie", "google.ch", "google.at", "google.be", "google.se", "google.pl"];
  const AMAZON = ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.fr", "amazon.it", "amazon.es", "amazon.co.jp", "amazon.in", "amazon.com.au", "amazon.nl", "amazon.se", "amazon.com.mx"];

  // Per-site sets: names that are tracking on these sites (and their subdomains) only.
  const SCOPED = Object.freeze([
    {domains: GOOGLE, params: ["ved", "ei", "sxsrf", "gs_lcrp", "gs_lp", "gs_ssp", "oq", "aqs", "sourceid", "sclient", "uact", "iflsig", "rlz", "bih", "biw", "dpr", "sca_esv", "sca_upv", "sei", "source"]},
    {domains: ["bing.com"], params: ["form", "sp", "pq", "sc", "qs", "sk", "cvid", "ghc", "lq", "ghsh", "ghacc", "ghpl", "ocid"]},
    {domains: ["youtube.com", "youtu.be"], params: ["si", "pp", "feature", "embeds_referring_euri", "embeds_referring_origin", "source_ve_path", "ab_channel"]},
    {domains: ["open.spotify.com", "spotify.link"], params: ["si", "nd", "dlsi", "context"]},
    {domains: ["x.com", "twitter.com"], params: ["s", "t", "ref_src", "ref_url", "src"]},
    {domains: ["facebook.com"], params: ["eid", "sfnsn", "rdid", "share_url", "ref", "fref", "hc_ref", "__mref"]},
    {domains: ["linkedin.com"], params: ["trk", "trkCampaign", "trkEmail", "trackingId", "lipi", "refId", "lici", "originalSubdomain"]},
    {domains: ["tiktok.com"], params: ["is_from_webapp", "sender_device", "sender_web_id", "_r", "_t", "is_copy_url", "share_app_id", "share_link_id", "social_share_type", "u_code", "tt_from", "checksum", "share_item_id"]},
    {domains: ["reddit.com"], params: ["share_id", "ref", "ref_source", "rdt"]},
    {domains: ["medium.com"], params: ["source"]},
    {domains: ["etsy.com"], params: ["click_key", "click_sum", "ref", "organic_search_click", "sts", "frs", "pro", "pf_from"]},
    {domains: ["ebay.com", "ebay.co.uk", "ebay.de", "ebay.ca", "ebay.com.au", "ebay.fr", "ebay.it"], params: ["mkevt", "mkcid", "mkrid", "campid", "toolid", "customid", "_trkparms", "_trksid", "amdata", "mkpid", "emsid", "ssspo", "sssrc", "ssuid"]},
    {domains: AMAZON, params: ["pd_rd_w", "pd_rd_wg", "pd_rd_r", "pd_rd_i", "pf_rd_p", "pf_rd_r", "pf_rd_s", "pf_rd_t", "pf_rd_i", "pf_rd_m", "content-id", "ref", "ref_",
      "crid", "sprefix", "dib", "dib_tag", "qid", "sr", "psc", "_encoding", "tag", "linkCode", "linkId", "camp", "creative", "creativeASIN", "ascsubtag", "spIA", "hvadid", "hvpos", "hvnetw", "hvrand", "hvpone", "hvptwo", "hvqmt", "hvdev", "hvdvcmdl", "hvlocint", "hvlocphy", "hvtargid", "asc_campaign", "asc_refurl", "asc_source"]},
    {domains: ["imdb.com"], params: ["ref_", "pf_rd_m", "pf_rd_p", "pf_rd_r", "pf_rd_s", "pf_rd_t", "pf_rd_i"]},
    {domains: ["aliexpress.com", "aliexpress.us", "taobao.com", "tmall.com", "alibaba.com"], params: ["spm", "scm", "pvid", "algo_pvid", "algo_exp_id", "aff_platform", "aff_trace_key", "aff_fcid", "aff_fsk", "aff_request_id", "terminal_id", "gps-id", "scm_id", "scm-url", "btsid", "ws_ab_test", "srcSns", "businessType", "afSmartRedirect"]},
    {domains: ["walmart.com"], params: ["athbdg", "athcpid", "athpgid", "athznid", "athieid", "athena", "athancid", "athposb", "athstid", "athguid", "athwpid", "athtvid", "athrsf", "athsrc"]},
    {domains: ["twitch.tv"], params: ["tt_medium", "tt_content", "sr"]},
    {domains: ["nytimes.com"], params: ["smid", "smtyp", "partner", "emc", "te", "campaign_id"]},
    {domains: ["washingtonpost.com"], params: ["itid"]},
    {domains: ["cnn.com"], params: ["iid", "cid", "hpt", "sr"]},
    {domains: ["bloomberg.com"], params: ["cmpid", "srnd", "leadSource"]},
    {domains: ["substack.com"], params: ["r", "triedRedirect", "publication_id", "post_id", "isFreemail", "showWelcome"]},
    {domains: ["stackoverflow.com", "stackexchange.com"], params: ["cb", "lq"]},
  ]);

  // Never removed, even if a list names them: unsubscribe and preference links need these (they identify, and often
  // authenticate, the recipient), and OAuth, payment and session flows break without the rest.
  const KEPT = Object.freeze(["mkt_tok", "_hsenc", "_hsmi", "ck_subscriber_id", "ml_subscriber", "ml_subscriber_hash", "elq", "elqTrackId",
    "midToken", "midSig", "nl", "user_id", "segment_id", "code", "state", "token", "session", "session_id", "nonce", "id_token", "access_token",
    "oauth_token", "oauth_verifier", "SAMLRequest", "SAMLResponse", "RelayState", "client_id", "redirect_uri", "q", "page", "p", "query", "search"]);

  // Shared compatibility exceptions for unknown click decorations and learned decoration names.
  const DECORATION_FUNCTIONAL = new Set(["code", "state", "nonce", "token", "id_token", "access_token", "refresh_token", "session_state", "samlresponse",
    "samlrequest", "relaystate", "ticket", "oobcode", "apikey", "api_key", "key", "sig", "signature", "hmac", "hash", "auth", "authuser",
    "session", "sessionid", "session_id", "sid", "csrf", "csrf_token", "xsrf", "otp", "reset", "reset_token", "verify", "verification",
    "confirmation_token", "invite", "invitation", "redirect", "redirect_uri", "redirect_url", "return", "returnto", "return_to", "returnurl",
    "next", "continue", "continueurl", "url", "u", "dest", "destination", "target", "q", "query", "search", "s", "id", "p", "page",
    "v", "ver", "version", "lang", "locale", "hl", "ref", "sku", "item", "product", "variant", "cart", "order", "orderid", "payment",
    "payment_intent", "payment_intent_client_secret", "setup_intent", "client_secret", "checkout", "invoice", "amount", "currency",
    "t", "ts", "time", "timestamp", "date", "w", "h", "width", "height", "format", "size", "file", "path", "doc", "docid", "share",
    "list", "index", "start", "offset", "limit", "sort", "filter", "tab", "view", "mode", "theme", "client_id", "clientid", "scope",
    // Meeting credentials, opaque redirect state, pagination and revision identifiers.
    "pwd", "pwdhash", "passcode", "pin", "authkey", "resid", "rkey", "redirecturl", "redirectto", "redirect_to",
    "cursor", "after", "before", "pagetoken", "page_token", "continuation", "continuationtoken", "viewstate",
    "base", "head", "challenge", "verifier", "actioncode", "joincode", "invitecode", "invite_code", "ticketcode",
    "confno", "locator", "ical", "hashkey", "client_name", "userguid", "joinmeetingid",
    "response_type", "response_mode", "prompt", "login_hint", "domain_hint", "acr_values", "code_challenge", "code_verifier", "jwt", "expires", "policy", "key-pair-id"]);

  // Hosts where no parameter is ever removed: sign-in, payment, cloud consoles and advertiser / affiliate / email-platform
  // consoles, where campaign and ad ids are the page's own data and every parameter may be part of a signed flow. Each
  // also covers its subdomains. The navigation rules carry these as excludedRequestDomains; clean() checks them too.
  const EXCLUDED_HOSTS = Object.freeze([
    // sign-in
    "accounts.google.com", "myaccount.google.com", "login.microsoftonline.com", "login.live.com", "account.microsoft.com", "appleid.apple.com",
    "idmsa.apple.com", "signin.aws.amazon.com", "auth0.com", "okta.com", "login.yahoo.com", "id.atlassian.com",
    // payment
    "pay.google.com", "payments.google.com", "pay.amazon.com", "payments.amazon.com", "paypal.com", "stripe.com", "checkout.stripe.com",
    "klarna.com", "affirm.com", "afterpay.com", "squareup.com", "adyen.com", "checkout.com",
    // cloud consoles
    "console.cloud.google.com", "cloud.google.com", "console.firebase.google.com", "aws.amazon.com", "console.aws.amazon.com",
    "portal.azure.com", "dash.cloudflare.com",
    // advertiser, analytics, affiliate and seller consoles
    "ads.google.com", "analytics.google.com", "tagmanager.google.com", "search.google.com", "marketingplatform.google.com",
    "business.google.com", "merchants.google.com", "admanager.google.com", "adsense.google.com", "business.facebook.com",
    "adsmanager.facebook.com", "ads.tiktok.com", "business.tiktok.com", "ads.linkedin.com", "ads.x.com", "ads.twitter.com",
    "ads.microsoft.com", "ui.ads.microsoft.com", "ads.pinterest.com", "ads.reddit.com", "ads.snapchat.com",
    "affiliate-program.amazon.com", "advertising.amazon.com", "sellercentral.amazon.com", "vendorcentral.amazon.com",
    "partnernet.amazon.de", "affiliate.amazon.co.jp",
    // email platforms' own consoles
    "admin.mailchimp.com", "login.mailchimp.com", "app.hubspot.com", "app.klaviyo.com", "app.convertkit.com", "app.kit.com",
    "dashboard.mailerlite.com", "app.sendgrid.com", "app.braze.com", "fly.customer.io",
  ]);

  // Unsubscribe, opt-out and preference pages: the link's parameters are left alone there (they usually identify and
  // authenticate the recipient), on navigation and at click time. Matched against the path only.
  const PRESERVE_PATH = /(^|[\/_.-])(unsub|unsubscribe[a-z]*|opt-?out|opt-?down|preferences?|preference-?cent(?:er|re)|email-?(?:settings|preferences|prefs)|manage-?(?:subscriptions?|preferences|email)|subscriptions?|subscription-?cent(?:er|re)|notification-?settings|communication-?preferences)([\/_.-]|$)/i;
  // Whole-address versions of the path tests. Keep individual fixed alternatives:
  // a single union can exceed Chrome's 2 KiB compiled-RE2 budget even when its
  // source is short. The aggregate exports are reference predicates only;
  // navigation compilers must consume PRESERVE_URL_REGEXES.
  const PRESERVE_PATH_TERMS = Object.freeze(["unsub", "unsubscribe[a-z]*", "opt-?out", "opt-?down", "preferences?",
    "preference-?cent(?:er|re)", "email-?(?:settings|preferences|prefs)", "manage-?(?:subscriptions?|preferences|email)",
    "subscriptions?", "subscription-?cent(?:er|re)", "notification-?settings", "communication-?preferences"]);
  const pathGuard = (term) => "^https?://[^/?#]+/(?:[^?#]*[/_.-])?(?:" + term + ")(?:[/_.?#-]|$)";
  const PRESERVE_REGEX = pathGuard(PRESERVE_PATH_TERMS.join("|"));

  // These are fixed compatibility brakes, never source-generated network allows.
  // A signature may cover the entire query, including an otherwise disposable tag.
  const AUTH_PATH = /(^|[\/_.-])(?:auth(?:entication|orize|orization)?|oauth2?|sso|login|log-in|signin|sign-in|callback|checkout|payment)([\/_.-]|$)/i;
  const AUTH_PATH_TERMS = Object.freeze(["auth(?:entication|orize|orization)?", "oauth2?", "sso", "login", "log-in", "signin", "sign-in", "callback", "checkout", "payment"]);
  const AUTH_REGEX = pathGuard(AUTH_PATH_TERMS.join("|"));
  const SENSITIVE_KEYS = Object.freeze(["signature", "sig", "hmac", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential", "googleaccessid", "awsaccesskeyid", "key-pair-id", "policy",
    "code", "state", "token", "session", "session_id", "nonce", "id_token", "access_token", "oauth_token", "oauth_verifier",
    "samlrequest", "samlresponse", "relaystate", "client_id", "redirect_uri"]);
  const SENSITIVE_SET = new Set(SENSITIVE_KEYS);
  const queryGuard = (keys) => "^https?://[^/?#]+/[^?#]*\\?(?:[^&#]*&)*(?:" + keys.join("|") + ")(?:=|&|$)";
  const SENSITIVE_QUERY_REGEX = queryGuard(SENSITIVE_KEYS);
  const USERINFO_REGEX = "^https?://[^/?#]*@";
  // DNR's literal removeParams and encoded-key handling require native qualification.
  // Keep an encoded query key intact there; the JS cleaner can safely decode and inspect it.
  const ENCODED_KEY_REGEX = "^https?://[^/?#]+/[^?#]*\\?(?:[^&#]*&)*[^=&#]*%[0-9a-f]{2}[^=&#]*(?:=|&|$)";
  // Chromium's GetModifiedQuery rebuilds retained parts as key + "=" + value.
  // Preserve any navigation with a bare or empty query part so queryTransform
  // cannot rewrite functional data. JS clean() can still preserve those raw
  // parts exactly while removing a different tracking key.
  const BARE_QUERY_PART_REGEX = "^https?://[^/?#]+/[^?#]*\\?(?:[^&#]*&)*[^=&#]*(?:&|#|$)";
  const PRESERVE_URL_REGEXES = Object.freeze([
    ...PRESERVE_PATH_TERMS.map(pathGuard), ...AUTH_PATH_TERMS.map(pathGuard),
    ...SENSITIVE_KEYS.map((key) => queryGuard([key])), USERINFO_REGEX, ENCODED_KEY_REGEX, BARE_QUERY_PART_REGEX,
  ]);

  // Path-embedded tracking: Amazon's "/ref=…" segment (it only records which link was clicked).
  const PATH_RULES = Object.freeze([{domains: AMAZON, pattern: /\/ref=[^/?#]*/}]);

  const covers = (host, domains) => domains.some((d) => host === d || host.endsWith(`.${d}`));
  const lower = (h) => String(h || "").toLowerCase().replace(/\.$/, "");

  const excluded = (host) => covers(lower(host), EXCLUDED_HOSTS);
  const preservedPath = (pathname) => PRESERVE_PATH.test(String(pathname || ""));

  /** Names removed on `host` (global plus every scoped set that covers it); none on an excluded host. */
  function namesFor(host, data = importedData) {
    const h = lower(host);
    if (excluded(h)) return new Set();
    if (data && data.generated === true) {
      const names = policy ? policy.namesFor(h, data) : new Set();
      for (const k of KEPT) names.delete(k);
      return names;
    }
    // Only an absent or explicit development placeholder may use the legacy data.
    if (data && (data.schema !== 1 || data.generated !== false || data.available !== false)) return new Set();
    const names = new Set(GLOBAL);
    for (const scope of SCOPED) if (covers(h, scope.domains)) for (const n of scope.params) names.add(n);
    for (const k of KEPT) names.delete(k);
    return names;
  }

  function decodeKey(raw) {
    try { return decodeURIComponent(raw.replace(/\+/g, " ")); } catch { return raw; }
  }

  function preservedUrl(url) {
    if (url.username || url.password || preservedPath(url.pathname) || AUTH_PATH.test(url.pathname)) return true;
    return url.search.slice(1).split("&").some((part) => SENSITIVE_SET.has(decodeKey(part.split("=", 1)[0]).toLowerCase()));
  }

  // A maintained key remains managed even where the policy exempts it or
  // limits it to a different site. Heuristics and learned rules must never
  // reinterpret a "keep" decision as "unknown". Defer all indexes until use.
  let fixedNames;
  function decorationPolicy() {
    if (importedData == null || importedData.schema === 1 && importedData.generated === false &&
        importedData.available === false && !importedData.disabled) return null;
    const prepared = policy?.prepare(importedData);
    return !prepared || prepared.disabled || importedData.disabled ? false : prepared;
  }
  function unknownName(name) {
    const prepared = decorationPolicy();
    if (prepared === false || prepared?.owns(name)) return false;
    if (!fixedNames) fixedNames = new Set([...GLOBAL, ...KEPT, ...SCOPED.flatMap(s => s.params)].map(k => k.toLowerCase()));
    const key = name.toLowerCase();
    return !fixedNames.has(key) && !DECORATION_FUNCTIONAL.has(key) &&
      !/(?:auth|session|password|csrf|xsrf|token|signature|credential|captcha|consent|opt.?out|gdpr|privacy|payment|checkout|cart|order|email|phone|login|sso|jwt|secret)/i.test(key) &&
      !/^(?:product|variant|item|sku|listing|article|document|file|folder|project|workspace|event|course|class|job|application|booking|reservation|invoice|receipt|ticket|invite|share|resource|meeting|group|team|channel|drive|export|asset|object|calendar|attachment|record|view|space|thread|message|video|book|section|assignment|assessment|question|exam|member|organizer|request|room|conversation|reader|form|answer|filter|company|requisition|list|graph|route|catalog|post|draft|board|organization|presentation|student|response|transaction|transfer|account|accounting|workflow|flow|payment|verification|login|document|case|service|tenant|customer|original|letter)[_.-]?(?:id|uuid|key)$/i.test(key);
  }
  function decorationAllowed(url) {
    if (!/^https?:$/.test(url.protocol) || excluded(url.hostname) || preservedUrl(url)) return false;
    const prepared = decorationPolicy();
    return prepared !== false && (!prepared || policy.pathAllowed(url.hostname, importedData));
  }
  function decorationRules() {
    const prepared = decorationPolicy();
    if (prepared === false || prepared && (prepared.pathExcludedLabels.length || prepared.pathExcludedLabelPrefixes.length)) return null;
    if (!prepared) return {globalNames: GLOBAL.filter(name => !KEPT.includes(name)), excludedHosts: EXCLUDED_HOSTS};
    const excludedHosts = new Set([...EXCLUDED_HOSTS, ...prepared.pathExcludedHosts]);
    // Dynamic rules only have host exclusions. Merge a global remover only
    // when it has no additional source exclusions or entity restrictions.
    const safe = new Set(prepared.globals.filter(group => !group.excludeLabels.length && !group.excludeLabelPrefixes.length &&
      group.exclude.every(host => excludedHosts.has(host))).flatMap(group => group.names));
    return {globalNames: GLOBAL.filter(name => safe.has(name) && !KEPT.includes(name)), excludedHosts: [...excludedHosts]};
  }

  // Unknown click-time values must be token-like, not words, dates, URLs or short counters.
  // A short, mixed 12+ hex identifier is also a recognized shape; longer hex and UUIDs need no entropy guess.
  function unknownToken(value) {
    if (/^[a-f0-9]{12,}$/i.test(value) && /[0-9]/.test(value) && /[a-f]/i.test(value)) return true;
    if (/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value)) return true;
    if (value.length <= 16 || value.length > 512 || !/^[A-Za-z0-9+/_=-]+$/.test(value)) return false;
    // Pure alphabetic words/slugs and numeric IDs are not enough evidence.
    if ((!/[0-9]/.test(value) && !/[A-Z]/.test(value)) || /^[0-9]+$/.test(value)) return false;
    const counts = new Map();
    for (const c of value) counts.set(c, (counts.get(c) || 0) + 1);
    let entropy = 0;
    for (const n of counts.values()) { const p = n / value.length; entropy -= p * Math.log2(p); }
    return entropy >= 3.5;
  }

  /** Only the existing click-time cleaner calls this; do not infer a cross-site relation without valid PSL sites.
   * Preserve the raw spelling, order and encoding of every retained query field. Signed links keep the entire query.
   */
  function cleanUnknownCrossSite(href, fromHost, siteOf) {
    if (typeof siteOf !== "function") return href;
    let url;
    try { url = new URL(href); } catch { return href; }
    const from = siteOf(fromHost), to = siteOf(url.hostname);
    if (!from || !to || from === to || url.search.length < 2 || url.search.length > 8192 || !decorationAllowed(url)) return href;
    const fields = url.search.slice(1).split("&");
    if (fields.length > 64) return href;
    const signed = /^(?:x-amz-|x-goog-|expires$|policy$|key-pair-id$|auth$)/i;
    if (fields.some(part => signed.test(decodeKey(part.split("=", 1)[0])))) return href;
    const kept = fields.filter(part => {
      const eq = part.indexOf("=");
      if (eq < 1) return true;
      const key = decodeKey(part.slice(0, eq));
      if (!/^[A-Za-z0-9_.~-]{2,64}$/.test(key) || !unknownName(key)) return true;
      return !unknownToken(decodeKey(part.slice(eq + 1)));
    });
    if (kept.length === fields.length) return href;
    url.search = kept.length ? "?" + kept.join("&") : "";
    return url.href;
  }

  /**
   * Remove tracking parameters (and Amazon's /ref= path segment) from an http(s) address. Every other parameter keeps
   * its exact spelling, order and encoding. Returns {url, removed: [names]}; a non-http(s) or unparsable input comes
   * back unchanged with removed = [].
   */
  function clean(href, {data = importedData} = {}) {
    let url;
    try { url = new URL(href); } catch { return {url: href, removed: []}; }
    if (url.protocol !== "http:" && url.protocol !== "https:") return {url: href, removed: []};
    if (excluded(url.hostname) || preservedUrl(url)) return {url: href, removed: []};
    // A URL with no possible removal does not need the imported-policy index.
    if (url.search.length <= 1 && !PATH_RULES.some(rule =>
      covers(lower(url.hostname), rule.domains) && rule.pattern.test(url.pathname))) return {url: href, removed: []};
    if (data && (data.generated === true ? !policy || !policy.prepare(data) || data.disabled :
      data.schema !== 1 || data.generated !== false || data.available !== false)) return {url: href, removed: []};
    const removed = [];
    if (url.search.length > 1) {
      const prepared = data?.generated === true ? policy.prepare(data) : null;
      const names = prepared ? null : namesFor(url.hostname, data);
      const kept = [];
      for (const part of url.search.slice(1).split("&")) {
        if (!part) { kept.push(part); continue; }
        const eq = part.indexOf("=");
        const key = decodeKey(eq < 0 ? part : part.slice(0, eq));
        const remove = prepared ? !KEPT.includes(key) && prepared.matches(url.hostname, key) : names.has(key);
        if (remove) removed.push(key); else kept.push(part);
      }
      if (removed.length) url.search = kept.length ? `?${kept.join("&")}` : "";
    }
    for (const rule of PATH_RULES) {
      if ((!data || data.generated !== true || policy.pathAllowed(url.hostname, data)) &&
        covers(lower(url.hostname), rule.domains) && rule.pattern.test(url.pathname)) {
        url.pathname = url.pathname.replace(rule.pattern, "");
        removed.push("/ref=");
      }
    }
    return {url: removed.length ? url.href : href, removed};
  }

  const api = Object.freeze({GLOBAL, SCOPED, KEPT, PATH_RULES, AMAZON, GOOGLE, EXCLUDED_HOSTS, PRESERVE_PATH, PRESERVE_REGEX,
    AUTH_PATH, AUTH_REGEX, SENSITIVE_KEYS, SENSITIVE_QUERY_REGEX, PRESERVE_URL_REGEXES, BARE_QUERY_PART_REGEX,
    namesFor, clean, cleanUnknownCrossSite, DECORATION_FUNCTIONAL, unknownName, decorationAllowed, decorationRules, excluded, preservedPath, preservedUrl});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGParams = api;
})(globalThis);
