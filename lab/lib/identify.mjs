// Values the companion's identifier test (browser/core/learner.js) takes for identifiers that cannot single out a
// visitor, because everyone who loads the page sends the same ones. The real-sites study does not count them. Each rule
// needs the parameter's name AND the value's shape, so a tracker that puts an id under one of these names is still
// counted.
const FONT_NAMES = /^[A-Za-z][A-Za-z0-9]*(?: [A-Za-z0-9]+)*(?::[\w@,;.\- ]+)?(?:\|[A-Za-z][A-Za-z0-9]*(?: [A-Za-z0-9]+)*(?::[\w@,;.\- ]+)?)*$/;
// Hex or base64 digests, subresource-integrity strings, and the "size-checksum" stamps some players write.
const FILE_HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[A-Za-z0-9+/_-]{22}(?:==)?|\d+-[a-f0-9]{8}|sha(?:256|384|512)-[A-Za-z0-9+/=]+)$/i;
const STATIC_FILE = /\.(?:js|mjs|css|woff2?|ttf|otf|png|jpe?g|gif|webp|avif|svg|ico|json|mp4)$/i;
// A function name: words with trailing counters or timestamps, a camel-case verb, or one that says what it is. A random
// id, with digits between its letters, is none of these.
const CALLBACK = /^[A-Za-z_$]+\d*(?:[._]\d+)*$|^(?:get|set|load|on|handle|process|render|update|init)[A-Z_$][\w$.]*$/;
const CALLBACK_WORD = /^[\w$.]*(?:jquery|callback|jsonp|angular)[\w$.]*$/i;
// Image transforms: sizes, ratios and crop boxes. One character or one whole word at a time, so it cannot backtrack.
const TRANSFORM = /^(?:[\d.x*whp=:;,()|%+\-]|resize|aspectcrop|aspectfill|crop|rect|fill|fit|scale|center|top|bottom|left|right|auto)+$/i;
// A search service's own facet filter ("collection:596"), and its client library's name and version.
const FACETS = /^[A-Za-z_]\w*:[\w\-]{1,32}(?: (?:AND|OR|NOT) [A-Za-z_]\w*:[\w\-]{1,32})*$/;
const SEARCH_API = /^\/1\/indexes\//;
const FEATURES = /^~?[A-Za-z][\w.\-~]*(?:\|[a-z]+)*(?:,~?[A-Za-z][\w.\-~]*(?:\|[a-z]+)*)+$/;
const words = (v) => v.split(/\s+/).length >= 3 && (v.match(/\p{L}{2,}/gu) || []).length >= 2;
const shopifyFont = ({host, path}) => host === "fonts.shopifycdn.com" && /\.woff2?$/.test(path || "");

const RULES = [
  ["font list", /^(?:family|families|fonts?)$/, (v) => /[ :|]/.test(v) && FONT_NAMES.test(v)],
  ["file hash", /^(?:md5|sha1|sha256|checksum|integrity|filehash|contenthash)$/, (v, {path}) => FILE_HASH.test(v) && STATIC_FILE.test(path || "")],
  ["page title", /^(?:og:|twitter:)?(?:title|page_?title|doc_?title|dt|headline|description)$/, (v) => words(v)],
  ["callback name", /^(?:callback|jsonp|jsonpcallback|jsoncallback|cbfn|callbackname|onload|onready|onerror|oniframeready)$/, (v) => CALLBACK.test(v) || CALLBACK_WORD.test(v)],
  // A key the site ships to every visitor so its own service answers (the learner skips "apikey" and "api_key" too).
  ["public API key", /^(?:x[-_]api[-_]key|app[-_]?key)$/, () => true],
  // Which glyphs a web font file holds: the same for every visitor shown the same text.
  ["font subset", /^(?:primer|kit|skey)$/, (v, {type}) => type === "Font" && /^[A-Za-z0-9_\-]+$/.test(v)],
  // What a related-content or recommendation request says about the page it is on.
  ["page text", /^(?:page_?description|search)$/, (v) => words(v)],
  // A comment service's thread: the id of the article, which everyone reading it sends (OpenWeb, Viafoura, Disqus).
  ["comment thread", /^conversation_ids?$/, (v) => /^sp_[A-Za-z0-9]{8}_[\w\-:.$]+$/.test(v)],
  ["comment thread", /^container_id$/, (v, {path}) => /\/livecomments\//.test(path || "")],
  ["comment thread", /^(?:t_i|thread:ident)$/, (v, {path}) => /^\/(?:api\/3\.0\/threads\/|embed\/comments\/)/.test(path || "")],
  // Which videos a page asks YouTube's data service about.
  ["video id", /^(?:id|playlistid|channelid)$/, (v, {path}) => /^\/youtube\/v3\//.test(path || "")],
  // The client library a service was called with, and its version.
  ["library version", /^ixlib$/, (v) => /^[a-z][a-z\-]*-\d+(?:\.\d+)+$/i.test(v)],
  ["library version", /^x-hubspot-static-app-info$/, (v) => /^[A-Za-z0-9_.\-]+$/.test(v)],
  // A cloud service's configuration, named by project and location.
  ["config name", /^name$/, (v) => /^projects\/[a-z0-9\-]+\/locations\/[a-z0-9\-]+\/[A-Za-z]*[Cc]onfigs?\/[A-Za-z0-9_\-]+$/.test(v)],
  // A Flash-era window setting left in embed addresses.
  ["window mode", /^wmode$/, (v) => /^(?:opaque|transparent|window)(?:\?|$)/.test(v)],
  ["search settings", /^x-algolia-agent$/, (v) => /^algolia for /i.test(v)],
  ["search settings", /^filters$/, (v, {path}) => SEARCH_API.test(path || "") && FACETS.test(v)],
  // The element a video player is to draw itself in.
  ["page element id", /^divid$/, (v, {path}) => /\/placements\/[^/]+\/embed\.js$/.test(path || "") && /^[A-Za-z][\w\-]{0,80}$/.test(v)],
  // Which show an embedded podcast player is to play.
  ["podcast id", /^p$/, (v, {host, path}) => host === "playlist.megaphone.fm" && path === "/" && /^[A-Z]{3,5}\d{8,12}$/.test(v)],
  // Which build of a web app is asking (Next.js deployments, Google's build labels).
  ["build id", /^dpl$/, (v, {path}) => /^\/_next\//.test(path || "") && /^[\w\-.]{6,80}$/.test(v)],
  ["build id", /^bl$/, (v) => /^boq_[\w\-]+_\d{8}\.\d+_p\d+$/.test(v)],
  // The address of a page, with nothing after its path: what the Referer would say.
  ["page address", /^(?:url|page_?url|pu|referrer|redirect_url|t_u|href|_fw_site_page)$/, (v) => /^https?:\/\/[^\s?#]+$/i.test(v)],
  // Which playlist an embedded player is to play.
  ["video id", /^list$/, (v, {path}) => /^\/embed\//.test(path || "") && /^(?:PL|UU|FL|RD|OL)[\w\-]{10,}$/.test(v)],
  // The page's own tags and keywords, and the video platform's id for the publisher's account.
  ["page text", /^(?:keywords|article:tag)$/, (v) => /[ ,]/.test(v) && /\p{L}{3,}/u.test(v)],
  ["account id", /^sfid$/, (v) => /^001[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?$/.test(v)],
  // A script's own checksum, repeated from its file name.
  ["file hash", /^sign$/, (v, {path}) => /^[a-f0-9]{32}$/i.test(v) && String(path || "").includes(v)],
  // What a stitched-in-ad video stream says about itself: the publisher's accounts and profiles, the browser, and the
  // viewer's address, which the server sees anyway.
  ["account id", /^(?:_fw_)?nielsen_app_id$/, (v) => /^P[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$/i.test(v)],
  ["account id", /^prof(?:ile)?$/, (v) => /^\d+:[A-Za-z]\w*$/.test(v)],
  ["feature list", /^flag$/, (v) => /^(?:[+\-][a-z]{2,10})+[+\-]?$/i.test(v)],
  ["browser name", /^_fw_h_user_agent$/, (v) => /^mozilla(?:\/|%2f)/i.test(v)],
  ["viewer address", /^vip$/, (v) => /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})$/i.test(v)],
  // What an embedded player is told about the page around it: its own labels, the page's address (plain or base64) and
  // a description of it.
  ["interface text", /^ui_title_\w+$/, (v) => /^[\p{L} :!?.'\-]+$/u.test(v)],
  ["page address", /^ste$/, (v) => /^aHR0cHM6Ly[A-Za-z0-9+/_\-]+={0,2}$/.test(v)],
  ["page text", /^cp$/, (v) => /^\{.*"page_?url"\s*:/i.test(v)],
  ["image size", /^(?:im|imwidth|crop|resize|rect|fit)$/, (v) => /[x*:,()=]/i.test(v) && TRANSFORM.test(v.replace(/\s+/g, ""))],
  ["feature list", /^features?$/, (v) => FEATURES.test(v)],
  ["browser name", /^brand$/, (v) => /^(?:google chrome|chromium)$|not.{0,3}a.{0,3}brand/i.test(v)],
  // A video-ad player's publisher account.
  ["account id", /^cid$/, (v, {host}) => /(?:^|\.)connatix\.com$/.test(host || "") && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(v)],
  // The name of the build of that player everyone is being served.
  ["variant name", /^abid$/, (v, {host}) => /(?:^|\.)connatix\.com$/.test(host || "") && /^[a-z]{1,3}(?:-[a-z0-9]{2,6}){3,}$/.test(v)],
  // The list of experiments a page asks about, and a TV listing's programme number.
  ["feature list", /^experiment_?names$/, (v) => /^[A-Za-z0-9_\-]+(?:[;,][A-Za-z0-9_\-]+)+$/.test(v)],
  ["programme id", /^program$/, (v) => /^(?:EP|SH|MV|SP)\d{10,12}$/.test(v)],
  // An id of all zeros (the companion sends one where a service insists on an id) is the same for everyone.
  ["empty id", /./, (v) => /^0{8}-0{4}-[04]0{3}-[089ab0]0{3}-0{12}$/i.test(v)],
  // What a product-review widget asks for: the shop's languages, which product, which sections and in what order. A
  // filter on anything about a person (an author, a user) is still counted.
  ["language list", /^(?:content)?locales?$/, (v) => /^[a-z]{2}[_-][A-Za-z]{2}(?:,[a-z]{2}[_-][A-Za-z]{2})+$/.test(v)],
  ["search filter", /^filter(?:_(?:reviews|questions|answers|reviewcomments|comments))?$/,
    (v) => /^(?:(?:id|productid|categoryid|contentlocale):(?:eq|neq):[A-Za-z0-9_\-]+(?:,[A-Za-z0-9_\-]+)*|[a-z_]+:(?:eq|neq):(?:true|false))$/i.test(v)],
  ["section list", /^(?:(?:filtered)?stats|include|contenttype)$/, (v) => /^[A-Za-z]+(?:, ?[A-Za-z]+)+$/.test(v)],
  ["sort order", /^sort$/, (v) => /^[a-z_]+:(?:asc|desc|a|d)\d?(?:,[a-z_]+:(?:asc|desc|a|d)\d?)*$/i.test(v)],
  // Where a feedback form's settings sit relative to its frame: a folder path.
  ["file path", /^domainslistrelativepath$/, (v) => /^(?:\.\.\|)+[\w\-.]+(?:\/[\w\-.]+)*$/.test(v)],
  // A shop's font address: the shop's own domain in base64 and a signature for that one file.
  ["font signature", /^h1$/, (v, context) => shopifyFont(context) && /^[a-z0-9.\-]+\.[a-z]{2,}$/i.test(Buffer.from(v, "base64").toString("latin1"))],
  ["font signature", /^hmac$/, (v, context) => shopifyFont(context) && /^[a-f0-9]{64}$/i.test(v)],
];

/** Why `value`, sent as `name` (a query name or a body key path), is the same for every visitor, or null. */
export function constantValue(name, value, context = {}) {
  const key = String(name || "").replace(/\[\]/g, "").split(".").at(-1).toLowerCase();
  const v = String(value ?? "").trim();
  // Some players encode a value twice; the shapes are judged on either form.
  let once = v;
  if (/%[0-9a-f]{2}/i.test(v)) { try { once = decodeURIComponent(v); } catch {} }
  for (const [why, names, fits] of RULES) if (names.test(key) && (fits(v, context) || (once !== v && fits(once, context)))) return why;
  return null;
}
