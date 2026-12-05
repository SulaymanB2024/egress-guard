// Keep original (light DOM) counts separate from newer composed-tree counts
// when comparing frozen measurements from the same sample.
export const arms = ["chrome", "standard-before", "standard-after"];
export const usable = c => !!(c && !c.error && !c.refused && !c.auditError && c.audit);
export const view = c => c.audit.settledTop || c.audit.bottom || c.audit.top;
const renderQualified = c => usable(c) && !c.visualIssue && !c.audit.nodeLimit && !c.audit.proceduralOverflow &&
  !(c.audit.settledPolicy?.observed && (!c.audit.settledPolicy.ready || c.audit.settledPolicy.pending));
export const qualified = c => renderQualified(c) && c.audit.bottomReached;
export function matchedSample(configs, selected = arms) {
  const measured = selected.map(a => configs[a]);
  if (!measured.every(renderQualified)) return false;
  if (measured.every(c => c.audit.screenLimit == null)) return measured.every(qualified);
  const screenLimit = measured[0].audit.screenLimit;
  return Number.isInteger(screenLimit) && measured.every(c => c.audit.screenLimit === screenLimit && c.audit.sampleComplete) &&
    measured.every(c => (c.sameRoute !== false || c.reviewedCanonicalRoute === true && c.queryPreserved && typeof c.finalPath === "string" && c.finalPath === measured[0].finalPath) && c.finalHost === measured[0].finalHost) &&
    measured.every((c, i) => selected[i] === "chrome" || c.audit.settledPolicy?.observed && c.audit.settledPolicy.ready);
}
const controlKeys = ["mainText", "nav", "search", "signIn", "cart", "headings", "forms", "articles"];

export function comparison(configs) {
  const values = arms.map(a => usable(configs[a]) ? view(configs[a]) : null);
  const composed = values.filter(Boolean).every(v => v.composedText != null);
  const metrics = values.map(v => {
    if (!v) return null;
    // All audit versions traversed open roots for controls. Only the text,
    // main selection and composed-ancestor navigation definitions changed.
    const mainText = composed || v.composedText == null ? v.mainText : v.lightControls?.mainText;
    const nav = composed || v.composedText == null ? v.nav : (v.localNav ?? v.nav);
    return {text: v.text, composedText: v.composedText, comparedText: composed ? v.composedText : v.text,
      ...Object.fromEntries(controlKeys.map(k => [k, (k === "mainText" ? mainText : k === "nav" ? nav : v[k]) ?? null]))};
  });
  return {basis: composed ? "composed" : "light text / open-root controls", metrics,
    navigationMethodDiffers: !composed && values.some(v => v?.composedText != null && v.localNav == null && v.shadowText > 0)};
}

export function lossFlags(configs) {
  const {metrics, navigationMethodDiffers} = comparison(configs);
  if (!metrics.every(Boolean)) return ["not comparable"];
  const [plain, before, after] = metrics, flags = [];
  const lower = (k, floor, ratio) => plain[k] != null && after[k] != null && plain[k] >= floor && after[k] < ratio * plain[k];
  if (lower("comparedText", 500, .8)) flags.push("text below Chrome");
  if (lower("mainText", 500, .7)) flags.push("main text below Chrome");
  if (!navigationMethodDiffers && lower("nav", 5, .8)) flags.push("navigation count lower");
  if (lower("headings", 3, .6)) flags.push("headings count lower");
  for (const k of ["nav", "search", "signIn", "cart", "forms"]) if (Math.max(plain[k] ?? 0, before[k] ?? 0) > 0 && after[k] === 0) flags.push(k + " absent");
  if (controlKeys.some(k => metrics.some(v => v[k] == null))) flags.push("control metric method differs");
  if (navigationMethodDiffers) flags.push("navigation ancestor method differs");
  if (arms.some(a => configs[a].visualIssue)) flags.push("visual comparison incomplete");
  if (arms.some(a => !configs[a].audit.bottomReached && !configs[a].audit.sampleComplete)) flags.push("scroll incomplete");
  const restored = configs["standard-after"].audit.cosmeticOff?.view;
  const enabled = view(configs["standard-after"]);
  if (restored && controlKeys.some(k => ["nav", "search", "signIn", "cart", "forms"].includes(k) && restored[k] > 0 && enabled[k] === 0)) flags.push("control returns when cosmetics are off");
  return flags;
}
