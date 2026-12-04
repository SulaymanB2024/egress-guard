// Screen and window metrics, CSS media features, system colours and system fonts.
import {hash, measure, read} from "../util.js";
import {LAB_PROBE} from "../probes.mjs";

const MEDIA = {
  "prefers-color-scheme": ["light", "dark"], "prefers-reduced-motion": ["reduce", "no-preference"],
  "prefers-reduced-transparency": ["reduce", "no-preference"], "prefers-reduced-data": ["reduce", "no-preference"],
  "prefers-contrast": ["more", "less", "custom", "no-preference"], "forced-colors": ["active", "none"],
  "color-gamut": ["rec2020", "p3", "srgb"], "dynamic-range": ["high", "standard"], "video-dynamic-range": ["high", "standard"],
  "inverted-colors": ["inverted", "none"], "hover": ["hover", "none"], "any-hover": ["hover", "none"],
  "pointer": ["fine", "coarse", "none"], "any-pointer": ["fine", "coarse", "none"], "display-mode": ["fullscreen", "standalone", "minimal-ui", "browser"],
  "scripting": ["enabled", "initial-only", "none"], "update": ["fast", "slow", "none"], "orientation": ["landscape", "portrait"],
};
// System colours and fonts come from the registry probe lab-css-system-styles.

export default async function displaySurface() {
  const media = {};
  for (const [feature, values] of Object.entries(MEDIA)) media[feature] = values.find((v) => matchMedia(`(${feature}: ${v})`).matches) ?? null;
  media.monochrome = matchMedia("(monochrome)").matches;
  const styles = (await measure(LAB_PROBE["lab-css-system-styles"]))?.value;
  return {
    screen: [screen.width, screen.height, screen.colorDepth, screen.pixelDepth],
    availableScreen: [screen.availWidth, screen.availHeight, read(() => screen.availLeft), read(() => screen.availTop)],
    devicePixelRatio,
    innerSize: [innerWidth, innerHeight],
    outerSize: [outerWidth, outerHeight],
    screenOrientation: read(() => `${screen.orientation.type}:${screen.orientation.angle}`),
    screenIsExtended: read(() => screen.isExtended),
    // A lie check: the CSS view of the screen should match the JavaScript view.
    deviceSizeAgrees: matchMedia(`(device-width: ${screen.width}px) and (device-height: ${screen.height}px)`).matches,
    mediaFeatures: media,
    systemColors: styles ? hash(styles.colors) : null,
    systemFonts: styles ? styles.fonts : null,
    computedStyleCount: styles ? styles.propertyCount : null,
  };
}
