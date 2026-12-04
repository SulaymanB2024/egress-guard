// Screen and window metrics, CSS media features, system colours and system fonts.
import {hash, read} from "../util.js";

const MEDIA = {
  "prefers-color-scheme": ["light", "dark"], "prefers-reduced-motion": ["reduce", "no-preference"],
  "prefers-reduced-transparency": ["reduce", "no-preference"], "prefers-reduced-data": ["reduce", "no-preference"],
  "prefers-contrast": ["more", "less", "custom", "no-preference"], "forced-colors": ["active", "none"],
  "color-gamut": ["rec2020", "p3", "srgb"], "dynamic-range": ["high", "standard"], "video-dynamic-range": ["high", "standard"],
  "inverted-colors": ["inverted", "none"], "hover": ["hover", "none"], "any-hover": ["hover", "none"],
  "pointer": ["fine", "coarse", "none"], "any-pointer": ["fine", "coarse", "none"], "display-mode": ["fullscreen", "standalone", "minimal-ui", "browser"],
  "scripting": ["enabled", "initial-only", "none"], "update": ["fast", "slow", "none"], "orientation": ["landscape", "portrait"],
};
const SYSTEM_COLORS = ["Canvas", "CanvasText", "LinkText", "VisitedText", "ActiveText", "ButtonFace", "ButtonText", "ButtonBorder", "Field",
  "FieldText", "Highlight", "HighlightText", "SelectedItem", "SelectedItemText", "Mark", "MarkText", "GrayText", "AccentColor", "AccentColorText"];
const SYSTEM_FONTS = ["caption", "icon", "menu", "message-box", "small-caption", "status-bar"];

export default async function displaySurface() {
  const media = {};
  for (const [feature, values] of Object.entries(MEDIA)) media[feature] = values.find((v) => matchMedia(`(${feature}: ${v})`).matches) ?? null;
  media.monochrome = matchMedia("(monochrome)").matches;
  const probe = document.createElement("div");
  document.body.append(probe);
  const colors = SYSTEM_COLORS.map((c) => { probe.style.color = ""; probe.style.color = c; return `${c}:${getComputedStyle(probe).color}`; });
  const fonts = SYSTEM_FONTS.map((f) => { probe.style.font = f; const s = getComputedStyle(probe); return `${f}:${s.fontFamily} ${s.fontSize}`; });
  probe.remove();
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
    systemColors: hash(colors),
    systemFonts: fonts,
    computedStyleCount: getComputedStyle(document.documentElement).length,
  };
}
