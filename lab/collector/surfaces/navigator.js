// Navigator, User-Agent Client Hints, plugins and network hints.
import {read, within} from "../util.js";

const HIGH_ENTROPY = ["architecture", "bitness", "formFactors", "fullVersionList", "model", "platformVersion", "wow64"];

export default async function navigatorSurface() {
  const n = navigator, ua = n.userAgentData;
  const high = ua ? await within(ua.getHighEntropyValues(HIGH_ENTROPY), 1000) : null;
  if (high) delete high.brands, delete high.mobile, delete high.platform;
  return {
    userAgent: n.userAgent,
    appVersion: n.appVersion,
    platform: n.platform,
    vendor: n.vendor,
    productSub: n.productSub,
    language: n.language,
    languages: read(() => [...n.languages]),
    hardwareConcurrency: read(() => n.hardwareConcurrency),
    deviceMemory: read(() => n.deviceMemory),
    maxTouchPoints: read(() => n.maxTouchPoints),
    cookieEnabled: n.cookieEnabled,
    doNotTrack: read(() => n.doNotTrack),
    globalPrivacyControl: read(() => n.globalPrivacyControl),
    pdfViewerEnabled: read(() => n.pdfViewerEnabled),
    webdriver: read(() => n.webdriver),
    plugins: read(() => [...n.plugins].map((p) => `${p.name}|${p.filename}|${[...p].map((m) => m.type).join(",")}`)),
    mimeTypes: read(() => [...n.mimeTypes].map((m) => m.type)),
    connection: read(() => n.connection && {type: n.connection.effectiveType, rtt: n.connection.rtt, downlink: n.connection.downlink, saveData: n.connection.saveData}),
    uaBrands: read(() => ua.brands.map((b) => `${b.brand}/${b.version}`)),
    uaMobile: read(() => ua.mobile),
    uaPlatform: read(() => ua.platform),
    uaHighEntropy: high,
  };
}
