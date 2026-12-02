/* Global Privacy Control in document MAIN worlds (Chrome).
 * The extension's eligible network requests carry Sec-GPC: 1. This script makes
 * navigator.globalPrivacyControl agree with that header:
 *   - no property anywhere: supply a true getter;
 *   - Chrome's own Navigator.prototype accessor (GlobalPrivacyControlApi, Chrome 15x) that reads
 *     false because Chrome itself sends no GPC: replace it with the true getter. Left alone, pages
 *     saw Sec-GPC: 1 on the wire but false in script, so consent tools that read the property saw
 *     no opt-out, and the header/script mismatch was one more identifying bit (measured Dec 1, 2026
 *     on Chrome 158: ipleak.net header "Sec-Gpc: 1", CreepJS "gpc: false");
 *   - a value that is already true, a non-configurable accessor, a getter that throws, an own
 *     property of navigator (another layer's explicit choice) or a property inherited from elsewhere:
 *     preserved.
 * Worker JavaScript is outside this script, so HTTP/JS agreement is not asserted for workers.
 *
 * Shaped like a native accessor as far as is cheap: an enumerable, configurable getter on Navigator.prototype (never an
 * own property of navigator), whose function is a bound native function (Boolean bound to true). So its toString()
 * reads "function () { [native code] }", it has no prototype and length 0, its name is set to the native-looking
 * "get globalPrivacyControl", and calling it never puts an extension frame on the stack. A script can still tell it
 * from a native getter (the toString lacks the name; it does not throw on a foreign receiver).
 * This is an extension-defined signal, NOT native GPC, fingerprint resistance,
 * proof of a site's compliance, or a worker shim. No DNT preference is changed. */
(function () {
  "use strict";
  try {
    if (typeof Navigator === "undefined" || typeof navigator === "undefined") return;
    const proto = Navigator.prototype;
    if (Object.prototype.hasOwnProperty.call(navigator, "globalPrivacyControl")) return;
    const existing = Object.getOwnPropertyDescriptor(proto, "globalPrivacyControl");
    if (existing) {
      if (!existing.configurable || typeof existing.get !== "function") return;
      let value;
      try { value = Reflect.apply(existing.get, navigator, []); } catch (e) { return; }
      if (value !== false) return;
    } else if ("globalPrivacyControl" in navigator) {
      return;
    }
    const get = Boolean.bind(null, true);
    Object.defineProperty(get, "name", {value: "get globalPrivacyControl", configurable: true});
    Object.defineProperty(proto, "globalPrivacyControl", {get, set: undefined, configurable: true, enumerable: true});
  } catch (e) { /* frozen prototype: nothing to do */ }
})();
