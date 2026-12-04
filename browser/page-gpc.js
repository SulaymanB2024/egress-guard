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
 * Receiver validation delegates to a captured native Navigator getter. No
 * instanceof/prototype guess is used: real cross-realm Navigators remain valid,
 * while forged objects, null and undefined follow the native brand check. When
 * Chrome supplies the false GPC getter, its original getter is the validator;
 * otherwise the native userAgent getter supplies the platform-object check.
 * Existing true values and unmodifiable/explicit choices remain preserved.
 * The replacement remains detectable JavaScript, not native stealth.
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
    const native = getter => typeof getter === "function" && Function.prototype.toString.call(getter).includes("[native code]");
    const invoke = Reflect.apply;
    const branded = getter => {
      if (!native(getter)) return false;
      try { invoke(getter, navigator, []); } catch { return false; }
      // Bound JavaScript also stringifies as native. It cannot be accepted as
      // the validator unless it actually rejects a non-platform receiver.
      try { invoke(getter, {}, []); return false; } catch (error) { return error instanceof TypeError; }
    };
    const nativeGpc = existing && branded(existing.get) ? existing.get : null;
    const nativeBrand = nativeGpc || Object.getOwnPropertyDescriptor(proto, "userAgent")?.get;
    // Without a genuine platform getter, leave the property alone rather than
    // silently installing an accessor that accepts arbitrary JavaScript objects.
    if (!branded(nativeBrand)) return;
    const get = nativeGpc ? new Proxy(nativeGpc, {apply(target, receiver) {
      invoke(target, receiver, []);
      return true;
    }}) : Object.getOwnPropertyDescriptor({get globalPrivacyControl() {
      invoke(nativeBrand, this, []);
      return true;
    }}, "globalPrivacyControl").get;
    Object.defineProperty(proto, "globalPrivacyControl", {get, set: undefined, configurable: true, enumerable: true});
  } catch (e) { /* frozen prototype: nothing to do */ }
})();
