/* Permissions Chrome grants only when the feature that needs them is used (manifest optional_permissions).
 * Chrome accepts a request only while the click that led here is still being handled, so ask() must be called before
 * anything is awaited. A permission already held, including one an update moved from required to optional, resolves
 * true with no prompt. browsingData is granted without a prompt because Chrome has no warning for it.
 * docs/permissions.md lists every permission and the feature behind it. */
(function (root) {
  "use strict";
  const COPY = Object.freeze(["offscreen", "clipboardWrite"]);     // "Copy clean link"
  const CLEAR = Object.freeze(["browsingData"]);                   // site reset; Strict and No scripts clearing old workers

  /** @returns {Promise<boolean>} whether the permissions are held once Chrome (and the person, if prompted) has answered. */
  function ask(C, permissions) {
    const P = C.permissions, wanted = {permissions: [...permissions]};
    if (!P || !P.request) return Promise.resolve(true);
    const held = () => (P.contains ? P.contains(wanted) : Promise.resolve(false)).catch(() => false);
    let answer;
    try { answer = P.request(wanted); } catch { return held(); }
    // Refused without a click (a worker's own call): it is still allowed if the permission was granted before.
    return Promise.resolve(answer).then(Boolean, held);
  }

  root.EGWorkerOptional = Object.freeze({COPY, CLEAR, ask});
})(globalThis);
