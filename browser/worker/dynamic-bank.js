/* Guaranteed list bank. The worker's policy queue is the ONLY writer of both this bank and user policy.
 * Chrome persists dynamic rules across worker shutdown, browser restarts and extension upgrades; only an
 * exact native read-back of the packaged bank can establish a receipt for its version. A browser-session
 * receipt avoids rereading a large immutable list on each idle-worker wake or page event. Its policy-ID
 * ledger is invalidated BEFORE every dynamic mutation. On a wake we recheck permissions (not just IDs).
 * Chrome 111+ supports filtered getDynamicRules({ruleIds}); no per-request JavaScript matcher is involved. */
(function (root) {
  "use strict";
  const KEY = "egressGuardDynamicBank", ID_BASE = 100000000, ID_LIMIT = ID_BASE + 25000;
  const MAX_BANK_RULES = 20000, MAX_BANK_REGEX = 500, HEADROOM = 5000;
  const SAFE = new Set(["block", "allow", "allowAllRequests", "upgradeScheme"]);
  const ownsRuleId = (id) => Number.isInteger(id) && id >= ID_BASE && id < ID_LIMIT;
  const versionOf = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
  const canonical = (v) => JSON.stringify(v, (_key, x) => x && typeof x === "object" && !Array.isArray(x)
    ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x);
  const sorted = (rules) => [...rules].sort((a, b) => a.id - b.id);
  const sameRules = (actual, expected) => actual.length === expected.length && canonical(sorted(actual)) === canonical(sorted(expected));
  const permitRules = (rules) => rules.filter((r) => r.action.type !== "block");
  const idsOf = (rules) => rules.map((r) => r.id).sort((a, b) => a - b);
  const sameIds = (a, b) => a.length === b.length && a.every((id, i) => id === b[i]);
  const distinctIds = (rules) => [...new Set(rules.map((r) => r.id))].sort((a, b) => a - b);
  async function sha256(bytes) {
    return [...new Uint8Array(await root.crypto.subtle.digest("SHA-256", bytes))].map((n) => n.toString(16).padStart(2, "0")).join("");
  }
  const fingerprint = (rules) => sha256(new TextEncoder().encode(canonical(sorted(rules))));

  // No bank metadata exists in pre-bank source builds. Treat them as an empty bank, so a rollback can remove old IDs.
  function validateMetadata(raw) {
    if (raw == null) return null;
    if (raw.schema !== 1 || !versionOf(raw.version) || !Number.isInteger(raw.rules) || raw.rules < 0 || raw.rules > MAX_BANK_RULES ||
        !Number.isInteger(raw.regexRules) || raw.regexRules < 0 || raw.regexRules > Math.min(raw.rules, MAX_BANK_REGEX) || !Array.isArray(raw.ranges)) {
      throw new Error("Invalid guaranteed list bank metadata.");
    }
    let next = ID_BASE;
    const ranges = raw.ranges.map((r) => {
      if (!r || r.first !== next || !Number.isInteger(r.last) || r.last < r.first || r.last >= ID_BASE + raw.rules ||
          !(r.list === null || (typeof r.list === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(r.list) && r.list !== "threats"))) {
        throw new Error("Invalid guaranteed list bank category ranges.");
      }
      next = r.last + 1;
      return {first: r.first, last: r.last, list: r.list};
    });
    if (next !== ID_BASE + raw.rules) throw new Error("Incomplete guaranteed list bank ranges.");
    return {schema: 1, version: raw.version, rules: raw.rules, regexRules: raw.regexRules, ranges};
  }

  function create({chrome: C, metadata: raw, ownUrl, build = "source", staticRules = null, load = null}) {
    const D = C.declarativeNetRequest;
    let meta = null, badMeta = null;
    try { meta = validateMetadata(raw); } catch (error) { badMeta = error; }
    const count = meta ? meta.rules : 0, regexCount = meta ? meta.regexRules : 0, active = count > 0;
    const expectedPermitIds = [];
    if (meta) for (const range of meta.ranges) if (range.list === null) for (let i = range.first; i <= range.last; i++) expectedPermitIds.push(i);
    const status = {state: "pending", version: meta && meta.version, expectedRules: count, observedRules: null,
      regexRules: regexCount, availableStaticRules: null, policyRules: null, freeDynamicRules: null, error: null};
    let receipt = null, pendingReceipt = null, currentPolicy = null, sessionChecked = false, bankVerified = false,
      receiptSaved = false, localReceiptPending = false, staleBankSeen = false;
    const category = (id) => {
      // A stale generation can temporarily contain different rules in our reserved range. Never mislabel it.
      if (!meta || !bankVerified) return null;
      const range = meta.ranges.find((r) => id >= r.first && id <= r.last);
      return range ? range.list : null;
    };
    const split = (all) => ({policy: all.filter((r) => !ownsRuleId(r.id)), bank: all.filter((r) => ownsRuleId(r.id))});
    const filtered = async (ids) => {
      // With an empty policy, query an unused positive ID (rather than relying on [] semantics in Chrome).
      const rules = await D.getDynamicRules({ruleIds: ids.length ? ids : [ID_LIMIT]});
      return split(rules);
    };
    function validReceipt(r) {
      return Boolean(active && r && r.schema === 1 && r.phase === "verified" && r.build === build && r.version === meta.version &&
        r.rules === count && r.regexRules === regexCount && versionOf(r.permitDigest) && Number.isInteger(r.availableStaticRules) && r.availableStaticRules >= 0 &&
        Array.isArray(r.policyIds) && r.policyIds.length <= (D.MAX_NUMBER_OF_DYNAMIC_RULES || 30000) - count &&
        r.policyIds.every((id, i) => Number.isInteger(id) && id > 0 && id <= 2147483647 && !ownsRuleId(id) && (i === 0 || id > r.policyIds[i - 1])));
    }
    function verified(r) {
      bankVerified = true;
      Object.assign(status, {state: "applied", observedRules: count, availableStaticRules: r.availableStaticRules, error: null});
    }
    async function readCurrent({audit = false} = {}) {
      if (badMeta) throw badMeta;
      // getDynamicRules even with an ID filter reads the native JSON file. In the healthy single-writer queue,
      // reuse the exact last policy read-back until a mutation; never parse the immutable list per navigation.
      if (!audit && active && receipt && bankVerified && currentPolicy !== null) {
        return {policy: currentPolicy, bank: [], full: false};
      }
      if (audit) { receipt = null; currentPolicy = null; bankVerified = false; receiptSaved = false; sessionChecked = true; }
      // The session receipt is cleared by Chrome at browser restart and extension reload/update. A missing, invalid,
      // or interrupted receipt always forces a full scan, including unknown IDs from other/old policy generations.
      if (active && !sessionChecked) {
        sessionChecked = true;
        const saved = (await C.storage.session.get(KEY))[KEY];
        if (validReceipt(saved)) {
          const checkIds = [...saved.policyIds, ...expectedPermitIds];
          const got = checkIds.length ? await filtered(checkIds) : {policy: [], bank: []};
          const permits = permitRules(got.bank);
          if (sameIds(idsOf(permits), expectedPermitIds) && await fingerprint(permits) === saved.permitDigest) {
            verified(saved); receipt = saved; currentPolicy = got.policy; receiptSaved = true;
            return {...got, full: false};
          }
        }
      }
      const got = split(await D.getDynamicRules());
      staleBankSeen = got.bank.length > 0;
      return {...got, full: true};
    }

    async function artifact() {
      if (!meta || !meta.rules) return [];
      const response = load ? await load(ownUrl + "rules/dynamic-bank.json") : await fetch(ownUrl + "rules/dynamic-bank.json", {cache: "no-store", credentials: "omit"});
      if (!response.ok) throw new Error("Cannot read the packaged guaranteed list bank.");
      const bytes = await response.arrayBuffer();
      if (await sha256(bytes) !== meta.version) throw new Error("Packaged guaranteed list bank version does not match its metadata. Reload the rebuilt extension.");
      const rules = JSON.parse(new TextDecoder().decode(bytes));
      if (!Array.isArray(rules) || rules.length !== count) throw new Error("Packaged guaranteed list bank rule count does not match.");
      let regex = 0, at = 0;
      for (let i = 0; i < rules.length; i++) {
        const r = rules[i];
        while (meta.ranges[at] && r && r.id > meta.ranges[at].last) at++;
        const range = meta.ranges[at];
        if (!r || r.id !== ID_BASE + i || !Number.isInteger(r.priority) || r.priority < 1 || !r.action || !SAFE.has(r.action.type) ||
            Object.keys(r.action).length !== 1 || !r.condition || typeof r.condition !== "object" || Array.isArray(r.condition) ||
            r.condition.tabIds !== undefined || r.condition.excludedTabIds !== undefined || !range || (range.list === null) !== (r.action.type !== "block")) {
          throw new Error("Unsafe or unattributed rule in the packaged guaranteed list bank.");
        }
        if (typeof r.condition.regexFilter === "string") regex++;
      }
      if (regex !== regexCount) throw new Error("Packaged guaranteed list bank regex count does not match.");
      return rules;
    }

    async function verifyStaticCapacity() {
      if (!active) return null;
      // The build itself enforces all packaged static rules, even disabled learned sets, <= the guaranteed quota.
      // Chrome's count may include shared slots as well. Only the lower bound derived from the guarantee is meaningful.
      const available = await D.getAvailableStaticRuleCount();
      const guaranteed = D.GUARANTEED_MINIMUM_STATIC_RULES || 30000;
      if (!Number.isInteger(available) || available < 0 || (Number.isInteger(staticRules) && (staticRules > guaranteed || available < guaranteed - staticRules))) {
        throw new Error("Chrome did not confirm the expected static rule capacity.");
      }
      return available;
    }

    // Returns only bank changes. The policy controller adds its own changes in the same native transaction.
    async function prepare(view) {
      if (badMeta) throw badMeta;
      if (!view.full) return {removeRuleIds: [], addRules: [], changed: false, receipt};
      const wanted = await artifact();
      const changed = !sameRules(view.bank, wanted);
      let confirmed = null;
      if (!changed && active) {
        confirmed = {schema: 1, phase: "verified", build, version: meta.version, rules: count, regexRules: regexCount,
          permitDigest: await fingerprint(permitRules(view.bank)), availableStaticRules: await verifyStaticCapacity(), policyIds: idsOf(view.policy)};
        // A current bank is already independently verified; failures in user choices must not lift its valid permits.
        verified(confirmed); receipt = confirmed; currentPolicy = view.policy;
        receiptSaved = false; localReceiptPending = true;
      }
      if (changed) { bankVerified = false; receipt = null; currentPolicy = null; receiptSaved = false; status.state = "pending"; status.observedRules = null; }
      const plan = {changed, receipt: confirmed, removeRuleIds: changed ? idsOf(view.bank) : [], addRules: changed ? wanted : []};
      return plan;
    }

    async function beforeMutation(view, plan) {
      if (!active && !view.bank.length && !plan.changed) return;
      // Never make a mutation on a still-trusted ID ledger. A worker suspension between update and confirmation will
      // therefore recover via a full native scan. This includes policy-only mutations, not just bank upgrades.
      await C.storage.session.remove(KEY);
      receiptSaved = false; receipt = null; currentPolicy = null; pendingReceipt = null;
      if (plan.changed) bankVerified = false;
    }

    async function readback(view, plan, wantedPolicy, policyChanged) {
      let got, confirmed = plan.receipt;
      if (plan.changed) {
        got = split(await D.getDynamicRules());
        if (!sameRules(got.bank, plan.addRules)) throw new Error("Chrome did not confirm the requested guaranteed list bank.");
        if (active) confirmed = {schema: 1, phase: "verified", build, version: meta.version, rules: count, regexRules: regexCount,
          permitDigest: await fingerprint(permitRules(got.bank)), availableStaticRules: await verifyStaticCapacity(), policyIds: []};
        localReceiptPending = active; staleBankSeen = active;
      } else if (active && policyChanged) {
        // Include previous IDs as well as desired IDs: a removed rule lingering is a failed read-back.
        got = await filtered(distinctIds([...view.policy, ...wantedPolicy]));
      } else if (active) got = view; // no dynamic mutation; the preceding exact native read-back still holds
      else got = split(await D.getDynamicRules());
      if (active && confirmed) { verified(confirmed); pendingReceipt = confirmed; }
      if (!active) Object.assign(status, {state: "applied", observedRules: 0, error: null});
      return got.policy;
    }

    async function confirm(policyRules) {
      const n = policyRules.length;
      status.policyRules = n;
      status.freeDynamicRules = (D.MAX_NUMBER_OF_DYNAMIC_RULES || 30000) - count - n;
      status.policyRegexRules = policyRules.filter((r) => r.condition.regexFilter).length;
      status.freeRegexRules = (D.MAX_NUMBER_OF_REGEX_RULES || 1000) - regexCount - status.policyRegexRules;
      if (!active || !bankVerified || !pendingReceipt) return;
      const ids = idsOf(policyRules), r = {...pendingReceipt, policyIds: ids};
      pendingReceipt = null; currentPolicy = policyRules;
      if (receiptSaved && receipt && sameIds(ids, receipt.policyIds)) return;
      receipt = r;
      // Native read-back is independently known even if bookkeeping fails. The session key stays absent after an
      // interrupted mutation, so the next worker performs a full scan instead of trusting an incomplete journal.
      if (localReceiptPending) {
        const local = {schema: 1, version: r.version, rules: r.rules, regexRules: r.regexRules, availableStaticRules: r.availableStaticRules};
        // Persist the version/capacity receipt only when the installed generation or Chrome session was reverified.
        await C.storage.local.set({[KEY]: local});
        localReceiptPending = false;
      }
      await C.storage.session.set({[KEY]: r});
      receiptSaved = true;
    }

    // For an unknown bank generation, do not retain stale allowances (nor an unexpected unsafe bank action).
    // Denials remain active even when preference storage or an attempted bank replacement fails.
    async function revokeUnconfirmed({allPolicy = false, error = null} = {}) {
      pendingReceipt = null;
      if (!allPolicy && bankVerified) return;
      if (!allPolicy && !active && !badMeta && !staleBankSeen) return;
      bankVerified = false; receipt = null; currentPolicy = null; receiptSaved = false;
      status.state = "degraded"; status.observedRules = null; status.error = error ? String(error.message || error) : null;
      const current = await D.getDynamicRules();
      const remove = current.filter((r) => ownsRuleId(r.id) ? r.action.type !== "block" : allPolicy && ["allow", "allowAllRequests"].includes(r.action.type)).map((r) => r.id);
      // Best effort even if storage itself was the cause. The exact permission-subset read-back on a wake detects
      // removals despite a failed session invalidation. Never install anything in this error path.
      await C.storage.session.remove(KEY).catch(() => {});
      if (remove.length) await D.updateDynamicRules({removeRuleIds: remove});
    }

    return {active, count, regexCount, status, ownsRuleId, category, readCurrent, prepare, beforeMutation, readback, confirm, revokeUnconfirmed};
  }
  const api = Object.freeze({KEY, ID_BASE, ID_LIMIT, MAX_BANK_RULES, MAX_BANK_REGEX, HEADROOM, ownsRuleId, validateMetadata, create});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EGDynamicBank = api;
})(globalThis);
