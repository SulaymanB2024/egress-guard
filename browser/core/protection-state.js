/* The Mac witness is read through the exact-origin native host. These checks
 * have no dependency on page requests or the policy/preparation queue. */
(function (root) {
  "use strict";
  const HOST = "org.egress_guard.learning";
  const KEY = "egressGuardProtection";
  const SEEN_KEY = "egressGuardWitnessSeenAt";
  const ALARM = "eg-protection-state";
  const EXPIRY_ALARM = "eg-protection-expiry";
  const RULESET = "emergency";
  const TELEMETRY_RULE_ID = 1000;
  const PERIOD = 60000;
  const STATES = new Set(["FULL", "DEGRADED_PROXY", "DEGRADED_DNS", "FAIL_OPEN", "PAUSED", "UNKNOWN"]);
  const unknown = () => ({state: "UNKNOWN", observedAt: null, expiresAt: null});

  async function nativeRequest(C, command, fields = {}) {
    if (!C.permissions?.contains || !C.runtime.sendNativeMessage) return null;
    let timer;
    try {
      if (!await C.permissions.contains({permissions: ["nativeMessaging"]})) return null;
      return await Promise.race([
        C.runtime.sendNativeMessage(HOST, {schema: 1, command, ...fields}),
        new Promise(resolve => { timer = setTimeout(() => resolve(null), 5500); }),
      ]);
    } catch { return null; }
    finally { clearTimeout(timer); }
  }

  async function refusalReason(C, host) {
    const value = await nativeRequest(C, "refusal-reason", {host});
    if (!value || value.schema !== 1 || value.ok !== true || value.host !== host || value.blocked !== true ||
        !["proxy", "dns-filter"].includes(value.layer) || typeof value.can_allow !== "boolean") return null;
    return value;
  }

  function fresh(value, now, changedAt = 0) {
    return value && STATES.has(value.state) && Number.isFinite(value.observedAt) && Number.isFinite(value.expiresAt) &&
      value.observedAt <= now && value.observedAt >= changedAt && now < value.expiresAt &&
      value.expiresAt > value.observedAt && value.expiresAt - value.observedAt <= 120000;
  }

  function receipt(value, now, changedAt) {
    if (!value || value.schema !== 1 || value.ok !== true || !Number.isFinite(value.observed_at) || !Number.isFinite(value.expires_at)) return unknown();
    const observedAt = Math.floor(value.observed_at * 1000);
    const next = {state: value.state, observedAt, expiresAt: Math.floor(value.expires_at * 1000)};
    return fresh(next, now, changedAt) ? next : unknown();
  }

  // Before commissioning, an absent witness is not an incident. After the
  // first valid observation, loss of the witness is an alarm as before.
  function wantsEmergency(record) {
    return record.state !== "FULL" && (record.state !== "UNKNOWN" || Number.isFinite(record.witnessSeenAt));
  }

  function create(C, {now = () => Date.now(), network = root.navigator?.connection} = {}) {
    const session = C.storage.session;
    const D = C.declarativeNetRequest;
    const packaged = (C.runtime.getManifest?.().declarative_net_request?.rule_resources || []).some(r => r.id === RULESET);
    let record = null, networkAt = 0, queue = Promise.resolve(), seenSaved = false;

    async function save() {
      // Session storage retains the receipt across worker sleeps, but Chrome
      // clears it on a browser restart or extension update. Persist only the
      // commissioning marker in local storage, not the expiring observation.
      if (!seenSaved && Number.isFinite(record.witnessSeenAt)) {
        try {
          await C.storage.local.set({[SEEN_KEY]: record.witnessSeenAt});
          seenSaved = true;
        } catch { /* the next save retries */ }
      }
      try { await session.set({[KEY]: record}); } catch { /* the next alarm retries */ }
    }

    function update(next, at) {
      const incident = next.state === "FULL" ? null : record.state === next.state && record.incident || `${at}:${next.state}`;
      record = {...record, ...next, incident, networkAt};
    }

    async function apply() {
      // A witness can expire before the next periodic poll. Expiry is checked
      // independently and never causes an extra native request within a minute.
      try {
        if (fresh(record, now(), networkAt)) await C.alarms.create(EXPIRY_ALARM, {when: record.expiresAt});
        else if (C.alarms.clear) await C.alarms.clear(EXPIRY_ALARM);
      } catch { /* periodic polling still checks expiry */ }
      const desired = wantsEmergency(record);
      try {
        if (!packaged) record.emergency = false;
        else {
          let enabled = (await D.getEnabledRulesets()).includes(RULESET);
          if (enabled !== desired) {
            await D.updateEnabledRulesets(desired ? {enableRulesetIds: [RULESET]} : {disableRulesetIds: [RULESET]});
            enabled = (await D.getEnabledRulesets()).includes(RULESET);
          }
          record.emergency = enabled;
        }
      } catch { record.emergency = null; }
      // A red exclamation mark stays visible when there have been no blocks.
      const red = desired || record.emergency !== false;
      if (record.badgeRed !== red) {
        try {
          if (C.action?.setBadgeBackgroundColor) await C.action.setBadgeBackgroundColor({color: red ? "#b42318" : "#19382e"});
          if (!red && C.action?.setBadgeText) await C.action.setBadgeText({text: ""});
          if (D.setExtensionActionOptions) await D.setExtensionActionOptions({displayActionCountAsBadgeText: !red});
          if (red && C.action?.setBadgeText) await C.action.setBadgeText({text: "!"});
          record.badgeRed = red;
        } catch { record.badgeRed = null; }
      }
      await save();
    }

    async function refresh() {
      const at = now();
      let initial = false;
      if (!record) {
        let cached;
        try { cached = (await session.get(KEY))[KEY]; } catch { /* no fresh receipt */ }
        if (cached?.schema === 1 && STATES.has(cached.state) && Number.isFinite(cached.checkedAt)) {
          record = cached;
          networkAt = Math.max(networkAt, Number(cached.networkAt) || 0);
        } else {
          record = {schema: 1, ...unknown(), checkedAt: null, networkAt, incident: null, emergency: null, badgeRed: null};
          initial = true;
        }
        try {
          const persisted = (await C.storage.local.get(SEEN_KEY))[SEEN_KEY];
          if (Number.isFinite(persisted)) {
            record.witnessSeenAt = persisted;
            seenSaved = true;
          }
        } catch { /* retain the session marker if present */ }
      }
      const previousState = record.state;
      const previousNetwork = record.networkAt;
      // A clock step backwards invalidates both the cached observation and its throttle.
      if (record.checkedAt !== null && at < record.checkedAt) {
        record.checkedAt = null;
        networkAt = 0;
      }
      if (!fresh(record, at, networkAt)) update(unknown(), at);
      const due = record.checkedAt === null || at - record.checkedAt >= PERIOD;
      if (due) {
        record.checkedAt = at;
        // Persist the throttle before starting the process, including across worker restarts.
        await save();
        if (previousState === "FULL" && record.state !== "FULL") await apply();
        const value = await nativeRequest(C, "protection-state");
        const receivedAt = now();
        const next = receipt(value, receivedAt, networkAt);
        if (fresh(next, receivedAt, networkAt) && !Number.isFinite(record.witnessSeenAt)) {
          record.witnessSeenAt = receivedAt;
        }
        update(next, receivedAt);
      }
      const desired = wantsEmergency(record);
      if (initial || due || previousState !== record.state || (packaged && record.emergency !== desired) ||
          record.badgeRed !== (desired || record.emergency !== false)) await apply();
      else if (previousNetwork !== networkAt) { record.networkAt = networkAt; await save(); }
      return {...record};
    }

    function poll() {
      queue = queue.catch(() => {}).then(refresh);
      return queue;
    }
    function networkChanged() {
      networkAt = now();
      return poll();
    }
    C.alarms.onAlarm.addListener(alarm => { if (alarm.name === ALARM || alarm.name === EXPIRY_ALARM) return poll().catch(() => {}); });
    C.alarms.get(ALARM).then(existing => {
      if (!existing) C.alarms.create(ALARM, {delayInMinutes: 1, periodInMinutes: 1});
    }).catch(() => {});
    C.runtime.onStartup?.addListener(() => poll().catch(() => {}));
    network?.addEventListener?.("change", () => networkChanged().catch(() => {}));
    if (root.addEventListener) for (const event of ["online", "offline"]) root.addEventListener(event, () => networkChanged().catch(() => {}));
    C.permissions?.onRemoved?.addListener(value => { if (value.permissions?.includes("nativeMessaging")) networkChanged().catch(() => {}); });
    C.permissions?.onAdded?.addListener(value => { if (value.permissions?.includes("nativeMessaging")) poll().catch(() => {}); });
    return {ready: poll(), poll, networkChanged};
  }

  const api = Object.freeze({KEY, ALARM, EXPIRY_ALARM, RULESET, TELEMETRY_RULE_ID, create, receipt, refusalReason});
  root.EGProtectionState = api;
  if (typeof module === "object" && module.exports) module.exports = api;
})(globalThis);
