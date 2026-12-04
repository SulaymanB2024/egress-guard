// Runs in the controlled top document; workers exchange data over local ports.
export async function collectContexts(otherOrigin, token) {
  const results = {};
  const bounded = (promise, ms = 12000) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(Error("context-timeout")), ms);
    Promise.resolve(promise).then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error); });
  });
  async function attempt(context, run) {
    try { results[context] = {status: "COMPLETE", rows: await bounded(run())}; }
    catch (error) { results[context] = {status: error.message === "unsupported" ? "UNSUPPORTED" : "ERROR", rows: []}; }
  }
  await attempt("top", () => __egFingerprintRun("top"));
  for (const [context, url] of [["same-frame", "/frame"], ["cross-frame", otherOrigin + "/frame"]]) {
    await attempt(context, async () => {
      const frame = document.createElement("iframe"); frame.width = "1024"; frame.height = "768";
      // A visibility:hidden cross-origin frame can suppress layout in Chrome.
      // This is a disposable headless page, so render the calibration frame.
      frame.style.cssText = "position:absolute;left:0;top:0;width:1024px;height:768px;border:0";
      try {
        const loaded = new Promise((resolve, reject) => { frame.onload = resolve; frame.onerror = reject; });
        frame.src = url; document.body.append(frame); await bounded(loaded);
        return await bounded(new Promise(resolve => {
          const listener = event => { if (event.source === frame.contentWindow && event.data?.token === token && event.data.context === context) { removeEventListener("message", listener); resolve(event.data.rows); } };
          addEventListener("message", listener); frame.contentWindow.postMessage({token, context}, new URL(url, location.href).origin);
          setTimeout(() => removeEventListener("message", listener), 12000);
        }));
      } finally { frame.remove(); }
    });
  }
  await attempt("dedicated-worker", async () => {
    if (typeof Worker !== "function") throw Error("unsupported");
    const worker = new Worker("/dedicated-worker.js");
    try { return await bounded(new Promise((resolve, reject) => { worker.onmessage = event => resolve(event.data.rows); worker.onerror = reject; worker.postMessage({token, context: "dedicated-worker"}); })); }
    finally { worker.terminate(); }
  });
  await attempt("shared-worker", async () => {
    if (typeof SharedWorker !== "function") throw Error("unsupported");
    const worker = new SharedWorker("/shared-worker.js", {name: "eg-fingerprint-local"});
    try { return await bounded(new Promise((resolve, reject) => { worker.port.onmessage = event => resolve(event.data.rows); worker.onerror = reject; worker.port.start(); worker.port.postMessage({token, context: "shared-worker"}); })); }
    finally { worker.port.close(); }
  });
  await attempt("service-worker", async () => {
    if (!navigator.serviceWorker) throw Error("unsupported");
    const registration = await navigator.serviceWorker.register("/lab-sw/service-worker.js", {scope: "/lab-sw/"});
    try {
      let active = registration.active;
      if (!active) active = await bounded(new Promise(resolve => {
        const worker = registration.installing || registration.waiting;
        if (!worker) return resolve(null);
        worker.addEventListener("statechange", () => { if (worker.state === "activated") resolve(worker); });
      }));
      if (!active) throw Error("service-worker-not-active");
      const channel = new MessageChannel();
      try { return await bounded(new Promise(resolve => { channel.port1.onmessage = event => resolve(event.data.rows); active.postMessage({token, context: "service-worker"}, [channel.port2]); })); }
      finally { channel.port1.close(); }
    } finally { await registration.unregister(); }
  });
  return results;
}
