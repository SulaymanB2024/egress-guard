// Cross-realm consistency: the same questions asked in the page, a fresh same-origin iframe and a dedicated
// worker. Page scripts injected by an extension often reach only the page, so a spoofed value that the worker
// contradicts is a detectable lie.

// Self-contained: it is stringified and run in the iframe and the worker.
export function basics() {
  const n = navigator;
  let gpu = null;
  try {
    const canvas = typeof document === "object" ? document.createElement("canvas") : new OffscreenCanvas(1, 1);
    const gl = canvas.getContext("webgl"), debug = gl && gl.getExtension("WEBGL_debug_renderer_info");
    gpu = gl ? (debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) : null;
  } catch {}
  return {
    userAgent: n.userAgent, platform: n.platform, languages: [...n.languages].join(","), hardwareConcurrency: n.hardwareConcurrency,
    deviceMemory: n.deviceMemory ?? null, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    globalPrivacyControl: n.globalPrivacyControl ?? null, brands: n.userAgentData ? n.userAgentData.brands.map((b) => `${b.brand}/${b.version}`).join(",") : null, gpu,
  };
}

function inIframe(source) {
  const frame = document.createElement("iframe");
  frame.style.display = "none";
  document.body.append(frame);
  try { return frame.contentWindow.Function(`return (${source})()`)(); } finally { frame.remove(); }
}

function inWorker(source) {
  return new Promise((resolve) => {
    const url = URL.createObjectURL(new Blob([`postMessage((${source})())`], {type: "text/javascript"}));
    const worker = new Worker(url);
    const done = (value) => { worker.terminate(); URL.revokeObjectURL(url); resolve(value); };
    worker.onmessage = (e) => done(e.data);
    worker.onerror = () => done(null);
    setTimeout(() => done(null), 3000);
  });
}

export async function realms() {
  const source = basics.toString();
  const window = basics();
  let iframe = null;
  try { iframe = inIframe(source); } catch {}
  const worker = await inWorker(source);
  const mismatches = [];
  for (const [realm, values] of [["iframe", iframe], ["worker", worker]]) {
    if (!values) continue;
    for (const key of Object.keys(window)) if (JSON.stringify(values[key]) !== JSON.stringify(window[key])) mismatches.push(`${realm}.${key}`);
  }
  return {window, iframe, worker, mismatches};
}
