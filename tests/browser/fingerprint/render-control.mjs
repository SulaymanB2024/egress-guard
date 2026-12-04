// Calibrate fixture readiness before measuring once. Never retry a probe value.
// Self-contained so the same control runs inside an out-of-process iframe.
export async function renderControl(timeout_ms = 1500) {
  if (typeof document !== "object") return {status: "NOT_APPLICABLE", timing_ms: 0};
  const started = performance.now(); let timer, raf, visibleListener, node, frames = 0;
  const facts = () => ({document_visible: document.visibilityState === "visible", body_connected: Boolean(document.body?.isConnected), frame_width_positive: innerWidth > 0,
    first_frame_complete: frames >= 1, second_frame_complete: frames >= 2});
  const elapsed = () => Math.round((performance.now() - started) * 1000) / 1000;
  try {
    const deadline = new Promise(resolve => { timer = setTimeout(() => resolve({status: "CONTROL_FAILED", reason: "fixture-render-timeout", timing_ms: elapsed(), facts: facts()}), timeout_ms); });
    const ready = (async () => {
      if (document.visibilityState !== "visible") await new Promise(resolve => {
        visibleListener = () => { if (document.visibilityState === "visible") resolve(); };
        document.addEventListener("visibilitychange", visibleListener);
      });
      for (let frame = 0; frame < 2; frame++) { await new Promise(resolve => { raf = requestAnimationFrame(resolve); }); frames++; }
      if (performance.now() - started >= timeout_ms) return {status: "CONTROL_FAILED", reason: "fixture-render-timeout", timing_ms: elapsed(), facts: facts()};
      if (!document.body) return {status: "CONTROL_FAILED", reason: "fixture-body-unavailable", timing_ms: elapsed(), facts: facts()};
      node = document.createElement("div");
      node.style.cssText = "all:initial;display:block;position:absolute;left:0;top:0;width:8px;height:8px;box-sizing:content-box;padding:0;border:0;margin:0;transform:none";
      document.body.append(node);
      const box = node.getBoundingClientRect();
      const positive = document.visibilityState === "visible" && node.isConnected && box.width === 8 && box.height === 8;
      return {status: positive ? "PASS" : "CONTROL_FAILED", reason: positive ? "fixture-render-ready" : "fixture-layout-calibration-failed", timing_ms: elapsed(),
        facts: {...facts(), calibration_box_correct: box.width === 8 && box.height === 8}};
    })();
    return await Promise.race([deadline, ready]);
  } catch { return {status: "CONTROL_FAILED", reason: "fixture-render-control-error", timing_ms: elapsed(), facts: facts()}; }
  finally {
    clearTimeout(timer); if (raf !== undefined) cancelAnimationFrame(raf);
    if (visibleListener) document.removeEventListener("visibilitychange", visibleListener);
    node?.remove();
  }
}
