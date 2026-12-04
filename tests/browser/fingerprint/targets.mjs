// Only this harness's disposable Chrome connection is supplied here.
export async function fixtureTargets(browser, extensionId) {
  const ownedWelcome = extensionId ? `chrome-extension://${extensionId}/welcome.html` : null;
  const state = {welcome_pages_closed: 0, fixture_activations: 0};
  const closing = new Map(); let fixtureSession;
  async function inspect(info) {
    if (!ownedWelcome || info?.type !== "page" || info.url !== ownedWelcome) return;
    if (!closing.has(info.targetId)) closing.set(info.targetId, (async () => {
      await browser.cdp("Target.closeTarget", {targetId: info.targetId}); state.welcome_pages_closed++;
      if (fixtureSession) await browser.cdp("Page.bringToFront", {}, fixtureSession);
    })().catch(() => {}));
    await closing.get(info.targetId);
  }
  browser.on("Target.targetCreated", params => { void inspect(params.targetInfo); });
  browser.on("Target.targetInfoChanged", params => { void inspect(params.targetInfo); });
  await browser.cdp("Target.setDiscoverTargets", {discover: true});
  async function activate(sessionId) {
    fixtureSession = sessionId;
    const {targetInfos} = await browser.cdp("Target.getTargets");
    for (const info of targetInfos) await inspect(info);
    await browser.cdp("Page.bringToFront", {}, sessionId); state.fixture_activations++;
  }
  return {activate, state};
}
