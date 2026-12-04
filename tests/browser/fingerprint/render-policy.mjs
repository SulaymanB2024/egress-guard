// Chrome's own automation launcher uses these scheduler controls. They apply
// only to disposable evaluation processes, symmetrically to both arms.
export const RENDER_FLAGS = Object.freeze([
  "--disable-renderer-backgrounding",
  "--disable-backgrounding-occluded-windows",
  "--disable-background-timer-throttling",
]);
export const RENDER_POLICY = "unthrottled";
