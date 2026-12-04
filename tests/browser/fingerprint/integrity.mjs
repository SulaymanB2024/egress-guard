export async function gpc() {
  const proto = Object.getPrototypeOf(navigator), descriptor = Object.getOwnPropertyDescriptor(proto, "globalPrivacyControl");
  if (!descriptor?.get) return {value: {present: false}, positive: true, checks: {}};
  let foreignThrows = false;
  try { Reflect.apply(descriptor.get, {}, []); } catch (error) { foreignThrows = error.name === "TypeError"; }
  return {value: {present: true, value: navigator.globalPrivacyControl, own: Object.hasOwn(navigator, "globalPrivacyControl"),
    enumerable: descriptor.enumerable, configurable: descriptor.configurable, getterName: descriptor.get.name,
    nativeLike: Function.prototype.toString.call(descriptor.get).includes("[native code]")}, positive: typeof navigator.globalPrivacyControl === "boolean",
    checks: {foreign_receiver_rejected: foreignThrows, no_navigator_own_property: !Object.hasOwn(navigator, "globalPrivacyControl")}};
}

export async function navigatorBrand(env) {
  const proto = Object.getPrototypeOf(navigator), get = Object.getOwnPropertyDescriptor(proto, "userAgent")?.get;
  if (!get) env.unsupported("navigator-accessor-unavailable");
  let failures = 0;
  for (const receiver of [{}, null, undefined, proto, Object.create(proto), new Proxy(navigator, {})]) {
    try { Reflect.apply(get, receiver, []); } catch (error) { if (error.name === "TypeError") failures++; }
  }
  return {value: {name: get.name, length: get.length, nativeLike: Function.prototype.toString.call(get).includes("[native code]"),
    hasPrototype: Object.hasOwn(get, "prototype"), invalidRejected: failures}, positive: typeof Reflect.apply(get, navigator, []) === "string",
    checks: {all_invalid_receivers_rejected: failures === 6, accessor_not_constructible: !Object.hasOwn(get, "prototype")}};
}
