// Devices and capabilities: speech voices, media devices and codecs, permissions, storage quota, battery,
// sensors, keyboard layout, other hardware APIs, and whether an ad blocker hides a bait element.
import {hash, measure, read, within} from "../util.js";
import {LAB_PROBE} from "../probes.mjs";

// Voices, media devices, codecs, permissions, storage quota and keyboard layout come from the registry probes
// (probes.mjs), so the lab and the evaluation registry read them the same way.
const value = async (id) => (await measure(LAB_PROBE[id]))?.value ?? null;

async function adBlockBait() {
  const bait = document.createElement("div");
  bait.className = "ad ads adsbox ad-banner ad-placement doubleclick textads banner-ads pub_300x250";
  bait.id = "ad-slot-top";
  bait.style.cssText = "width:300px;height:250px;position:absolute;left:-9999px;top:0";
  bait.innerHTML = "&nbsp;";
  document.body.append(bait);
  await new Promise((r) => setTimeout(r, 120));
  const hidden = bait.offsetHeight === 0 || getComputedStyle(bait).display === "none" || getComputedStyle(bait).visibility === "hidden" || !bait.isConnected;
  bait.remove();
  return hidden;
}

export default async function devicesSurface() {
  const [speech, media, permission, storage, codecList, layout, battery, adBlock] = await Promise.all([
    value("lab-speech-voices"), value("lab-media-devices"), value("lab-permission-states"), value("lab-storage-quota"),
    value("lab-media-codecs"), value("lab-keyboard-layout"), within(navigator.getBattery?.(), 1000), adBlockBait()]);
  return {
    speechVoices: speech && speech.map(([name, lang, local, isDefault]) => `${name}|${lang}|${local ? 1 : 0}|${isDefault ? 1 : 0}`),
    mediaDevices: media,
    mediaConstraints: read(() => Object.keys(navigator.mediaDevices.getSupportedConstraints()).sort()),
    codecs: codecList && hash(codecList.map(([, ...support]) => support)),
    permissions: permission && hash([...permission].sort()),
    notificationPermission: read(() => Notification.permission),
    storageQuota: storage ? storage.quota : null,
    storagePersisted: storage ? storage.persisted : null,
    battery: battery ? {charging: battery.charging, level: battery.level, chargingTime: battery.chargingTime, dischargingTime: battery.dischargingTime} : null,
    sensors: ["Accelerometer", "Gyroscope", "Magnetometer", "AbsoluteOrientationSensor", "AmbientLightSensor", "DeviceMotionEvent", "DeviceOrientationEvent"].filter((s) => s in globalThis),
    keyboardLayout: layout ? hash(layout) : null,
    hardwareApis: ["bluetooth", "usb", "hid", "serial", "xr", "presentation", "wakeLock", "virtualKeyboard", "windowControlsOverlay", "managed", "login"].filter((k) => read(() => navigator[k]) != null),
    gamepads: read(() => navigator.getGamepads().filter(Boolean).length),
    adBlockDetected: adBlock,
  };
}
