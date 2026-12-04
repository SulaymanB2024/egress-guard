// Devices and capabilities: speech voices, media devices and codecs, permissions, storage quota, battery,
// sensors, keyboard layout, other hardware APIs, and whether an ad blocker hides a bait element.
import {hash, read, within} from "../util.js";

const PERMISSIONS = ["accelerometer", "background-fetch", "background-sync", "camera", "clipboard-read", "clipboard-write", "display-capture",
  "geolocation", "gyroscope", "idle-detection", "local-fonts", "magnetometer", "microphone", "midi", "notifications", "payment-handler",
  "persistent-storage", "push", "screen-wake-lock", "storage-access", "top-level-storage-access", "window-management", "captured-surface-control",
  "keyboard-lock", "pointer-lock", "speaker-selection", "web-app-installation"];
const CODECS = ['video/mp4; codecs="avc1.42E01E"', 'video/mp4; codecs="hev1.1.6.L93.B0"', 'video/mp4; codecs="av01.0.05M.08"',
  'video/webm; codecs="vp8"', 'video/webm; codecs="vp9"', 'video/ogg; codecs="theora"', 'audio/mp4; codecs="mp4a.40.2"',
  'audio/mp4; codecs="flac"', 'audio/mpeg', 'audio/ogg; codecs="vorbis"', 'audio/ogg; codecs="opus"', 'audio/wav; codecs="1"',
  'audio/webm; codecs="opus"', "application/vnd.apple.mpegurl", "audio/x-m4a", "video/quicktime"];

async function voices() {
  if (!globalThis.speechSynthesis) return null;
  let list = speechSynthesis.getVoices();
  if (!list.length) {
    await within(new Promise((resolve) => speechSynthesis.addEventListener("voiceschanged", resolve, {once: true})), 1200);
    list = speechSynthesis.getVoices();
  }
  return list.map((v) => `${v.name}|${v.lang}|${v.localService ? 1 : 0}|${v.default ? 1 : 0}`);
}

async function mediaDevices() {
  const list = await within(navigator.mediaDevices?.enumerateDevices(), 1500);
  if (!list) return null;
  const counts = {};
  for (const d of list) counts[d.kind] = (counts[d.kind] || 0) + 1;
  return {counts, idsExposed: list.some((d) => d.deviceId), labelsExposed: list.some((d) => d.label)};
}

async function permissions() {
  const out = {};
  await Promise.all(PERMISSIONS.map(async (name) => {
    out[name] = await within(navigator.permissions.query({name}).then((s) => s.state, () => "unsupported"), 800) ?? "timeout";
  }));
  return Object.keys(out).sort().map((k) => `${k}:${out[k]}`);
}

function codecs() {
  const video = document.createElement("video");
  return hash(CODECS.map((c) => [video.canPlayType(c), read(() => MediaSource.isTypeSupported(c)), read(() => MediaRecorder.isTypeSupported(c))]));
}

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
  const [speech, media, permission, estimate, battery, layout, adBlock] = await Promise.all([
    voices(), mediaDevices(), permissions(), within(navigator.storage?.estimate(), 1000), within(navigator.getBattery?.(), 1000),
    within(navigator.keyboard?.getLayoutMap(), 1000), adBlockBait()]);
  return {
    speechVoices: speech,
    mediaDevices: media,
    mediaConstraints: read(() => Object.keys(navigator.mediaDevices.getSupportedConstraints()).sort()),
    codecs: codecs(),
    permissions: hash(permission),
    notificationPermission: read(() => Notification.permission),
    storageQuota: estimate ? estimate.quota : null,
    storagePersisted: await within(navigator.storage?.persisted(), 500),
    battery: battery ? {charging: battery.charging, level: battery.level, chargingTime: battery.chargingTime, dischargingTime: battery.dischargingTime} : null,
    sensors: ["Accelerometer", "Gyroscope", "Magnetometer", "AbsoluteOrientationSensor", "AmbientLightSensor", "DeviceMotionEvent", "DeviceOrientationEvent"].filter((s) => s in globalThis),
    keyboardLayout: layout ? hash([...layout.entries()].sort()) : null,
    hardwareApis: ["bluetooth", "usb", "hid", "serial", "xr", "presentation", "wakeLock", "virtualKeyboard", "windowControlsOverlay", "managed", "login"].filter((k) => read(() => navigator[k]) != null),
    gamepads: read(() => navigator.getGamepads().filter(Boolean).length),
    adBlockDetected: adBlock,
  };
}
