// WebRTC: local ICE candidates (are raw addresses exposed, or only mDNS names?) and the codec and RTP
// header-extension lists, which vary by browser version and platform. No STUN server is contacted.
import {hash, measure, within} from "../util.js";
import {LAB_PROBE} from "../probes.mjs";

function kindOf(address) {
  if (!address) return "none";
  if (address.endsWith(".local")) return "mdns";
  if (address.includes(":")) return "ipv6";
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(address)) return "ipv4-private";
  return "ipv4-public";
}

export default async function webrtcSurface() {
  if (!globalThis.RTCPeerConnection) return {available: false};
  const connection = new RTCPeerConnection({iceServers: []});
  const candidates = [];
  connection.addEventListener("icecandidate", (e) => { if (e.candidate && e.candidate.candidate) candidates.push(e.candidate); });
  connection.createDataChannel("lab");
  const offer = await connection.createOffer({offerToReceiveAudio: true, offerToReceiveVideo: true});
  await connection.setLocalDescription(offer);
  await within(new Promise((resolve) => connection.addEventListener("icegatheringstatechange", () => connection.iceGatheringState === "complete" && resolve())), 2000);
  connection.close();
  const addresses = candidates.map((c) => c.address || c.candidate.split(" ")[4]);
  const capabilities = (await measure(LAB_PROBE["lab-webrtc-capabilities"]))?.value;
  return {
    available: true,
    candidateTypes: [...new Set(candidates.map((c) => c.type))].sort(),
    addressKinds: [...new Set(addresses.map(kindOf))].sort(),
    localAddresses: hash(addresses.filter((a) => !a.endsWith(".local")).sort()),
    codecs: capabilities ? hash([capabilities.audio, capabilities.video]) : null,
    headerExtensions: hash(offer.sdp.split("\n").filter((l) => l.startsWith("a=extmap:")).map((l) => l.trim())),
  };
}
