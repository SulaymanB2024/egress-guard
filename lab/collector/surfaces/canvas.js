// 2D canvas rendering, text metrics, emoji and layout geometry (DOMRect, SVG). Each image is drawn twice so
// per-read noise, which anti-fingerprinting tools inject, shows up as a lie rather than as a new identity.
import {hash, hashArray, read} from "../util.js";

const EMOJI = ["😀", "👩🏽‍🚀", "🏳️‍🌈", "🧑‍🤝‍🧑", "🦄", "🇫🇷", "❤️", "🫠", "🪿", "⚛️"];

function drawScene() {
  const canvas = document.createElement("canvas");
  canvas.width = 240; canvas.height = 60;
  const c = canvas.getContext("2d");
  const gradient = c.createLinearGradient(0, 0, 240, 60);
  gradient.addColorStop(0, "#f60"); gradient.addColorStop(1, "#069");
  c.fillStyle = gradient; c.fillRect(0, 0, 240, 60);
  c.textBaseline = "alphabetic"; c.fillStyle = "rgba(255,255,255,0.85)"; c.font = "17px 'Times New Roman'";
  c.fillText("Cwm fjordbank glyphs vext quiz, 😃", 4, 22);
  c.font = "15px Arial"; c.fillStyle = "rgba(20,40,60,0.7)"; c.fillText("ΩЖ¿ ﷽ 漢字 ✓", 6, 46);
  c.globalCompositeOperation = "multiply";
  for (const [x, color] of [[180, "#f2f"], [200, "#2ff"], [190, "#ff2"]]) { c.fillStyle = color; c.beginPath(); c.arc(x, 30, 22, 0, Math.PI * 2); c.fill(); }
  c.globalCompositeOperation = "source-over";
  c.shadowBlur = 6; c.shadowColor = "#000"; c.strokeStyle = "#fff"; c.beginPath(); c.moveTo(120, 50); c.bezierCurveTo(140, 0, 160, 60, 230, 10); c.stroke();
  return canvas;
}

function solidReadsBack() {
  const canvas = document.createElement("canvas");
  canvas.width = 8; canvas.height = 8;
  const c = canvas.getContext("2d");
  c.fillStyle = "rgb(10,200,30)"; c.fillRect(0, 0, 8, 8);
  const data = c.getImageData(0, 0, 8, 8).data;
  for (let i = 0; i < data.length; i += 4) if (data[i] !== 10 || data[i + 1] !== 200 || data[i + 2] !== 30 || data[i + 3] !== 255) return false;
  return true;
}

function textMetrics() {
  const c = document.createElement("canvas").getContext("2d");
  const out = [];
  for (const font of ["16px serif", "16px sans-serif", "16px monospace", "16px system-ui", "16px emoji"]) {
    c.font = font;
    const m = c.measureText("Hamburgefonstiv 0123 ½ 😀");
    out.push([m.width, m.actualBoundingBoxAscent, m.actualBoundingBoxDescent, m.fontBoundingBoxAscent, m.fontBoundingBoxDescent].map((v) => Number(v.toFixed(4))));
  }
  return out;
}

function geometry() {
  const host = document.createElement("div");
  host.style.cssText = "position:absolute;left:-9999px;top:0;font:16px serif";
  host.innerHTML = `<div style="transform:rotate(13.7deg) skewX(4.1deg);width:107.3px;height:33.3px">x</div>
    <span id="lab-emoji" style="font-size:31px"></span>
    <svg width="200" height="40"><text id="lab-svg" x="0" y="20" font-size="15">Vexing quartz 🦄 ﷽</text></svg>`;
  document.body.append(host);
  const rect = host.firstElementChild.getBoundingClientRect();
  const emoji = host.querySelector("#lab-emoji");
  const sizes = EMOJI.map((e) => { emoji.textContent = e; const r = emoji.getBoundingClientRect(); return [r.width, r.height]; });
  const svg = host.querySelector("#lab-svg");
  const out = {
    domRect: hash([rect.x, rect.y, rect.width, rect.height]),
    emoji: hash(sizes),
    svgText: read(() => hash([svg.getComputedTextLength(), ...Object.values(svg.getBBox().toJSON?.() || {})])),
  };
  host.remove();
  return out;
}

export default async function canvasSurface() {
  const first = drawScene(), second = drawScene();
  const image = first.toDataURL(), again = second.toDataURL();
  const pixels = read(() => hashArray(first.getContext("2d").getImageData(0, 0, 240, 60).data));
  return {
    image: hash(image),
    pixels,
    repeatable: image === again,
    solidReadsBack: solidReadsBack(),
    textMetrics: hash(textMetrics()),
    ...geometry(),
  };
}
