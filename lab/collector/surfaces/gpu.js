// WebGL, WebGL2 and WebGPU: parameters, extensions, shader precision, the unmasked GPU and a rendered image.
import {hash, hashArray, plain, read, within} from "../util.js";

const PARAMS = ["ALIASED_LINE_WIDTH_RANGE", "ALIASED_POINT_SIZE_RANGE", "ALPHA_BITS", "BLUE_BITS", "DEPTH_BITS", "GREEN_BITS",
  "MAX_COMBINED_TEXTURE_IMAGE_UNITS", "MAX_CUBE_MAP_TEXTURE_SIZE", "MAX_FRAGMENT_UNIFORM_VECTORS", "MAX_RENDERBUFFER_SIZE",
  "MAX_TEXTURE_IMAGE_UNITS", "MAX_TEXTURE_SIZE", "MAX_VARYING_VECTORS", "MAX_VERTEX_ATTRIBS", "MAX_VERTEX_TEXTURE_IMAGE_UNITS",
  "MAX_VERTEX_UNIFORM_VECTORS", "MAX_VIEWPORT_DIMS", "RED_BITS", "STENCIL_BITS", "SUBPIXEL_BITS"];
const PARAMS2 = ["MAX_3D_TEXTURE_SIZE", "MAX_ARRAY_TEXTURE_LAYERS", "MAX_COLOR_ATTACHMENTS", "MAX_DRAW_BUFFERS", "MAX_ELEMENT_INDEX",
  "MAX_FRAGMENT_UNIFORM_COMPONENTS", "MAX_SAMPLES", "MAX_TEXTURE_LOD_BIAS", "MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS",
  "MAX_UNIFORM_BLOCK_SIZE", "MAX_UNIFORM_BUFFER_BINDINGS", "MAX_VARYING_COMPONENTS", "MAX_VERTEX_UNIFORM_COMPONENTS"];

function render(gl) {
  const vs = gl.createShader(gl.VERTEX_SHADER), fs = gl.createShader(gl.FRAGMENT_SHADER);
  gl.shaderSource(vs, "attribute vec2 p;varying vec2 v;void main(){v=p;gl_Position=vec4(p,0.,1.);}");
  gl.shaderSource(fs, "precision mediump float;varying vec2 v;void main(){gl_FragColor=vec4(sin(v.x*9.7),cos(v.y*13.1),fract(v.x*v.y*31.3),1.);}");
  gl.compileShader(vs); gl.compileShader(fs);
  const program = gl.createProgram();
  gl.attachShader(program, vs); gl.attachShader(program, fs); gl.linkProgram(program); gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-0.9, -0.7, 0.8, -0.9, 0.1, 0.95, -0.3, 0.2, 0.6, 0.4]), gl.STATIC_DRAW);
  const at = gl.getAttribLocation(program, "p");
  gl.enableVertexAttribArray(at); gl.vertexAttribPointer(at, 2, gl.FLOAT, false, 0, 0);
  gl.clearColor(0.1, 0.1, 0.1, 1); gl.clear(gl.COLOR_BUFFER_BIT);
  gl.drawArrays(gl.TRIANGLE_STRIP, 0, 5);
  const pixels = new Uint8Array(64 * 64 * 4);
  gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
  return hashArray(pixels);
}

function webgl() {
  const canvas = document.createElement("canvas");
  canvas.width = 64; canvas.height = 64;
  const gl = canvas.getContext("webgl", {preserveDrawingBuffer: true});
  if (!gl) return {webgl: null};
  const debug = gl.getExtension("WEBGL_debug_renderer_info");
  const precision = [];
  for (const shader of ["VERTEX_SHADER", "FRAGMENT_SHADER"]) for (const type of ["LOW_FLOAT", "MEDIUM_FLOAT", "HIGH_FLOAT", "LOW_INT", "MEDIUM_INT", "HIGH_INT"]) {
    const f = gl.getShaderPrecisionFormat(gl[shader], gl[type]);
    precision.push(f ? [f.rangeMin, f.rangeMax, f.precision] : null);
  }
  const out = {
    vendor: gl.getParameter(gl.VENDOR),
    renderer: gl.getParameter(gl.RENDERER),
    version: `${gl.getParameter(gl.VERSION)}|${gl.getParameter(gl.SHADING_LANGUAGE_VERSION)}`,
    unmaskedVendor: debug ? gl.getParameter(debug.UNMASKED_VENDOR_WEBGL) : null,
    unmaskedRenderer: debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : null,
    parameters: hash(PARAMS.map((p) => plain(gl.getParameter(gl[p])))),
    extensions: read(() => gl.getSupportedExtensions().sort()),
    precision: hash(precision),
    contextAttributes: hash(read(() => gl.getContextAttributes())),
    image: read(() => render(gl)),
    imageRepeatable: read(() => render(gl) === render(gl)),
  };
  gl.getExtension("WEBGL_lose_context")?.loseContext();
  const gl2 = document.createElement("canvas").getContext("webgl2");
  out.webgl2Parameters = gl2 ? hash(PARAMS2.map((p) => plain(gl2.getParameter(gl2[p])))) : null;
  out.webgl2Extensions = gl2 ? hash(gl2.getSupportedExtensions().sort()) : null;
  gl2?.getExtension("WEBGL_lose_context")?.loseContext();
  return out;
}

async function webgpu() {
  if (!navigator.gpu) return {webgpu: null};
  const adapter = await within(navigator.gpu.requestAdapter(), 2000);
  if (!adapter) return {webgpu: "no-adapter"};
  const info = adapter.info || {};
  const limits = {};
  for (const key in adapter.limits) limits[key] = adapter.limits[key];
  return {
    webgpu: `${info.vendor}|${info.architecture}|${info.device}|${info.description}`,
    webgpuFeatures: hash([...adapter.features].sort()),
    webgpuLimits: hash(limits),
    webgpuFallback: read(() => info.isFallbackAdapter ?? adapter.isFallbackAdapter),
  };
}

export default async function gpuSurface() {
  return {...read(webgl), ...await webgpu()};
}
