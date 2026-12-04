// Self-contained functions: serialized into controlled Window/Worker realms.
export async function canvas2d(env) {
  const canvas = env.canvas(128, 64), ctx = canvas.getContext("2d");
  if (!ctx) env.unsupported("2d-context-unavailable");
  const gradient = ctx.createLinearGradient(0, 0, 128, 64);
  gradient.addColorStop(0, "#f83"); gradient.addColorStop(1, "#27a");
  ctx.fillStyle = gradient; ctx.fillRect(0, 0, 128, 64);
  ctx.globalCompositeOperation = "multiply"; ctx.fillStyle = "rgba(80,170,50,.7)";
  ctx.beginPath(); ctx.arc(61.3, 30.8, 22.7, 0, Math.PI * 2); ctx.fill();
  ctx.globalCompositeOperation = "source-over"; ctx.font = "17px Arial"; ctx.fillStyle = "#123";
  ctx.fillText("Egress Ω 😀 ffi", 2.4, 39.7);
  const pixels = Array.from(ctx.getImageData(0, 0, 128, 64).data);
  return {value: {pixels}, positive: pixels.length === 32768 && pixels.some(x => x !== 0)};
}

export async function textMetrics(env) {
  const ctx = env.canvas(256, 64).getContext("2d");
  if (!ctx) env.unsupported("2d-context-unavailable");
  const rows = [];
  for (const font of ["16px Arial", "16px serif", "16px monospace"]) {
    ctx.font = font;
    for (const text of ["mmmmWWWWiii", "ΩЖ漢字", "😀👨‍👩‍👧‍👦", "ffi AV 012345"]) {
      const m = ctx.measureText(text);
      rows.push([m.width, m.actualBoundingBoxLeft, m.actualBoundingBoxRight,
        m.actualBoundingBoxAscent, m.actualBoundingBoxDescent, m.fontBoundingBoxAscent, m.fontBoundingBoxDescent]);
    }
  }
  return {value: rows, positive: rows.every(row => Number.isFinite(row[0]) && row[0] > 0)};
}

export async function canvasRoundtrip(env) {
  if (typeof createImageBitmap !== "function") env.unsupported("image-bitmap-unavailable");
  const canvas = env.canvas(32, 16), ctx = canvas.getContext("2d");
  if (!ctx) env.unsupported("2d-context-unavailable");
  ctx.fillStyle = "#e43"; ctx.fillRect(0, 0, 32, 16); ctx.fillStyle = "#275"; ctx.fillRect(7, 3, 11, 9);
  const first = ctx.getImageData(0, 0, 32, 16).data;
  const blob = canvas.convertToBlob ? await canvas.convertToBlob({type: "image/png"}) :
    await new Promise(resolve => canvas.toBlob(resolve, "image/png"));
  if (!blob) env.unsupported("png-export-unavailable");
  const bytes = new Uint8Array(await blob.arrayBuffer()), bitmap = await createImageBitmap(blob);
  const copy = env.canvas(32, 16).getContext("2d"); copy.drawImage(bitmap, 0, 0); bitmap.close();
  const second = copy.getImageData(0, 0, 32, 16).data;
  const equal = first.length === second.length && first.every((value, i) => value === second[i]);
  return {value: {png: Array.from(bytes), pixels: Array.from(first)}, positive: bytes.length > 8 && first.length === 2048,
    checks: {png_signature: bytes[0] === 137 && bytes[1] === 80 && bytes[2] === 78 && bytes[3] === 71,
      opaque_pixel_roundtrip: equal}};
}

export async function webglParameters(env) {
  const canvas = env.canvas(16, 16), gl = canvas.getContext("webgl2") || canvas.getContext("webgl");
  if (!gl) env.unsupported("webgl-context-unavailable");
  try {
    const names = ["VERSION", "SHADING_LANGUAGE_VERSION", "VENDOR", "RENDERER", "MAX_TEXTURE_SIZE", "MAX_CUBE_MAP_TEXTURE_SIZE",
      "MAX_RENDERBUFFER_SIZE", "MAX_VIEWPORT_DIMS", "MAX_VERTEX_ATTRIBS", "MAX_VERTEX_UNIFORM_VECTORS", "MAX_VARYING_VECTORS",
      "MAX_COMBINED_TEXTURE_IMAGE_UNITS", "MAX_FRAGMENT_UNIFORM_VECTORS", "ALIASED_LINE_WIDTH_RANGE", "ALIASED_POINT_SIZE_RANGE",
      "RED_BITS", "GREEN_BITS", "BLUE_BITS", "ALPHA_BITS", "DEPTH_BITS", "STENCIL_BITS"];
    const parameters = Object.fromEntries(names.filter(name => gl[name] !== undefined).map(name => {
      const value = gl.getParameter(gl[name]); return [name, ArrayBuffer.isView(value) ? Array.from(value) : value];
    }));
    const debug = gl.getExtension("WEBGL_debug_renderer_info");
    const renderer = debug ? [gl.getParameter(debug.UNMASKED_VENDOR_WEBGL), gl.getParameter(debug.UNMASKED_RENDERER_WEBGL)] : null;
    const precision = [];
    for (const shader of [gl.VERTEX_SHADER, gl.FRAGMENT_SHADER]) for (const kind of [gl.LOW_FLOAT, gl.MEDIUM_FLOAT, gl.HIGH_FLOAT, gl.LOW_INT, gl.MEDIUM_INT, gl.HIGH_INT]) {
      const p = gl.getShaderPrecisionFormat(shader, kind); precision.push(p ? [p.rangeMin, p.rangeMax, p.precision] : null);
    }
    return {value: {parameters, renderer, precision, extensions: (gl.getSupportedExtensions() || []).sort()}, positive: parameters.MAX_TEXTURE_SIZE > 0};
  } finally { gl.getExtension("WEBGL_lose_context")?.loseContext(); }
}

export async function webglPixels(env) {
  const gl = env.canvas(24, 24).getContext("webgl", {antialias: true, preserveDrawingBuffer: true});
  if (!gl) env.unsupported("webgl-context-unavailable");
  try {
    const shader = (kind, source) => { const s = gl.createShader(kind); gl.shaderSource(s, source); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw Error("shader-compile"); return s; };
    const vertex = shader(gl.VERTEX_SHADER, "attribute vec2 p;varying vec2 uv;void main(){uv=p*.5+.5;gl_Position=vec4(p,0.,1.);}");
    const fragment = shader(gl.FRAGMENT_SHADER, "precision mediump float;varying vec2 uv;void main(){gl_FragColor=vec4(sin(uv.x*9.1)*.45+.5,uv.y*uv.y,sqrt(uv.x+.01)*.7,1.);}");
    const program = gl.createProgram(); gl.attachShader(program, vertex); gl.attachShader(program, fragment); gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw Error("shader-link");
    gl.useProgram(program); const buffer = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, 1,1]), gl.STATIC_DRAW);
    const location = gl.getAttribLocation(program, "p"); gl.enableVertexAttribArray(location); gl.vertexAttribPointer(location, 2, gl.FLOAT, false, 0, 0);
    gl.viewport(0, 0, 24, 24); gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    const pixels = new Uint8Array(24 * 24 * 4); gl.readPixels(0, 0, 24, 24, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    return {value: Array.from(pixels), positive: pixels.some(value => value !== 0), checks: {webgl_no_error: gl.getError() === gl.NO_ERROR}};
  } finally { gl.getExtension("WEBGL_lose_context")?.loseContext(); }
}

export async function fonts() {
  const canvas = document.createElement("canvas"), ctx = canvas.getContext("2d"), sample = "mmmmmmWWWiiiiΩЖ漢😀";
  const generics = ["monospace", "sans-serif", "serif"];
  const width = family => { ctx.font = `20px ${family}`; return ctx.measureText(sample).width; };
  const bases = generics.map(width);
  const names = ["Arial", "Helvetica Neue", "Times New Roman", "Georgia", "Verdana", "Trebuchet MS", "Courier New", "Menlo", "Monaco",
    "Consolas", "Calibri", "Cambria", "Segoe UI", "Roboto", "Noto Sans", "Liberation Sans", "DejaVu Sans", "Ubuntu", "Comic Sans MS", "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji"];
  const values = names.map(name => generics.map((fallback, i) => width(`'${name}',${fallback}`) - bases[i]));
  return {value: {bases, values}, positive: bases.every(value => value > 0), checks: {
    nonexistent_font_falls_back: generics.every((fallback, i) => width(`'EgressNonexistentFontQ9X',${fallback}`) === bases[i])}};
}

export async function layout() {
  const node = document.createElement("div"); node.style.cssText = "position:absolute;left:0;top:0;width:187.3px;font:17px Arial;line-height:1.17;letter-spacing:.13px;transform:matrix(1.01,.02,-.01,.99,0,0);visibility:hidden";
  node.textContent = "AV ffi Ω 😀 fingerprint layout 0123456789"; document.body.append(node);
  try {
    const range = document.createRange(); range.selectNodeContents(node);
    const values = [...range.getClientRects()].map(r => [r.x, r.y, r.width, r.height]);
    const box = node.getBoundingClientRect();
    return {value: {values, box: [box.x, box.y, box.width, box.height]}, positive: box.width > 0 && values.length > 0,
      control_facts: {document_visible: document.visibilityState === "visible", document_focused: document.hasFocus(),
        frame_width_positive: innerWidth > 0, body_connected: document.body.isConnected, rects_present: values.length > 0, box_positive: box.width > 0}};
  } finally { node.remove(); }
}

export async function svg() {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
  svg.style.cssText = "position:absolute;visibility:hidden"; path.setAttribute("d", "M1.3 2.7 C22.1 77.2 81.7 -16.4 113.8 49.6 Q130.2 70.9 145.1 3.2");
  svg.append(path); document.body.append(svg);
  try {
    const length = path.getTotalLength(), points = [0, .13, .37, .71, 1].map(t => { const p = path.getPointAtLength(length * t); return [p.x, p.y]; });
    const box = path.getBBox(); return {value: {length, points, box: [box.x, box.y, box.width, box.height]}, positive: length > 0 && box.width > 0,
      control_facts: {document_visible: document.visibilityState === "visible", document_focused: document.hasFocus(),
        frame_width_positive: innerWidth > 0, body_connected: document.body.isConnected, path_positive: length > 0, box_positive: box.width > 0}};
  } finally { svg.remove(); }
}
