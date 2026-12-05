/* Clean-room, deliberately narrow finite-media rewriter. This expression is embedded only in reviewed site scriptlets.
 * The caller must have qualified the exact manifest endpoint and presentation (standalone HLS, no parallel renditions;
 * static DASH, no external dependencies). No network inspection, media decoding or ad guesses here. Parse completely,
 * then rewrite atomically; ambiguity, unexpected tags and unsupported structure return the original bytes.
 * Behavior references: RFC 8216 §§4.3.2, 4.3.3, ITU-T J.181 §10.3.3 (SCTE-35 descriptors), DASH-IF Timing Model §8,
 * AWS Elemental MediaPackage CUE marker documentation and MediaTailor DASH ad-marker documentation.
 */
(function rewriteMedia(text, kind) {
  "use strict";
  if (typeof text !== "string" || text.length > 512 * 1024 || /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(text)) return text;
  const SECOND = 1000000, MAX_DURATION = 86400 * SECOND, MAX_ITEMS = 8192;
  const dict = () => Object.create(null);
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const keys = (o, allowed) => Object.keys(o).every(k => allowed.includes(k));
  function need(condition) { if (!condition) throw new Error("unsupported or incomplete media manifest"); }
  function integer(s, max = Number.MAX_SAFE_INTEGER) {
    need(typeof s === "string" && /^\d{1,16}$/.test(s));
    const n = Number(s); need(Number.isSafeInteger(n) && n <= max); return n;
  }
  function seconds(s) {
    need(typeof s === "string" && /^\d{1,6}(?:\.\d{1,6})?$/.test(s));
    const [whole, frac = ""] = s.split("."), n = Number(whole) * SECOND + Number(frac.padEnd(6, "0"));
    need(n <= MAX_DURATION); return n;
  }
  function date(s) {
    need(typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(s));
    const t = Date.parse(s), canonical = s.includes(".") ? s.replace(/\.(\d+)Z$/, (_, f) => `.${f.padEnd(3, "0")}Z`) : s.replace(/Z$/, ".000Z");
    need(Number.isSafeInteger(t * 1000) && new Date(t).toISOString() === canonical); return t * 1000;
  }
  function uri(s) {
    need(typeof s === "string" && s.length > 0 && s.length <= 4096 && !/[\s\\{}<>#]/.test(s));
    const u = new URL(s, "https://example.invalid/");
    need(["http:", "https:"].includes(u.protocol) && !u.username && !u.password); return u;
  }
  function ticksEqual(ticks, timescale, micros) { return BigInt(ticks) * BigInt(SECOND) === BigInt(timescale) * BigInt(micros); }

  // Recognize the advertising-specific, unrestricted program-segmentation time_signal subset of SCTE-35. A splice
  // point alone is not evidence of advertising (it can be a program transition or blackout). Validate the packet
  // length, MPEG CRC, descriptor type, event identity and real paired duration, not a substring in opaque bytes.
  function scte35(hex) {
    need(typeof hex === "string" && /^0x(?:[0-9a-fA-F]{2}){20,256}$/.test(hex));
    const b = hex.slice(2).match(/../g).map(x => parseInt(x, 16));
    let crc = 0xffffffff;
    for (const byte of b) {
      crc ^= byte << 24;
      for (let j = 0; j < 8; j++) crc = (crc << 1) ^ ((crc >>> 31) ? 0x04c11db7 : 0);
    }
    need(crc === 0 && b[0] === 0xfc && !(b[1] & 0xc0) && (((b[1] & 15) << 8) | b[2]) === b.length - 3);
    need(b[3] === 0 && !(b[4] & 0xfe) && b[13] === 6); // unencrypted time_signal, no other commands
    const cmd = ((b[11] & 15) << 8) | b[12];
    need(cmd === 5 && (b[14] & 0x80)); // explicit splice time
    const loop = 14 + cmd, size = b[loop] * 256 + b[loop + 1], d = loop + 2;
    need(d + size + 4 === b.length && b[d] === 2 && b[d + 1] + 2 === size && size >= 17);
    need(b.slice(d + 2, d + 6).join(",") === "67,85,69,73" && !(b[d + 10] & 0x80));
    const flags = b[d + 11]; need((flags & 0xa0) === 0xa0); // program segmentation and unrestricted delivery
    let p = d + 12, duration = null;
    if (flags & 0x40) { need(p + 5 <= d + size); duration = 0; for (let i = 0; i < 5; i++) duration = duration * 256 + b[p++]; }
    p++; const upidLen = b[p++]; need(p + upidLen + 3 === d + size);
    const upid = b.slice(p - 2, p + upidLen).join(","), type = b[p + upidLen];
    need([0x30, 0x31, 0x32, 0x33].includes(type)); // provider/distributor advertisement, not placement opportunity
    const pts = (i) => b.slice(i + 1, i + 5).reduce((n, x) => n * 256 + x, b[i] & 1);
    return {id: b.slice(d + 6, d + 10).join(","), upid, type, duration, pts: (pts(4) + pts(14)) % 0x200000000};
  }
  function hlsAttrs(s) {
    const attrs = dict(), quoted = new Set(); let pos = 0;
    // Attribute names and commas are literal (no splitting inside a quoted value).
    const next = /([A-Z][A-Z0-9-]*)=(?:"([^"\r\n]*)"|([^",\s]+))(,|$)/y;
    while (pos < s.length) {
      next.lastIndex = pos; const m = next.exec(s); need(m && !own(attrs, m[1]));
      attrs[m[1]] = m[2] ?? m[3]; if (m[2] !== undefined) quoted.add(m[1]);
      pos = next.lastIndex; need(!(m[4] && pos === s.length));
    }
    need(pos > 0); return {attrs, quoted};
  }
  function hls() {
    if (!text.startsWith("#EXTM3U\n") && !text.startsWith("#EXTM3U\r\n")) return text;
    const nl = text.includes("\r\n") ? "\r\n" : "\n", lines = text.split(nl);
    need(lines.length <= MAX_ITEMS && lines.every(l => l.length <= 8192 && !/[\r\n]/.test(l)));
    const header = [lines[0]], segments = [], events = [], dateRows = new Map(), tail = [];
    const seen = new Set(), addresses = new Set();
    let target = null, seq = 0, began = false, ended = false;
    let pending = [], duration = null, discontinuity = false, dateTime = null;
    const mark = (type, extra = {}) => { need(duration === null); events.push({boundary: segments.length, type, ...extra}); };
    for (const line of lines.slice(1)) {
      if (ended) { need(line === ""); tail.push(line); continue; }
      if (line === "") { need(duration === null); (began ? pending : header).push(line); continue; }
      const h = /^#EXT-X-(VERSION|TARGETDURATION|MEDIA-SEQUENCE|PLAYLIST-TYPE):(.*)$/.exec(line);
      if (h || line === "#EXT-X-INDEPENDENT-SEGMENTS") {
        const key = h ? h[1] : "INDEPENDENT-SEGMENTS"; need(!began && !seen.has(key)); seen.add(key);
        if (key === "VERSION") need(integer(h[2], 20) >= 1);
        if (key === "TARGETDURATION") { target = integer(h[2], 86400); need(target > 0); }
        if (key === "MEDIA-SEQUENCE") seq = integer(h[2]);
        if (key === "PLAYLIST-TYPE") need(h[2] === "VOD");
        header.push(line); continue;
      }
      began = true;
      if (line === "#EXT-X-ENDLIST") { need(duration === null && !discontinuity && dateTime === null && pending.every(l => l === "")); tail.push(...pending, line); ended = true; continue; }
      if (line === "#EXT-X-DISCONTINUITY") { need(duration === null && !discontinuity); discontinuity = true; pending.push(line); continue; }
      if (line.startsWith("#EXT-X-PROGRAM-DATE-TIME:")) { need(duration === null && dateTime === null); dateTime = date(line.slice(25)); pending.push(line); continue; }
      if (line.startsWith("#EXT-X-CUE-OUT:")) { const value = seconds(line.slice(15).replace(/^DURATION=/, "")); need(value > 0); mark("out", {value}); continue; }
      if (line === "#EXT-X-CUE-IN") { mark("in"); continue; }
      if (line.startsWith("#EXT-X-CUE-OUT-CONT:")) {
        const m = /^([0-9.]+)\/([0-9.]+)$/.exec(line.slice(20)); need(m); mark("cont", {elapsed: seconds(m[1]), value: seconds(m[2])}); continue;
      }
      if (line.startsWith("#EXT-X-DATERANGE:")) {
        need(duration === null);
        const {attrs: a, quoted} = hlsAttrs(line.slice(17));
        need(keys(a, ["ID", "CLASS", "START-DATE", "END-DATE", "DURATION", "PLANNED-DURATION", "SCTE35-OUT", "SCTE35-IN"]));
        for (const k of ["ID", "CLASS", "START-DATE", "END-DATE"]) if (own(a, k)) need(quoted.has(k));
        for (const k of ["DURATION", "PLANNED-DURATION", "SCTE35-OUT", "SCTE35-IN"]) need(!quoted.has(k));
        need(a.ID && a["START-DATE"]); // Range ID and start are mandatory.
        const old = dateRows.get(a.ID);
        if (old) {
          // RFC 8216 permits the completed SCTE35-IN range as a second row with the same ID, not conflicting updates.
          need(old.count === 1 && old.attrs["SCTE35-OUT"] && !old.attrs["SCTE35-IN"] && a["SCTE35-IN"] && !a["SCTE35-OUT"]);
          for (const k of Object.keys(a)) need(!own(old.attrs, k) || old.attrs[k] === a[k]);
          Object.assign(old.attrs, a); old.count++;
        } else dateRows.set(a.ID, {attrs: a, count: 1});
        continue;
      }
      if (line.startsWith("#EXTINF:")) {
        need(duration === null); const m = /^#EXTINF:(\d+(?:\.\d+)?),.*$/.exec(line); need(m); duration = seconds(m[1]);
        need(duration > 0 && target !== null && Math.round(duration / SECOND) <= target); pending.push(line); continue;
      }
      // Reject master/variant/iframe/live/low latency, key, byte range, MAP, start, gaps, discontinuity sequence,
      // and every other structural tag. Only standalone MPEG-TS media segments are handled.
      need(!line.startsWith("#") && duration !== null && /\.ts$/i.test(uri(line).pathname) && !addresses.has(line));
      addresses.add(line); segments.push({lines: [...pending, line], duration, discontinuity, dateTime});
      pending = []; duration = null; discontinuity = false; dateTime = null;
    }
    need(ended && seen.has("PLAYLIST-TYPE") && seen.has("INDEPENDENT-SEGMENTS") && target && segments.length > 0 && Number.isSafeInteger(seq + segments.length));
    const offsets = [0]; for (const s of segments) offsets.push(offsets.at(-1) + s.duration); need(offsets.at(-1) <= MAX_DURATION);
    const cue = []; let active = null; const boundaries = new Set();
    for (const e of events) {
      need(!boundaries.has(e.boundary)); boundaries.add(e.boundary);
      if (e.type === "out") { need(!active && e.boundary < segments.length); active = e; }
      else if (e.type === "cont") need(active && e.boundary > active.boundary && e.value === active.value && e.elapsed === offsets[e.boundary] - offsets[active.boundary] && e.elapsed < e.value);
      else { need(active && e.boundary > active.boundary && offsets[e.boundary] - offsets[active.boundary] === active.value); cue.push([active.boundary, e.boundary]); active = null; }
    }
    need(!active);
    const dated = [];
    if (dateRows.size || segments.some(s => s.dateTime !== null)) {
      // Use exact wall-clock segment boundaries, not guessed nearest timestamps. A playlist with sparse or skewed
      // PDTs stays untouched. Every removed segment loses its own PDT; kept content retains its original mapping.
      const base = segments[0].dateTime; need(base !== null && segments.every((s, i) => s.dateTime === base + offsets[i]));
      const byOffset = new Map(offsets.map((t, i) => [base + t, i]));
      for (const {attrs: a} of dateRows.values()) {
        const start = date(a["START-DATE"]), end = date(a["END-DATE"]), amount = seconds(a.DURATION);
        need(amount > 0 && end - start === amount && byOffset.has(start) && byOffset.has(end));
        if (own(a, "PLANNED-DURATION")) need(seconds(a["PLANNED-DURATION"]) === amount);
        if (own(a, "SCTE35-OUT") || own(a, "SCTE35-IN")) {
          const out = scte35(a["SCTE35-OUT"]), back = scte35(a["SCTE35-IN"]);
          need(out.id === back.id && out.upid === back.upid && (out.type === 0x30 || out.type === 0x32) && back.type === out.type + 1);
          need(out.duration !== null && ticksEqual(out.duration, 90000, amount) && (back.duration === null || ticksEqual(back.duration, 90000, amount)));
          need((back.pts - out.pts + 0x200000000) % 0x200000000 === out.duration);
          if (own(a, "CLASS")) need(["ad", "ad-break", "advertisement"].includes(a.CLASS));
        } else need(["ad", "ad-break", "advertisement"].includes(a.CLASS)); // explicit ad class, not chapter or interstitial
        dated.push([byOffset.get(start), byOffset.get(end)]);
      }
    }
    dated.sort((a, b) => a[0] - b[0]);
    if (cue.length && dated.length) need(JSON.stringify(cue) === JSON.stringify(dated));
    const removals = cue.length ? cue : dated;
    if (!removals.length) return text;
    const remove = new Set(); let last = -1;
    for (const [a, b] of removals) {
      // Both splice edges must already have been marked by the producer where there is adjacent content. Do not
      // synthesize discontinuities or assume PTS continuity. Adjacent/overlapping breaks require another profile.
      need(a > last && b > a && (a === 0 || segments[a].discontinuity) && (b === segments.length || segments[b].discontinuity));
      for (let i = a; i < b; i++) remove.add(i); last = b;
    }
    need(remove.size < segments.length);
    return [...header, ...segments.flatMap((s, i) => remove.has(i) ? [] : s.lines), ...tail].join(nl);
  }

  // A small XML reader for the qualified DASH subset. No DTD, entities, CDATA, comments, namespace changes or
  // arbitrary markup. Retain byte offsets so accepted rewrites change only the duration/start values and ad Periods.
  function xml() {
    need(!text.includes("&") && !text.includes("<!") && !text.includes("]]>"));
    let pos = 0, count = 0, root = null; const stack = [];
    const declaration = /^<\?xml version=(?:"1\.0"|'1\.0')(?: encoding=(?:"UTF-8"|'UTF-8'))?\?>/.exec(text);
    if (declaration) pos = declaration[0].length;
    const name = /^[A-Za-z_][\w.:-]*/;
    while (pos < text.length) {
      const next = text.indexOf("<", pos), end = next < 0 ? text.length : next, content = text.slice(pos, end);
      if (/[^ \t\r\n]/.test(content)) { const node = stack.at(-1); need(node && !node.content && !node.children.length); node.content = content.trim(); }
      pos = end; if (pos === text.length) break;
      if (text.startsWith("</", pos)) {
        const m = /^<\/([A-Za-z_][\w.:-]*)[ \t\r\n]*>/.exec(text.slice(pos, pos + 8192)); need(m && stack.length && stack.at(-1).name === m[1]);
        pos += m[0].length; stack.pop().end = pos; continue;
      }
      const start = pos++, m = name.exec(text.slice(pos, pos + 96)); need(m && ++count <= MAX_ITEMS && stack.length < 24); pos += m[0].length;
      const node = {name: m[0], attrs: dict(), spans: dict(), children: [], content: "", start, end: 0};
      if (stack.length) { need(!stack.at(-1).content); stack.at(-1).children.push(node); } else { need(!root); root = node; }
      const attr = /^[ \t\r\n]+([A-Za-z_][\w.:-]*)[ \t\r\n]*=[ \t\r\n]*(["'])([^<>]*?)\2/;
      for (;;) {
        const close = /^[ \t\r\n]*(\/?>)/.exec(text.slice(pos, pos + 8192));
        if (close) { pos += close[0].length; if (close[1] === "/>") node.end = pos; else stack.push(node); break; }
        const a = attr.exec(text.slice(pos, pos + 8192)); need(a && !own(node.attrs, a[1]));
        // The non-greedy value ends at the first matching quote. Keep its exact source range.
        const to = pos + a[0].length - 1; node.attrs[a[1]] = a[3]; node.spans[a[1]] = [to - a[3].length, to]; pos += a[0].length;
      }
    }
    need(root && !stack.length); return root;
  }
  function iso(s) {
    const m = typeof s === "string" && /^PT(?:(\d{1,2})H)?(?:(\d{1,2})M)?(?:(\d{1,6}(?:\.\d{1,6})?)S)?$/.exec(s);
    need(m && (m[1] || m[2] || m[3])); const n = (Number(m[1] || 0) * 3600 + Number(m[2] || 0) * 60) * SECOND + seconds(m[3] || "0");
    need(n <= MAX_DURATION); return n;
  }
  const isoText = (micros) => `PT${Math.floor(micros / SECOND)}${micros % SECOND ? `.${String(micros % SECOND).padStart(6, "0").replace(/0+$/, "")}` : ""}S`;
  const simple = (node, allowed, children = []) => {
    need(!node.content && keys(node.attrs, allowed) && node.children.every(n => children.includes(n.name)));
  };
  function scteXML(stream, length) {
    simple(stream, ["schemeIdUri", "timescale"], ["Event"]);
    need(stream.attrs.schemeIdUri === "urn:scte:scte35:2013:xml" && stream.children.length === 1);
    const scale = integer(stream.attrs.timescale, 1000000000); need(scale > 0);
    const event = stream.children[0]; simple(event, ["id", "presentationTime", "duration"], ["scte35:SpliceInfoSection"]);
    need(integer(event.attrs.presentationTime || "0") === 0 && ticksEqual(integer(event.attrs.duration), scale, length) && event.children.length === 1);
    const info = event.children[0]; simple(info, ["protocolVersion", "ptsAdjustment", "tier"], ["scte35:TimeSignal", "scte35:SegmentationDescriptor"]);
    need(info.attrs.protocolVersion === "0" && info.children.length === 2);
    integer(info.attrs.ptsAdjustment || "0", 0x1ffffffff); integer(info.attrs.tier || "4095", 4095);
    const [signal, desc] = info.children;
    need(signal.name === "scte35:TimeSignal" && desc.name === "scte35:SegmentationDescriptor");
    simple(signal, [], ["scte35:SpliceTime"]); need(signal.children.length === 1);
    simple(signal.children[0], ["ptsTime"]); integer(signal.children[0].attrs.ptsTime, 0x1ffffffff);
    simple(desc, ["segmentationEventId", "segmentationEventCancelIndicator", "segmentationDuration", "segmentationTypeId", "segmentNum", "segmentsExpected"], ["scte35:SegmentationUpid"]);
    integer(desc.attrs.segmentationEventId, 0xffffffff);
    if (own(desc.attrs, "segmentNum")) integer(desc.attrs.segmentNum, 255);
    if (own(desc.attrs, "segmentsExpected")) integer(desc.attrs.segmentsExpected, 255);
    need(desc.attrs.segmentationEventCancelIndicator === "false" && ["48", "50"].includes(desc.attrs.segmentationTypeId) && ticksEqual(integer(desc.attrs.segmentationDuration), 90000, length));
    need(desc.children.length === 1); const upid = desc.children[0];
    need(keys(upid.attrs, ["segmentationUpidType", "segmentationUpidLength"]) && !upid.children.length && /^(?:[a-fA-F0-9]{2})*$/.test(upid.content));
    integer(upid.attrs.segmentationUpidType, 255); need(integer(upid.attrs.segmentationUpidLength, 255) * 2 === upid.content.length);
    // No splice-insert-only, placement opportunity, blackout restrictions, partial-window or opaque ad cues.
  }
  function segmentSource(node, length) {
    const a = node.attrs; simple(node, node.name === "SegmentList" ? ["duration", "timescale", "startNumber", "presentationTimeOffset"] :
      ["duration", "timescale", "startNumber", "presentationTimeOffset", "media", "initialization"], node.name === "SegmentList" ? ["Initialization", "SegmentURL"] : ["SegmentTimeline"]);
    const scale = integer(a.timescale || "1", 1000000000), offset = integer(a.presentationTimeOffset || "0"); need(scale > 0);
    integer(a.startNumber || "1");
    if (node.name === "SegmentList") {
      const duration = integer(a.duration); need(duration > 0 && offset === 0);
      const [initial, ...urls] = node.children; need(initial && initial.name === "Initialization" && urls.length && urls.every(n => n.name === "SegmentURL"));
      simple(initial, ["sourceURL"]); uri(initial.attrs.sourceURL);
      const addresses = new Set(); for (const u of urls) { simple(u, ["media"]); uri(u.attrs.media); need(!addresses.has(u.attrs.media)); addresses.add(u.attrs.media); }
      need(BigInt(duration) * BigInt(urls.length) * BigInt(SECOND) === BigInt(length) * BigInt(scale));
    } else {
      uri(a.media); uri(a.initialization);
      const token = a.media.includes("$Number$") ? "$Number$" : "$Time$";
      need(a.media.split(token).length === 2 && !a.media.replace(token, "").includes("$") && !a.initialization.includes("$"));
      if (node.children.length) {
        // Explicit locally anchored timeline, finite repeats only. Preserve its timestamps and PTO; only the
        // enclosing Period's presentation start moves. A negative repeat or a partial final segment is ambiguous.
        need(node.children.length === 1 && !own(a, "duration"));
        const timeline = node.children[0]; simple(timeline, [], ["S"]); need(timeline.children.length > 0);
        let t = BigInt(offset), count = 0;
        for (const s of timeline.children) {
          simple(s, ["t", "d", "r"]);
          if (own(s.attrs, "t")) need(BigInt(integer(s.attrs.t)) === t);
          else if (count === 0) need(offset === 0);
          const duration = integer(s.attrs.d); need(duration > 0);
          const repeat = integer(s.attrs.r || "0", MAX_ITEMS) + 1;
          count += repeat; need(count <= MAX_ITEMS);
          t += BigInt(duration) * BigInt(repeat);
        }
        need(t <= BigInt(Number.MAX_SAFE_INTEGER) && (t - BigInt(offset)) * BigInt(SECOND) === BigInt(length) * BigInt(scale));
      } else {
        const duration = integer(a.duration); need(offset === 0 && duration > 0 && token === "$Number$");
        const numerator = BigInt(length) * BigInt(scale), denominator = BigInt(duration) * BigInt(SECOND);
        need(numerator % denominator === 0n && numerator / denominator <= BigInt(MAX_ITEMS));
      }
    }
  }
  function mediaNodes(period, length) {
    const adaptation = period.children.filter(n => n.name === "AdaptationSet"); need(adaptation.length > 0);
    const sets = new Set(), sources = ["SegmentList", "SegmentTemplate"];
    for (const node of adaptation) {
      simple(node, ["id", "contentType", "mimeType", "codecs", "lang", "segmentAlignment", "startWithSAP", "width", "height", "frameRate", "audioSamplingRate"], ["Representation", ...sources]);
      if (own(node.attrs, "id")) { need(!sets.has(node.attrs.id)); sets.add(node.attrs.id); }
      const reps = node.children.filter(n => n.name === "Representation"), inherited = node.children.filter(n => sources.includes(n.name));
      need(reps.length && inherited.length <= 1 && (reps.length === 1 || (!inherited.length && node.attrs.segmentAlignment === "true")));
      const ids = new Set();
      if (inherited.length) segmentSource(inherited[0], length);
      for (const rep of reps) {
        simple(rep, ["id", "bandwidth", "mimeType", "codecs", "width", "height", "frameRate", "audioSamplingRate", "startWithSAP"], sources);
        need(rep.attrs.id && !ids.has(rep.attrs.id) && (rep.attrs.startWithSAP ?? node.attrs.startWithSAP) === "1"); ids.add(rep.attrs.id);
        need(rep.children.length + inherited.length === 1); if (rep.children.length) segmentSource(rep.children[0], length);
      }
    }
  }
  function dash() {
    if (!/^\s*(?:<\?xml[^?]*\?>\s*)?<MPD[\s>]/.test(text.slice(0, 256))) return text;
    const root = xml(), a = root.attrs;
    simple(root, ["xmlns", "xmlns:scte35", "type", "mediaPresentationDuration", "profiles", "minBufferTime", "maxSegmentDuration", "id"], ["Period"]);
    need(root.name === "MPD" && a.xmlns === "urn:mpeg:dash:schema:mpd:2011" && a.type === "static");
    const total = iso(a.mediaPresentationDuration), ids = new Set(), edits = [];
    let original = 0, retained = 0, ads = 0;
    for (const p of root.children) {
      simple(p, ["id", "start", "duration"], ["AdaptationSet", "EventStream"]);
      need(p.attrs.id && !ids.has(p.attrs.id) && iso(p.attrs.start) === original); ids.add(p.attrs.id);
      const length = iso(p.attrs.duration); need(length > 0); original += length;
      mediaNodes(p, length);
      const streams = p.children.filter(n => n.name === "EventStream");
      if (streams.length) {
        need(streams.length === 1 && a["xmlns:scte35"] === "http://www.scte.org/schemas/35/2016"); scteXML(streams[0], length);
        edits.push([p.start, p.end, ""]); ads++;
      } else {
        if (iso(p.attrs.start) !== retained) edits.push([...p.spans.start, isoText(retained)]);
        retained += length;
      }
    }
    need(original === total && retained > 0);
    if (!ads) return text;
    edits.push([...root.spans.mediaPresentationDuration, isoText(retained)]);
    let output = text; for (const [from, to, value] of edits.sort((x, y) => y[0] - x[0])) output = output.slice(0, from) + value + output.slice(to);
    return output;
  }
  try { return kind === "hls" ? hls() : kind === "dash" ? dash() : text; } catch { return text; }
})
