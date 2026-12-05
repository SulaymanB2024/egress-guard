"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const rewrite = vm.runInNewContext(fs.readFileSync(require.resolve("../../browser/core/scriptlets-media.js"), "utf8"), {URL});
const hlsHeader = `#EXTM3U
#EXT-X-VERSION:6
#EXT-X-TARGETDURATION:6
#EXT-X-MEDIA-SEQUENCE:41
#EXT-X-PLAYLIST-TYPE:VOD
#EXT-X-INDEPENDENT-SEGMENTS
`;
const seg = (duration, file) => `#EXTINF:${duration},\n${file}.ts\n`;
const edge = "#EXT-X-DISCONTINUITY\n";
const end = "#EXT-X-ENDLIST\n";
const contentBefore = seg("4.25", "episode/first"), contentAfter = edge + seg(5, "episode/next");
const adverts = edge + "#EXT-X-CUE-OUT:8.5\n" + seg("4.5", "ad/one") + "#EXT-X-CUE-OUT-CONT:4.5/8.5\n" + seg(4, "ad/two") + "#EXT-X-CUE-IN\n";
const markedHls = hlsHeader + contentBefore + adverts + contentAfter + end;
const expectedHls = hlsHeader + contentBefore + contentAfter + end;

test("HLS removes complete positive-duration CUE breaks, retains program segment list and existing resume discontinuity", () => {
  assert.equal(rewrite(markedHls, "hls"), expectedHls);
  assert.equal(rewrite(markedHls.replaceAll("\n", "\r\n"), "hls"), expectedHls.replaceAll("\n", "\r\n"));
  assert.equal(rewrite(markedHls.replace("CUE-OUT:8.5", "CUE-OUT:DURATION=8.500000"), "hls"), expectedHls);
  assert.equal(rewrite(expectedHls, "hls"), expectedHls);
  const pre = hlsHeader + adverts.slice(edge.length) + contentAfter + end;
  assert.equal(rewrite(pre, "hls"), hlsHeader + contentAfter + end);
  const post = hlsHeader + contentBefore + adverts + end;
  assert.equal(rewrite(post, "hls"), hlsHeader + contentBefore + end);
});

test("HLS leaves unmarked media, incomplete breaks, and every playback-sensitive or unknown structure intact", () => {
  const inert = [
    markedHls.replace(/#EXT-X-CUE[^\n]*\n/g, ""), // unmarked ads and title/URI heuristics never acted on
    markedHls.replace("#EXT-X-CUE-IN\n", ""),
    markedHls.replace("#EXT-X-CUE-OUT:8.5\n", ""),
    markedHls.replace("#EXT-X-CUE-OUT:8.5\n", "#EXT-X-CUE-OUT:0\n"),
    markedHls.replace("CUE-OUT:8.5", "CUE-OUT:9"),
    markedHls.replace("CUE-OUT-CONT:4.5/8.5", "CUE-OUT-CONT:4.0/8.5"),
    markedHls.replace("#EXT-X-CUE-IN\n", "#EXT-X-CUE-IN\n#EXT-X-CUE-IN\n"),
    markedHls.replace("#EXT-X-CUE-OUT-CONT:4.5/8.5\n", "#EXT-X-CUE-OUT:4\n"),
    markedHls.replace(adverts, adverts.slice(edge.length)),
    markedHls.replace(contentAfter, contentAfter.slice(edge.length)),
    markedHls.replace("ad/two.ts", "ad/one.ts"),
    markedHls.replace("ad/two.ts", "segment.m4s"),
    markedHls.replace("#EXT-X-PLAYLIST-TYPE:VOD\n", ""),
    markedHls.replace("#EXT-X-PLAYLIST-TYPE:VOD", "#EXT-X-PLAYLIST-TYPE:EVENT"),
    markedHls.replace("#EXT-X-INDEPENDENT-SEGMENTS\n", ""),
    markedHls.replace(end, ""),
    markedHls + "#EXTINF:2,\nmore.ts\n",
    hlsHeader + adverts + end, // no retained media
    hlsHeader + contentBefore + adverts + adverts.replaceAll("ad/", "repeated/") + contentAfter + end,
    ...[
      '#EXT-X-KEY:METHOD=AES-128,URI="key.bin"', '#EXT-X-KEY:METHOD=SAMPLE-AES,URI="key.bin"',
      '#EXT-X-MAP:URI="init.mp4"', "#EXT-X-BYTERANGE:100@300", "#EXT-X-DISCONTINUITY-SEQUENCE:20",
      "#EXT-X-START:TIME-OFFSET=4", '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",URI="audio.m3u8"',
      "#EXT-X-STREAM-INF:BANDWIDTH=1000", "#EXT-X-GAP", "#EXT-X-SKIP:SKIPPED-SEGMENTS=2",
      '#EXT-X-PART:DURATION=0.2,URI="partial.ts"', "#EXT-X-I-FRAMES-ONLY", "#VENDOR-MARKER",
    ].map(tag => markedHls.replace(contentBefore, tag + "\n" + contentBefore)),
  ];
  for (const input of inert) assert.equal(rewrite(input, "hls"), input);
});

const pdt = (s) => `#EXT-X-PROGRAM-DATE-TIME:2026-01-01T00:00:${s}Z\n`;
const datedBefore = pdt("00") + seg(4, "program-a"), datedAd = edge + pdt("04") + seg(4, "pod"), datedAfter = edge + pdt("08") + seg(4, "program-b");
const range = (payload) => `#EXT-X-DATERANGE:${payload}\n`;
const times = 'ID="break",START-DATE="2026-01-01T00:00:04Z"';
const complete = `${times},END-DATE="2026-01-01T00:00:08Z",DURATION=4`;
const expectedDated = hlsHeader + datedBefore + datedAfter + end;
const withRange = (r) => hlsHeader + r + datedBefore + datedAd + datedAfter + end;

test("DATERANGE removes only an explicitly advertising-classified, fully timestamp-mapped range", () => {
  const fixture = withRange(range(complete + ',CLASS="ad-break"'));
  assert.equal(rewrite(fixture, "hls"), expectedDated);
  const cuesAsWell = fixture.replace(datedAd, "#EXT-X-CUE-OUT:4\n" + datedAd + "#EXT-X-CUE-IN\n");
  assert.equal(rewrite(cuesAsWell, "hls"), expectedDated);
  for (const input of [
    withRange(range(complete)), fixture.replace('CLASS="ad-break"', 'CLASS="chapter"'),
    fixture.replace('CLASS="ad-break"', 'CLASS="com.apple.hls.interstitial"'),
    fixture.replace("DURATION=4", "DURATION=3"), fixture.replace("DURATION=4", "PLANNED-DURATION=4"),
    fixture.replace("DURATION=4", "DURATION=4,PLANNED-DURATION=5"),
    fixture.replace('START-DATE="2026-01-01T00:00:04Z"', 'START-DATE="2026-01-01T00:00:05Z"').replace("DURATION=4", "DURATION=3"),
    fixture.replace(pdt("04"), ""), fixture.replace(pdt("08"), pdt("09")), fixture.replace(pdt("08"), pdt("08.001")),
    fixture.replace(range(complete + ',CLASS="ad-break"'), range(complete + ',CLASS="ad-break"').repeat(2)),
    fixture.replace('CLASS="ad-break"', 'CLASS="ad-break",ID="duplicate"'),
    fixture.replace('CLASS="ad-break"', 'CLASS="ad-break",SCTE35-CMD=0xDEADBEEF'),
    fixture.replace(datedAd, datedAd + "#EXT-X-CUE-OUT:4\n").replace(end, "#EXT-X-CUE-IN\n" + end),
    fixture.replace("2026-01-01", "2026-02-30"),
  ]) assert.equal(rewrite(input, "hls"), input);
});

// Synthetic time_signal packets, never copied from a publisher. Only the two ad descriptor types and end-pair
// semantics are intended here. MPEG CRC validates the packet framing; these fixtures do not contain media.
function scteHex({type = 0x30, pts = 360000, duration = 360000, id = 42, upid = [], cancel = false, restricted = false} = {}) {
  const bytes = (n, count) => Array.from({length: count}, (_, i) => Math.floor(n / 256 ** (count - i - 1)) % 256);
  const desc = [67, 85, 69, 73, ...bytes(id, 4), cancel ? 255 : 127,
    0x9f | (restricted ? 0 : 0x20) | (duration !== null ? 0x40 : 0),
    ...(duration !== null ? bytes(duration, 5) : []), upid.length ? 1 : 0, upid.length, ...upid, type, 1, 1];
  const b = [0xfc, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xf0, 5, 6, 0xfe | Math.floor(pts / 2 ** 32), ...bytes(pts, 4), 0, desc.length + 2, 2, desc.length, ...desc];
  b[1] |= Math.floor((b.length + 1) / 256); b[2] = (b.length + 1) % 256;
  let crc = 0xffffffff;
  for (const byte of b) { crc ^= byte << 24; for (let j = 0; j < 8; j++) crc = (crc << 1) ^ ((crc >>> 31) ? 0x04c11db7 : 0); }
  return "0x" + Buffer.from([...b, ...bytes(crc >>> 0, 4)]).toString("hex");
}
const outCue = scteHex(), inCue = scteHex({type: 0x31, pts: 720000, duration: null});
const binaryRange = (out, back) => range(complete + `,SCTE35-OUT=${out},SCTE35-IN=${back}`);

test("DATERANGE SCTE-35 validates ad types, CRC, matching event and duration/PTS, not any splice or opaque marker", () => {
  assert.equal(rewrite(withRange(binaryRange(outCue, inCue)), "hls"), expectedDated);
  const partial = hlsHeader + range(times + `,SCTE35-OUT=${outCue},PLANNED-DURATION=4`) + datedBefore + datedAd + range(complete + `,SCTE35-IN=${inCue}`) + datedAfter + end;
  assert.equal(rewrite(partial, "hls"), expectedDated);
  const malformed = outCue.slice(0, -2) + (outCue.endsWith("00") ? "01" : "00");
  const alternatives = [
    [malformed, inCue], [scteHex({type: 0x10}), inCue], [scteHex({type: 0x34}), inCue],
    [scteHex({cancel: true}), inCue], [scteHex({restricted: true}), inCue], [scteHex({duration: 90000}), inCue],
    [scteHex({id: 9}), inCue], [scteHex({upid: [5]}), inCue], [outCue, scteHex({type: 0x31, pts: 720001, duration: null})],
    [outCue, scteHex({type: 0x33, pts: 720000, duration: null})], [outCue, "0x"],
  ];
  for (const [out, back] of alternatives) { const input = withRange(binaryRange(out, back)); assert.equal(rewrite(input, "hls"), input); }
  const unfinished = withRange(range(times + `,SCTE35-OUT=${outCue},PLANNED-DURATION=4`));
  assert.equal(rewrite(unfinished, "hls"), unfinished);
});

const mpdOpen = `<?xml version="1.0" encoding="UTF-8"?>\n<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:scte35="http://www.scte.org/schemas/35/2016" type="static" mediaPresentationDuration="PT12S">\n`;
const adaptation = (source) => `<AdaptationSet id="video" mimeType="video/mp4" startWithSAP="1"><Representation id="v" bandwidth="100000">${source}</Representation></AdaptationSet>`;
const template = (folder) => `<SegmentTemplate timescale="1" duration="2" media="${folder}/$Number$.m4s" initialization="${folder}/init.mp4"/>`;
const list = (folder) => `<SegmentList timescale="1" duration="2"><Initialization sourceURL="${folder}/init.mp4"/><SegmentURL media="${folder}/first.m4s"/><SegmentURL media="${folder}/second.m4s"/></SegmentList>`;
const timeline = `<SegmentTemplate timescale="1000" presentationTimeOffset="9000" media="resume/$Time$.m4s" initialization="resume/init.mp4"><SegmentTimeline><S t="9000" d="2000" r="1"/></SegmentTimeline></SegmentTemplate>`;
const event = `<EventStream timescale="90000" schemeIdUri="urn:scte:scte35:2013:xml"><Event presentationTime="0" duration="360000"><scte35:SpliceInfoSection protocolVersion="0"><scte35:TimeSignal><scte35:SpliceTime ptsTime="360000"/></scte35:TimeSignal><scte35:SegmentationDescriptor segmentationEventId="42" segmentationEventCancelIndicator="false" segmentationDuration="360000" segmentationTypeId="48" segmentNum="1" segmentsExpected="1"><scte35:SegmentationUpid segmentationUpidType="0" segmentationUpidLength="0"/></scte35:SegmentationDescriptor></scte35:SpliceInfoSection></Event></EventStream>`;
const period = (id, start, source, marker = "") => `<Period id="${id}" start="PT${start}S" duration="PT4S">${marker}${adaptation(source)}</Period>`;
const before = period("program-before", 0, template("first"));
const ad = period("pod-1", 4, template("ad"), event);
const after = period("program-after", 8, list("second"));
const mpd = mpdOpen + before + "\n" + ad + "\n" + after + "\n</MPD>\n";
const expectedMpd = mpdOpen.replace("PT12S", "PT8S") + before + "\n\n" + after.replace('start="PT8S"', 'start="PT4S"') + "\n</MPD>\n";

test("static DASH removes wholly identified ad periods and rebases exact presentation starts/duration, preserving content segment descriptions", () => {
  assert.equal(rewrite(mpd, "dash"), expectedMpd);
  assert.equal(rewrite(mpd.replace(list("second"), timeline), "dash"), expectedMpd.replace(list("second"), timeline));
  assert.equal(rewrite(expectedMpd, "dash"), expectedMpd);
  // Multiple periods of differing duration use exact integer microseconds rather than float accumulation.
  const fractional = mpd.replace('duration="PT4S"', 'duration="PT4.5S"').replace(template("first"), template("first").replace('timescale="1" duration="2"', 'timescale="2" duration="3"'))
    .replace('start="PT4S"', 'start="PT4.5S"').replace('start="PT8S"', 'start="PT8.5S"').replace('mediaPresentationDuration="PT12S"', 'mediaPresentationDuration="PT12.5S"');
  assert.equal(rewrite(fractional, "dash"), fractional.replace(ad.replace('start="PT4S"', 'start="PT4.5S"'), "").replace('start="PT8.5S"', 'start="PT4.5S"').replace('mediaPresentationDuration="PT12.5S"', 'mediaPresentationDuration="PT8.5S"'));
});

test("DASH preserves unmarked/naming-only ads, uncertain SCTE or timing, dynamic, encrypted or dependent periods", () => {
  const controls = [
    mpd.replace(event, "").replace('id="pod-1"', 'id="ad-1"'),
    mpd.replace('segmentationTypeId="48"', 'segmentationTypeId="52"'), // opportunity, not confirmed ads
    mpd.replace('segmentationTypeId="48"', 'segmentationTypeId="16"'), // program start, not ads
    mpd.replace('segmentationEventCancelIndicator="false"', 'segmentationEventCancelIndicator="true"'),
    mpd.replace('segmentationDuration="360000"', 'segmentationDuration="90000"'),
    mpd.replace('presentationTime="0"', 'presentationTime="1"'),
    mpd.replace('<scte35:TimeSignal>', '<scte35:SpliceInsert>').replace('</scte35:TimeSignal>', '</scte35:SpliceInsert>'),
    mpd.replace('<scte35:SegmentationUpid ', '<scte35:DeliveryRestrictions/><scte35:SegmentationUpid '),
    mpd.replace("</EventStream>", "</EventStream>" + event),
    mpd.replace('type="static"', 'type="dynamic"'), mpd.replace('start="PT8S"', 'start="PT9S"'),
    mpd.replace('start="PT8S"', 'start="PT7S"'), mpd.replace(' duration="PT4S"', ''), mpd.replace('mediaPresentationDuration="PT12S"', 'mediaPresentationDuration="PT13S"'),
    mpd.replace('startWithSAP="1"', 'startWithSAP="0"'), mpd.replace('duration="2"', 'duration="3"'),
    mpd.replace('media="first/$Number$.m4s"', 'media="first/$Time$.m4s"'),
    mpd.replace(list("second"), timeline.replace('r="1"', 'r="-1"')),
    mpd.replace(list("second"), timeline.replace('t="9000"', 't="9001"')),
    mpd.replace(list("second"), timeline.replace('d="2000"', 'd="1999"')),
    mpd.replace('<Representation id="v" bandwidth="100000">', '<Representation id="v" bandwidth="100000"><ContentProtection schemeIdUri="drm"/>'),
    mpd.replace('<AdaptationSet id="video"', '<AdaptationSet id="video" xlink:href="/asset"'),
    mpd.replace('<AdaptationSet id="video"', '<AdaptationSet id="video"').replace('<Representation', '<SupplementalProperty schemeIdUri="urn:mpeg:dash:period-continuity:2015" value="x"/><Representation'),
    mpd.replace('<SegmentURL media="second/first.m4s"/>', '<SegmentURL media="second/first.m4s" mediaRange="100-200"/>'),
    mpd.replace('type="static"', 'type="static" type="static"'), mpd.replace('</MPD>', '</P>'),
    mpd.replace('http://www.scte.org/schemas/35/2016', 'urn:bogus'),
    mpd.replace('<?xml version="1.0" encoding="UTF-8"?>', '<!DOCTYPE MPD SYSTEM "https://example.invalid/x">'),
    mpd + 'trailing', mpd.replace('first/init.mp4', 'first/init.mp4?a=1&amp;b=2'),
    mpdOpen.replace('PT12S', 'PT4S') + ad.replace('start="PT4S"', 'start="PT0S"') + '</MPD>',
  ];
  for (const input of controls) assert.equal(rewrite(input, "dash"), input);
});

test("media rewriter has no generic JSON/HTML mode, obeys bounds and is unchanged for wrong format", () => {
  for (const input of ["", "{}", "<html>ad</html>", "#EXTM3U\n" + "a".repeat(512 * 1024), null, {ad: true}]) {
    assert.equal(rewrite(input, "hls"), input); assert.equal(rewrite(input, "dash"), input);
  }
  assert.equal(rewrite(markedHls, "dash"), markedHls);
  assert.equal(rewrite(mpd, "hls"), mpd);
  assert.equal(rewrite(markedHls, "json"), markedHls);
});
