#!/usr/bin/env node
// three-way.mjs — compare re-dump vs raw v3 dump vs merged sdk-full.bin,
// and hunt for the svc-stub-table signature in each image.
//
// Settles: did memory change since v3 (standby re-map), or is the merge wrong?

import {readFileSync} from "node:fs";

const v3 = readFileSync("logs/sdk-dump-2026-12-13-15-0.bin");   // [0, 0x600000)
const full = readFileSync("logs/sdk-full.bin");
const rd = readFileSync("logs/redump-2026-12-13-16-3.bin");
const sidecar = JSON.parse(readFileSync("logs/redump-2026-12-13-16-3.bin.json"));

console.log("v3 size    = 0x" + v3.length.toString(16));
console.log("full size  = 0x" + full.length.toString(16));
console.log("redump size= 0x" + rd.length.toString(16));
console.log("");

// --- merge sanity: v3@X should equal full@X for X in [0,0x600000) ----------
// (sdk-full was built as v3 ++ v4 ++ v5sdkext; verify the v3 portion.)
function cmp(a, aOff, b, bOff, n) {
    let diff = 0;
    for (let i = 0; i < n; i++) if (a[aOff + i] !== b[bOff + i]) diff++;
    return diff;
}
const sanityDiffs = [];
for (const x of [0x1000, 0x94000, 0x140000, 0x157000, 0x16e000, 0x583000]) {
    const n = 0x1000;
    if (x + n <= v3.length && x + n <= full.length) {
        sanityDiffs.push(`v3@0x${x.toString(16)} vs full: ${cmp(v3, x, full, x, n)}/${n} differ`);
    }
}
console.log("=== merge sanity (v3 vs full, same offset) ===");
sanityDiffs.forEach((l) => console.log("  " + l));
console.log("");

// --- three-way at suspect offsets -------------------------------------------
let streamOff = 0;
const segs = sidecar.segments.map((s) => {
    const m = {label: s.label, sdkOff: parseInt(s.sdkOff, 16), size: parseInt(s.size, 16), streamStart: streamOff};
    streamOff += m.size;
    return m;
});

console.log("=== three-way per segment (redump vs v3 vs full) ===");
for (const seg of segs) {
    const rdB = rd.subarray(seg.streamStart, seg.streamStart + seg.size);
    const inV3 = seg.sdkOff + seg.size <= v3.length;
    const v3B = inV3 ? v3.subarray(seg.sdkOff, seg.sdkOff + seg.size) : null;
    const fullB = full.subarray(seg.sdkOff, seg.sdkOff + seg.size);
    const rdVsFull = cmp(Buffer.from(rdB), 0, fullB, 0, seg.size);
    const rdVsV3 = v3B ? cmp(Buffer.from(rdB), 0, v3B, 0, seg.size) : -1;
    const v3VsFull = v3B ? cmp(v3B, 0, fullB, 0, seg.size) : -1;
    console.log(`[${seg.label}] sdk+0x${seg.sdkOff.toString(16)} size=0x${seg.size.toString(16)}`);
    console.log(`   redump vs full : ${rdVsFull}/${seg.size} differ`);
    console.log(`   redump vs v3   : ${rdVsV3 < 0 ? "v3 out of range" : rdVsV3 + "/" + seg.size + " differ"}`);
    console.log(`   v3 vs full     : ${v3VsFull < 0 ? "n/a" : v3VsFull + "/" + seg.size + " differ"}`);
}
console.log("");

// --- svc-table signature hunt ------------------------------------------------
// svc #1 word = 0xd4000021 -> LE bytes 21 00 00 d4
const svc1 = Buffer.from([0x21, 0x00, 0x00, 0xd4]);
const svc2 = Buffer.from([0x41, 0x00, 0x00, 0xd4]); // svc #2
function findAll(buf, pat, limit = 10) {
    const out = [];
    let i = buf.indexOf(pat);
    while (i >= 0 && out.length < limit) { out.push(i); i = buf.indexOf(pat, i + 1); }
    return out;
}
console.log("=== svc #1 (21 00 00 d4) occurrences ===");
console.log("  in full[0x16e000..0x170000]:",
    findAll(full.subarray(0x16e000, 0x170000), svc1).map((o) => "0x" + (0x16e000 + o).toString(16)).join(", ") || "(none)");
console.log("  in redump ctl_svc segment  :",
    findAll(rd.subarray(segs.find((s) => s.label === "ctl_svc").streamStart,
        segs.find((s) => s.label === "ctl_svc").streamStart + 0x2000), svc1).map((o) => "+0x" + o.toString(16)).join(", ") || "(none)");
console.log("  in redump (whole)          :",
    findAll(rd, svc1).map((o) => "+0x" + o.toString(16)).join(", ") || "(none)");
console.log("");

// --- shift detection: does the full svc-table 16B appear in redump? ---------
const fullSvc16 = full.subarray(0x16e330, 0x16e340);
const hits = findAll(rd, fullSvc16, 5);
console.log("=== full@0x16e330 (16B) found in redump at:",
    hits.map((o) => "+0x" + o.toString(16)).join(", ") || "(nowhere — table absent/changed)");
// reverse: redump@0x16e330 16B found in full?
const seg = segs.find((s) => s.label === "ctl_svc");
const rdSvc16 = rd.subarray(seg.streamStart + 0x330, seg.streamStart + 0x340);
const hits2 = findAll(full, rdSvc16, 5);
console.log("=== redump ctl_svc+0x330 (16B) found in full at:",
    hits2.map((o) => "0x" + o.toString(16)).join(", ") || "(nowhere)");
console.log("    redump bytes:", rdSvc16.toString("hex"));
console.log("    full   bytes:", full.subarray(0x16e330, 0x16e340).toString("hex"));
