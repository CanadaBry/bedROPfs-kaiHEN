#!/usr/bin/env node
// analyze-sdk.mjs — merge v3+v4+v5 dumps into one image, scan new region.
//
// Inputs:
//   logs/sdk-dump-2026-12-13-15-0.bin  sdk [0x000000, 0x600000)   (v3)
//   logs/sdk-dump2-2026-12-13-15-1.bin sdk [0x600000, 0x680000)   (v4)
//   logs/sdk-dump3-2026-12-13-15-2.bin main [0,0x10000) + sdk [0x680000,0xB90000) (v5)
// Output:
//   logs/sdk-full.bin            0xB90000-byte merged image
//   logs/main-neighborhood.bin  64 KiB at main_base
import {readFileSync, writeFileSync} from "node:fs";
const fs = {readFileSync, writeFileSync};
const v3 = fs.readFileSync("logs/sdk-dump-2026-12-13-15-0.bin");
const v4 = fs.readFileSync("logs/sdk-dump2-2026-12-13-15-1.bin");
const v5 = fs.readFileSync("logs/sdk-dump3-2026-12-13-15-2.bin");
const full = Buffer.alloc(0xB90000);
v3.copy(full, 0x0);
v4.copy(full, 0x600000);
v5.copy(full, 0x680000, 0x10000, 0x590000);
fs.writeFileSync("logs/sdk-full.bin", full);
fs.writeFileSync("logs/main-neighborhood.bin", v5.subarray(0, 0x10000));
console.log("merged sdk-full.bin:", "0x" + full.length.toString(16));

const r32 = (o) => full.readUInt32LE(o);

function stringsOf(lo, hi, minLen = 8) {
    const out = [];
    let cur = "", start = 0;
    for (let i = lo; i < hi; i++) {
        const c = full[i];
        if (c >= 0x20 && c <= 0x7e) { if (cur === "") start = i; cur += String.fromCharCode(c); }
        else { if (cur.length >= minLen) out.push([start, cur]); cur = ""; }
    }
    if (cur.length >= minLen) out.push([start, cur]);
    return out;
}

// --- 1. strings in NEW region [0x680000, 0xB90000) ------------------------
const strs = stringsOf(0x680000, 0xB90000);
console.log("\n[1] strings >=8 chars in [0x680000,0xB90000):", strs.length);
const interesting = strs.filter(([, s]) =>
    /nn::|_ZN|fsp|sm:|fs:|ns:|srv|Sdk|sdk|version|Version|thread|Thread|handle|Handle|service|Service|mount|Mount|save|Save|core|Core|os::|hos|bss|err|Err/.test(s));
console.log("    interesting:", interesting.length);
for (const [o, s] of interesting.slice(0, 50)) {
    console.log("    +0x" + o.toString(16).padStart(7, "0") + ": " + JSON.stringify(s.slice(0, 90)));
}

// --- 2. MOD0 record targets -----------------------------------------------
console.log("\n[2] MOD0 u32-table targets (first 8 words each):");
for (const off of [0x50531c, 0x521fe4, 0x5f050c, 0x3ad678, 0x3ed2ac, 0x521fec, 0x4cbfe4, 0x518fe4, 0x4cb150, 0x4cb174]) {
    const words = [];
    for (let i = 0; i < 8; i++) words.push("0x" + r32(off + i * 4).toString(16));
    let asc = "";
    for (let i = 0; i < 32; i++) { const b = full[off + i]; asc += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "."; }
    console.log("    +0x" + off.toString(16).padStart(7, "0") + ": " + words.join(" ") + "  |" + asc + "|");
}

// --- 3. record table at 0x663060: walk + targets --------------------------
console.log("\n[3] record table @0x663060 walk (raw u32s, 24 records = 96 words):");
const recs = [];
{
    let off = 0x663060;
    for (let n = 0; n < 24; n++) {
        const q = [];
        for (let k = 0; k < 6; k++) q.push(r32(off + k * 4));
        recs.push([off, q]);
        off += 24;
    }
}
for (const [off, q] of recs) {
    console.log("    +0x" + off.toString(16).padStart(7, "0") + ": " + q.map(x => "0x" + x.toString(16)).join(" "));
}
console.log("    targets (u32 #1 of each 24B rec):");
for (const [off, q] of recs) {
    const t = q[0];
    if (t === 0 || t >= 0xB90000) { console.log("      +0x" + off.toString(16) + ": target 0x" + t.toString(16) + " OUT OF RANGE"); continue; }
    let asc = "";
    for (let i = 0; i < 24; i++) { const b = full[t + i]; asc += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "."; }
    const words = [];
    for (let i = 0; i < 6; i++) words.push("0x" + r32(t + i * 4).toString(16));
    console.log("      -> +0x" + t.toString(16).padStart(7, "0") + ": " + words.join(" ") + "  |" + asc + "|");
}

// --- 4. SVC scan (correct unsigned masks) ---------------------------------
console.log("\n[4] SVC instructions over full image:");
const svcNums = new Map();
let svcTotal = 0;
for (let i = 0; i + 4 <= full.length; i += 4) {
    const w = r32(i);
    if (((w & 0xffe0001f) >>> 0) === 0xd4000001) {
        svcTotal++;
        const n = (w >>> 5) & 0xffff;
        svcNums.set(n, (svcNums.get(n) || 0) + 1);
    }
}
console.log("    total SVC:", svcTotal, " distinct numbers:", svcNums.size);
const sorted = [...svcNums.entries()].sort((a, b) => b[1] - a[1]);
for (const [n, c] of sorted.slice(0, 30)) console.log("      SVC 0x" + n.toString(16).padStart(4, "0") + " x" + c);

// --- 5. main neighborhood ---------------------------------------------------
const mn = v5.subarray(0, 0x10000);
console.log("\n[5] main_base neighborhood (64 KiB):");
console.log("    head u32s:", [...Array(8)].map((_, i) => "0x" + mn.readUInt32LE(i * 4).toString(16)).join(" "));
let mstr = [], mcur = "", mstart = 0;
for (let i = 0; i < mn.length; i++) {
    const c = mn[i];
    if (c >= 0x20 && c <= 0x7e) { if (mcur === "") mstart = i; mcur += String.fromCharCode(c); }
    else { if (mcur.length >= 6) mstr.push([mstart, mcur]); mcur = ""; }
}
console.log("    strings>=6:", mstr.length);
for (const [o, s] of mstr.slice(0, 25)) console.log("      +0x" + o.toString(16).padStart(5, "0") + ": " + JSON.stringify(s.slice(0, 80)));