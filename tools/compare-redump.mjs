#!/usr/bin/env node
// compare-redump.mjs — diff a targeted re-dump against logs/sdk-full.bin.
//
// Usage: node tools/compare-redump.mjs <redump.bin>
//
// For each segment: count matching vs differing bytes, report the first
// differing sdk offset, and hexdump both images around it. Then specifically
// re-check the exact suspect symbol offsets.

import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const redumpPath = process.argv[2];
if (!redumpPath) {
    console.error("usage: node tools/compare-redump.mjs <redump.bin>");
    process.exit(2);
}
const full = readFileSync(path.join(__dirname, "..", "logs", "sdk-full.bin"));
const rd = readFileSync(redumpPath);
const sidecar = JSON.parse(readFileSync(redumpPath + ".json", "utf8"));

console.log("re-dump sdk_base =", sidecar.sdkBase, " main_base =", sidecar.mainBase);
console.log("full image size  = 0x" + full.length.toString(16));
console.log("re-dump size     = 0x" + rd.length.toString(16), "(expected 0x" +
    parseInt(sidecar.total).toString(16) + ")");
console.log("");

// Reconstruct segment file offsets in the re-dump stream.
let streamOff = 0;
const segMap = sidecar.segments.map((s) => {
    const off = parseInt(s.sdkOff, 16);
    const size = parseInt(s.size, 16);
    const m = {label: s.label, sdkOff: off, size, streamStart: streamOff};
    streamOff += size;
    return m;
});

function hexdump(buf, baseAddr, len) {
    const lines = [];
    for (let i = 0; i < len; i += 16) {
        const slice = buf.subarray(i, Math.min(i + 16, len));
        const hex = [...slice].map(b => b.toString(16).padStart(2, "0")).join(" ");
        lines.push("  +0x" + (baseAddr + i).toString(16).padStart(7, "0") + ": " + hex);
    }
    return lines.join("\n");
}

let anyDiff = false;
for (const seg of segMap) {
    const rdBytes = rd.subarray(seg.streamStart, seg.streamStart + seg.size);
    const fullBytes = full.subarray(seg.sdkOff, seg.sdkOff + seg.size);
    let diff = 0;
    let firstDiff = -1;
    for (let i = 0; i < seg.size; i++) {
        if (rdBytes[i] !== fullBytes[i]) {
            if (firstDiff < 0) firstDiff = i;
            diff++;
        }
    }
    const status = diff === 0 ? "MATCH" : "DIFF";
    if (diff !== 0) anyDiff = true;
    console.log(`[${status}] ${seg.label.padEnd(12)} sdk+0x${seg.sdkOff.toString(16)} ` +
        `size=0x${seg.size.toString(16)}  differing=${diff}/${seg.size}` +
        (firstDiff >= 0 ? `  firstDiff=+0x${(seg.sdkOff + firstDiff).toString(16)}` : ""));
    if (firstDiff >= 0) {
        const lo = Math.max(0, firstDiff - 16);
        console.log("    full   :");
        console.log(hexdump(fullBytes, seg.sdkOff + lo, 48));
        console.log("    re-dump:");
        console.log(hexdump(rdBytes, seg.sdkOff + lo, 48));
    }
}

console.log("\n=== exact suspect-offset byte check (full vs re-dump) ===");
const suspects = [
    ["memcpy          ", 0x583770],
    ["memset          ", 0x583a40],
    ["socket::Socket  ", 0x159980],
    ["GetSystemTick   ", 0x140db0],
    ["SleepThread     ", 0x140c70],
    ["SM_Initialize   ", 0x158dc0],
    ["SM_Finalize     ", 0x158df0],
    ["SM_GetService   ", 0x158f40],
    ["SendSyncRequest ", 0x157df0],
    ["fs::detail::Find", 0xae940],
    ["mkdir (control) ", 0x94be0],
    ["commitSaveData  ", 0xab580],
    ["svc stub #1     ", 0x16e330],
];
for (const [name, off] of suspects) {
    // find which segment covers it
    const seg = segMap.find(s => off >= s.sdkOff && off < s.sdkOff + s.size);
    if (!seg) { console.log(`${name} @0x${off.toString(16)}: NOT in re-dump range`); continue; }
    const idx = seg.streamStart + (off - seg.sdkOff);
    const same = rd.compare(full, off, off + 4, idx, idx + 4) === 0;
    const fullW = full.readUInt32LE(off).toString(16).padStart(8, "0");
    const rdW = rd.readUInt32LE(idx).toString(16).padStart(8, "0");
    console.log(`${name} @0x${off.toString(16)}: ${same ? "SAME" : "DIFF"}  full=0x${fullW}  redump=0x${rdW}`);
}

console.log("\n" + (anyDiff
    ? ">>> DIVERGENCE CONFIRMED: re-dump differs from sdk-full.bin."
    : ">>> NO DIFFERENCE: re-dump matches sdk-full.bin (dump bytes were correct)."));