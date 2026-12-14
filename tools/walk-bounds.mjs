#!/usr/bin/env node
// walk-bounds.mjs — find the contiguous symbol-table extent around the anchor.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const STRBASE = 0x7869c8;
const IMG = full.length;

function strAt(o) {
    if (o < 0 || o >= IMG) return null;
    let s = "";
    while (o + s.length < IMG && s.length < 200) {
        const c = full[o + s.length];
        if (c === 0) break;
        if (c < 0x20 || c > 0x7e) return null;
        s += String.fromCharCode(c);
    }
    return s.length ? s : null;
}
function recValid(o) {
    if (o < 0 || o + 24 > IMG) return false;
    const nameOff = r32(o), flags = r32(o + 4), value = r32(o + 8), vhi = r32(o + 12);
    if (vhi !== 0 || flags === 0) return false;
    if (nameOff >= 0x409638) return false;
    if (value >= IMG) return false;
    return strAt(STRBASE + nameOff) !== null;
}

const anchor = 0x7749b0;
// walk backward
let start = anchor, badRun = 0;
while (start - 24 >= 0 && badRun < 8) {
    if (recValid(start - 24)) { start -= 24; badRun = 0; } else badRun++;
}
start += 24; // last valid
// walk forward
let end = anchor + 24, badRun2 = 0;
while (end + 24 <= IMG && badRun2 < 8) {
    if (recValid(end)) { end += 24; badRun2 = 0; } else badRun2++;
}
console.log("table start = 0x" + start.toString(16));
console.log("table end   = 0x" + end.toString(16) + "  (STRBASE=0x" + STRBASE.toString(16) + ")");
console.log("span = 0x" + (end - start).toString(16) + "  = " + ((end - start) / 24).toFixed(1) + " records");
// show first/last few records
console.log("\nfirst records:");
for (let o = start; o < start + 24 * 4; o += 24) {
    console.log("  @0x" + o.toString(16) + " val=0x" + r32(o + 8).toString(16).padStart(7, "0") + "  " + JSON.stringify(strAt(STRBASE + r32(o))));
}
console.log("last records:");
for (let o = end - 24 * 4; o < end; o += 24) {
    console.log("  @0x" + o.toString(16) + " val=0x" + r32(o + 8).toString(16).padStart(7, "0") + "  " + JSON.stringify(strAt(STRBASE + r32(o))));
}