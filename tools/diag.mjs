#!/usr/bin/env node
// diag.mjs — walk outward from the known F_Socket record to learn the true layout.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const STRBASE = 0x7869c8;
const IMG = full.length;

function strAt(o, max = 60) {
    if (o < 0 || o >= IMG) return null;
    let s = "";
    while (o + s.length < IMG && s.length < max) {
        const c = full[o + s.length];
        if (c === 0) break;
        if (c < 0x20 || c > 0x7e) return null;
        s += String.fromCharCode(c);
    }
    return s.length ? s : null;
}
// is it a printable run (no preceding-null requirement)?
function printable(o) {
    const s = strAt(o);
    return s !== null && s.length >= 1;
}
function precededByNull(o) { return o > 0 && full[o - 1] === 0; }

const anchor = 0x7749b0;
console.log("=== forward from 0x7749b0, stride 24, 16 records ===");
for (let k = 0; k < 16; k++) {
    const o = anchor + k * 24;
    const nameOff = r32(o), flags = r32(o + 4), value = r32(o + 8), vhi = r32(o + 12);
    const so = STRBASE + nameOff;
    const nm = strAt(so);
    console.log("  +" + k.toString().padStart(2) + " @0x" + o.toString(16) +
        " nameOff=0x" + nameOff.toString(16).padStart(6, "0") +
        " flags=0x" + flags.toString(16).padStart(6, "0") +
        " val=0x" + value.toString(16).padStart(7, "0") +
        " vhi=0x" + vhi.toString(16) +
        " prevNull=" + precededByNull(so) +
        " name=" + JSON.stringify(nm));
}
console.log("\n=== backward from 0x7749b0, stride 24, 16 records ===");
for (let k = 1; k <= 16; k++) {
    const o = anchor - k * 24;
    const nameOff = r32(o), flags = r32(o + 4), value = r32(o + 8), vhi = r32(o + 12);
    const so = STRBASE + nameOff;
    const nm = strAt(so);
    console.log("  -" + k.toString().padStart(2) + " @0x" + o.toString(16) +
        " nameOff=0x" + nameOff.toString(16).padStart(6, "0") +
        " flags=0x" + flags.toString(16).padStart(6, "0") +
        " val=0x" + value.toString(16).padStart(7, "0") +
        " vhi=0x" + vhi.toString(16) +
        " prevNull=" + precededByNull(so) +
        " name=" + JSON.stringify(nm));
}