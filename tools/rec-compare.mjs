// rec-compare.mjs — dump the full 24-byte record for given symbol names.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const STRBASE = 0x7869c8;
const IMG = full.length;

function strAt(o, max = 80) {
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

const targets = process.argv.slice(2);
// scan the table region for records whose name matches
for (let o = 0x6c0000; o + 24 <= 0x7869c8; o += 4) {
    const nameOff = r32(o);
    if (nameOff === 0 || nameOff >= 0x409638) continue;
    const so = STRBASE + nameOff;
    if (so <= 0 || full[so - 1] !== 0) continue;
    const name = strAt(so);
    if (!name) continue;
    if (!targets.some(t => name.includes(t))) continue;
    const flags = r32(o + 4), value = r32(o + 8), vhi = r32(o + 12);
    const A = r32(o + 16), B = r32(o + 20);
    console.log("@0x" + o.toString(16) + "  name=" + JSON.stringify(name));
    console.log("    nameOff=0x" + nameOff.toString(16) + " flags=0x" + flags.toString(16) +
        " value=0x" + value.toString(16) + " vhi=0x" + vhi.toString(16) +
        " A=0x" + A.toString(16) + " B=0x" + B.toString(16));
}