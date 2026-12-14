#!/usr/bin/env node
// analyze-recs.mjs — dissect the {X, 0x20012, FUNC, 0} record structure.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const STRPOOL = 0x787000;

function strAt(o, max = 48) {
    if (o < 0 || o >= full.length) return null;
    let s = "";
    while (o + s.length < full.length && s.length < max) {
        const c = full[o + s.length];
        if (c === 0) break;
        if (c < 0x20 || c > 0x7e) return null;
        s += String.fromCharCode(c);
    }
    return s.length >= 2 ? s : null;
}

// --- 1. hexdump around F_Socket and F_Bind --------------------------------
function dump(lo, hi, label) {
    console.log("\n[" + label + "] u32 dump 0x" + lo.toString(16) + "..0x" + hi.toString(16));
    for (let o = lo; o < hi; o += 16) {
        const w = [];
        for (let k = 0; k < 4; k++) w.push("0x" + r32(o + k * 4).toString(16).padStart(8, "0"));
        let asc = "";
        for (let k = 0; k < 16; k++) { const b = full[o + k]; asc += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "."; }
        console.log("  +0x" + o.toString(16).padStart(6, "0") + ": " + w.join(" ") + "  |" + asc + "|");
    }
}
dump(0x774960, 0x774a40, "F_Socket region");
dump(0x70d9d0, 0x70dab0, "F_Bind region");

// --- 2. what is X? test interpretations -----------------------------------
console.log("\n[2] X-field interpretation tests:");
const samples = [
    ["F_Socket", 0x44f64, 0x159980], ["F_Bind", 0x44ad2, 0x159870],
    ["fopen", 0xc5cd, 0x56de90], ["commitSaveData", 0x1ead7, 0xab580],
    ["F_Recv", 0x44857, 0x1597d0], ["mkdir", 0x18275, 0x94be0],
];
for (const [name, X, func] of samples) {
    const absStr = strAt(X);
    const relStr = strAt(STRPOOL + X);
    // code check at X: is first word a plausible instruction?
    const w = r32(X);
    console.log("  " + name.padEnd(15) + " X=0x" + X.toString(16).padStart(7, "0") +
        " absStr=" + JSON.stringify(absStr) +
        " relStr(+0x787000)=" + JSON.stringify(relStr) +
        " word@X=0x" + w.toString(16));
}

// --- 3. scan for 0x20012 marker; FUNC = word after ------------------------
console.log("\n[3] marker scan: r32(o)==0x20012, candidate func=r32(o+4):");
let markerCount = 0, validFunc = 0;
const funcVals = [];
for (let o = 0; o + 8 <= full.length; o += 4) {
    if (r32(o) === 0x20012) {
        markerCount++;
        const f = r32(o + 4);
        if (f > 0 && f < 0x680000 && (f & 3) === 0) { validFunc++; funcVals.push([o, f]); }
    }
}
console.log("  markers:", markerCount, " with plausible func:", validFunc);
// distribution of marker positions
if (funcVals.length) {
    console.log("  first markers:", funcVals.slice(0, 6).map(([o, f]) => "+0x" + o.toString(16) + "(f=0x" + f.toString(16) + ")").join(", "));
    console.log("  last markers: ", funcVals.slice(-6).map(([o, f]) => "+0x" + o.toString(16) + "(f=0x" + f.toString(16) + ")").join(", "));
    // spacing histogram
    const spacings = new Map();
    for (let i = 1; i < funcVals.length; i++) {
        const d = funcVals[i][0] - funcVals[i - 1][0];
        spacings.set(d, (spacings.get(d) || 0) + 1);
    }
    const top = [...spacings.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
    console.log("  top spacings between markers:", top.map(([d, c]) => d + "x" + c).join(", "));
}

// --- 4. does the record before a known func contain a name string? ---------
// For F_Socket record start = marker-4. Check strings near record start and
// at (recordStart & 0xffff) style offsets. Also check if X indexes a name table.
console.log("\n[4] around F_Socket record (start +0x7749b0), look for name refs:");
{
    const rs = 0x7749b0;
    for (let d = -64; d <= 64; d += 4) {
        const o = rs + d;
        const s = strAt(o);
        if (s) console.log("    str @+0x" + o.toString(16) + " (rec" + (d >= 0 ? "+" : "") + d + "): " + JSON.stringify(s));
    }
}