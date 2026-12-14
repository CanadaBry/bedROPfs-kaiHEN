#!/usr/bin/env node
// analyze-base.mjs — find the string-pool base that makes nameOff resolve.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);

// known funcOff -> storage addr (from oracle scan): field0 = r32(addr-8)
const known = {
    F_Socket: 0x159980, F_Bind: 0x159870, F_Listen: 0x159900, F_Accept: 0x159850,
    F_Connect: 0x159890, F_Recv: 0x1597d0, F_Send: 0x159810, F_SockClose: 0x1599d0,
    fopen: 0x56de90, fclose: 0x595b00, commitSaveData: 0xab580, mkdir: 0x94be0,
};
// find storage address of each funcOff in table region, get field0
const recs = [];
for (const [name, fo] of Object.entries(known)) {
    let addr = -1;
    for (let o = 0x6e0000; o < 0x787000; o += 4) {
        if (r32(o) === fo) { addr = o; break; }
    }
    if (addr < 0) { console.log(name + ": NOT FOUND in table"); continue; }
    const field0 = r32(addr - 8);
    const flags = r32(addr - 4);
    recs.push({name, fo, addr, field0, flags});
    console.log(name.padEnd(15) + " funcOff=0x" + fo.toString(16).padStart(7, "0") +
        " @0x" + addr.toString(16) + " field0=0x" + field0.toString(16).padStart(7, "0") +
        " flags=0x" + flags.toString(16));
}

// string validity at base+field0: preceded by 0x00, printable run >=3
function validStr(base, field0) {
    const o = base + field0;
    if (o <= 0 || o >= full.length) return false;
    if (full[o - 1] !== 0) return false;
    let n = 0;
    while (o + n < full.length && n < 200) {
        const c = full[o + n];
        if (c === 0) break;
        if (c < 0x20 || c > 0x7e) return false;
        n++;
    }
    return n >= 3;
}

// brute force base
console.log("\nbase search (validStr count over " + recs.length + " known recs):");
let best = {base: 0, cnt: -1};
for (let base = 0x700000; base <= 0x800000; base += 4) {
    let cnt = 0;
    for (const r of recs) if (validStr(base, r.field0)) cnt++;
    if (cnt > best.cnt) { best = {base, cnt}; if (cnt === recs.length) break; }
}
console.log("  best base = 0x" + best.base.toString(16) + " resolves " + best.cnt + "/" + recs.length);

// print resolved names at best base
console.log("\nresolved names @ base 0x" + best.base.toString(16) + ":");
function strAt(o, max = 90) {
    if (o < 0 || o >= full.length) return null;
    let s = "";
    while (o + s.length < full.length && s.length < max) {
        const c = full[o + s.length];
        if (c === 0) break;
        if (c < 0x20 || c > 0x7e) return null;
        s += String.fromCharCode(c);
    }
    return s;
}
for (const r of recs) {
    console.log("  " + r.name.padEnd(15) + " -> " + JSON.stringify(strAt(best.base + r.field0)));
}