#!/usr/bin/env node
// extract-symbols.mjs — extract the full SDK symbol table from sdk-full.bin.
// Record model (24 bytes): {u32 nameOff, u32 flags, u32 valueLo, u32 valueHi, u32 A, u32 B}
// nameOff is relative to string base STRBASE; value is the code/data offset.
import {readFileSync, writeFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const r64 = (o) => full.readBigUInt64LE(o);
const STRBASE = 0x7869c8;
const IMG = full.length; // 0xB90000

// valid string at offset o (null-terminated, printable, >=1 char)
function isStr(o) {
    if (o <= 0 || o >= IMG) return false;
    if (full[o - 1] !== 0) return false;
    let n = 0;
    while (o + n < IMG && n < 300) {
        const c = full[o + n];
        if (c === 0) return n >= 1;
        if (c < 0x20 || c > 0x7e) return false;
        n++;
    }
    return n >= 1;
}
function strAt(o, max = 120) {
    let s = "";
    while (o + s.length < IMG && s.length < max) {
        const c = full[o + s.length];
        if (c === 0) break;
        if (c < 0x20 || c > 0x7e) return null;
        s += String.fromCharCode(c);
    }
    return s;
}
// record validity at o
function recValid(o) {
    if (o + 24 > IMG) return false;
    const nameOff = r32(o);
    const flags = r32(o + 4);
    const value = r32(o + 8);
    const vhi = r32(o + 12);
    if (vhi !== 0) return false;
    if (nameOff >= 0x409638) return false;      // beyond strtab
    if (!isStr(STRBASE + nameOff)) return false;
    if (value >= IMG && value !== 0) return false;
    if (flags === 0) return false;
    return true;
}

// find start S: S ≡ 0x7749b0 (mod 24), walk forward, maximize valid run ending near STRBASE
const anchor = 0x7749b0;
const rem = ((anchor % 24) + 24) % 24;
let best = {S: 0, count: 0, end: 0};
for (let S = 0x6c0000 + ((rem - (0x6c0000 % 24)) + 24) % 24; S < 0x6e4000; S += 24) {
    let o = S, count = 0, invalid = 0, end = S;
    while (o + 24 <= IMG && invalid < 5) {
        if (recValid(o)) { count++; end = o + 24; invalid = 0; }
        else invalid++;
        o += 24;
    }
    if (count > best.count) best = {S, count, end};
    if (best.count > 20000) break; // found the big table
}
console.log("table start S = 0x" + best.S.toString(16) + "  valid records = " + best.count + "  end = 0x" + best.end.toString(16));
if (best.end < STRBASE - 64) {
    console.log("WARNING: table end 0x" + best.end.toString(16) + " is well below STRBASE 0x" + STRBASE.toString(16));
}

// extract all records from S to end
const symbols = [];       // {name, off, flags, nameOff}
const byName = new Map();
const flagsHist = new Map();
let o = best.S;
while (o + 24 <= best.end) {
    const nameOff = r32(o);
    const flags = r32(o + 4);
    const value = r32(o + 8);
    const name = strAt(STRBASE + nameOff);
    if (name !== null) {
        symbols.push({name, off: value, flags, nameOff, rec: o});
        if (!byName.has(name)) byName.set(name, []);
        byName.get(name).push(value);
    }
    flagsHist.set(flags, (flagsHist.get(flags) || 0) + 1);
    o += 24;
}
console.log("extracted symbols:", symbols.length, " unique names:", byName.size);
console.log("\nflags histogram:");
for (const [f, c] of [...flagsHist.entries()].sort((a, b) => b[1] - a[1])) {
    console.log("  0x" + f.toString(16).padStart(6, "0") + " x" + c);
}

// save
writeFileSync("logs/symbols.json", JSON.stringify(symbols.map(s => ({name: s.name, off: s.off, flags: s.flags})), null, 0));
writeFileSync("logs/symbols.tsv", symbols.map(s => "0x" + s.off.toString(16).padStart(8, "0") + "\t0x" + s.flags.toString(16) + "\t" + s.name).join("\n") + "\n");
console.log("\nsaved logs/symbols.json + logs/symbols.tsv");

// --- search for civfs targets --------------------------------------------
console.log("\n=== civfs target search ===");
const targets = [
    ["GetSystemTick", /GetSystemTick/],
    ["SleepThread", /SleepThread/],
    ["FindMount/detail::Find", /detail4Find|FindMount|4FindE/],
    ["sm::Initialize", /2sm10Initialize|InitializeHipc|sm.*Initialize/],
    ["sm::GetService", /2sm.*GetService|ConnectToHipc|GetService/],
    ["sm::Finalize", /2sm.*Finalize|FinalizeHipc/],
    ["CloseHandle", /CloseHandle/],
    ["WaitForAddress", /WaitForAddress/],
    ["SignalToAddress", /SignalToAddress/],
    ["CreateThread", /CreateThread/],
    ["StartThread", /StartThread/],
    ["ExitThread", /ExitThread/],
    ["GetThreadPriority", /GetThreadPriority/],
    ["GetThreadCoreMask", /GetThreadCoreMask/],
    ["SetThreadCoreMask", /SetThreadCoreMask/],
    ["WaitSynchronization", /WaitSynchronization|WaitSync/],
    ["memset", /^memset|6memset/],
    ["memcpy", /^memcpy|6memcpy/],
    ["SendDispatcher/IPC", /Dispatcher|SendRequest|sendDispatcher/],
    ["ThreadManager", /ThreadManager|threadManager/],
    ["fs::Commit", /2fs6Commit/],
    ["fs::Open/Read/Write", /2fs(4Open|8Read|9Write|7ReadFi)/],
];
for (const [label, re] of targets) {
    const hits = symbols.filter(s => re.test(s.name));
    console.log("\n[" + label + "] " + hits.length + " hits:");
    for (const h of hits.slice(0, 12)) {
        console.log("   0x" + h.off.toString(16).padStart(8, "0") + " flags=0x" + h.flags.toString(16) + "  " + h.name);
    }
}