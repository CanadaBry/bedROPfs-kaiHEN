#!/usr/bin/env node
// scan-all-symbols.mjs — collect every valid symbol record in the table region.
import {readFileSync, writeFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const STRBASE = 0x7869c8;
const IMG = full.length;

function strAt(o, max = 200) {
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
// record at o: {nameOff, flags, value, vhi}. Require preceding-null string.
function recAt(o) {
    if (o < 0 || o + 24 > IMG) return null;
    const nameOff = r32(o), flags = r32(o + 4), value = r32(o + 8), vhi = r32(o + 12);
    if (vhi !== 0 || flags === 0) return null;
    if (nameOff === 0 || nameOff >= 0x409638) return null;
    const so = STRBASE + nameOff;
    if (so <= 0 || full[so - 1] !== 0) return null;   // must start at a string boundary
    const name = strAt(so);
    if (name === null) return null;
    if (value >= IMG) return null;
    return {name, value, flags, nameOff, rec: o};
}

const LO = 0x680000, HI = 0x7869c8;
const found = [];
const byName = new Map();
for (let o = LO; o + 24 <= HI; o += 4) {
    const r = recAt(o);
    if (r) {
        found.push(r);
        if (!byName.has(r.name)) byName.set(r.name, new Set());
        byName.get(r.name).add(r.value);
    }
}
console.log("valid records collected:", found.length, " unique names:", byName.size);

// save full list
writeFileSync("logs/symbols-all.tsv",
    found.map(r => "0x" + r.value.toString(16).padStart(8, "0") + "\t0x" + r.flags.toString(16).padStart(6, "0") + "\t" + r.name).join("\n") + "\n");
console.log("saved logs/symbols-all.tsv");

// --- target search ---------------------------------------------------------
const targets = [
    ["GetSystemTick", /GetSystemTick/],
    ["SleepThread", /SleepThread/],
    ["detail::Find / FindMount", /detail4Find|FindMount/],
    ["sm Initialize", /sm10Initialize|InitializeHipc|2sm.*Init/],
    ["sm GetService", /ConnectToHipc|GetService|2sm.*Service/],
    ["sm Finalize", /FinalizeHipc|2sm.*Final/],
    ["CloseHandle", /CloseHandle/],
    ["WaitForAddress", /WaitForAddress/],
    ["SignalToAddress", /SignalToAddress/],
    ["CreateThread", /CreateThread/],
    ["StartThread", /StartThread/],
    ["ExitThread", /ExitThread/],
    ["GetThreadPriority", /GetThreadPriority/],
    ["GetThreadCoreMask", /GetThreadCoreMask/],
    ["SetThreadCoreMask", /SetThreadCoreMask/],
    ["WaitSynchronization", /WaitSynchronization/],
    ["memset", /memset/],
    ["memcpy", /memcpy/],
    ["memmove", /memmove/],
    ["Dispatcher/IPC send", /Dispatcher|SendSyncRequest|sendRequest/],
    ["ThreadManager", /ThreadManager/],
    ["fs::Commit", /fs6Commit/],
    ["fs::Open", /fs4OpenE|fs4Open/],
    ["fs::Read", /fs4ReadE|fs5ReadE/],
    ["fs::Write", /fs5WriteE|fs9WriteE/],
];
for (const [label, re] of targets) {
    const hits = found.filter(r => re.test(r.name));
    // dedupe by name
    const seen = new Set();
    const uniq = hits.filter(r => (seen.has(r.name) ? false : (seen.add(r.name), true)));
    console.log("\n[" + label + "] " + uniq.length + " unique:");
    for (const h of uniq.slice(0, 10)) {
        console.log("   0x" + h.value.toString(16).padStart(8, "0") + " flags=0x" + h.flags.toString(16) + "  " + h.name.slice(0, 90));
    }
}