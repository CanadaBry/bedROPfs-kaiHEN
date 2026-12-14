#!/usr/bin/env node
// analyze-symtab.mjs — hunt the symbol/name->offset machinery in sdk-full.bin.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);

// --- 1. targeted substring search -----------------------------------------
function findSub(needle, limit = 8) {
    const out = [];
    const n = Buffer.from(needle, "ascii");
    let i = full.indexOf(n);
    while (i !== -1 && out.length < limit) { out.push(i); i = full.indexOf(n, i + 1); }
    return out;
}
console.log("[1] targeted symbol/string search:");
for (const s of ["_ZN2nn", "GetSystemTick", "SleepThread", "CreateThread", "StartThread",
    "ExitThread", "WaitSynchronization", "SignalWaitSynchronization", "InterruptEvent",
    "CloseHandle", "SendSyncRequest", "ReplyAndReceive", "ControlMemory", "QueryMemory",
    "fsp-srv", "fsp:srv", "sm:", "fs:", "ns:", "IFileSystem", "OpenFile", "ReadFile",
    "WriteFile", "Mount", "socket", "bind", "listen", "accept", "connect", "fopen",
    "fwrite", "fclose", "mkdir", "commitSaveData"]) {
    const hits = findSub(s, 6);
    if (hits.length) console.log("    " + JSON.stringify(s) + ": " + hits.map(o => "+0x" + o.toString(16)).join(", "));
    else console.log("    " + JSON.stringify(s) + ": --");
}

// --- 2. string pool bounds -------------------------------------------------
// find densest 64KiB window of printable+0x00 content
let best = {score: -1, off: 0};
for (let b = 0x680000; b + 0x10000 <= full.length; b += 0x1000) {
    let pr = 0;
    for (let i = b; i < b + 0x1000; i++) {
        const c = full[i];
        if ((c >= 0x20 && c <= 0x7e) || c === 0) pr++;
    }
    if (pr > best.score) { best = {score: pr, off: b}; }
}
console.log("\n[2] densest printable 4KiB window: +0x" + best.off.toString(16) + " (" + best.score + "/4096)");
// walk strings from there
{
    let i = best.off, count = 0, first = -1, last = -1;
    const samples = [];
    while (i < full.length && count < 200000) {
        if (full[i] === 0) { i++; continue; }
        if (full[i] >= 0x20 && full[i] <= 0x7e) {
            let j = i;
            while (j < full.length && full[j] !== 0) j++;
            if (j - i >= 4) {
                count++;
                if (first < 0) first = i;
                last = j;
                if (samples.length < 8 || count % 20000 === 0) {
                    samples.push("+0x" + i.toString(16) + ": " + JSON.stringify(full.subarray(i, Math.min(j, i + 60)).toString("ascii")));
                }
            }
            i = j;
        } else { i++; }
    }
    console.log("    strings(>=4) in trailing run: " + count + " first=+0x" + (first < 0 ? "?" : first.toString(16)) + " last=+0x" + last.toString(16));
    for (const s of samples) console.log("      " + s);
}

// --- 3. SVC stub table -----------------------------------------------------
console.log("\n[3] SVC instruction offsets:");
const svcOffs = [];
for (let i = 0; i + 4 <= full.length; i += 4) {
    const w = r32(i);
    if (((w & 0xffe0001f) >>> 0) === 0xd4000001) svcOffs.push([i, (w >>> 5) & 0xffff]);
}
console.log("    count:", svcOffs.length, "first:", svcOffs.length ? "+0x" + svcOffs[0][0].toString(16) : "-", "last:", svcOffs.length ? "+0x" + svcOffs[svcOffs.length - 1][0].toString(16) : "-");
// contiguous runs
{
    let runStart = 0;
    for (let k = 1; k <= svcOffs.length; k++) {
        if (k === svcOffs.length || svcOffs[k][0] !== svcOffs[k - 1][0] + 4) {
            const seg = svcOffs.slice(runStart, k);
            if (seg.length >= 4) {
                console.log("    run @+0x" + seg[0][0].toString(16) + " x" + seg.length + " nums: " + seg.map(([, n]) => n.toString(16)).join(","));
            }
            runStart = k;
        }
    }
}
// dump 48 bytes around first SVC
if (svcOffs.length) {
    const o = svcOffs[0][0] - 16;
    const words = [];
    for (let i = 0; i < 16; i++) words.push("0x" + r32(o + i * 4).toString(16).padStart(8, "0"));
    console.log("    context @+0x" + o.toString(16) + ":\n      " + words.join(" "));
}

// --- 4. oracle: u32 values equal to BedROP known-good offsets --------------
console.log("\n[4] oracle scan for known BedROP offsets (as u32 LE):");
const oracles = {
    "F_Socket": 0x159980, "F_Bind": 0x159870, "F_Listen": 0x159900, "F_Accept": 0x159850,
    "F_Connect": 0x159890, "F_Recv": 0x1597d0, "F_Send": 0x159810, "F_SockClose": 0x1599d0,
    "fopen": 0x56de90, "fwrite": 0x646770, "fclose": 0x595b00,
    "commitSaveData": 0xab580, "mkdir": 0x94be0,
};
for (const [name, val] of Object.entries(oracles)) {
    const hits = [];
    for (let i = 0; i + 4 <= full.length; i += 4) {
        if (r32(i) === val) { hits.push(i); if (hits.length >= 12) break; }
    }
    console.log("    " + name + " (0x" + val.toString(16) + "): " + (hits.length ? hits.map(o => "+0x" + o.toString(16)).join(", ") : "--"));
    // context of first hit
    if (hits.length) {
        const o = hits[0];
        const words = [];
        for (let i = -8; i < 8; i++) words.push("0x" + r32(o + i * 4).toString(16).padStart(8, "0"));
        let asc = "";
        for (let i = -32; i < 32; i++) { const b = full[o + i]; asc += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "."; }
        console.log("        ctx @+0x" + (o - 32).toString(16) + " |" + asc + "|");
        console.log("        words: " + words.join(" "));
    }
}