#!/usr/bin/env node
// scan-svc-stubs.mjs — find every `svc #n` in the dump and classify its follower.
// svc #imm16 = 0xD4000001 | (imm16 << 5). ret = 0xD65F03C0.
import {readFileSync} from "node:fs";
const full = readFileSync("logs/sdk-full.bin");
const r32 = (o) => full.readUInt32LE(o);
const IMG = full.length;

const RET = 0xD65F03C0;
const svcAt = (n) => (0xD4000001 | ((n & 0xFFFF) << 5)) >>> 0;

// Collect all svc #n occurrences (n = 1..0x3C, the plausible syscall range)
const svc = [];
for (let o = 0; o + 4 <= IMG; o += 4) {
    const v = r32(o);
    for (let n = 1; n <= 0x3C; n++) {
        if (v === svcAt(n)) { svc.push({off: o, n}); break; }
    }
}
console.log("total svc instructions found:", svc.length);

// Group by n; for each occurrence classify the next instruction
const byN = new Map();
for (const s of svc) {
    if (!byN.has(s.n)) byN.set(s.n, []);
    byN.get(s.n).push(s.off);
}
console.log("\nn : count : [offsets where next==ret]");
for (let n = 1; n <= 0x3C; n++) {
    const offs = byN.get(n) || [];
    const bare = offs.filter(o => r32(o + 4) === RET);
    console.log("  svc #0x" + n.toString(16).padStart(2, "0") +
        "  x" + String(offs.length).padStart(3) +
        "   bare(svc;ret) @ " + bare.map(o => "0x" + o.toString(16)).join(", "));
}

// Focus: the civfs-needed syscalls. Print the bare-stub addresses we can use.
console.log("\n=== civfs-needed bare svc stubs (svc #n; ret) ===");
const need = {0x08: "CreateThread", 0x09: "StartThread", 0x0A: "ExitThread",
              0x0B: "GetThreadPriority?", 0x0E: "GetThreadCoreMask?", 0x0F: "SetThreadCoreMask",
              0x16: "CloseHandle?", 0x18: "WaitSynchronization?"};
for (const [n, label] of Object.entries(need)) {
    const offs = byN.get(parseInt(n)) || [];
    const bare = offs.filter(o => r32(o + 4) === RET);
    console.log("  svc #0x" + parseInt(n).toString(16).padStart(2, "0") + " (" + label + "): " +
        (bare.length ? bare.map(o => "0x" + o.toString(16)).join(", ") : "NO BARE STUB (occurrences: " + offs.length + ")"));
}