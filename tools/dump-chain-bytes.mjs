// dump-chain-bytes.mjs — record exact image-B bytes at every derived chain
// offset; compare byte-identical ones against the fork's pinned needles; record
// MC-specific bytes (pthread create word2, tryWait thunk imm). Read-only.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs",
    "fulldump-2026-12-13-16-5.bin"));

function hexOf(off, n) {
    let s = ""; for (let i = 0; i < n; i++) {
        const b = IMG[off + i]; s += (b < 16 ? "0" : "") + b.toString(16);
    } return s;
}
function findAll(hay, needle) {
    const out = []; let i = 0;
    while ((i = hay.indexOf(needle, i)) !== -1) { out.push(i); i += 1; }
    return out;
}

// fork's Civ7 needles (from ro.mjs PTHREAD_CODE + wire.mjs)
const FORK = {
    "pthread.create":   "ff4302d1fd7b04a9f92b00f9f85f06a9f65707a9f44f08a9",
    "pthread.join":     "e803202a1f0940f261020054fd7bbea9f44f01a9fd030091",
    "pthread.tryWait":  "484f00f0e10300aa084141f900c10391accf1214",
    "pthread.tryWaitImpl":"ff0301d1fd7b01a9f51300f9f44f03a9fd43009128b041b9",
    "wire.bareSend":    "410400d4c0035fd6"
};

// derived MC chain offsets
const MC = [
    ["pthread.create",            0x14c440, 24],
    ["pthread.join",              0x14c760, 24],
    ["pthread.tryWait",           0x140c80, 24],
    ["pthread.tryWaitImpl",       0x1484f0, 24],
    ["sm.GetServiceHandle",       0x159120, 16],
    ["svc.queryMemory",           0x17556c, 24],
    ["native.eventSyscallScan",   0x175560, 0x120],
    ["native.eventSignal",        0x17560c, 8],
    ["native.eventClear",         0x175614, 8],
    ["native.waitZero",           0x175654, 24],
    ["native.cancelSync",         0x17566c, 8],
    ["native.bareSend",           0x1756b4, 8],
    ["native.threadId",           0x1756d4, 24],
    ["native.processInfo",        0x1756fc, 24],
    ["event.initialize",          0x13c070, 16],
    ["event.finalize",            0x13c0a0, 16],
    ["event.signal",              0x13c0b0, 16],
    ["event.clear",               0x13c1d0, 16],
    ["event.wait",                0x13c210, 16],
    ["event.tryWait",             0x13c370, 16]
];

console.log("=== MC chain offset byte dump ===");
for (const [name, off, n] of MC) {
    const got = hexOf(off, n);
    let note = "";
    if (FORK[name]) {
        const forkNeedle = FORK[name];
        const cmpLen = Math.min(forkNeedle.length / 2, n);
        const gotCmp = got.slice(0, cmpLen * 2);
        if (gotCmp === forkNeedle) note = "  [byte-identical to Civ7 needle]";
        else note = "  [MC-SPECIFIC; Civ7=" + forkNeedle + "]";
    }
    console.log("  " + name.padEnd(26) + " @0x" + off.toString(16).padStart(7, "0") +
        " (" + n + "B): " + got + note);
}

// uniqueness / hit-count for the needles we pin
console.log("\n=== needle hit counts in image B ===");
for (const [name, needleHex] of Object.entries(FORK)) {
    const needle = Buffer.from(needleHex, "hex");
    const hits = findAll(IMG, needle);
    console.log("  " + name.padEnd(26) + " Civ7-needle hits: " +
        hits.map(o => "0x" + o.toString(16)).join(", "));
}
// MC-specific create needle (word2 fa6705a9)
{
    const mcCreate = Buffer.from("ff4302d1fd7b04a9fa6705a9f85f06a9f65707a9f44f08a9", "hex");
    const hits = findAll(IMG, mcCreate);
    console.log("  " + "pthread.create(MC)".padEnd(26) + " MC-needle hits: " +
        hits.map(o => "0x" + o.toString(16)).join(", "));
}
// tryWaitImplementation MC needle uniqueness (is 0x1484f0 the only hit?)
{
    const needle = Buffer.from(FORK["pthread.tryWaitImpl"], "hex");
    const hits = findAll(IMG, needle);
    console.log("  " + "tryWaitImpl note".padEnd(26) + " hits@ " +
        hits.map(o => "0x" + o.toString(16)).join(", ") +
        "  (0x1484f0 present? " + hits.includes(0x1484f0) + ")");
}
