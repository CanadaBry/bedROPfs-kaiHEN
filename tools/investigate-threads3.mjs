// investigate-threads3.mjs — confirm tryWait return convention (trace 0x64bf70),
// find QueryMemory svc wrapper, and locate pthread_create's tagged-handle store.
// Read-only.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs",
    "fulldump-2026-12-13-16-5.bin"));

const {Capstone, loadCapstone, Const} = await import("capstone-wasm");
await loadCapstone();
const cs = new Capstone(Const.CS_ARCH_ARM64, Const.CS_MODE_ARM |
    Const.CS_MODE_LITTLE_ENDIAN);

function disasm(off, n) {
    const buf = IMG.subarray(off, off + n * 4);
    const insns = cs.disasm(new Uint8Array(buf), {address: BigInt(off), count: n});
    return insns.map(i =>
        "    0x" + Number(i.address).toString(16).padStart(7, "0") +
        ":  " + i.mnemonic.padEnd(9) + " " + i.opStr).join("\n");
}
function svcNum(w) {
    return ((w & 0xFFE0001F) >>> 0) === 0xD4000001 ? (w >>> 5) & 0xFFFF : -1;
}
function svcs(off, n) {
    const out = [];
    for (let k = 0; k < n; k++) {
        const x = svcNum(IMG.readUInt32LE(off + k * 4));
        if (x >= 0) out.push("svc#0x" + x.toString(16));
    }
    return out;
}

console.log("=== tryWait tail target 0x64bf70 (24 instrs) ===");
console.log("  svc: " + svcs(0x64bf70, 24).join(", "));
console.log(disasm(0x64bf70, 24));

console.log("\n=== WaitThread tail target 0x64bf80 (12 instrs, compare) ===");
console.log(disasm(0x64bf80, 12));

console.log("\n=== nn::os::QueryMemoryInfo@0x143700 (16 instrs) ===");
console.log("  svc: " + svcs(0x143700, 16).join(", "));
console.log(disasm(0x143700, 16));

console.log("\n=== DebugImplByHorizon::QueryMemoryInfo@0x14710c (16 instrs) ===");
console.log("  svc: " + svcs(0x14710c, 16).join(", "));
console.log(disasm(0x14710c, 16));

// queryMemory svc-wrapper candidates from the scan: #0x2c@0x17571c, #0x2d@0x175724
console.log("\n=== svc wrapper #0x2c @0x17571c (6 instrs) ===");
console.log(disasm(0x17571c, 6));
console.log("\n=== svc wrapper #0x2d @0x175724 (6 instrs) ===");
console.log(disasm(0x175724, 6));

// pthread_create tail: scan 0x14c440..+0x120 for the store to x19 (out) and any
// orr #7 tagging. Print the whole function until ret.
console.log("\n=== pthread_create@0x14c440 full (60 instrs) — find *out = tagged ===");
console.log(disasm(0x14c440, 60));