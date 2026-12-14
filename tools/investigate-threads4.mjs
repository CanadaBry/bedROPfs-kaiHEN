// investigate-threads4.mjs — final confirmations:
//  (a) ro-loader QueryMemory call site -> svc number + wrapper
//  (b) pthread_create tagged-handle store (instr 55+)
//  (c) real TryWaitThread impl via GOT slot [0xb6fc38]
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

// (a) ro loader FindModuleHeader — look for svc / bl into 0x1755xx wrapper region
console.log("=== FindModuleHeader@0x14ff10 (70 instrs) — QueryMemory call ===");
{
    const off = 0x14ff10, n = 70;
    console.log(disasm(off, n));
    // flag any svc and any bl target in the wrapper region
    for (let k = 0; k < n; k++) {
        const w = IMG.readUInt32LE(off + k * 4);
        const s = svcNum(w);
        if (s >= 0) console.log("  [svc] 0x" + (off + k * 4).toString(16) + " svc#" + s);
    }
}

// (b) pthread_create tagged store — instructions 55..110
console.log("\n=== pthread_create@0x14c440 instr 55.. (find *out = handle|7) ===");
console.log(disasm(0x14c440 + 55 * 4, 55));

// (c) GOT slot for TryWaitThread PLT
console.log("\n=== GOT slot [0xb6fc38] (TryWaitThread real impl) ===");
{
    const got = IMG.readBigUInt64LE(0xb6fc38);
    console.log("  [0xb6fc38] = 0x" + got.toString(16));
    // heuristics: if it looks like an absolute runtime addr, low bits may map
    console.log("  low 32 bits = 0x" + (got & 0xffffffffn).toString(16));
}
// also dump the PLT-region GOT neighbors to see the pattern
console.log("  GOT neighbors 0xb6fc20..0xb6fc60:");
for (let o = 0xb6fc20; o < 0xb6fc60; o += 8) {
    console.log("    0x" + o.toString(16) + ": 0x" + IMG.readBigUInt64LE(o).toString(16));
}