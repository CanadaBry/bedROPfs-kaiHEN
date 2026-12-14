// investigate-threads5.mjs — confirm queryMemory wrapper 0x17556c, the wrapper
// region, pthread_create tagged store, and GOT slot. Read-only.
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

console.log("=== wrapper region 0x175540..0x175590 (find 0x17556c) ===");
console.log(disasm(0x175540, 20));

console.log("\n=== queryMemory candidate 0x17556c (8 instrs) ===");
console.log(disasm(0x17556c, 8));

console.log("\n=== pthread_create@0x14c440 instr 95.. (tagged store to *x19) ===");
console.log(disasm(0x14c440 + 95 * 4, 45));

console.log("\n=== GOT slot [0xb6fc38] + neighbors ===");
for (let o = 0xb6fc20; o < 0xb6fc68; o += 8) {
    console.log("    0x" + o.toString(16) + ": 0x" + IMG.readBigUInt64LE(o).toString(16));
}