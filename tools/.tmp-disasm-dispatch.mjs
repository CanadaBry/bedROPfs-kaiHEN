import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {Capstone, loadCapstone, Const} from "capstone-wasm";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs", "fulldump-2026-12-13-16-5.bin"));
await loadCapstone();
const cs = new Capstone(Const.CS_ARCH_ARM64, Const.CS_MODE_ARM | Const.CS_MODE_LITTLE_ENDIAN);
function disasmAt(off, count) {
    const buf = new Uint8Array(IMG.subarray(off, off + count * 4));
    return cs.disasm(buf, {address: BigInt(off), count}).map(i => ({
        addr: Number(i.address), mn: i.mnemonic, op: i.opStr.replace(/\s+/g, " ").trim(),
    }));
}
function hex(n) { return "0x" + n.toString(16); }
console.log("=== SendSyncRequest dispatcher (0x157df0) — full ===");
for (const i of disasmAt(0x157df0, 80)) console.log("  " + hex(i.addr) + ":  " + i.mn.padEnd(9) + " " + i.op);
