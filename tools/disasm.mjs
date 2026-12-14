// disasm.mjs — aarch64 disassembly helper over logs/sdk-full.bin via capstone-wasm.
// Usage (CLI):  node tools/disasm.mjs <startHex> <lenHex> [count]
// Usage (lib):  import {disasm, disasmFn} from "./disasm.mjs";
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG_PATH = path.join(__dirname, "..", "logs", "sdk-full.bin");

let cs = null;
async function getCs() {
    if (cs) return cs;
    const {Capstone, loadCapstone, Const} = await import("capstone-wasm");
    await loadCapstone();
    cs = new Capstone(Const.CS_ARCH_ARM64, Const.CS_MODE_ARM | Const.CS_MODE_LITTLE_ENDIAN);
    return cs;
}

const img = readFileSync(IMG_PATH);

/** Disassemble `count` instructions starting at file offset `start`. */
export async function disasm(start, count = 40) {
    const cap = await getCs();
    const len = count * 4;
    const buf = img.subarray(start, start + len);
    const insns = cap.disasm(new Uint8Array(buf), {address: BigInt(start), count});
    return insns.map(i => ({
        addr: Number(i.address), size: i.size,
        mn: i.mnemonic, op: i.opStr,
    }));
}

/** Disassemble the function at `start` until `ret` (inclusive) or maxInsns. */
export async function disasmFn(start, maxInsns = 200) {
    const out = [];
    let off = start;
    while (out.length < maxInsns) {
        const chunk = await disasm(off, Math.min(32, maxInsns - out.length));
        if (!chunk.length) break;
        for (const ins of chunk) {
            out.push(ins);
            if (ins.mn === "ret") return out;
        }
        off += chunk.length * 4;
        if (chunk.length < 1) break;
    }
    return out;
}

export function fmt(insns) {
    return insns.map(i =>
        "0x" + i.addr.toString(16).padStart(7, "0") + ":  " +
        i.mn.padEnd(10) + " " + i.op).join("\n");
}

// CLI
if (process.argv[1] && process.argv[1].endsWith("disasm.mjs")) {
    const start = parseInt(process.argv[2], 16);
    const count = parseInt(process.argv[4] || "40", 10);
    const insns = await disasm(start, count);
    console.log(fmt(insns));
}