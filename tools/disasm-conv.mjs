// disasm-conv.mjs — disassemble the MC thread-priority/core-mask functions to
// pin their calling convention (out-param vs ThreadType* deref) before wiring
// them into civfs's borrowThreadScheduling replacement.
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

for (const [name, off] of Object.entries({
    "nn::os::GetThreadPriority (0x140c30)": 0x140c30,
    "nn::os::GetThreadCoreMask (0x140d30)": 0x140d30,
    "raw SetThreadCoreMask (0x1755fc)": 0x1755fc,
    "raw CreateThread entry (0x17558c)": 0x17558c,
    "raw WaitSync entry (0x175654)": 0x175654,
    "raw CloseHandle (0x175644)": 0x175644,
    "SendSync / IPC_SEND_DISPATCHER (0x157df0)": 0x157df0,
    "WaitForAddress wrapper (0x17588c)": 0x17588c,
    "SignalToAddress wrapper (0x175774)": 0x175774,
})) {
    console.log("=== " + name + " ===");
    for (const i of disasmAt(off, 24)) console.log("  " + hex(i.addr) + ":  " + i.mn.padEnd(9) + " " + i.op);
    console.log("");
}