// investigate-threads2.mjs — disassemble tryWait candidates, GetServiceHandle,
// and the thread-create tail (to confirm tagged-handle output). Read-only.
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
function hexAt(off, n) {
    let s = "";
    const b = IMG.subarray(off, off + n);
    for (const x of b) s += (x < 16 ? "0" : "") + x.toString(16);
    return s;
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

const FNS = [
    ["nn::os::TryWaitThread@0x140c80", 0x140c80, 14],
    ["ThreadManager::TryWaitThread@0x141da8", 0x141da8, 14],
    ["TryWaitForExitThread@0x1484f0 (full)", 0x1484f0, 30],
    ["nn::os::WaitThread@0x140ca0", 0x140ca0, 12],
    ["GetServiceHandle@0x159120", 0x159120, 16],
    ["ConnectToHipcService@0x158f40 (core, 2-arg)", 0x158f40, 12],
    ["pthread_create tail @0x14c440 (34 instrs)", 0x14c440, 34]
];
for (const [name, off, n] of FNS) {
    console.log("=== " + name + " ===");
    const sv = svcs(off, n);
    if (sv.length) console.log("  svc: " + sv.join(", "));
    console.log(disasm(off, n));
    console.log("  bytes(" + n + "i): " + hexAt(off, n * 4));
    console.log("");
}