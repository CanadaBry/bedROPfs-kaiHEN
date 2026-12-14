// derive-kaihen-offsets.mjs — offline derivation of the kaiHEN chain's SDK
// dependency surface against MC image B (live ground-truth dump).
// Bytes are read DIRECTLY from the source buffer (reliable); capstone supplies
// mnemonics only. Read-only. No console.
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

function hex(buf) {
    let s = "";
    for (const b of buf) s += (b < 16 ? "0" : "") + b.toString(16);
    return s;
}

// Read nInstrs*4 bytes from src[off], disasm, print bytes+mnemonics, return hex.
function dump(src, off, nInstrs, indent = "    ") {
    const buf = src.subarray(off, off + nInstrs * 4);
    const insns = cs.disasm(new Uint8Array(buf), {address: BigInt(off), count: nInstrs});
    const lines = insns.map(i =>
        indent + "0x" + Number(i.address).toString(16).padStart(7, "0") +
        ":  " + i.mnemonic.padEnd(9) + " " + i.opStr);
    console.log(lines.join("\n"));
    return hex(buf);
}

function svcNum(w) {
    return ((w & 0xFFE0001F) >>> 0) === 0xD4000001 ? (w >>> 5) & 0xFFFF : -1;
}
function svcsInRange(off, nInstrs) {
    const out = [];
    for (let k = 0; k < nInstrs; k++) {
        const n = svcNum(IMG.readUInt32LE(off + k * 4));
        if (n >= 0) out.push("svc#0x" + n.toString(16));
    }
    return out;
}

// ---------------------------------------------------------------- part A
console.log("=== A. fork expected wrapper bytes (source of truth for structure) ===\n");
const FORK = {
    threadId: "e00f1ff8a10400d4e20340f9410000f9ff430091c0035fd6",
    waitZero: "e00f1ff8010300d4e20340f9410000b9ff430091c0035fd6",
    processInfo: "e00f1ff8210500d4e20340f9410000f9ff430091c0035fd6",
    cancelSync: "210300d4c0035fd6",
    eventSignal: "210200d4c0035fd6",
    eventClear: "410200d4c0035fd6",
    bareSend: "410400d4c0035fd6"
};
const forkBufs = {};
for (const [name, h] of Object.entries(FORK)) {
    forkBufs[name] = Buffer.from(h, "hex");
    console.log("[" + name + "] " + h);
    dump(forkBufs[name], 0, h.length / 8);
    console.log("");
}

// ---------------------------------------------------------------- part B
console.log("=== B. MC wrapper per chain svc number: bytes + structure compare ===\n");
// label -> {svc, mcEntry, forkKey, nInstrs}
const MC_WRAPPERS = [
    ["eventSignal", 0x11, 0x17560c, "eventSignal", 2],
    ["eventClear", 0x12, 0x175614, "eventClear", 2],
    ["waitZero", 0x18, 0x175654, "waitZero", 6],
    ["cancelSync", 0x19, 0x17566c, "cancelSync", 2],
    ["bareSend", 0x22, 0x1756b4, "bareSend", 2],
    ["threadId", 0x25, 0x1756d4, "threadId", 6],
    ["processInfo", 0x29, 0x1756fc, "processInfo", 6]
];
for (const [label, svc, entry, forkKey, n] of MC_WRAPPERS) {
    const mcHex = (() => {
        const buf = IMG.subarray(entry, entry + n * 4);
        return hex(buf);
    })();
    const forkHex = FORK[forkKey];
    // compare ignoring nothing: exact
    const match = mcHex === forkHex;
    console.log("[" + label + "] svc#0x" + svc.toString(16) +
        "  MC entry 0x" + entry.toString(16) + "  (" + n + " instrs)");
    dump(IMG, entry, n);
    console.log("  MC   bytes: " + mcHex);
    console.log("  fork bytes: " + forkHex);
    console.log("  BYTE-IDENTICAL: " + (match ? "YES" : "NO"));
    // sanity: the svc at entry (or entry+4 for out-param) has the right number
    const svcAt = n === 2 ? entry : entry + 4;
    console.log("  svc check @0x" + svcAt.toString(16) + ": #" +
        svcNum(IMG.readUInt32LE(svcAt)) + " (want " + svc + ")");
    console.log("");
}

// ---------------------------------------------------------------- part C
console.log("=== C. MC event-light family + generic + pthread (image B) ===\n");
const MC_FNS = [
    ["InitializeLightEvent", 0x13c070, 16],
    ["SignalLightEvent", 0x13c0b0, 16],
    ["ClearLightEvent", 0x13c1d0, 16],
    ["WaitLightEvent", 0x13c210, 16],
    ["TryWaitLightEvent", 0x13c370, 16],
    ["InitializeEvent(generic)", 0x13bd60, 16],
    ["SignalEvent(generic)", 0x13bdd0, 16],
    ["ClearEvent(generic)", 0x13be70, 12],
    ["WaitEvent(generic)", 0x13bea0, 12],
    ["TryWaitEvent(generic)", 0x13bf20, 12],
    ["pthread_create", 0x14c440, 20],
    ["pthread_join", 0x14c760, 20]
];
for (const [name, off, n] of MC_FNS) {
    const sv = svcsInRange(off, n);
    console.log("[" + name + "] @ 0x" + off.toString(16) +
        (sv.length ? "   svc: " + sv.join(", ") : "   (no svc in window)"));
    const b = dump(IMG, off, n);
    console.log("  bytes: " + b.slice(0, n * 8));
    console.log("");
}