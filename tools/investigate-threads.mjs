// investigate-threads.mjs — resolve the ambiguous pthread.create (12 hits) and
// the pthread.tryWait MISS, plus SM_GET_SERVICE / SVC_QUERY_MEMORY candidates.
// Maps byte-hit offsets to nearest clean symbols and disassembles from image B.
// Read-only. No console.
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

// ---- symbol table: sorted clean symbols for nearest-preceding lookup ----
const syms = [];
for (const line of readFileSync(path.join(__dirname, "..", "logs",
        "symbols-all.tsv"), "utf8").split("\n")) {
    const m = line.match(/^(0x[0-9a-f]+)\t(0x[0-9a-f]+)\t(.+)$/);
    if (!m) continue;
    syms.push({off: parseInt(m[1], 16), flags: m[2], name: m[3]});
}
syms.sort((a, b) => a.off - b.off);
function nearest(off) {
    // largest symbol off <= given off
    let lo = 0, hi = syms.length - 1, best = null;
    while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (syms[mid].off <= off) { best = syms[mid]; lo = mid + 1; }
        else hi = mid - 1;
    }
    return best;
}
function demangle(n) {
    // minimal: strip _ZN..E prefixes is hard; just show raw + try a hint
    return n;
}
function label(off) {
    const s = nearest(off);
    if (!s) return "(no symbol)";
    const delta = off - s.off;
    return "0x" + s.off.toString(16) + " " + s.name +
        (delta ? "  (+" + delta + ")" : "  [EXACT]");
}

console.log("=== pthread.create needle: 12 hits + symbol pthread_create ===");
const CREATE_HITS = [0x66fc0, 0xa706c, 0xbda88, 0x150170, 0x31ae90,
    0x35e710, 0x3628e0, 0x467ef0, 0x468730, 0x4d49c4, 0x54a510, 0x5dc9d4];
for (const h of CREATE_HITS) console.log("  hit 0x" + h.toString(16).padStart(7, "0") + "  " + label(h));
console.log("  symbol pthread_create@0x14c440  " + label(0x14c440));
console.log("  (does 0x14c440 start with the needle? " +
    (IMG.subarray(0x14c440, 0x14c440 + 24).toString("hex") ===
     "ff4302d1fd7b04a9f92b00f9f85f06a9f65707a9f44f08a9" ? "YES" : "NO") + ")");

console.log("\n=== nearest symbols for join / tryWaitImplementation hits ===");
for (const h of [0x14c760, 0x1484f0, 0x1485b0]) {
    console.log("  0x" + h.toString(16).padStart(7, "0") + "  " + label(h));
}

console.log("\n=== all thread-related clean symbols (create/wait/exit/join) ===");
for (const s of syms) {
    if (/CreateThread|WaitThread|ExitThread|ThreadManager|pthread|TryWait|JoinThread|StartThread/i.test(s.name)) {
        console.log("  0x" + s.off.toString(16).padStart(7, "0") + "  " + s.name);
    }
}

console.log("\n=== disasm: MC pthread_create@0x14c440 (20 instrs) ===");
console.log("  svc: " + svcs(0x14c440, 20).join(", "));
console.log(disasm(0x14c440, 20));

console.log("\n=== disasm: MC pthread_join@0x14c760 (16 instrs) ===");
console.log("  svc: " + svcs(0x14c760, 16).join(", "));
console.log(disasm(0x14c760, 16));

console.log("\n=== disasm: MC TryWaitForExitThread@0x1484f0 (16 instrs) ===");
console.log("  svc: " + svcs(0x1484f0, 16).join(", "));
console.log(disasm(0x1484f0, 16));