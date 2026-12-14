// svcscan-imageB.mjs — INDEPENDENT svc-wrapper table for image B.
// Scans the full live image (fulldump-2026-12-13-16-5.bin) for `svc #n`
// instructions and classifies standalone wrappers (svc followed by ret, or by a
// short out-param epilogue ending in ret). Does NOT use bedROPfs's numbers.
//
// svc encoding: 0xD4000001 | (n << 5); ret = 0xD65F03C0.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs", "fulldump-2026-12-13-16-5.bin"));

const SVC_MASK = 0xFFE0001F;
const SVC_BASE = 0xD4000001;
const RET = 0xD65F03C0;

// pass 1: collect every svc site
const svcSites = []; // {off, n}
for (let off = 0; off + 4 <= IMG.length; off += 4) {
    const w = IMG.readUInt32LE(off);
    if (((w & SVC_MASK) >>> 0) === SVC_BASE) {
        svcSites.push({off, n: (w >>> 5) & 0xFFFF});
    }
}
console.log("total svc instructions in image B: " + svcSites.length);

// pass 2: classify standalone wrappers.
// A standalone wrapper is `svc #n` where the following instructions are a simple
// epilogue that ends in `ret` within 6 instructions, AND no branch/call precedes.
// We record, for each svc number, the wrapper candidates (svc;...;ret, short).
function isRet(w) { return w === RET; }
function isBranchOrCall(w) {
    // B/BL (0x14000000 / 0x94000000 masks), BR (0xD61F0000 mask ~), BLR
    const top = (w >>> 24) & 0xFF;
    if ((w & 0x7C000000) === 0x14000000) return true; // B / BL
    if ((w & 0xFE000000) === 0xD6000000) return true; // BR/BLR/RET family (ret handled separately)
    return false;
}

const wrappers = new Map(); // n -> [offsets]
for (const {off, n} of svcSites) {
    // look ahead up to 6 instrs for a ret with no intervening branch
    let clean = false;
    for (let k = 1; k <= 6; k++) {
        const a = off + k * 4;
        if (a + 4 > IMG.length) break;
        const w = IMG.readUInt32LE(a);
        if (isRet(w)) { clean = true; break; }
        if (isBranchOrCall(w) && w !== RET) break; // bailed into other code
    }
    if (clean) {
        if (!wrappers.has(n)) wrappers.set(n, []);
        wrappers.get(n).push(off);
    }
}

// report: for each svc number, how many standalone wrappers
const byNum = [...wrappers.entries()].sort((a, b) => a[0] - b[0]);
console.log("\nstandalone svc wrappers (svc;...;ret, <=6 instrs, no branch):");
for (const [n, offs] of byNum) {
    const preview = offs.slice(0, 6).map(o => "0x" + o.toString(16)).join(", ");
    console.log("  svc #0x" + n.toString(16).padStart(2, "0") + " (" + String(n).padStart(3) + "): " +
        String(offs.length).padStart(3) + " wrapper(s)  " + preview +
        (offs.length > 6 ? " ..." : ""));
}

// focus set: the wrappers the FS exploit needs
// NOTE: entries are the svc INSTRUCTION offset. For a simple `svc;ret` wrapper
// that equals the function entry; for an out-param wrapper (e.g. CreateThread,
// `str x0,[sp,..]!; svc #n; ...`) the entry is a few bytes BEFORE the svc.
const FOCUS = [
    {n: 0x08, label: "CreateThread", entry: 0x17558c}, // out-param: entry = svc-4
    {n: 0x09, label: "StartThread", entry: 0x1755a4},
    {n: 0x0a, label: "ExitThread", entry: 0x1755ac},
    {n: 0x0f, label: "SetThreadCoreMask", entry: 0x1755fc},
    {n: 0x16, label: "CloseHandle", entry: 0x175644},  // simple svc;ret
    {n: 0x18, label: "WaitSynchronization", entry: 0x175654}, // out-param: svc-4
    {n: 0x34, label: "WaitForAddress", entry: 0x17588c},
    {n: 0x35, label: "SignalToAddress", entry: 0x175774},
];
console.log("\nfocus wrappers (exploit-relevant; entry = function start):");
for (const {n, label, entry} of FOCUS) {
    const offs = wrappers.get(n) || [];
    const svcAt = offs.length ? "0x" + offs[0].toString(16) : "(none)";
    console.log("  " + label.padEnd(20) + " svc #0x" + n.toString(16).padStart(2, "0") +
        ":  entry=0x" + entry.toString(16) + "  svc@" + svcAt);
}