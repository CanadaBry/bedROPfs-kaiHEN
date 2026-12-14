// verify-scan-region.mjs — simulate pm.mjs verifyNativeStubs scan for candidate
// eventSyscallScan region bases; confirm svc#0x11/#0x12 found uniquely + aligned.
// Also check whole-image pattern uniqueness and light-event finalize symbol.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs",
    "fulldump-2026-12-13-16-5.bin"));

const SIGNAL = Buffer.from("210200d4c0035fd6", "hex"); // svc#0x11; ret
const CLEAR = Buffer.from("410200d4c0035fd6", "hex");  // svc#0x12; ret

function findAll(hay, needle) {
    const out = []; let i = 0;
    while ((i = hay.indexOf(needle, i)) !== -1) { out.push(i); i += 1; }
    return out;
}

console.log("=== whole-image occurrence counts ===");
console.log("  svc#0x11 pattern:", findAll(IMG, SIGNAL).map(o => "0x" + o.toString(16)).join(", ") || "(none)");
console.log("  svc#0x12 pattern:", findAll(IMG, CLEAR).map(o => "0x" + o.toString(16)).join(", ") || "(none)");

// simulate the scan for candidate bases
function scan(base) {
    const region = IMG.subarray(base, base + 0x120);
    let hex = "";
    for (const b of region) hex += (b < 16 ? "0" : "") + b.toString(16);
    const sigHex = SIGNAL.toString("hex"), clrHex = CLEAR.toString("hex");
    const sigAt = hex.indexOf(sigHex), clrAt = hex.indexOf(clrHex);
    const sigLast = hex.lastIndexOf(sigHex), clrLast = hex.lastIndexOf(clrHex);
    const sigOff = sigAt >= 0 ? sigAt / 2 : -1;
    const clrOff = clrAt >= 0 ? clrAt / 2 : -1;
    return {
        base, sigAt, clrAt,
        sigUnique: sigAt >= 0 && sigAt === sigLast,
        clrUnique: clrAt >= 0 && clrAt === clrLast,
        sigAligned: sigAt >= 0 && sigAt % 8 === 0,
        clrAligned: clrAt >= 0 && clrAt % 8 === 0,
        sigAddr: sigOff >= 0 ? "0x" + (base + sigOff).toString(16) : "-",
        clrAddr: clrOff >= 0 ? "0x" + (base + clrOff).toString(16) : "-"
    };
}

console.log("\n=== scan simulation for candidate region bases ===");
for (const base of [0x175500, 0x175540, 0x175560, 0x175580, 0x175600]) {
    const r = scan(base);
    const ok = r.sigUnique && r.clrUnique && r.sigAligned && r.clrAligned;
    console.log("  base 0x" + base.toString(16) + " [" +
        "0x" + base.toString(16) + ",0x" + (base + 0x120).toString(16) + ")  " +
        (ok ? "OK " : "BAD") +
        "  signal@" + r.sigAddr + "(unique=" + r.sigUnique + ",align=" + r.sigAligned + ")" +
        "  clear@" + r.clrAddr + "(unique=" + r.clrUnique + ",align=" + r.clrAligned + ")");
}

// what wrappers live in the 0x175560 region (sanity: it's the pure svc table)
console.log("\n=== wrappers in [0x175560,0x175680) ===");
for (let o = 0x175560; o < 0x175680; o += 4) {
    const w = IMG.readUInt32LE(o);
    if (((w & 0xFFE0001F) >>> 0) === 0xD4000001) {
        console.log("    0x" + o.toString(16) + ": svc #" + ((w >>> 5) & 0xFFFF));
    }
}