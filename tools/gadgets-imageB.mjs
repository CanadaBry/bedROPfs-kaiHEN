// gadgets-imageB.mjs — INDEPENDENT derivation + verification of the 4 ROP-frame
// gadgets for image B (logs/fulldump-2026-12-13-16-5.bin).
//
// Two lines of evidence per gadget:
//   (1) PATTERN SEARCH — scan image B for the instruction signature the gadget must
//       contain (from civfs buildRawFrame usage + the semantics below). This is the
//       independent derivation; it does NOT read bedROPfs's numbers.
//   (2) DISASSEMBLY — dump the instructions at each candidate (pattern hits and the
//       bedROPfs cross-reference values) so the semantics can be confirmed by eye.
//
// Gadget semantics (from civfs src/core/threads.js buildRawFrame + offsets.js):
//   GADGET_LOAD_TABLE  : ldr x8,[x21]; add x0,x8,w20; ...; ret   (load table ptr, set x0)
//   GADGET_CALL4       : x0-x3 from x25/x21/x20/x19; blr [x8+0x70] (set 4 args, call fn)
//   GADGET_SAVE_RESULT : str x0,[x19]; ...; ret                   (store result, return)
//   GADGET_LONGJMP     : longjmp-style context restore + br x30   (thread entry)
//
// Usage: node tools/gadgets-imageB.mjs
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {Capstone, loadCapstone, Const} from "capstone-wasm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs", "fulldump-2026-12-13-16-5.bin"));

await loadCapstone();
const cs = new Capstone(Const.CS_ARCH_ARM64, Const.CS_MODE_ARM | Const.CS_MODE_LITTLE_ENDIAN);

function disasmAt(off, count) {
    if (off < 0 || off + count * 4 > IMG.length) return [];
    const buf = new Uint8Array(IMG.subarray(off, off + count * 4));
    const insns = cs.disasm(buf, {address: BigInt(off), count});
    return insns.map(i => ({addr: Number(i.address), mn: i.mnemonic, op: i.opStr}));
}
function w(off) { return IMG.readUInt32LE(off); }
function hex(n) { return "0x" + n.toString(16); }

// ---- AARCH64 encodings we search for (unsigned 32-bit) ----
// STR (immediate, 64-bit): 0xF9000000 | (imm12<<10) | (Rn<<5) | Rt
//   `str x0,[x19]`  Rt=0,Rn=0x13,imm=0 -> 0xF9000260
//   `str x0,[x20]`  Rt=0,Rn=0x14,imm=0 -> 0xF9000280
//   `str x0,[x21]`  Rt=0,Rn=0x15,imm=0 -> 0xF90002A0
// LDR (immediate, 64-bit): 0xF9400000 | (imm12<<10) | (Rn<<5) | Rt
//   `ldr x8,[x21]`  Rt=8,Rn=0x15,imm=0 -> 0xF94002A8
// BR x30: 0xD61F03C0   RET: 0xD65F03C0   BLR x8: 0xD61F0100 (blr Xn = 0xD63F0000|Rn<<5 -> blr x8 = 0xD63F0100)
const RET = 0xD65F03C0;
const BR_X30 = 0xD61F03C0;

function scanWord(target, maxResults) {
    const hits = [];
    for (let off = 0; off + 4 <= IMG.length; off += 4) {
        if (w(off) === target) { hits.push(off); if (hits.length >= maxResults) break; }
    }
    return hits;
}

console.log("=== AARCH64 gadget derivation over image B (" + IMG.length + " bytes) ===\n");

// ---------- SAVE_RESULT: str x0,[x19]; ...; ret ----------
console.log("--- GADGET_SAVE_RESULT candidates: `str x0,[x19]` followed by ret within 8 instrs ---");
{
    const hits = scanWord(0xF9000260, 100000);
    console.log("  total `str x0,[x19]` sites: " + hits.length);
    const good = [];
    for (const off of hits) {
        for (let k = 1; k <= 8; k++) {
            const a = off + k * 4;
            if (a + 4 > IMG.length) break;
            if (w(a) === RET) { good.push({off, retAt: a, dist: k}); break; }
            // bail if we hit another str/branch that suggests mid-function
            const top = (w(a) >>> 25) & 0x7F;
            if (k >= 4 && (w(a) & 0x7C000000) === 0x14000000) break; // b/b.bl
        }
    }
    console.log("  with a ret within 8 instrs: " + good.length);
    for (const g of good.slice(0, 20)) console.log("    " + hex(g.off) + "  (ret +" + (g.dist * 4) + "B)");
}

// ---------- LOAD_TABLE: ldr x8,[x21]; add x0,x8,w20 ----------
console.log("\n--- GADGET_LOAD_TABLE candidates: `ldr x8,[x21]` ---");
{
    const hits = scanWord(0xF94002A8, 100000);
    console.log("  total `ldr x8,[x21]` sites: " + hits.length);
    for (const off of hits.slice(0, 20)) {
        // show the next 2 words to spot `add x0,x8,w20`
        const n1 = off + 4, n2 = off + 8;
        const w1 = n1 + 4 <= IMG.length ? w(n1) : 0;
        const w2 = n2 + 4 <= IMG.length ? w(n2) : 0;
        console.log("    " + hex(off) + "  next: " + hex(w1) + " " + hex(w2));
    }
}

// ---------- LONGJMP: context restore (ldp of x19-x30) ending in br x30 ----------
console.log("\n--- GADGET_LONGJMP candidates: `br x30` preceded by an ldp cluster ---");
{
    const hits = scanWord(BR_X30, 100000);
    console.log("  total `br x30` sites: " + hits.length);
    // For each br x30, disassemble the 8 instrs before it and count ldp's (capstone).
    const good = [];
    for (const off of hits) {
        if (off < 32) continue;
        const insns = disasmAt(off - 32, 8); // 8 instrs ending at the br x30
        const ldpCount = insns.filter(i => i.mn === "ldp").length;
        if (ldpCount >= 2) good.push({off, ldpCount});
    }
    console.log("  `br x30` with >=2 ldp in prior 8 instrs: " + good.length);
    for (const g of good.slice(0, 30)) console.log("    " + hex(g.off) + "  (ldp x" + g.ldpCount + ")");
}

// ---------- Disassemble the bedROPfs cross-reference values ----------
console.log("\n=== DISASSEMBLY of bedROPfs cross-reference gadget offsets (image B) ===");
const bedropfs = {
    GADGET_LOAD_TABLE: 0x50074,
    GADGET_CALL4: 0x3b2070,
    GADGET_SAVE_RESULT: 0x1a8740,
    GADGET_LONGJMP: 0x5b2534,
};
for (const [name, off] of Object.entries(bedropfs)) {
    console.log("\n[" + name + " @ " + hex(off) + "]");
    const insns = disasmAt(off, 16);
    for (const i of insns) console.log("  " + hex(i.addr) + ":  " + i.mn.padEnd(9) + " " + i.op);
}