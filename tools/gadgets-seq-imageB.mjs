// gadgets-seq-imageB.mjs — INDEPENDENT derivation of the 4 ROP-frame gadgets by
// EXACT instruction-sequence matching over image B. Does NOT use bedROPfs numbers;
// the expected sequences come from civfs buildRawFrame usage + the semantics in
// offsets.js. Each candidate is confirmed by full-sequence disassembly match.
//
// Usage: node tools/gadgets-seq-imageB.mjs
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
    return cs.disasm(buf, {address: BigInt(off), count}).map(i => ({
        addr: Number(i.address), mn: i.mnemonic, op: i.opStr.replace(/\s+/g, " ").trim(),
    }));
}
function w(off) { return IMG.readUInt32LE(off); }
function hex(n) { return "0x" + n.toString(16); }
// normalize capstone operand spacing so our expectations match
function norm(s) { return s.replace(/\s+/g, " ").trim(); }

// Each gadget: {firstWord, seq:[["mn","op"],...], window}
// seq entries are matched against capstone mnemonic + normalized opStr.
const GADGETS = {
    GADGET_LOAD_TABLE: {
        firstWord: 0xF94002A8, // ldr x8,[x21]
        window: 6,
        seq: [
            ["ldr", "x8, [x21]"],
            ["add", "x0, x8, w20, uxtw"],
            ["ldp", "x20, x19, [sp, #0x20]"],
            ["ldr", "x21, [sp, #0x10]"],
            ["ldp", "x29, x30, [sp], #0x30"],
            ["ret", ""],
        ],
    },
    GADGET_CALL4: {
        firstWord: 0xAA1903E0, // mov x0,x25  (orr x0,xzr,x25)
        window: 7,
        seq: [
            ["mov", "x0, x25"],
            ["mov", "x1, x21"],
            ["mov", "x2, x20"],
            ["mov", "x3, x19"],
            ["mov", "x7, xzr"],
            ["ldr", "x8, [x8, #0x70]"],
            ["blr", "x8"],
        ],
    },
    GADGET_SAVE_RESULT: {
        firstWord: 0xF9000260, // str x0,[x19]
        window: 4,
        seq: [
            ["str", "x0, [x19]"],
            ["ldr", "x19, [sp, #0x10]"],
            ["ldp", "x29, x30, [sp], #0x20"],
            ["ret", ""],
        ],
    },
    GADGET_LONGJMP: {
        firstWord: 0xA9405013, // ldp x19,x20,[x0]
        window: 8,
        seq: [
            ["ldp", "x19, x20, [x0]"],
            ["ldp", "x21, x22, [x0, #0x10]"],
            ["ldp", "x23, x24, [x0, #0x20]"],
            ["ldp", "x25, x26, [x0, #0x30]"],
            ["ldp", "x27, x28, [x0, #0x40]"],
            ["ldp", "x29, x30, [x0, #0x50]"],
            ["ldr", "x2, [x0, #0x68]"],
            ["mov", "sp, x2"],
        ],
    },
};

function scanFirstWord(target) {
    const hits = [];
    for (let off = 0; off + 4 <= IMG.length; off += 4) {
        if (w(off) === target) hits.push(off);
    }
    return hits;
}

console.log("=== INDEPENDENT gadget derivation by exact-sequence match (image B) ===\n");
const results = {};
for (const [name, g] of Object.entries(GADGETS)) {
    const hits = scanFirstWord(g.firstWord);
    const matches = [];
    for (const off of hits) {
        const insns = disasmAt(off, g.window);
        if (insns.length < g.seq.length) continue;
        let okAll = true;
        for (let k = 0; k < g.seq.length; k++) {
            const [mn, op] = g.seq[k];
            const got = insns[k];
            if (got.mn !== mn || norm(got.op) !== norm(op)) { okAll = false; break; }
        }
        if (okAll) matches.push(off);
    }
    results[name] = matches;
    console.log("[" + name + "]");
    console.log("  first-word hits: " + hits.length + "   full-sequence matches: " + matches.length);
    for (const m of matches) console.log("    -> " + hex(m));
    if (matches.length === 0) console.log("    (NO MATCH — sequence expectation may be off)");
    console.log("");
}

// Summary + uniqueness
console.log("=== UNIQUENESS SUMMARY ===");
for (const [name, matches] of Object.entries(results)) {
    const u = matches.length === 1 ? "UNIQUE" : (matches.length === 0 ? "MISSING" : matches.length + " candidates");
    console.log("  " + name.padEnd(20) + " " + u + (matches.length ? "  " + matches.map(hex).join(", ") : ""));
}