// verify-mc-offsets.mjs — validate EVERY entry in offsets/mc-offsets.json against
// ground truth: the symbol table (logs/symbols-all.tsv) and the live image B
// (logs/fulldump-2026-12-13-16-5.bin). Runs entirely on the PC; no console needed.
//
// Checks per method:
//   symbol / bedrop : the mangled name exists in the symbol table with a clean flag
//                     (0x020012) AND its value field equals the entry's offset.
//   svc             : the svc instruction is present at the expected site with the
//                     expected svc number (entry for svc;ret, svcAt for out-param).
// Additionally, every code offset is sanity-checked by reading its first word from
// image B (a plausible A64 instruction: not zero, not all-ones).
//
// Exit code 0 = all pass, 1 = at least one failure.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, "..");

const offsets = JSON.parse(readFileSync(path.join(ROOT, "offsets", "mc-offsets.json"), "utf8"));
const img = readFileSync(path.join(ROOT, offsets.image.path));
const symLines = readFileSync(path.join(ROOT, "logs", "symbols-all.tsv"), "utf8").split("\n");

// build symbol map: mangled name -> {off, flags}
const sym = new Map();
for (const line of symLines) {
    const m = line.match(/^(0x[0-9a-fA-F]+)\t(0x[0-9a-fA-F]+)\t(.+)$/);
    if (!m) continue;
    sym.set(m[3], {off: parseInt(m[1], 16), flags: m[2]});
}

const CLEAN_FLAGS = new Set(["0x020012", "0x150021", "0x020022", "0x0d0021", "0x0d0011", "0x150011", "0x1c0011", "0x000010"]);
// Number semantics for 32-bit words: readUInt32LE returns unsigned 0..2^32-1.
// Bitwise & yields signed int32, so always >>>0 before comparing high patterns.
const SVC_MASK = 0xFFE0001F, SVC_BASE = 0xD4000001, RET = 0xD65F03C0;

let pass = 0, fail = 0;
const ok = (label, msg) => { pass++; console.log("  PASS  " + label + (msg ? "  — " + msg : "")); };
const bad = (label, msg) => { fail++; console.log("  FAIL  " + label + (msg ? "  — " + msg : "")); };

function checkCodeOffset(label, off, expectSvc) {
    if (off < 0 || off + 4 > img.length) { bad(label, "offset out of image range"); return; }
    const w = img.readUInt32LE(off); // unsigned Number
    if (w === 0 || w === 0xFFFFFFFF) { bad(label, "first word is 0/0xffffffff (not code?)"); return; }
    if (expectSvc !== undefined) {
        const isSvc = ((w & SVC_MASK) >>> 0) === SVC_BASE;
        const n = (w >>> 5) & 0xFFFF;
        if (!isSvc) { bad(label, "expected svc, first word 0x" + w.toString(16)); return; }
        if (n !== expectSvc) { bad(label, "svc number mismatch: got " + n + " want " + expectSvc); return; }
        // for svc;ret, confirm the next word is ret
        if (off + 8 <= img.length) {
            const w2 = img.readUInt32LE(off + 4);
            if (w2 !== RET) { bad(label, "svc #" + n + " not followed by ret (got 0x" + w2.toString(16) + ")"); return; }
        }
        ok(label, "svc #" + n + "; ret @ 0x" + off.toString(16));
        return;
    }
    ok(label, "code @ 0x" + off.toString(16) + "  first=0x" + w.toString(16));
}

function checkSymbol(label, entry) {
    const off = parseInt(entry.value, 16);
    const name = entry.symbol;
    if (!name) { bad(label, "no symbol recorded"); return; }
    const rec = sym.get(name);
    if (!rec) { bad(label, "symbol not in table: " + name); return; }
    if (rec.off !== off) { bad(label, "symbol-table offset 0x" + rec.off.toString(16) + " != entry 0x" + off.toString(16)); return; }
    if (!CLEAN_FLAGS.has(rec.flags)) { bad(label, "symbol flags " + rec.flags + " not in clean set"); return; }
    checkCodeOffset(label, off);
}

function checkSvc(label, entry) {
    const off = parseInt(entry.value, 16);
    const svcNum = parseInt(entry.svc, 16);
    if (entry.kind === "svc;ret") {
        checkCodeOffset(label, off, svcNum);
    } else if (entry.kind === "out-param" || entry.kind === "wrapper") {
        // svc instruction is at svcAt (or entry if absent)
        const svcAt = entry.svcAt ? parseInt(entry.svcAt, 16) : off;
        if (svcAt < 0 || svcAt + 4 > img.length) { bad(label, "svc site out of range"); return; }
        const w = img.readUInt32LE(svcAt);
        const isSvc = ((w & SVC_MASK) >>> 0) === SVC_BASE;
        const n = (w >>> 5) & 0xFFFF;
        if (!isSvc) { bad(label, "no svc at 0x" + svcAt.toString(16) + " (word 0x" + w.toString(16) + ")"); return; }
        if (n !== svcNum) { bad(label, "svc number mismatch at 0x" + svcAt.toString(16) + ": got " + n + " want " + svcNum); return; }
        ok(label, "svc #" + n + " @ 0x" + svcAt.toString(16) + " (entry 0x" + off.toString(16) + ", " + entry.kind + ")");
    } else {
        bad(label, "unknown svc kind: " + entry.kind);
    }
}

// ---- kaihen chain section (nested sub-sections + top-level entries) ----
// Each entry: (1) symbol-table agreement when a symbol is recorded, (2) exact
// byte match of `bytes` against image B at `value`, (3) the recorded `svc`
// number decodable from those bytes (bare svc;ret at +0, out-param at +4).
function kaihenEntry(label, entry) {
    if (entry === null || typeof entry !== "object" || !entry.value) return;
    const off = parseInt(entry.value, 16);
    if (entry.symbol) checkSymbol(label, entry);
    else checkCodeOffset(label, off);
    if (entry.bytes) {
        const want = Buffer.from(entry.bytes, "hex");
        if (off < 0 || off + want.length > img.length) {
            bad(label + " bytes", "offset+length out of image range");
        } else {
            const got = img.subarray(off, off + want.length);
            if (got.equals(want)) ok(label + " bytes", want.length + "B match @0x" + off.toString(16));
            else bad(label + " bytes", "got " + got.toString("hex") + " want " + entry.bytes);
        }
    }
    if (entry.svc && entry.bytes) {
        const wantSvc = parseInt(entry.svc, 16);
        const bytes = Buffer.from(entry.bytes, "hex");
        let found = false;
        for (const pos of [0, 4]) {
            if (pos + 4 > bytes.length) continue;
            const w = bytes.readUInt32LE(pos);
            if (((w & SVC_MASK) >>> 0) === SVC_BASE && ((w >>> 5) & 0xFFFF) === wantSvc) { found = true; break; }
        }
        if (found) ok(label + " svc", "#" + entry.svc + " decodable from bytes");
        else bad(label + " svc", "#" + entry.svc + " not decodable from recorded bytes");
    }
}

function checkKaihen() {
    console.log("[kaihen]");
    const kh = offsets.kaihen;
    for (const sub of ["eventCode", "pthread", "native"]) {
        for (const [key, entry] of Object.entries(kh[sub])) {
            if (key.startsWith("_") || entry === null || typeof entry !== "object") continue;
            try { kaihenEntry(sub + "." + key, entry); }
            catch (e) { bad(sub + "." + key, "threw: " + (e && e.message ? e.message : String(e))); }
        }
    }
    for (const key of ["smGetService", "svcQueryMemory"]) {
        try { kaihenEntry(key, kh[key]); }
        catch (e) { bad(key, "threw: " + (e && e.message ? e.message : String(e))); }
    }
    // scan-region: the 0x120 bytes at eventSyscallScan must contain the
    // eventSignal / eventClear bare-svc patterns exactly once each, at a
    // hex-offset that is a multiple of 8 (pm.mjs verifyNativeStubs contract).
    {
        const base = parseInt(kh.native.eventSyscallScan.value, 16);
        const region = img.subarray(base, base + 0x120);
        const hexStr = region.toString("hex");
        const sigHex = kh.native.eventSignal.bytes, clrHex = kh.native.eventClear.bytes;
        const sigAt = hexStr.indexOf(sigHex), clrAt = hexStr.indexOf(clrHex);
        const sigUniq = sigAt >= 0 && sigAt === hexStr.lastIndexOf(sigHex);
        const clrUniq = clrAt >= 0 && clrAt === hexStr.lastIndexOf(clrHex);
        const aligned = sigAt % 8 === 0 && clrAt % 8 === 0;
        if (sigUniq && clrUniq && aligned) {
            ok("kaihen scan-region", "signal@+" + (sigAt / 2).toString(16) +
               " clear@+" + (clrAt / 2).toString(16) + " unique+aligned in [0x" +
               base.toString(16) + ",+0x120)");
        } else {
            bad("kaihen scan-region", "sigAt=" + sigAt + " clrAt=" + clrAt +
                " sigUniq=" + sigUniq + " clrUniq=" + clrUniq + " aligned=" + aligned);
        }
    }
    console.log("");
}

console.log("=== verifying offsets/mc-offsets.json against image B + symbol table ===\n");
const sections = ["fs", "mem", "thread", "socket", "svc", "gadgets"];
for (const sec of sections) {
    console.log("[" + sec + "]");
    for (const [key, entry] of Object.entries(offsets[sec])) {
        if (key.startsWith("_") || entry === null || typeof entry !== "object") continue;
        const label = sec + "." + key;
        try {
            if (entry.method === "svc") checkSvc(label, entry);
            else if (entry.method === "sequence") checkCodeOffset(label, parseInt(entry.value, 16)); // verified by gadgets-seq-imageB.mjs
            else checkSymbol(label, entry); // symbol + bedrop both verified via symbol table
        } catch (e) {
            bad(label, "threw: " + (e && e.message ? e.message : String(e)));
        }
    }
    console.log("");
}

// kaihen chain section (nested — handled separately from the flat sections)
checkKaihen();

// image integrity
const crypto = await import("node:crypto");
const sha = crypto.createHash("sha256").update(img).digest("hex");
console.log("[image]");
if (sha === offsets.image.sha256) ok("image sha256", sha.slice(0, 16) + "...");
else bad("image sha256", "got " + sha.slice(0, 16) + "... want " + offsets.image.sha256.slice(0, 16) + "...");
if (img.length === offsets.image.size) ok("image size", String(img.length));
else bad("image size", "got " + img.length + " want " + offsets.image.size);

console.log("\n=== RESULT: " + pass + " pass, " + fail + " fail ===");
process.exit(fail === 0 ? 0 : 1);