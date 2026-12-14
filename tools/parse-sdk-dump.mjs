#!/usr/bin/env node
// parse-sdk-dump.mjs — offline analysis of a BedROP SDK module dump.
//
// Usage: node parse-sdk-dump.mjs <dump.bin>
//
// The dump is raw image bytes starting at sdk_base (vaddr 0). NSO modules
// have no ELF header in memory, so we locate the dynamic symbol table
// structurally:
//   1. String-density scan finds the .dynstr region (dense "_ZN2nn" names).
//   2. Structural scan finds candidate .dynsym arrays (runs of valid
//      Elf64_Sym FUNC/IFUNC records).
//   3. Calibration: the true strtab origin T is found by requiring that
//      st_name fields resolve to printable NUL-terminated strings, then
//      validated against BedROP's known-good offsets (memcpy@0x583770,
//      fopen@0x56de90, fclose@0x595b00).
//   4. Emit full symbol table + civfs-relevant filtered list.

import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import path from "node:path";

const dumpFile = process.argv[2];
if (!dumpFile) {
    console.error("usage: node parse-sdk-dump.mjs <dump.bin>");
    process.exit(2);
}
const buf = readFileSync(dumpFile);
const LEN = buf.length;
console.log(`dump: ${dumpFile} (${LEN} bytes)`);

// Oracle: BedROP-proven working offsets (sdk_base-relative) -> expected name
const ORACLES = [
    [0x583770, "memcpy"],
    [0x56de90, "fopen"],
    [0x595b00, "fclose"],
];

// ---------- 1. string-density scan for .dynstr ----------------------------
// A page is "strtab-like" if most of its bytes belong to printable,
// NUL-terminated strings of length 3..300.
const PAGE = 0x1000;
const pageScore = new Float64Array(Math.ceil(LEN / PAGE));
for (let p = 0; p * PAGE < LEN; p++) {
    const start = p * PAGE;
    const end = Math.min(start + PAGE, LEN);
    let covered = 0;
    let i = start;
    while (i < end) {
        const b = buf[i];
        if (b >= 0x20 && b <= 0x7e) {
            // walk the string
            let j = i;
            while (j < LEN && buf[j] >= 0x20 && buf[j] <= 0x7e) j++;
            const len = j - i;
            if (len >= 3 && len <= 300 && j < LEN && buf[j] === 0) {
                covered += len + 1;
                i = j + 1;
                continue;
            }
            i = j > i ? j : i + 1;
        } else {
            i++;
        }
    }
    pageScore[p] = covered / (end - start);
}
// strtab pages: score >= 0.6
const strPages = [];
for (let p = 0; p < pageScore.length; p++) {
    if (pageScore[p] >= 0.6) strPages.push(p);
}
console.log(`strtab-like pages: ${strPages.length}`);
if (strPages.length === 0) {
    console.error("FATAL: no strtab-like region found");
    process.exit(1);
}
// contiguous clusters of strtab pages
const clusters = [];
let cur = [strPages[0]];
for (let i = 1; i < strPages.length; i++) {
    if (strPages[i] === strPages[i - 1] + 1) cur.push(strPages[i]);
    else { clusters.push(cur); cur = [strPages[i]]; }
}
clusters.push(cur);
clusters.sort((a, b) => b.length - a.length);
const best = clusters[0];
const D0 = best[0] * PAGE;
const D1 = Math.min((best[best.length - 1] + 1) * PAGE, LEN);
console.log(`primary strtab cluster: dump[0x${D0.toString(16)} .. 0x${D1.toString(16)}) ` +
    `(${((D1 - D0) / 1024).toFixed(0)} KiB, ${best.length} pages)`);
// count _ZN2nn in cluster for confidence
let zn = 0;
const ZN = Buffer.from("_ZN2nn");
for (let i = D0; i < D1 - 6; i++) {
    if (buf[i] === 0x5f && buf[i + 1] === 0x5a && buf[i + 2] === 0x4e &&
        buf[i + 3] === 0x32 && buf[i + 4] === 0x6e && buf[i + 5] === 0x6e) zn++;
}
console.log(`"_ZN2nn" occurrences in cluster: ${zn}`);

// ---------- 2. structural symtab scan -------------------------------------
// Elf64_Sym (24B): st_name u32 | st_info u8 | st_other u8 | st_shndx u16 |
//                   st_value u64 | st_size u64
// Valid FUNC/IFUNC record heuristic:
//   (st_info & 0xf) in {2, 10}; st_other == 0; st_shndx <= 64;
//   st_value < 0x800000; st_size < 0x40000
function recValid(o) {
    if (o + 24 > LEN) return false;
    const info = buf[o + 4];
    const t = info & 0xf;
    if (t !== 2 && t !== 10) return false;
    if (buf[o + 5] !== 0) return false;                      // st_other
    const shndx = buf.readUInt16LE(o + 6);
    if (shndx > 64) return false;
    const value = Number(buf.readBigUInt64LE(o + 8));
    if (value >= 0x800000) return false;
    const size = Number(buf.readBigUInt64LE(o + 16));
    if (size >= 0x40000) return false;
    return true;
}
const candidates = [];   // {off, run}
let runStart = -1, runLen = 0;
for (let o = 0; o + 24 <= LEN; o++) {
    if (recValid(o)) {
        if (runStart === -1) { runStart = o; runLen = 1; }
        else runLen++;
    } else {
        if (runLen >= 64) candidates.push({off: runStart, run: runLen});
        runStart = -1; runLen = 0;
    }
}
if (runLen >= 64) candidates.push({off: runStart, run: runLen});
console.log(`symtab candidates (run>=64): ${candidates.length}`);
for (const c of candidates.slice(0, 10)) {
    console.log(`  cand @0x${c.off.toString(16)} run=${c.run}`);
}
if (candidates.length === 0) {
    console.error("FATAL: no symtab candidate found");
    process.exit(1);
}

// ---------- 3. calibration: find strtab origin T ---------------------------
// T candidates: near D0 (strtab may begin slightly before the dense cluster).
const T_LO = Math.max(0, D0 - 0x20000);
const T_HI = D0;
const STRTAB_END_MAX = D1 + 0x10000;

function strAt(T, stName) {
    const p = T + stName;
    if (p >= LEN || p < 0) return null;
    if (buf[p] === 0) return "";            // null symbol
    let j = p;
    while (j < LEN && buf[j] >= 0x20 && buf[j] <= 0x7e) j++;
    if (j >= LEN || buf[j] !== 0) return null;
    const len = j - p;
    if (len < 1 || len > 400) return null;
    return buf.toString("latin1", p, j);
}

function scoreCandidate(symOff, T) {
    // walk records from symOff (skip possible leading null symbol)
    let total = 0, good = 0;
    const maxRec = 4000;
    let o = symOff;
    // if first record is all-zero (null symbol), skip it
    if (buf.readBigUInt64LE(o) === 0n && buf.readBigUInt64LE(o + 8) === 0n &&
        buf.readBigUInt64LE(o + 16) === 0n) o += 24;
    while (o + 24 <= LEN && total < maxRec) {
        const stName = buf.readUInt32LE(o);
        const info = buf[o + 4];
        const t = info & 0xf;
        if (t === 2 || t === 10) {
            total++;
            const s = strAt(T, stName);
            if (s !== null && (s === "" || s.length >= 3)) good++;
        }
        o += 24;
    }
    return total === 0 ? 0 : good / total;
}

let bestPair = null;
const topCands = candidates.slice().sort((a, b) => b.run - a.run).slice(0, 3);
for (const c of topCands) {
    for (let T = T_LO; T <= T_HI; T += 1) {
        // cheap prefilter: byte at T should be 0 (strtab[0] is NUL) for the
        // exact-origin case; but allow small offsets too. Sample first.
        const sc = scoreCandidate(c.off, T);
        if (sc > 0.9 && (!bestPair || sc > bestPair.score)) {
            bestPair = {symOff: c.off, T, score: sc};
            if (sc >= 0.999) break;   // perfect - stop scanning T for this cand
        }
    }
    if (bestPair && bestPair.score >= 0.999) break;
}
if (!bestPair) {
    console.error("FATAL: no (symtab, T) pair scored > 0.9");
    process.exit(1);
}
console.log(`BEST: symtab@0x${bestPair.symOff.toString(16)} strtab origin T=0x${bestPair.T.toString(16)} score=${bestPair.score.toFixed(4)}`);

// ---------- 4. extract symbols ---------------------------------------------
const symbols = [];   // {name, value, size, type}
{
    let o = bestPair.symOff;
    // skip leading null symbol if present
    if (buf.readBigUInt64LE(o) === 0n && buf.readBigUInt64LE(o + 8) === 0n &&
        buf.readBigUInt64LE(o + 16) === 0n) o += 24;
    while (o + 24 <= LEN) {
        const stName = buf.readUInt32LE(o);
        const info = buf[o + 4];
        const t = info & 0xf;
        const shndx = buf.readUInt16LE(o + 6);
        const value = buf.readBigUInt64LE(o + 8);
        const size = buf.readBigUInt64LE(o + 16);
        if (t === 2 || t === 10) {
            const name = strAt(bestPair.T, stName);
            if (name === null) break;    // end of real symtab
            symbols.push({name, value: Number(value), size: Number(size), type: t, shndx});
        }
        // stop when we leave the dense valid region (heuristic: 50 consecutive
        // invalid-ish records)
        o += 24;
        if (symbols.length > 0 && o + 24 > LEN) break;
        if (!recValid(o) && buf[o + 4] !== undefined) {
            // allow weak/undefined records; just continue a bounded amount
        }
    }
}
console.log(`extracted ${symbols.length} FUNC/IFUNC symbols`);

// oracle validation
console.log("\nOracle validation (BedROP known-good offsets):");
let oracleOK = 0;
for (const [off, expect] of ORACLES) {
    const hit = symbols.find(s => s.value === off);
    if (hit) {
        const ok = hit.name === expect || hit.name.endsWith(expect) ||
                   hit.name.includes(expect);
        console.log(`  0x${off.toString(16)} -> "${hit.name}" ${ok ? "OK" : "MISMATCH (expected ~" + expect + ")"}`);
        if (ok) oracleOK++;
    } else {
        console.log(`  0x${off.toString(16)} -> NOT FOUND in symbol table`);
    }
}
console.log(`oracles validated: ${oracleOK}/${ORACLES.length}`);

// ---------- 5. emit ----------------------------------------------------------
const outDir = path.join(path.dirname(dumpFile), "..", "derived");
mkdirSync(outDir, {recursive: true});
const symFile = path.join(outDir, "mc-sdk-symbols.txt");
const lines = [`# MC SDK symbols extracted from ${path.basename(dumpFile)}`,
    `# symtab@0x${bestPair.symOff.toString(16)} strtab T=0x${bestPair.T.toString(16)} score=${bestPair.score}`,
    `# format: offset size type shndx name`];
const sorted = symbols.slice().sort((a, b) => a.value - b.value);
for (const s of sorted) {
    lines.push(`0x${s.value.toString(16).padStart(7, "0")} ${s.size.toString().padStart(6)} t${s.type} sh${s.shndx} ${s.name}`);
}
writeFileSync(symFile, lines.join("\n") + "\n");
console.log(`\nfull symbol list -> ${symFile}`);

// filtered: civfs-relevant patterns
const PATTERNS = [
    /sm::|SM_|Service|Hipc|Resolve/,
    /Tick|SleepThread|Thread|Clock/,
    /Mount|FindMount/,
    /CloseHandle|Handle/,
    /Ipc|Dispatcher|Send|Receive|Control|Command/,
    /Fsp|fsp/,
    /OpenFile|CreateFile|ReadFile|WriteFile|CloseFile|Directory|SaveData|Commit/,
    /Initialize|Finalize/,
    /memcpy|memset|malloc|free|calloc/,
    /Socket|Bind|Listen|Accept|Connect|Send|Recv/,
];
const filtFile = path.join(outDir, "mc-sdk-symbols-filtered.txt");
const flines = ["# civfs-relevant symbols (filtered)", "# pattern groups: sm/service, tick/thread, mount, handle, ipc, fsp, file, init, libc, socket"];
let shown = 0;
for (const s of sorted) {
    for (const pat of PATTERNS) {
        if (pat.test(s.name)) {
            flines.push(`0x${s.value.toString(16).padStart(7, "0")} ${s.size.toString().padStart(6)} t${s.type} sh${s.shndx} ${s.name}`);
            shown++;
            break;
        }
    }
}
writeFileSync(filtFile, flines.join("\n") + "\n");
console.log(`filtered list (${shown} symbols) -> ${filtFile}`);