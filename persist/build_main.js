#!/usr/bin/env node
// ============================================================================
// build_main.js - build the UPGRADED main.js artifact (save-first gate).
//
//   node build_main.js
//
// Takes the authoritative BedROP runner (bedrop repo, PRISTINE - never edited)
// and produces bedrop-fs/persist/upgraded_main.js:
//
//   runner bytes  +  fopen/fread/fclose read helpers  +  save-first gate
//
// The gate replaces ONLY the standalone `remote_js_loader();` call site. It
// reads part 1 (core.js) from the kaihen subpack on the save, validates it
// (exact byte size + civfs marker), then direct-evals it (on-device mode).
// Any missing / corrupt / invalid / throwing path falls through to the
// untouched remote_js_loader() listener.
//
// GUARANTEES this script enforces:
//   * runner input is byte-identical to the pinned authoritative file
//     (sha256 + size), so the repo can never have drifted
//   * everything before the call site (incl. the whole listener fn) and
//     everything after it are byte-identical to the original
//   * CRLF line endings preserved (no lone LF/CR introduced)
//   * gate block is ASCII-only
//   * output parses (vm.Script)
//   * core.js carries the marker and decodes as valid UTF-8 (bytes_to_string
//     round-trip is lossless)
// ============================================================================
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "../..");
const RUNNER = path.resolve(ROOT, "bedrop/bedROP/payload/hbui/main.js");
// Bundled copy of the CivSwitchFS dist part-1 build (same file persist_send.py streams).
const CORE_JS = path.join(__dirname, "core.js");
const OUT = path.join(__dirname, "upgraded_main.js");

// Pinned authoritative runner (plan: "Authoritative runner source").
const RUNNER_SHA256 = "17bc1f3f6478faaab00410dbe20d77d4b23ee2fc8216f9bab144b545667c10f1";
const RUNNER_SIZE = 69033;

const MARKER = "__CIVSWITCHFS_PAYLOAD__";
const CALL_TRIM = "remote_js_loader();";
const LISTENER_DEF = "async function remote_js_loader() {";

function sha256(buf) { return crypto.createHash("sha256").update(buf).digest("hex"); }

// ---- inputs ----------------------------------------------------------------
const runnerBuf = fs.readFileSync(RUNNER);
const runnerSha = sha256(runnerBuf);
if (runnerSha !== RUNNER_SHA256)
    throw new Error("runner sha256 mismatch (repo drifted?):\n  got      " + runnerSha + "\n  pinned   " + RUNNER_SHA256);
if (runnerBuf.length !== RUNNER_SIZE)
    throw new Error("runner size mismatch: " + runnerBuf.length + " != " + RUNNER_SIZE);

const runnerRaw = runnerBuf.toString("utf8");
const coreRaw = fs.readFileSync(CORE_JS);           // Buffer -> exact byte length
const coreSize = coreRaw.length;
const coreText = coreRaw.toString("utf8");
coreText.toString("utf8"); // re-encode check below
if (Buffer.from(coreText, "utf8").length !== coreSize)
    throw new Error("dist/core.js is not valid UTF-8 - bytes_to_string round-trip would be lossy");
if (!coreText.includes(MARKER))
    throw new Error("marker " + MARKER + " not found in dist/core.js - update MARKER");

if (!runnerRaw.includes("\r\n"))
    throw new Error("runner has no CRLF - line-ending assumption broken");

const origLines = runnerRaw.split("\r\n");

// ---- locate the single call site -----------------------------------------
const callHits = [];
origLines.forEach((l, i) => { if (l.trim() === CALL_TRIM) callHits.push(i); });
if (callHits.length !== 1)
    throw new Error("expected exactly 1 call-site line, found " + callHits.length);
const callIdx = callHits[0];
const indent = (origLines[callIdx].match(/^[ \t]*/) || [""])[0];

// the listener definition must live strictly BEFORE the call site (in prefix)
const listenerIdx = origLines.findIndex(l => l.includes(LISTENER_DEF));
if (listenerIdx < 0) throw new Error("listener definition not found");
if (listenerIdx >= callIdx) throw new Error("listener definition is not before the call site");

// ---- the gate block (relative indent; base indent applied at splice) ------
// ASCII-only on purpose so the deployed file stays byte-clean.
// Read pattern is the live-verified save-read bench pattern (CHUNK 0x1000,
// BigInt.asUintN(64, n) unsigned interpretation, partial-read = EOF).
const GATE_TEMPLATE = `// ==== save-first gate (ADDITIVE - the listener above is untouched) ====
// On-device mode: read part 1 (core.js) from the kaihen subpack on the save,
// validate it (exact byte size + civfs marker), then direct-eval it - no
// network. Every missing / corrupt / invalid / throwing path falls through
// to the untouched remote_js_loader() listener, exactly as before. The
// listener function itself is NOT edited.
const SAVE_FIRST_CORE_PATH = "user0:/games/com.mojang/resource_packs/payload/subpacks/kaihen/hbui/core.js";
const SAVE_FIRST_EXPECTED_BYTES = __EXPECTED_CORE_BYTES__;            // exact dist/core.js size at build time
const SAVE_FIRST_MARKER = "__SAVE_FIRST_MARKER__"; // civfs build marker (verified present at build time)

const F_fopen  = sdk_base + 0x56de90n;   // FILE*  fopen(const char *path, const char *mode)
const F_fread  = sdk_base + 0x5970e0n;   // size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream)
const F_fclose = sdk_base + 0x595b00n;   // int    fclose(FILE *stream)

function saveFirstFopenRo(filePath) {
    const a = alloc_string(filePath);
    const b = alloc_string("rb");
    const r = call_rop(F_fopen, a, b);
    free(a);
    free(b);
    return r;
}

// fread-until-EOF (same pattern as the live-verified save-read bench).
// Returns a plain Array of byte values, or null if fopen failed.
function saveFirstReadBytes(filePath, maxBytes) {
    const fh = saveFirstFopenRo(filePath);
    if (!fh) return null;
    const buf = malloc(maxBytes);
    if (!buf) { call_rop(F_fclose, fh); return null; }
    let total = 0;
    const CHUNK = 0x1000;
    while (total < maxBytes) {
        const chunk = Math.min(CHUNK, maxBytes - total);
        const n = call_rop(F_fread, buf + BigInt(total), 1n, BigInt(chunk), fh);
        const nn = Number(BigInt.asUintN(64, n));   // interpret as unsigned size_t
        if (nn === 0 || nn > chunk) break;          // EOF, or anomalous return
        total += nn;
        if (nn < chunk) break;                      // partial read = EOF
    }
    const bytes = new Array(total);
    for (let i = 0; i < total; i++) bytes[i] = Number(read8(buf + BigInt(i)));
    call_rop(F_fclose, fh);
    free(buf);
    return bytes;
}

try {
    // +1 byte so an oversized file is detectable (total === expected+1 -> reject)
    const core = saveFirstReadBytes(SAVE_FIRST_CORE_PATH, SAVE_FIRST_EXPECTED_BYTES + 1);
    if (core && core.length === SAVE_FIRST_EXPECTED_BYTES) {
        const source = bytes_to_string(core);
        if (source.includes(SAVE_FIRST_MARKER)) {
            await log("save-first: core.js validated (" + core.length + " B) - on-device mode");
            await eval(source);   // direct eval: same scope the :9026 listener uses
            await log("save-first: core.js executed");
            // on-device mode: listener intentionally NOT started (network-free)
        } else {
            await log("save-first: core.js marker missing (wrong build?) - listener mode");
            remote_js_loader();
        }
    } else {
        await log("save-first: no valid core.js" + (core ? " (" + core.length + " B)" : " (missing)") + " - listener mode");
        remote_js_loader();
    }
} catch (e) {
    await log("save-first: gate error (" + e.message + ") - listener mode");
    remote_js_loader();
}
// ==== end save-first gate ====
`;

if (/[^\x00-\x7F]/.test(GATE_TEMPLATE))
    throw new Error("gate template is not ASCII-only");

const gateTemplate = GATE_TEMPLATE
    .split("__EXPECTED_CORE_BYTES__").join(String(coreSize))
    .split("__SAVE_FIRST_MARKER__").join(MARKER);

// apply base indent to every non-empty line, CRLF-joined
const gateBlock = gateTemplate
    .split("\n")
    .map(line => (line.trim() === "" ? "" : indent + line))
    .join("\r\n");

// ---- splice over the call site -------------------------------------------
const outLines = [
    ...origLines.slice(0, callIdx),
    gateBlock,
    ...origLines.slice(callIdx + 1),
];
const outRaw = outLines.join("\r\n");

// ---- verification ---------------------------------------------------------
const prefix = origLines.slice(0, callIdx).join("\r\n");
if (!outRaw.startsWith(prefix)) throw new Error("PREFIX CHANGED - listener integrity broken");

const suffix = origLines.slice(callIdx + 1).join("\r\n");
if (!outRaw.endsWith(suffix)) throw new Error("SUFFIX CHANGED");

if (!prefix.includes(LISTENER_DEF))
    throw new Error("listener definition missing from untouched prefix");

// CRLF preserved: every \n belongs to a \r\n (no lone LF / lone CR introduced)
const nlCount = (outRaw.match(/\n/g) || []).length;
const crCount = (outRaw.match(/\r/g) || []).length;
if (nlCount !== crCount)
    throw new Error("CRLF not preserved: " + nlCount + " LF vs " + crCount + " CR");

// syntax: original parses (sanity) and output parses
new vm.Script(runnerRaw, { filename: "runner-original.js" });
new vm.Script(outRaw, { filename: "upgraded_main.js" });

// ---- write ----------------------------------------------------------------
fs.writeFileSync(OUT, outRaw);
const outBuf = fs.readFileSync(OUT);

// ---- summary --------------------------------------------------------------
console.log("runner (input, untouched)    " + String(runnerBuf.length).padStart(7) + " B  sha256 " + runnerSha);
console.log("dist/core.js (part 1)        " + String(coreSize).padStart(7) + " B  sha256 " + sha256(coreRaw));
console.log("  marker present in core.js  YES (" + MARKER + ")");
console.log("  expected core bytes        " + coreSize);
console.log("call site                    line " + (callIdx + 1) + "  indent " + JSON.stringify(indent));
console.log("gate block                   " + String(gateBlock.length).padStart(7) + " B  (" + gateBlock.split("\r\n").length + " lines)");
console.log("upgraded_main.js (output)    " + String(outBuf.length).padStart(7) + " B  sha256 " + sha256(outBuf));
console.log("verification                 prefix+suffix byte-identical, listener intact, CRLF preserved, syntax OK");
console.log("wrote " + path.relative(ROOT, OUT));