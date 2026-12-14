#!/usr/bin/env node
// ============================================================================
// test_gate.js — OFFLINE logic bench for the save-first gate.
//
//   node test_gate.js
//
// Extracts the gate block verbatim from upgraded_main.js and runs it in a vm
// with mocked ROP primitives (fopen/fread/fclose, malloc, read8, alloc_string,
// log, remote_js_loader).  Proves the gate's decision tree before any console
// contact:
//
//   S1 valid file (exact size + marker)  -> on-device mode: core evals,
//                                           listener NOT started
//   S2 file missing                      -> listener mode
//   S3 file too small                    -> listener mode
//   S4 exact size but marker missing     -> listener mode
//   S5 file too large                    -> listener mode (oversize detected)
//   S6 fread throws                      -> listener mode (gate catch)
//
// The mocked fread copies real bytes into a scratch buffer, so the gate's
// read loop, size check, marker check, and bytes_to_string round-trip are all
// exercised with real data — only the syscall layer is faked.
// ============================================================================
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const OUT = path.join(__dirname, "upgraded_main.js");
const CORE_PATH = "user0:/games/com.mojang/resource_packs/payload/subpacks/kaihen/hbui/core.js";

// ---- extract the gate verbatim from the built artifact --------------------
const src = fs.readFileSync(OUT, "utf8");
const START = "// ==== save-first gate";
const END = "// ==== end save-first gate ====";
const si = src.indexOf(START);
const ei = src.indexOf(END);
if (si < 0 || ei < 0) throw new Error("gate markers not found in upgraded_main.js");
const gate = src.slice(si, ei + END.length);

// expected size must come from the artifact itself (stays in sync with build)
const m = gate.match(/SAVE_FIRST_EXPECTED_BYTES = (\d+)/);
if (!m) throw new Error("SAVE_FIRST_EXPECTED_BYTES not found in gate");
const EXPECTED = Number(m[1]);
console.log("gate extracted: " + gate.split("\n").length + " lines, expected core bytes = " + EXPECTED);

// ---- file content generators ----------------------------------------------
function makeCoreFile(size, withMarker) {
    const head = "(async()=>{globalThis.__CORE_RAN__=(globalThis.__CORE_RAN__||0)+1})();";
    const marker = withMarker ? " // __CIVSWITCHFS_PAYLOAD__" : "";
    let s = head + marker;
    if (s.length > size) throw new Error("generator content exceeds target size");
    s += " ".repeat(size - s.length);            // pad: trailing spaces are valid JS
    return Buffer.from(s, "ascii");
}

// ---- mocked environment ----------------------------------------------------
const MEM_BASE = 0x7f0000000000n;
const F_fopen_off  = 0x56de90n;
const F_fread_off  = 0x5970e0n;
const F_fclose_off = 0x595b00n;
const SDK = 0x7100000000n;

function runScenario(fileBuf, opts) {
    opts = opts || {};
    const logLines = [];
    let listenerStarted = 0;

    const strings = new Map();
    let strNext = 0x1000n;
    const mem = new Uint8Array(0x100000);        // 1 MB scratch (gate needs ~316 KB)
    let freadPos = 0;

    const shimEscape = (s) => String(s).replace(/[^\x00-\x7F]/g,
        (c) => "%u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
    const shimUnescape = (s) => String(s).replace(/%u([0-9a-fA-F]{4})/g,
        (_, h) => String.fromCharCode(parseInt(h, 16)));

    const ctx = {
        sdk_base: SDK,
        log: async (msg) => { logLines.push(String(msg)); },
        remote_js_loader: () => { listenerStarted++; },
        alloc_string: (s) => { const a = strNext; strNext += 0x100n; strings.set(a, String(s)); return a; },
        free: () => {},
        malloc: () => MEM_BASE,
        read8: (addr) => BigInt(mem[Number(addr - MEM_BASE)]),
        call_rop: (addr, a1, a2, a3) => {
            if (addr === SDK + F_fopen_off) {
                const p = strings.get(a1);
                const mode = strings.get(a2);
                if (p === CORE_PATH && mode === "rb" && fileBuf !== null) {
                    freadPos = 0;
                    return 0xF11En;              // fake FILE*
                }
                return 0n;                        // NULL: missing / wrong path or mode
            }
            if (addr === SDK + F_fread_off) {
                if (opts.failFread) throw new Error("mock fread crash");
                const chunk = Number(a3);
                const dest = Number(a1 - MEM_BASE);
                let n = 0;
                while (n < chunk && freadPos < fileBuf.length) {
                    mem[dest + n] = fileBuf[freadPos];
                    n++;
                    freadPos++;
                }
                return BigInt(n);
            }
            if (addr === SDK + F_fclose_off) return 0n;
            throw new Error("unexpected call_rop target: 0x" + addr.toString(16));
        },
        // runner's bytes_to_string (per-char loop + UTF-8 round-trip)
        bytes_to_string: (bytes) => {
            let binary = "";
            for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
            return decodeURIComponent((ctx.escape)(binary));
        },
        escape: typeof escape === "function" ? escape : shimEscape,
        unescape: typeof unescape === "function" ? unescape : shimUnescape,
    };

    const script = new vm.Script(
        "(async function(){\n" + gate + "\n})()",
        { filename: "gate-under-test.js" }
    );
    const context = vm.createContext(ctx);
    return script.runInContext(context).then(() => ({
        logLines,
        listenerStarted,
        coreRan: ctx.__CORE_RAN__ || 0,
    }));
}

// ---- scenarios --------------------------------------------------------------
const scenarios = [
    {
        name: "S1 valid (exact size + marker)",
        file: makeCoreFile(EXPECTED, true),
        expect: (r) => r.coreRan === 1 && r.listenerStarted === 0 &&
            r.logLines.some(l => l.includes("validated")) &&
            r.logLines.some(l => l.includes("executed")),
    },
    {
        name: "S2 file missing",
        file: null,
        expect: (r) => r.coreRan === 0 && r.listenerStarted === 1 &&
            r.logLines.some(l => l.includes("(missing)") && l.includes("listener mode")),
    },
    {
        name: "S3 file too small (1000 B)",
        file: makeCoreFile(1000, true),
        expect: (r) => r.coreRan === 0 && r.listenerStarted === 1 &&
            r.logLines.some(l => l.includes("(1000 B)") && l.includes("listener mode")),
    },
    {
        name: "S4 exact size, marker missing",
        file: makeCoreFile(EXPECTED, false),
        expect: (r) => r.coreRan === 0 && r.listenerStarted === 1 &&
            r.logLines.some(l => l.includes("marker missing")),
    },
    {
        name: "S5 file too large (expected+50)",
        file: makeCoreFile(EXPECTED + 50, true),
        expect: (r) => r.coreRan === 0 && r.listenerStarted === 1 &&
            r.logLines.some(l => l.includes("(" + (EXPECTED + 1) + " B)")),
    },
    {
        name: "S6 fread throws",
        file: makeCoreFile(EXPECTED, true),
        failFread: true,
        expect: (r) => r.coreRan === 0 && r.listenerStarted === 1 &&
            r.logLines.some(l => l.includes("gate error")),
    },
];

// ---- run --------------------------------------------------------------------
(async () => {
    let pass = 0;
    for (const s of scenarios) {
        const r = await runScenario(s.file, { failFread: !!s.failFread });
        const ok = s.expect(r);
        if (ok) pass++;
        console.log(
            (ok ? "PASS  " : "FAIL  ") + s.name +
            "  | coreRan=" + r.coreRan +
            " listener=" + r.listenerStarted +
            " | log: " + JSON.stringify(r.logLines)
        );
    }
    console.log("---");
    console.log(pass + "/" + scenarios.length + " scenarios passed");
    process.exit(pass === scenarios.length ? 0 : 1);
})().catch(e => { console.error("HARNESS ERROR:", e); process.exit(2); });