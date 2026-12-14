#!/usr/bin/env node
// ============================================================================
// test_deploy.js — OFFLINE mock bench for persist_deploy.js (S1–S6).
//
//   node test_deploy.js
//
// Runs the generated deploy script verbatim in a vm against a fully mocked
// runner environment:
//   * native memory model (bump allocator over a Uint8Array; read8/write8/
//     read64/write16/write32 all consistent)
//   * in-memory save FS (Map path->bytes, dirs set, commit counter)
//   * mock fopen/fwrite/fread/fclose/mkdir via call_rop offset dispatch
//   * mock sockets fed by a scripted :9027 wire stream (world_installer
//     format: [u64 fnlen][fn][u64 dlen][data], u64 0 terminator)
//   * runner-provided delete_file / commitSaveData / log / bytes_to_string
//
// Scenarios:
//   T1 happy path (re-stage over seeded old files) -> exact final FS state,
//      ONE commit, lock deleted, write order data-first/manifest-last
//   T2 core.js size mismatch      -> receiver gate, FS untouched, no commit
//   T3 unexpected path            -> allowlist gate, FS untouched, no commit
//   T4 core.js marker missing     -> validate gate, FS untouched, no commit
//   T5 manifest not JSON          -> validate gate, FS untouched, no commit
//   T6 manifest wrong tiers       -> structure gate, FS untouched, no commit
//   T7 dry-run (PUBLISH=false)    -> validated, ZERO writes, no commit
//   T8 candidate missing          -> validate gate, FS untouched, no commit
//   T9 duplicate path             -> single-delivery gate, FS untouched
// ============================================================================
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const DEPLOY = path.join(__dirname, "persist_deploy.js");
const MAIN_JS = path.join(__dirname, "upgraded_main.js");
const CORE_JS = path.join(__dirname, "core.js"); // bundled CivSwitchFS dist part-1 copy
const MANIFEST = path.join(__dirname, "production_manifest.json");
const ORIG_MANIFEST = path.resolve(__dirname, "../../bedrop/bedROP/payload/manifest.json");
const ORIG_RUNNER = path.resolve(__dirname, "../../bedrop/bedROP/payload/hbui/main.js");

const deploySrc = fs.readFileSync(DEPLOY, "utf8");
const mainBytes = fs.readFileSync(MAIN_JS);
const coreBytes = fs.readFileSync(CORE_JS);
const manifestBytes = fs.readFileSync(MANIFEST);
const oldManifestBytes = fs.readFileSync(ORIG_MANIFEST);
const oldRunnerBytes = fs.readFileSync(ORIG_RUNNER);

const SDK = 0x7100000000n;
const OFF = {
    fopen: 0x56de90n,
    fwrite: 0x646770n,
    fread: 0x5970e0n,
    fclose: 0x595b00n,
    mkdir: 0x094be0n,
};

const SAVE_MAIN = "user0:/games/com.mojang/resource_packs/payload/subpacks/kaihen/hbui/main.js";
const SAVE_CORE = "user0:/games/com.mojang/resource_packs/payload/subpacks/kaihen/hbui/core.js";
const SAVE_MANIFEST = "user0:/games/com.mojang/resource_packs/payload/manifest.json";
const SAVE_LOCK = "user0:/minecraftpe/resource_init_lock";

// ---- wire builder (world_installer format) ---------------------------------
function buildWire(files) {
    const parts = [];
    for (const f of files) {
        const saveB = Buffer.from(f.save, "utf8");
        const l1 = Buffer.alloc(8); l1.writeBigUInt64LE(BigInt(saveB.length));
        const l2 = Buffer.alloc(8); l2.writeBigUInt64LE(BigInt(f.data.length));
        parts.push(l1, saveB, l2, f.data);
    }
    const term = Buffer.alloc(8); term.writeBigUInt64LE(0n);
    parts.push(term);
    return Buffer.concat(parts);
}

function goodWire() {
    return buildWire([
        { save: SAVE_MAIN, data: mainBytes },
        { save: SAVE_CORE, data: coreBytes },
        { save: SAVE_MANIFEST, data: manifestBytes },
    ]);
}

function seedFS() {
    return new Map([
        [SAVE_LOCK, Buffer.from("lock")],
        [SAVE_MANIFEST, Buffer.from(oldManifestBytes)],
        [SAVE_MAIN, Buffer.from(oldRunnerBytes)],   // re-stage over old runner
    ]);
}

function snapshot(m) {
    const out = new Map();
    for (const [k, v] of m) out.set(k, Buffer.from(v));
    return out;
}

function fsEquals(actual, expected) {
    if (actual.size !== expected.size) return false;
    for (const [k, v] of expected) {
        const a = actual.get(k);
        if (!a || Buffer.compare(Buffer.from(a), v) !== 0) return false;
    }
    return true;
}

// ---- one mocked run ----------------------------------------------------------
async function run(opts) {
    const seed = seedFS();
    const fsMap = snapshot(seed);            // working copy (start = seed state)
    const dirs = new Set();
    let commitCount = 0;
    const logLines = [];

    // native memory (bump allocator)
    const NAT = 32 * 1024 * 1024;
    const mem = new Uint8Array(NAT);
    let bump = 0x1000n;
    const mallocRaw = (n) => {
        const a = bump;
        bump += BigInt(Math.ceil(Number(n) / 16) * 16 + 16);
        if (bump > BigInt(NAT)) throw new Error("mock: native mem exhausted");
        return a;
    };
    const readNativeString = (addr) => {
        let s = "";
        for (;;) {
            const b = Number(mem[Number(addr)]);
            if (b === 0) break;
            s += String.fromCharCode(b);
            addr += 1n;
        }
        return s;
    };

    // file handles
    const openFiles = new Map();
    let fhCounter = 0;

    // wire stream
    const wire = Buffer.from(opts.wire);
    let wirePos = 0;

    // sockets
    let fdCounter = 100;

    function call_rop(addr, ...args) {
        const off = addr - SDK;
        if (off === OFF.fopen) {
            const p = readNativeString(args[0]);
            const mode = readNativeString(args[1]);
            if (mode === "wb") {
                fsMap.set(p, new Uint8Array(0));
                const h = ++fhCounter;
                openFiles.set(h, { path: p, pos: 0 });
                return BigInt(h);
            }
            if (mode === "rb") {
                if (!fsMap.has(p)) return 0n;
                const h = ++fhCounter;
                openFiles.set(h, { path: p, pos: 0 });
                return BigInt(h);
            }
            throw new Error("mock: unexpected fopen mode " + mode);
        }
        if (off === OFF.fwrite) {
            const fh = openFiles.get(Number(args[3]));
            if (!fh) throw new Error("mock: fwrite on unknown handle");
            const total = Number(args[1]) * Number(args[2]);
            let cur = fsMap.get(fh.path);
            if (!cur) { cur = new Uint8Array(0); fsMap.set(fh.path, cur); }
            const need = fh.pos + total;
            if (need > cur.length) {
                const grown = new Uint8Array(need);
                grown.set(cur);
                fsMap.set(fh.path, grown);
                cur = grown;
            }
            cur.set(mem.subarray(Number(args[0]), Number(args[0]) + total), fh.pos);
            fh.pos += total;
            return BigInt(total);
        }
        if (off === OFF.fread) {
            const fh = openFiles.get(Number(args[3]));
            if (!fh) throw new Error("mock: fread on unknown handle");
            const cur = fsMap.get(fh.path) || new Uint8Array(0);
            const want = Number(args[1]) * Number(args[2]);
            const n = Math.min(want, cur.length - fh.pos);
            if (n <= 0) return 0n;
            mem.set(cur.subarray(fh.pos, fh.pos + n), Number(args[0]));
            fh.pos += n;
            return BigInt(n);
        }
        if (off === OFF.fclose) {
            openFiles.delete(Number(args[0]));
            return 0n;
        }
        if (off === OFF.mkdir) {
            dirs.add(readNativeString(args[0]));
            return 0n;
        }
        throw new Error("mock: unexpected call_rop offset 0x" + off.toString(16));
    }

    const ctx = {
        sdk_base: SDK,
        AF_INET: 2,
        SOCK_STREAM: 1,
        SOL_SOCKET: 0xffff,
        SO_REUSEADDR: 4,

        // memory
        malloc: (n) => mallocRaw(n),
        free: () => {},
        alloc_string: (str) => {
            const bytes = Buffer.from(String(str), "utf8");
            const a = mallocRaw(bytes.length + 1);
            mem.set(bytes, Number(a));
            mem[Number(a) + bytes.length] = 0;
            return a;
        },
        read8: (a) => BigInt(mem[Number(a)]),
        write8: (a, v) => { mem[Number(a)] = Number(v) & 0xff; },
        read16: (a) => {
            const o = Number(a);
            return BigInt(mem[o] | (mem[o + 1] << 8));
        },
        write16: (a, v) => {
            const o = Number(a);
            const x = BigInt.asUintN(16, BigInt(v));
            mem[o] = Number(x & 0xffn);
            mem[o + 1] = Number((x >> 8n) & 0xffn);
        },
        read32: (a) => {
            const o = Number(a);
            let v = 0n;
            for (let i = 3; i >= 0; i--) v = (v << 8n) | BigInt(mem[o + i]);
            return v;
        },
        write32: (a, v) => {
            const o = Number(a);
            const x = BigInt.asUintN(32, BigInt(v));
            for (let i = 0; i < 4; i++) mem[o + i] = Number((x >> BigInt(8 * i)) & 0xffn);
        },
        read64: (a) => {
            const o = Number(a);
            let v = 0n;
            for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(mem[o + i]);
            return v;
        },

        // ROP dispatch
        call_rop,

        // sockets
        socket: () => BigInt(++fdCounter),
        bind: () => 0n,
        listen: () => 0n,
        accept: () => BigInt(++fdCounter),
        recv: (fd, buf, len) => {
            const n = Math.min(Number(len), wire.length - wirePos);
            if (n <= 0) return 0n;
            mem.set(wire.subarray(wirePos, wirePos + n), Number(buf));
            wirePos += n;
            return BigInt(n);
        },
        close: () => 0n,
        setsockopt: () => 0n,

        // runner helpers the deploy script relies on
        bytes_to_string: (bytes) => {
            let binary = "";
            for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
            return decodeURIComponent(ctx.escape(binary));
        },
        escape: typeof escape === "function" ? escape : (s) => String(s),
        unescape: typeof unescape === "function" ? unescape : (s) => String(s),
        log: async (msg) => { logLines.push(String(msg)); },
        toHex: (num) => "0x" + BigInt(num).toString(16).padStart(16, "0"),
        delete_file: (p) => { fsMap.delete(p); return 0n; },
        commitSaveData: (mount) => { commitCount++; return 0n; },
    };

    let src = deploySrc;
    if (opts.publish === false) {
        const pat = "const PUBLISH = true;";
        if (src.split(pat).length - 1 !== 1) throw new Error("PUBLISH pattern not unique in deploy src");
        src = src.replace(pat, "const PUBLISH = false;");
    }

    const script = new vm.Script(src, { filename: "persist_deploy.js" });
    const context = vm.createContext(ctx);
    await script.runInContext(context);

    return { fsMap, dirs, commitCount, logLines, seed };
}

// ---- assertions ---------------------------------------------------------------
let failures = 0;
function check(name, cond, detail) {
    if (cond) {
        console.log("PASS  " + name);
    } else {
        failures++;
        console.log("FAIL  " + name + (detail ? "  | " + detail : ""));
    }
}

function expectUntouched(r, label) {
    check(label + ": FS unchanged from seed", fsEquals(r.fsMap, r.seed),
        "keys=" + JSON.stringify([...r.fsMap.keys()]));
    check(label + ": no commit", r.commitCount === 0, "commits=" + r.commitCount);
    check(label + ": no writes started", !r.logLines.some(l => l.includes("writing ")));
    check(label + ": DEPLOY ERROR logged", r.logLines.some(l => l.includes("DEPLOY ERROR")),
        JSON.stringify(r.logLines.slice(-3)));
}

(async () => {
    // ---- T1: happy path (re-stage) ----
    {
        const r = await run({ wire: goodWire(), publish: true });
        const expect = new Map([
            [SAVE_MAIN, mainBytes],
            [SAVE_CORE, coreBytes],
            [SAVE_MANIFEST, manifestBytes],
        ]);
        check("T1: FS final state exact", fsEquals(r.fsMap, expect),
            "keys=" + JSON.stringify([...r.fsMap.keys()]));
        check("T1: lock deleted", !r.fsMap.has(SAVE_LOCK));
        check("T1: exactly ONE commit", r.commitCount === 1, "commits=" + r.commitCount);
        check("T1: dirs include kaihen/hbui + net",
            r.dirs.has("user0:/games/com.mojang/resource_packs/payload/subpacks/kaihen/hbui/") &&
            r.dirs.has("user0:/games/com.mojang/resource_packs/payload/subpacks/net/"));
        const iMain = r.logLines.findIndex(l => l.includes("writing " + SAVE_MAIN));
        const iCore = r.logLines.findIndex(l => l.includes("writing " + SAVE_CORE));
        const iMan = r.logLines.findIndex(l => l.includes("writing " + SAVE_MANIFEST));
        check("T1: write order data-first, manifest last",
            iMain >= 0 && iCore > iMain && iMan > iCore,
            "idx " + iMain + "," + iCore + "," + iMan);
        check("T1: validated + verified + committed logged",
            r.logLines.some(l => l.includes("validate: candidate set OK")) &&
            r.logLines.filter(l => l.includes("written + read-back verified")).length === 3 &&
            r.logLines.some(l => l.includes("=== committed")));
        check("T1: no DEPLOY ERROR", !r.logLines.some(l => l.includes("DEPLOY ERROR")));
    }

    // ---- T2: core.js size mismatch (receiver gate) ----
    {
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: Buffer.concat([coreBytes, Buffer.from([0x00])]) },
            { save: SAVE_MANIFEST, data: manifestBytes },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T2 size-mismatch");
        check("T2: error names size mismatch",
            r.logLines.some(l => l.includes("size mismatch") && l.includes("core.js")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    // ---- T3: unexpected path (allowlist gate) ----
    {
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: coreBytes },
            { save: SAVE_MANIFEST, data: manifestBytes },
            { save: "user0:/evil.txt", data: Buffer.from("x") },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T3 unexpected-path");
        check("T3: error names unexpected path",
            r.logLines.some(l => l.includes("unexpected path")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    // ---- T4: core.js marker missing (validate gate, same size) ----
    {
        const marker = Buffer.from("__CIVSWITCHFS_PAYLOAD__");
        const junk = Buffer.alloc(marker.length, 0x78); // 'x'
        let coreNoMarker = Buffer.from(coreBytes);
        let idx = coreNoMarker.indexOf(marker);
        while (idx !== -1) {
            junk.copy(coreNoMarker, idx);
            idx = coreNoMarker.indexOf(marker, idx + 1);
        }
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: coreNoMarker },
            { save: SAVE_MANIFEST, data: manifestBytes },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T4 marker-missing");
        check("T4: error names marker missing",
            r.logLines.some(l => l.includes("marker missing")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    // ---- T5: manifest not JSON (size-padded to pass the size gate) ----
    {
        const broken = Buffer.from("{ not json at all".padEnd(manifestBytes.length, " "));
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: coreBytes },
            { save: SAVE_MANIFEST, data: broken },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T5 broken-json");
        check("T5: error names invalid JSON",
            r.logLines.some(l => l.includes("not valid JSON")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    // ---- T6: manifest wrong tiers (same-length string surgery keeps the size gate happy) ----
    {
        const manText = manifestBytes.toString("utf8");
        let swapped = manText
            .replace('"name": "Net Runner",\n            "memory_tier": 0',
                     '"name": "Net Runner",\n            "memory_tier": 1')
            .replace('"name": "FS-kaiHEN",\n            "memory_tier": 1',
                     '"name": "FS-kaiHEN",\n            "memory_tier": 0');
        if (swapped.length !== manText.length) throw new Error("T6: surgery changed length");
        const man2 = JSON.parse(swapped);
        const k2 = man2.subpacks.find(s => s.folder_name === "kaihen");
        const n2 = man2.subpacks.find(s => s.folder_name === "net");
        if (k2.memory_tier !== 0 || n2.memory_tier !== 1) throw new Error("T6: surgery did not swap tiers");
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: coreBytes },
            { save: SAVE_MANIFEST, data: Buffer.from(swapped) },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T6 wrong-tiers");
        check("T6: error names wrong tier",
            r.logLines.some(l => l.includes("wrong tier")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    // ---- T7: dry-run (PUBLISH=false) ----
    {
        const r = await run({ wire: goodWire(), publish: false });
        check("T7: FS unchanged from seed", fsEquals(r.fsMap, r.seed),
            "keys=" + JSON.stringify([...r.fsMap.keys()]));
        check("T7: no commit", r.commitCount === 0);
        check("T7: DRY RUN logged", r.logLines.some(l => l.includes("DRY RUN")));
        check("T7: candidate still validated", r.logLines.some(l => l.includes("validate: candidate set OK")));
        check("T7: no writes started", !r.logLines.some(l => l.includes("writing ")));
    }

    // ---- T8: candidate missing (only main + core streamed) ----
    {
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: coreBytes },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T8 missing-candidate");
        check("T8: error names missing candidate",
            r.logLines.some(l => l.includes("missing candidate")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    // ---- T9: duplicate path (single-delivery gate) ----
    {
        const wire = buildWire([
            { save: SAVE_MAIN, data: mainBytes },
            { save: SAVE_CORE, data: coreBytes },
            { save: SAVE_MANIFEST, data: manifestBytes },
            { save: SAVE_MAIN, data: mainBytes },
        ]);
        const r = await run({ wire, publish: true });
        expectUntouched(r, "T9 duplicate");
        check("T9: error names duplicate",
            r.logLines.some(l => l.includes("duplicate file")),
            JSON.stringify(r.logLines.slice(-3)));
    }

    console.log("---");
    console.log(failures === 0 ? "ALL SCENARIOS PASSED" : failures + " CHECK(S) FAILED");
    process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.error("HARNESS ERROR:", e); process.exit(2); });