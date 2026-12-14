// verify-chain-adaptation.mjs — offline pre-rebuild gate for the MC-adapted
// kaiHEN chain sources (civfs/CivSwitchFS/src/). Ties three artifacts together:
//
//   (1) chain source constants  <->  offsets/mc-offsets.json "kaihen" section
//   (2) every byte needle/expect in the sources  <->  image B ground truth
//   (3) bridge SDK_DIAG_OFFSETS table  <->  JSON + sources + image B,
//       including the len === expect.length/2 consistency the V2 table lacked.
//
// Runs entirely on the PC; no console needed. Exit 0 = all pass, 1 = any fail.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import crypto from "node:crypto";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, "..");                      // bedrop-fs
const SRC = path.join(ROOT, "..", "civfs", "CivSwitchFS", "src");

const offsets = JSON.parse(
    readFileSync(path.join(ROOT, "offsets", "mc-offsets.json"), "utf8"));
const kai = offsets.kaihen;
const img = readFileSync(path.join(ROOT, offsets.image.path));

let pass = 0, fail = 0;
const ok = (label, msg) => { pass++; console.log("  PASS  " + label + (msg ? "  — " + msg : "")); };
const bad = (label, msg) => { fail++; console.log("  FAIL  " + label + (msg ? "  — " + msg : "")); };
const ck = (cond, label, msg) => cond ? ok(label, msg) : bad(label, msg);

const hexAt = (off, len) => img.subarray(off, off + len).toString("hex");
const jval = s => parseInt(s, 16);                            // JSON "0x..." -> Number

const readSrc = rel => readFileSync(path.join(SRC, rel), "utf8");
// extract the text of an object literal: NAME = { ... };
function block(text, name, file) {
    const m = text.match(new RegExp(name + "\\s*=\\s*\\{([\\s\\S]*?)\\n\\};"));
    if (!m) { bad(file + " " + name, "object literal not found"); return ""; }
    return m[1];
}

// ---------------------------------------------------------------- image first
console.log("[image integrity]");
{
    const sha = crypto.createHash("sha256").update(img).digest("hex");
    ck(sha === offsets.image.sha256, "image sha256", sha.slice(0, 16) + "...");
    ck(img.length === offsets.image.size, "image size", String(img.length));
}

// ---------------------------------------------------------------- (1) workers.mjs
console.log("\n[workers.mjs EVENT_CODE + needles]");
{
    const text = readSrc("kaihen/workers.mjs");
    const blk = block(text, "EVENT_CODE", "workers.mjs");
    for (const fn of ["initialize", "finalize", "wait", "tryWait", "signal", "clear"]) {
        const m = blk.match(new RegExp(fn + ":\\s*(0x[0-9a-fA-F]+)"));
        const want = jval(kai.eventCode[fn].value);
        if (!m) { bad("EVENT_CODE." + fn, "not found in source"); continue; }
        ck(parseInt(m[1], 16) === want, "EVENT_CODE." + fn,
            "source " + m[1] + " == json " + kai.eventCode[fn].value);
    }
    // the four verified needles must equal the JSON bytes AND match image B
    // at the source-declared offset (offsets from source, bytes from source —
    // image is the independent third party).
    const needles = {
        initialize: "EVENT_INIT_BYTES", signal: "EVENT_SIGNAL_BYTES",
        clear: "EVENT_CLEAR_BYTES", wait: "EVENT_WAIT_BYTES"
    };
    for (const [fn, constName] of Object.entries(needles)) {
        const nm = text.match(new RegExp(constName + '\\s*=\\s*"([0-9a-fA-F]+)"'));
        if (!nm) { bad(fn + " needle", constName + " not found"); continue; }
        const needle = nm[1];
        const jb = kai.eventCode[fn].bytes;
        ck(needle === jb, fn + " needle == json bytes", needle.length / 2 + "B");
        const off = jval(kai.eventCode[fn].value);
        ck(hexAt(off, needle.length / 2) === needle, fn + " needle @ image " +
            "0x" + off.toString(16), "36B ground-truth match");
    }
}

// ---------------------------------------------------------------- (2) bootstrap.mjs
console.log("\n[bootstrap.mjs PTHREAD]");
{
    const text = readSrc("kaihen/bootstrap.mjs");
    const blk = block(text, "PTHREAD", "bootstrap.mjs");
    for (const fn of ["create", "join", "tryWait"]) {
        const m = blk.match(new RegExp(fn + ":\\s*(0x[0-9a-fA-F]+)"));
        const want = jval(kai.pthread[fn].value);
        if (!m) { bad("PTHREAD." + fn, "not found in source"); continue; }
        ck(parseInt(m[1], 16) === want, "PTHREAD." + fn,
            "source " + m[1] + " == json " + kai.pthread[fn].value);
    }
}

// ---------------------------------------------------------------- (3) ro.mjs
console.log("\n[ro.mjs SM_GET_SERVICE / SVC_QUERY_MEMORY / PTHREAD_CODE]");
{
    const text = readSrc("kaihen/ro.mjs");
    const sm = text.match(/SM_GET_SERVICE\s*=\s*(0x[0-9a-fA-F]+)/);
    ck(sm && parseInt(sm[1], 16) === jval(kai.smGetService.value),
        "SM_GET_SERVICE", sm ? sm[1] + " == " + kai.smGetService.value : "not found");
    const qm = text.match(/SVC_QUERY_MEMORY\s*=\s*(0x[0-9a-fA-F]+)/);
    ck(qm && parseInt(qm[1], 16) === jval(kai.svcQueryMemory.value),
        "SVC_QUERY_MEMORY", qm ? qm[1] + " == " + kai.svcQueryMemory.value : "not found");
    // queryMemory bytes: source declares none; json bytes must match image.
    const qmOff = jval(kai.svcQueryMemory.value);
    ck(hexAt(qmOff, kai.svcQueryMemory.bytes.length / 2) === kai.svcQueryMemory.bytes,
        "svcQueryMemory bytes @ image", "0x" + qmOff.toString(16));

    const blk = block(text, "PTHREAD_CODE", "ro.mjs");
    for (const fn of ["create", "join", "tryWait", "tryWaitImplementation"]) {
        const m = blk.match(new RegExp(
            fn + ":\\s*\\{\\s*offset:\\s*(0x[0-9a-fA-F]+),\\s*\\n?\\s*bytes:\\s*\"([0-9a-fA-F]+)\""));
        const j = kai.pthread[fn];
        if (!m) { bad("PTHREAD_CODE." + fn, "entry not found"); continue; }
        const off = parseInt(m[1], 16), bytes = m[2];
        ck(off === jval(j.value), "PTHREAD_CODE." + fn + " offset",
            "source " + m[1] + " == json " + j.value);
        ck(bytes === j.bytes, "PTHREAD_CODE." + fn + " bytes == json",
            bytes.length / 2 + "B");
        ck(hexAt(off, bytes.length / 2) === bytes,
            "PTHREAD_CODE." + fn + " bytes @ image 0x" + off.toString(16));
    }
    // tryWaitAdapterBytes must stay target-agnostic (no baked sdk offset).
    const ad = text.match(/tryWaitAdapterBytes[\s\S]*?\n\}/);
    const words = ad ? (ad[0].match(/0x[0-9a-fA-F]{8}/g) || []) : [];
    ck(ad && words.length === 4 && !words.some(w => {
        const v = parseInt(w, 16);
        return v >= 0x130000 && v <= 0x180000;               // sdk-code range
    }), "tryWaitAdapterBytes target-agnostic", words.join(" "));
}

// ---------------------------------------------------------------- (4) pm.mjs
console.log("\n[pm.mjs NATIVE + OUT_WRAPPER_TEMPLATES]");
{
    const text = readSrc("kaihen/pm.mjs");
    const blk = block(text, "NATIVE", "pm.mjs");
    const jsonKey = {
        cancelSynchronization: "cancelSynchronization",
        eventSyscallScan: "eventSyscallScan",
        threadId: "threadId", waitZero: "waitZero", processInfo: "processInfo"
    };
    for (const [name, jk] of Object.entries(jsonKey)) {
        const m = blk.match(new RegExp(name + ":\\s*(\\d+)"));
        const want = jval(kai.native[jk].value);
        if (!m) { bad("NATIVE." + name, "not found in source"); continue; }
        ck(parseInt(m[1], 10) === want, "NATIVE." + name,
            "source " + m[1] + " == json " + want + " (0x" + want.toString(16) + ")");
    }
    const tblk = block(text, "OUT_WRAPPER_TEMPLATES", "pm.mjs");
    for (const name of ["threadId", "waitZero", "processInfo"]) {
        const m = tblk.match(new RegExp(
            name + ":\\s*\\{[^}]*bytes:\\s*\"([0-9a-fA-F]+)\""));
        const j = kai.native[name];
        if (!m) { bad("template " + name, "not found"); continue; }
        ck(m[1] === j.bytes, "template " + name + " bytes == json");
        const off = jval(j.value);
        ck(hexAt(off, m[1].length / 2) === m[1],
            "template " + name + " bytes @ image 0x" + off.toString(16));
    }
    // cancelSync bytes (scan-qualified stub; json-recorded) vs image
    const csOff = jval(kai.native.cancelSynchronization.value);
    ck(hexAt(csOff, kai.native.cancelSynchronization.bytes.length / 2) ===
        kai.native.cancelSynchronization.bytes,
        "cancelSync bytes @ image 0x" + csOff.toString(16));
    // scan-region self-consistency: signal/clear bare-svc patterns sit at the
    // Civ7-relative offsets from eventSyscallScan (pm.mjs scan contract).
    // A64 svc decode: family mask 0xFFE0001F === 0xD4000001, svc# = bits[19:5].
    const base = jval(kai.native.eventSyscallScan.value);
    const isSvc = w => ((w & 0xFFE0001F) >>> 0) === 0xD4000001;
    const svcNum = w => (w >>> 5) & 0x7FFF;
    const sig = img.readUInt32LE(base + 0xAC), clr = img.readUInt32LE(base + 0xB4);
    ck(isSvc(sig) && svcNum(sig) === 0x11 &&
        img.readUInt32LE(base + 0xAC + 4) === 0xD65F03C0,
        "scan region signal stub @ +0xAC", "svc#0x11; ret");
    ck(isSvc(clr) && svcNum(clr) === 0x12 &&
        img.readUInt32LE(base + 0xB4 + 4) === 0xD65F03C0,
        "scan region clear stub @ +0xB4", "svc#0x12; ret");
}

// ---------------------------------------------------------------- (5) bare send
console.log("\n[wire.mjs / threadsend.mjs BARE_SEND]");
{
    const wire = readSrc("kaihen/wire.mjs");
    const off = wire.match(/BARE_SEND_OFFSET\s*=\s*(0x[0-9a-fA-F]+)/);
    const byt = wire.match(/BARE_SEND_BYTES\s*=\s*"([0-9a-fA-F]+)"/);
    const j = kai.native.bareSend;
    ck(off && parseInt(off[1], 16) === jval(j.value),
        "wire BARE_SEND_OFFSET", off ? off[1] + " == " + j.value : "not found");
    ck(byt && byt[1] === j.bytes, "wire BARE_SEND_BYTES == json");
    const bOff = jval(j.value);
    ck(hexAt(bOff, j.bytes.length / 2) === j.bytes,
        "bareSend bytes @ image 0x" + bOff.toString(16));

    const ts = readSrc("kaihen/threadsend.mjs");
    const tsoff = ts.match(/BARE_SEND_OFFSET\s*=\s*(0x[0-9a-fA-F]+)/);
    ck(tsoff && parseInt(tsoff[1], 16) === jval(j.value),
        "threadsend BARE_SEND_OFFSET", tsoff ? tsoff[1] + " == " + j.value : "not found");
}

// ---------------------------------------------------------------- (6) bridge table
console.log("\n[kaihen-bridge.mjs SDK_DIAG_OFFSETS]");
{
    const text = readSrc("kaihen-bridge.mjs");
    const m = text.match(/const SDK_DIAG_OFFSETS\s*=\s*\[([\s\S]*?)\n\];/);
    if (!m) { bad("bridge table", "array not found"); }
    else {
        const entries = [];
        const re = /\{label:\s*"([^"]+)",\s*offset:\s*(0x[0-9a-fA-F]+|\d+),\s*len:\s*(0x[0-9a-fA-F]+|\d+),\s*expect:\s*(null|"[0-9a-fA-F]+")\}/g;
        let e;
        while ((e = re.exec(m[1])) !== null) {
            entries.push({label: e[1], offset: parseInt(e[2], (e[2][0] === "0" ? 16 : 10)),
                len: parseInt(e[3], (e[3][0] === "0" ? 16 : 10)),
                expect: e[4] === "null" ? null : e[4].slice(1, -1)});
        }
        ck(entries.length === 18, "table entry count", String(entries.length));

        // label -> {json section path, source needle const or template}
        const map = {
            "event initialize": ["eventCode", "initialize"],
            "event finalize": ["eventCode", "finalize"],
            "event signal": ["eventCode", "signal"],
            "event clear": ["eventCode", "clear"],
            "event wait": ["eventCode", "wait"],
            "event tryWait": ["eventCode", "tryWait"],
            "pthread create": ["pthread", "create"],
            "pthread tryWait": ["pthread", "tryWait"],
            "pthread tryWaitImpl": ["pthread", "tryWaitImplementation"],
            "pthread join": ["pthread", "join"],
            "sm GetService": ["smGetService", null],
            "svc queryMemory": ["svcQueryMemory", null],
            "bare svc send": ["native", "bareSend"],
            "native threadId": ["native", "threadId"],
            "native waitZero": ["native", "waitZero"],
            "native cancelSync": ["native", "cancelSynchronization"],
            "native processInfo": ["native", "processInfo"],
            "native event scan region": ["native", "eventSyscallScan"]
        };

        for (const entry of entries) {
            const [sec, key] = map[entry.label] || [];
            if (!sec) { bad("bridge '" + entry.label + "'", "no mapping"); continue; }
            const j = key ? kai[sec][key] : kai[sec];
            // offset agreement with JSON
            ck(entry.offset === jval(j.value),
                "bridge '" + entry.label + "' offset == json",
                "0x" + entry.offset.toString(16));
            // len/expect consistency (the V2 bug class)
            if (entry.expect) {
                ck(entry.len * 2 === entry.expect.length,
                    "bridge '" + entry.label + "' len == expect bytes",
                    "len=" + entry.len + " expect=" + (entry.expect.length / 2) + "B");
                // expect vs json bytes (where json records bytes)
                if (j.bytes) {
                    ck(entry.expect === j.bytes,
                        "bridge '" + entry.label + "' expect == json bytes");
                }
                // expect vs image B at the declared offset (ground truth)
                ck(hexAt(entry.offset, entry.expect.length / 2) === entry.expect,
                    "bridge '" + entry.label + "' expect @ image 0x" +
                    entry.offset.toString(16));
            }
        }
    }
}

console.log("\n=== RESULT: " + pass + " pass, " + fail + " fail ===");
process.exit(fail === 0 ? 0 : 1);