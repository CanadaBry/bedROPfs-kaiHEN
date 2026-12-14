// verify-bedropfs.mjs — cross-check every bedROPfs (unverified) offset claim
// against the verified full live image B (fulldump-2026-12-13-16-5.bin).
//
// Evidence per claim:
//   1. DISASM   — the actual instructions at the offset (ground truth).
//   2. SVC scan — for SVC wrappers, the `svc #n` number found (kernel ABI).
//   3. SYMTAB   — does the symbol table place a named symbol at this offset?
//   4. NAME-XREF— does the symbol table's offset for the expected function
//                 equal the claimed offset? (strongest cross-reference)
//
// Symbol table is filtered to records whose flags are among the 8 dominant
// (count>=8) values, dropping ~25 garbage/misaligned records.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const IMG = readFileSync(path.join(__dirname, "..", "logs", "fulldump-2026-12-13-16-5.bin"));

// --- symbol table (filtered) ----------------------------------------------
const GOOD_FLAGS = new Set([
    "0x020012", "0x150021", "0x020022", "0x0d0021",
    "0x0d0011", "0x150011", "0x1c0011", "0x000010",
]);
const symAt = new Map();   // offset -> [names]
const byName = new Map();  // name -> [offsets]
let kept = 0, dropped = 0;
for (const line of readFileSync(path.join(__dirname, "..", "logs", "symbols-all.tsv"), "utf8").split("\n")) {
    if (!line.trim()) continue;
    const parts = line.split("\t");
    if (parts.length < 3) { dropped++; continue; }
    const [offStr, flagStr, name] = parts;
    if (!GOOD_FLAGS.has(flagStr)) { dropped++; continue; }
    const off = parseInt(offStr, 16);
    if (off >= IMG.length) { dropped++; continue; }
    kept++;
    if (!symAt.has(off)) symAt.set(off, []);
    symAt.get(off).push(name);
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push(off);
}

// --- capstone --------------------------------------------------------------
let cs = null;
async function getCs() {
    if (cs) return cs;
    const {Capstone, loadCapstone, Const} = await import("capstone-wasm");
    await loadCapstone();
    cs = new Capstone(Const.CS_ARCH_ARM64, Const.CS_MODE_ARM | Const.CS_MODE_LITTLE_ENDIAN);
    return cs;
}
async function disasm(sdkOff, count = 12) {
    const cap = await getCs();
    if (sdkOff < 0 || sdkOff + count * 4 > IMG.length) return null;
    const buf = IMG.subarray(sdkOff, sdkOff + count * 4);
    const insns = cap.disasm(new Uint8Array(buf), {address: BigInt(sdkOff), count});
    return insns.map(i => ({addr: Number(i.address), mn: i.mnemonic, op: i.opStr}));
}
async function findSvc(sdkOff, max = 8) {
    for (let i = 0; i < max; i++) {
        const off = sdkOff + i * 4;
        if (off + 4 > IMG.length) break;
        const w = IMG.readUInt32LE(off);
        // >>>0 : JS & yields signed int32; compare unsigned against svc mask
        if (((w & 0xFFE0001F) >>> 0) === 0xD4000001) return {svcNum: (w >>> 5) & 0xFFFF, at: off, idx: i};
    }
    return null;
}
const fmt = (ins) => ins.map(i =>
    "        0x" + i.addr.toString(16).padStart(7, "0") + ":  " + i.mn.padEnd(9) + " " + i.op).join("\n");

// --- bedROPfs claimed offsets ----------------------------------------------
// [name, offset, category, claimed semantic, expected symbol substring for xref]
const CLAIMS = [
    ["IPC_SEND_DISPATCHER", 0x157df0, "SYM", "nn::sf::hipc::SendSyncRequest", "SendSyncRequest"],
    ["SM_Initialize",       0x158dc0, "SYM", "InitializeHipcServiceResolution", "InitializeHipcServiceResolution"],
    ["SM_Finalize",         0x158df0, "SYM", "FinalizeHipcServiceResolution", "FinalizeHipcServiceResolution"],
    ["SM_GetService",       0x158f40, "SYM", "ConnectToHipcService", "ConnectToHipcService"],
    ["SM_GetServiceHandle", 0x159120, "SYM", "nn::sm::GetServiceHandle", "GetServiceHandle"],
    ["F_FindMount",         0xae940,  "SYM", "nn::fs::detail::Find", "detail4Find"],
    ["F_CloseHandle",       0x175644, "SVC", "svc #0x16 CloseHandle", ""],
    ["F_Socket",            0x159980, "SYM", "nn::socket::Socket", "socket"],
    ["F_Connect",           0x159890, "SYM", "nn::socket::Connect", "socket"],
    ["F_Send",              0x159810, "SYM", "nn::socket::Send", "socket"],
    ["F_SockClose",         0x1599d0, "SYM", "nn::socket::Close", "socket"],
    ["F_Sleep",             0x140c70, "SYM", "nn::os::SleepThread", "SleepThread"],
    ["F_Tick",              0x140db0, "SYM", "nn::os::GetSystemTick", "GetSystemTick"],
    ["GADGET_LOAD_TABLE",   0x50074,  "GADGET", "ldr x8,[x21]; add x0,x8,w20; ret", ""],
    ["GADGET_CALL4",        0x3b2070, "GADGET", "x0-x3 from x25/x21/x20/x19; blr [x8+0x70]", ""],
    ["GADGET_SAVE_RESULT",  0x1a8740, "GADGET", "str x0,[x19]; ret", ""],
    ["GADGET_LONGJMP",      0x5b2534, "GADGET", "context restore + br x30", ""],
    ["GADGET_MEMSET",       0x583a40, "SYM", "memset", "memset"],
    ["GADGET_MEMCPY",       0x583770, "SYM", "memcpy thunk", "memcpy"],
    ["F_WaitForAddress",    0x17588c, "SVC", "svc #0x34 WaitForAddress", ""],
    ["F_SignalToAddress",   0x175774, "SVC", "svc #0x35 SignalToAddress", ""],
    ["SVC_CreateThread",    0x17558c, "SVC", "CreateThread", ""],
    ["SVC_StartThread",     0x1755a4, "SVC", "StartThread", ""],
    ["SVC_ExitThread",      0x1755ac, "SVC", "svc #0x0A ExitThread", ""],
    ["SVC_WaitSync",        0x175654, "SVC", "WaitSynchronization", ""],
    ["SVC_SetThreadCoreMask",0x1755fc,"SVC", "SetThreadCoreMask", ""],
    ["SVC_GetThreadPriority",0x140c30,"SYM", "GetThreadPriority", "GetThreadPriority"],
    ["SVC_GetThreadCoreMask",0x140d30,"SYM", "GetThreadCoreMask", "GetThreadCoreMask"],
];

console.log("=".repeat(78));
console.log("bedROPfs offset verification vs image B  (fulldump-2026-12-13-16-5.bin)");
console.log("symbol table: " + kept + " clean records kept, " + dropped + " garbage dropped");
console.log("=".repeat(78));

let symOK = 0, symXrefOK = 0, symBad = 0, svcOK = 0, svcBad = 0;
for (const [name, off, cat, claim, xref] of CLAIMS) {
    const namesHere = symAt.get(off) || [];
    const svc = (cat === "SVC") ? await findSvc(off) : null;
    const ins = await disasm(off, cat === "GADGET" ? 14 : 10);

    // name xref: find offsets for symbols whose name contains `xref`
    let xrefInfo = "";
    if (xref) {
        const matches = [];
        for (const [symName, offs] of byName) {
            if (symName.includes(xref)) for (const o of offs) matches.push({symName, o});
        }
        const atClaim = matches.filter(m => m.o === off);
        if (atClaim.length) {
            symXrefOK++;
            xrefInfo = "    NAME-XREF ✓  '" + atClaim[0].symName + "' is at claimed offset";
        } else if (matches.length) {
            xrefInfo = "    NAME-XREF ~  '" + xref + "' found at: " +
                matches.slice(0, 4).map(m => "0x" + m.o.toString(16)).join(", ") +
                (matches.some(m => m.o === off) ? "" : "  (NOT at claim)");
        } else {
            xrefInfo = "    NAME-XREF ✗  no symbol contains '" + xref + "'";
        }
    }

    console.log("\n[" + cat + "] " + name + "  @ sdk+0x" + off.toString(16) + "   — " + claim);
    if (cat === "SYM") {
        if (namesHere.length) { symOK++; console.log("    SYMTAB ✓  at this offset: " + namesHere.slice(0, 3).join(", ")); }
        else { symBad++; console.log("    SYMTAB ✗  no clean symbol at this offset"); }
    } else if (cat === "SVC") {
        if (svc) { svcOK++; console.log("    SVC ✓    svc #" + svc.svcNum + " (0x" + svc.svcNum.toString(16) +
            ") at +" + (svc.idx * 4) + "B" + (svc.idx === 0 ? " (entry)" : "")); }
        else { svcBad++; console.log("    SVC ✗    no svc within 8 insns"); }
    }
    if (xrefInfo) console.log(xrefInfo);
    if (ins) { console.log("    disasm:"); console.log(fmt(ins)); }
    else console.log("    (disasm failed)");
}

console.log("\n" + "=".repeat(78));
console.log("SUMMARY");
console.log("  SYMTAB (symbol at offset):   " + symOK + " ok / " + (symOK + symBad));
console.log("  NAME-XREF (claim==sym off): " + symXrefOK + " ok");
console.log("  SVC wrappers found:          " + svcOK + " ok / " + (svcOK + svcBad));
console.log("  GADGETS: 4 (eyeball disasm above)");
console.log("=".repeat(78));