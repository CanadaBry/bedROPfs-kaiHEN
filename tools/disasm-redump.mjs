// disasm-redump.mjs — disassemble the targeted re-dump (current live image B)
// at given sdk offsets, mapping sdk offset -> stream offset via the sidecar.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rd = readFileSync(path.join(__dirname, "..", "logs", "redump-2026-12-13-16-3.bin"));
const sidecar = JSON.parse(readFileSync(path.join(__dirname, "..", "logs", "redump-2026-12-13-16-3.bin.json")));

const segs = [];
let streamOff = 0;
for (const s of sidecar.segments) {
    const sdkOff = parseInt(s.sdkOff, 16), size = parseInt(s.size, 16);
    segs.push({sdkOff, size, streamStart: streamOff});
    streamOff += size;
}
function toStream(sdkOff) {
    for (const s of segs) if (sdkOff >= s.sdkOff && sdkOff < s.sdkOff + s.size) return s.streamStart + (sdkOff - s.sdkOff);
    return -1;
}
let cs = null;
async function getCs() {
    if (cs) return cs;
    const {Capstone, loadCapstone, Const} = await import("capstone-wasm");
    await loadCapstone();
    cs = new Capstone(Const.CS_ARCH_ARM64, Const.CS_MODE_ARM | Const.CS_MODE_LITTLE_ENDIAN);
    return cs;
}
async function disasm(sdkOff, count = 10) {
    const cap = await getCs();
    const st = toStream(sdkOff);
    if (st < 0) return null;
    const buf = rd.subarray(st, st + count * 4);
    if (buf.length < count * 4) return null;
    const insns = cap.disasm(new Uint8Array(buf), {address: BigInt(sdkOff), count});
    return insns.map(i => ({addr: Number(i.address), mn: i.mnemonic, op: i.opStr}));
}
const fmt = (ins) => ins.map(i => "0x" + i.addr.toString(16).padStart(7, "0") + ":  " + i.mn.padEnd(9) + " " + i.op).join("\n");

const targets = [
    ["GetSystemTick   @0x140db0", 0x140db0],
    ["SleepThread     @0x140c70", 0x140c70],
    ["SM_Initialize   @0x158dc0", 0x158dc0],
    ["SM_Finalize     @0x158df0", 0x158df0],
    ["SendSyncRequest @0x157df0", 0x157df0],
    ["SM_GetService   @0x158f40", 0x158f40],
    ["socket::Socket  @0x159980", 0x159980],
    ["memcpy          @0x583770", 0x583770],
    ["memset          @0x583a40", 0x583a40],
    ["mkdir  (ctl)    @0x94be0 ", 0x94be0],
    ["commitSaveData  @0xab580 ", 0xab580],
    ["fs::detail::Find@0xae940 ", 0xae940],
    ["old svc table   @0x16e330", 0x16e330],
];
for (const [name, off] of targets) {
    console.log("=== " + name + " ===");
    const ins = await disasm(off, 10);
    if (!ins) { console.log("  (not in re-dump range)"); console.log(""); continue; }
    console.log(fmt(ins));
    console.log("");
}
