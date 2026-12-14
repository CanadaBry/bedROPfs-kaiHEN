// dump-event-bytes.mjs — full 32B MC bytes at the derived event offsets; confirm
// the fork's EVENT_*_BYTES needles match byte-for-byte. Read-only.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs",
    "fulldump-2026-12-13-16-5.bin"));

function hexOf(off, n) {
    let s = ""; for (let i = 0; i < n; i++) {
        const b = IMG[off + i]; s += (b < 16 ? "0" : "") + b.toString(16);
    } return s;
}
function findAll(hay, needle) {
    const out = []; let i = 0;
    while ((i = hay.indexOf(needle, i)) !== -1) { out.push(i); i += 1; }
    return out;
}

// fork's Civ7 event needles (workers.mjs) + MC event offsets (derived)
const EVENTS = [
    ["initialize", 0x13c070, "280080525f04007108040039e8179f1a3f000072080000394800805208119f1a080400b9"],
    ["signal",     0x13c0b0, "ff0301d1fd7b01a9f65702a9f44f03a9fd430091f30300aa68464038e802003454008052"],
    ["clear",      0x13c1d0, "08100091bf3b03d51f2003d51f2003d509fd5f883f090071a10000541ffd098889ffff35"],
    ["wait",       0x13c210, "ff0301d1fd7b01a9f65702a9f44f03a9fd430091f30300aa684640384805003435008052"]
];

let pass = 0, fail = 0;
console.log("=== event functions: fork 36B needle vs MC bytes ===");
for (const [name, off, needle] of EVENTS) {
    const got = hexOf(off, needle.length / 2);
    const match = got === needle;
    if (match) pass++; else fail++;
    console.log("  " + (match ? "PASS" : "FAIL") + "  " + name.padEnd(11) +
        " @0x" + off.toString(16) + "  MC=" + got);
    if (!match) console.log("        Civ7=" + needle);
    // needle hit count (uniqueness)
    const hits = findAll(IMG, Buffer.from(needle, "hex"));
    console.log("            Civ7-needle hits in image B: " +
        hits.map(o => "0x" + o.toString(16)).join(", "));
}

// finalize + tryWait (declared, unused): record MC bytes + symbol
console.log("\n=== event finalize / tryWait (declared, unused) ===");
for (const [name, off] of [["finalize", 0x13c0a0], ["tryWait", 0x13c370]]) {
    console.log("  " + name.padEnd(11) + " @0x" + off.toString(16) +
        "  MC(16B)=" + hexOf(off, 16));
}

console.log("\n=== SUMMARY: " + pass + " pass, " + fail + " fail ===");
process.exit(fail === 0 ? 0 : 1);
