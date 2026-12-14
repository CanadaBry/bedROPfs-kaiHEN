// find-svc.mjs — disassemble a function and report every `svc #n` in it.
// Usage: node tools/find-svc.mjs <startHex> [maxInsns]
import {disasmFn, fmt} from "./disasm.mjs";

const start = parseInt(process.argv[2], 16);
const max = parseInt(process.argv[3] || "120", 10);
const insns = await disasmFn(start, max);
const svcs = insns.filter(i => i.mn === "svc");
console.log("function @0x" + start.toString(16) + ": " + insns.length + " insns, svc count=" + svcs.length);
for (const s of svcs) {
    // decode imm16 from the raw word
    console.log("  svc @0x" + s.addr.toString(16) + "  -> " + s.mn + " " + s.op);
}
// also list any bl (calls) so we know if the real svc is in a callee
const bls = insns.filter(i => i.mn === "bl" || i.mn === "blr");
if (bls.length) {
    console.log("  calls (bl/blr): " + bls.map(b => b.addr.toString(16) + ":" + b.op).join(", "));
}
console.log("--- full ---");
console.log(fmt(insns));