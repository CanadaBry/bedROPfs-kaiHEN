// find-fork-bytes-in-imageB.mjs — for every byte string the chain verifies
// against, find where (if anywhere) those exact bytes live in MC image B.
// A hit means the function is byte-identical and merely relocated (offset-only
// change). A miss means MC's build differs and the function needs semantic
// identification. Read-only.
import {readFileSync} from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const IMG = readFileSync(path.join(__dirname, "..", "logs",
    "fulldump-2026-12-13-16-5.bin"));

function findAll(haystack, needle) {
    const out = [];
    let i = 0;
    while ((i = haystack.indexOf(needle, i)) !== -1) {
        out.push(i);
        i += 1; // allow overlaps (none expected, but be safe)
    }
    return out;
}

const NEEDLES = {
    // EVENT_CODE (workers.mjs) — verified by verifyEventCode
    "event.initialize": "280080525f04007108040039e8179f1a3f000072080000394800805208119f1a080400b9",
    "event.signal":     "ff0301d1fd7b01a9f65702a9f44f03a9fd430091f30300aa68464038e802003454008052",
    "event.clear":      "08100091bf3b03d51f2003d51f2003d509fd5f883f090071a10000541ffd098889ffff35",
    "event.wait":       "ff0301d1fd7b01a9f65702a9f44f03a9fd430091f30300aa684640384805003435008052",
    // PTHREAD_CODE (ro.mjs) — verified by verifyPthreadCode
    "pthread.create":              "ff4302d1fd7b04a9f92b00f9f85f06a9f65707a9f44f08a9",
    "pthread.join":                "e803202a1f0940f261020054fd7bbea9f44f01a9fd030091",
    "pthread.tryWait":             "484f00f0e10300aa084141f900c10391accf1214",
    "pthread.tryWaitImplementation":"ff0301d1fd7b01a9f51300f9f44f03a9fd43009128b041b9",
    // NATIVE wrappers (pm.mjs) — verified by verifyNativeStubs / verifyOutWrapper
    "native.threadId":   "e00f1ff8a10400d4e20340f9410000f9ff430091c0035fd6",
    "native.waitZero":   "e00f1ff8010300d4e20340f9410000b9ff430091c0035fd6",
    "native.processInfo":"e00f1ff8210500d4e20340f9410000f9ff430091c0035fd6",
    "native.cancelSync": "210300d4c0035fd6",
    "native.eventSignal":"210200d4c0035fd6",
    "native.eventClear": "410200d4c0035fd6",
    "wire.bareSend":     "410400d4c0035fd6"
};

let hits = 0, misses = 0;
for (const [label, hex] of Object.entries(NEEDLES)) {
    const needle = Buffer.from(hex, "hex");
    const offs = findAll(IMG, needle);
    if (offs.length) {
        hits++;
        console.log("HIT   " + label.padEnd(28) + " @ " +
            offs.map(o => "0x" + o.toString(16)).join(", ") +
            "  (" + needle.length + "B)");
    } else {
        misses++;
        console.log("MISS  " + label.padEnd(28) + "  (" + needle.length +
            "B) — not byte-identical anywhere in image B");
    }
}
console.log("\n" + hits + " byte-identical (relocate only), " + misses +
    " need semantic identification");