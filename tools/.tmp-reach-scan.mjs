// Scratch: exact reach(S) table using the real config functions.
import {planAimLadder, planShotComposition, payloadBytesForAim,
        predictMarkerOffset, HEADER_BYTES} from "../../civfs/CivSwitchFS/src/core/config.mjs";

const ladderShots = planAimLadder({guardCount: 4, maxRunPages: 12});
console.log("aim formula check (guardChunks=8):");
for (const k of [1, 2, 5, 11, 12]) {
    const aim = predictMarkerOffset({runPages: k, guardChunks: 8});
    const closed = (k - 1) * 0x1000 - 0x990;
    console.log(`  run ${k}: aim=0x${aim.toString(16)} closed=0x${closed.toString(16)} ${aim === (closed > 0 ? closed : 0) ? "OK" : "MISMATCH"}`);
}
console.log(`HEADER_BYTES=0x${HEADER_BYTES.toString(16)}; ladder rungs: ${ladderShots.map(s => s.runPages).join(",")}`);
console.log("");

function reachAt(S) {
    const reachable = [];
    for (const shot of ladderShots) {
        const comp = planShotComposition({guardCount: shot.guardCount, aim: shot.aim, slotSize: S});
        if (comp) reachable.push(shot.runPages);
    }
    return reachable;
}

console.log("reach table (S -> reachable runs; closed-form max run):");
console.log("  S        reach                 closed-form max");
for (let S = 0x800; S <= 0x2000; S += 0x100) {
    const r = reachAt(S);
    // closed form: run k resolvable iff (k-1)*0x1000 - 0x990 + 0x13 <= 5*S  (aim>0 rungs only)
    let maxK = 0;
    for (const shot of ladderShots) {
        if (shot.aim + HEADER_BYTES + 1 <= 5 * S) maxK = shot.runPages;
    }
    const actualMax = r.length ? r[r.length - 1] : 0;
    const label = `runs ${r.length ? r[0] + ".." + actualMax : "(none)"}`.padEnd(16);
    console.log(`  0x${S.toString(16).padEnd(6)}  ${label} max=${maxK} ${actualMax === maxK ? "" : "MISMATCH!"}`);
}

// Fine-grained: find the exact S thresholds where reach increases (0x10 steps).
console.log("");
console.log("threshold scan (0x10 steps): S where a new max run appears");
let prevMax = 0;
for (let S = 0x10; S <= 0x2100; S += 0x10) {
    const r = reachAt(S);
    const m = r.length ? r[r.length - 1] : 0;
    if (m > prevMax) {
        console.log(`  S=0x${S.toString(16)}: reach extends to run ${m} (payload need for run ${m}: 0x${(predictMarkerOffset({runPages: m, guardChunks: 8}) + HEADER_BYTES + 1).toString(16)}; 5S=0x${(5 * S).toString(16)})`);
        prevMax = m;
    }
}