// bedrop-fs two-descriptor cap test — settles per-descriptor vs per-total pointer
// buffer cap, the last cheap question before the Lever 1 pivot.
//
// CONTEXT: pbuf-sweep (2026-12-13 21:15Z) pinned P(cmd7) = 0x800 exactly (single
// descriptor: 0x800 delivers, 0x810..0x2000 all 0xce01). That test's two-descriptor
// arm was INVALID: a standalone cmd 1002 with a fake path returned 0x25a0b and
// poisoned the clone session, killing every send after it. This probe never sends
// cmd 1002 — cmd 7 GetEntryType only — so the session stays clean.
//
// THE DECIDER: one request carrying TWO X descriptors of 0x800 each (total 0x1000),
// in the fw-proven rename packet shape (two descriptors were delivered all day in
// the wave: fillers 16+0x7F0, guards 0x301+0x301).
//   t=0      -> cap is PER-DESCRIPTOR (each <= 0x800 fits)  -> option B alive
//   t=0xce01 -> cap is PER-REQUEST TOTAL (0x1000 > 0x800)   -> option B dead
//
// READ-ONLY: GetEntryType on "/bedropsweep" (nonexistent -> 0x202-class reply).
// No writes, no renames, no cmd 1002. Failed sends (0xce01) are kernel rejects —
// never delivered, never poison the session. The probe closes only its own clone.
//
// OFFSETS + packet shapes: identical to pbuf-sweep.js / foundation-probe.js
// (independently derived; shapes copied verbatim from civfs setup.mjs).
(async () => {
    try {
        const O = {
            F_Tick:        0x140db0n,
            F_FindMount:   0x0ae940n,
            SendSync:      0x157df0n,
            F_CloseHandle: 0x175644n,
        };
        const SFCI = 0x49434653n;

        const hex = (v) => "0x" + BigInt(v).toString(16);
        const res = (v) => BigInt(v) & 0xffffffffn;

        function allocPage(bytes) {
            const raw = malloc(bytes + 0x2000);
            if (raw === 0n) return 0n;
            return (raw + 0xFFFn) / 0x1000n * 0x1000n;
        }

        // ----- civfs fw-verified transport / decode (ipc/transport.js, decode.js) -----
        function prepPacket(buf, tag0, tag1, words) {
            for (let i = 0n; i < 0x200n; i += 8n) write64(buf + i, 0n);
            write32(buf, BigInt(tag0) & 0xFFFFFFFFn);
            write32(buf + 4n, BigInt(tag1) & 0xFFFFFFFFn);
            for (const [off, v] of words) write32(buf + BigInt(off), BigInt(v) & 0xFFFFFFFFn);
        }
        function sendIPC(handle, buf) {
            return call_rop(sdk_base + O.SendSync, BigInt(handle), buf, 0x1000n);
        }
        function closeHandle(handle) {
            if (!handle) return;
            try { call_rop(sdk_base + O.F_CloseHandle, BigInt(handle)); } catch (e) {}
        }
        function cmifReply(buf) {
            const U32 = (o) => Number(read32(buf + BigInt(o))) >>> 0;
            const t0 = U32(0), t1 = U32(4);
            let at = 8;
            const copies = [], moves = [];
            if ((t1 >>> 31) !== 0) {
                const sp = U32(8); at = 12;
                if (sp & 1) at += 8;
                let n = (sp >>> 1) & 15;
                for (let i = 0; i < n; i++) copies.push(U32(at + 4 * i));
                at += n * 4;
                n = (sp >>> 5) & 15;
                for (let i = 0; i < n; i++) moves.push(U32(at + 4 * i));
                at += n * 4;
            }
            at += (t0 >>> 16 & 15) * 8;
            at += ((t0 >>> 20 & 15) + (t0 >>> 24 & 15) + (t0 >>> 28 & 15)) * 12;
            at = (at + 15) & ~15;
            return { at, result: U32(at + 8), data: at + 16, copies, moves };
        }
        // Exact copy of civfs ipc/transport.js writeXDesc (fw-verified).
        function writeXDesc(buf, descOffset, dataAddr, dataSize, descriptorIndex) {
            descriptorIndex = descriptorIndex || 0;
            const addrLow  = Number(dataAddr & 0xFFFFFFFFn);
            const addr3235 = Number((dataAddr >> 32n) & 0xFn);
            const addr3638 = Number((dataAddr >> 36n) & 0x7n);
            const word0 = (dataSize << 16) | (addr3638 << 6) | (addr3235 << 12) |
                (descriptorIndex & 0x3F);
            write32(buf + BigInt(descOffset), BigInt(word0 >>> 0));
            write32(buf + BigInt(descOffset + 4), BigInt(addrLow >>> 0));
        }
        function cloneObject(sessionHandle, objId) {
            const buf = allocPage(0x2000);
            prepPacket(buf, 5, 9, [[16, SFCI], [24, 1], [32, objId]]);
            const transport = Number(sendIPC(sessionHandle, buf)) >>> 0;
            if (transport !== 0) return { transport, reply: null, handle: 0 };
            const reply = cmifReply(buf);
            return {
                transport, reply,
                handle: (reply.result === 0 && reply.moves.length) ? (reply.moves[0] >>> 0) : 0,
            };
        }
        function writeStr(buf, str) {
            for (let i = 0; i < str.length; i++) write8(buf + BigInt(i), BigInt(str.charCodeAt(i)) & 0xFFn);
            write8(buf + BigInt(str.length), 0n);
        }

        await log("[DT] === bedrop-fs two-descriptor cap test ===");
        await log("[DT] sdk_base=" + hex(sdk_base) + "  main_base=" + hex(main_base));

        // 1. call_rop sanity + mount discovery + slot scan + clone (pbuf-sweep steps)
        await log("[DT] 1. F_Tick = " + hex(call_rop(sdk_base + O.F_Tick)));
        const accOut = malloc(8);
        write64(accOut, 0n);
        const namePtr = alloc_string("user0");
        const fr = res(call_rop(sdk_base + O.F_FindMount, accOut, namePtr));
        const acc = read64(accOut);
        if (fr !== 0n || acc === 0n) { await log("[DT] FATAL: user0 mount not found; stop"); return; }
        const impl = read64(acc + 0x28n);
        const service = read64(impl + 0x10n);
        const objId = Number(read32(service + 0x18n)) >>> 0;
        const manager = read64(service + 0x10n);
        const slots = read64(manager + 0x10n);
        if (!impl || !service || !manager || !slots) {
            await log("[DT] FATAL: accessor walk hit a null; stop"); return;
        }
        let liveHandle = 0;
        for (let i = 0; i < 32; i++) {
            const cand = Number(read32(slots + BigInt(i * 4))) >>> 0;
            if (!cand || cand >= 0xFFFF8000) continue;
            const probe = cloneObject(cand, objId);
            if (probe.handle) {
                liveHandle = cand;
                closeHandle(probe.handle);
                await log("[DT] 2. live session slot " + i + " handle=" + hex(cand));
                break;
            }
        }
        if (!liveHandle) { await log("[DT] FATAL: no live session; stop"); return; }
        const cl = cloneObject(liveHandle, objId);
        await log("[DT] 3. clone transport=" + hex(cl.transport) + " handle=" + hex(cl.handle));
        if (!cl.handle) { await log("[DT] FATAL: clone failed; stop"); return; }
        const H = cl.handle;

        // buffers: same allocPage geometry as the wave's trigger/fragment buffers
        const sweepBuf = allocPage(0x2000);
        const sweepBuf2 = allocPage(0x2000);
        if (!sweepBuf || !sweepBuf2) {
            closeHandle(H);
            await log("[DT] FATAL: buffer alloc failed; stop"); return;
        }
        const SWEEP_PATH = "/bedropsweep";
        for (const b of [sweepBuf, sweepBuf2]) {
            writeStr(b, SWEEP_PATH);
            for (let i = SWEEP_PATH.length + 1; i < 0x2000; i++) write8(b + BigInt(i), 0xA5n);
        }

        // one-desc packet (canary/fragment shape): cmd 7, single X descriptor
        function makeOnePkt(size) {
            const pkt = allocPage(0x2000);
            if (!pkt) return 0n;
            prepPacket(pkt, (4 | (1 << 16)) >>> 0, 8, [[16, SFCI], [24, 7]]);
            writeXDesc(pkt, 8, sweepBuf, size);
            return pkt;
        }
        // two-desc packet (rename shape, cmd 7 swapped in): X descriptors at 8/16
        function makeTwoPkt(size) {
            const pkt = allocPage(0x2000);
            if (!pkt) return 0n;
            prepPacket(pkt, (4 | (2 << 16)) >>> 0, 8, [[32, SFCI], [40, 7]]);
            writeXDesc(pkt, 8, sweepBuf, size);
            writeXDesc(pkt, 16, sweepBuf2, size, 1);
            return pkt;
        }

        async function send(tag, pkt, label) {
            if (!pkt) { await log("[DT] " + tag + " ALLOC-FAIL"); return -1; }
            const t = Number(sendIPC(H, pkt)) >>> 0;
            let r = null;
            if (t === 0) {
                try { r = Number(cmifReply(pkt).result) >>> 0; } catch (e) { r = null; }
            }
            await log("[DT] " + tag + " " + label + " t=" + hex(t) +
                      " r=" + (r === null ? "n/a" : hex(r)));
            return t;
        }

        // 4. sanity + baseline (one descriptor)
        const sanity = await send("sanity", makeOnePkt(0x100), "1desc S=0x100 (expect t=0 r=0x202)");
        if (sanity !== 0) {
            closeHandle(H);
            await log("[DT] FATAL: sanity failed; machinery broken, stop"); return;
        }
        const base = await send("base", makeOnePkt(0x800), "1desc S=0x800 (expect t=0)");
        if (base !== 0) {
            closeHandle(H);
            await log("[DT] FATAL: 0x800 baseline failed unexpectedly; stop"); return;
        }

        // 5. CONTROL: two descriptors, total 0x800 (filler-equivalent; expect t=0)
        const ctrl = await send("ctrl", makeTwoPkt(0x400), "2desc 2x0x400 total=0x800 (expect t=0)");

        // 6. DECIDER: two descriptors, total 0x1000
        const dec = await send("DECIDER", makeTwoPkt(0x800), "2desc 2x0x800 total=0x1000");

        // 7. ceiling re-confirms on this fresh session (kernel rejects; non-poisoning)
        const c810 = await send("ceil", makeOnePkt(0x810), "1desc S=0x810 (expect t=0xce01)");
        const c2000 = await send("ceil", makeOnePkt(0x2000), "1desc S=0x2000 (expect t=0xce01)");

        // 8. verdict
        await log("[DT] ---- verdict ----");
        await log("[DT] ctrl(2x0x400)=" + hex(ctrl) + "  decider(2x0x800)=" + hex(dec) +
                  "  ceil(0x810)=" + hex(c810) + "  ceil(0x2000)=" + hex(c2000));
        if (ctrl === 0 && dec === 0) {
            await log("[DT] PER-DESCRIPTOR cap: each descriptor <= 0x800 fits, total 0x1000 OK.");
            await log("[DT] Option B (multi-descriptor pieces) is ALIVE — needs a functional");
            await log("[DT] test (does fsp-srv read a piece across descriptors?) + wave redesign.");
        } else if (ctrl === 0 && dec !== 0) {
            await log("[DT] PER-REQUEST TOTAL cap: total 0x800 OK, total 0x1000 rejected 0xce01.");
            await log("[DT] Option B (multi-descriptor pieces) is DEAD — no request can exceed");
            await log("[DT] 0x800 total. Lever 1 (pin/heap shaping) is the only reach path.");
        } else {
            await log("[DT] UNEXPECTED: ctrl failed (t=" + hex(ctrl) + "); two-desc shape issue?");
            await log("[DT] Investigate before trusting the decider.");
        }

        closeHandle(H);
        await log("[DT] done (read-only; probe-opened handles closed)");
    } catch (e) {
        await log("[DT] EXCEPTION: " + (e && e.message ? e.message : String(e)));
    }
})();