// bedrop-fs Phase 0 recon probe — SAFE (no race, no fsp-srv heap writes,
// no save writes). Run through the BedROP Remote JS Loader (TCP :9026).
//
// Goals (see ~/.opencode/plan/bedrop-fs-plan.md):
//   1. SDK fingerprint: log first bytes at key offsets.js locations.
//   2. Functional offset check: F_Tick, SM_Initialize/SM_GetService/
//      SM_Finalize, IPC_SEND_DISPATCHER (via SetCurrentProcess send).
//   3. Mount discovery: F_FindMount over candidate names; walk the
//      accessor->impl->service->manager->slots chain for each hit.
//   4. Content storage: cmd 200 open + cmd 4 size + 0x100-byte read@0.
//
// Ported 1:1 from CivSwitchFS-kaiHEN src/core (offsets.js, memory.js,
// ipc/transport.js, ipc/decode.js, ipc/mount.js, ipc/sessions.js,
// ipc/storage.js) against the loader globals exposed by
// bedROP/payload/hbui/main.js.
(async () => {
    // ---- offsets.js constants (fw 23.0.1, pinned to Civ 7's SDK build) ----
    const IPC_SEND_DISPATCHER = sdk_base + 0x14ba90n;
    const F_FindMount         = sdk_base + 0xaaf10n;
    const SM_Initialize       = sdk_base + 0x14c960n;
    const SM_GetService       = sdk_base + 0x14cab0n;
    const SM_Finalize         = sdk_base + 0x14c990n;
    const F_CloseHandle       = sdk_base + 0x168be4n;
    const F_Tick              = sdk_base + 0x137240n;
    const THREAD_MANAGER_PTR  = sdk_base + 0xb22280n;

    const results = {
        env: {}, offsets: "not-checked", tick: "not-checked",
        session: "not-checked", mounts: [], storage: "not-checked"
    };

    // ---- helpers ported from civfs src/core -------------------------------
    function allocPage(bytes) {
        const raw = malloc(bytes + 0x2000);
        return (raw + 0xFFFn) / 0x1000n * 0x1000n;
    }
    function writeStr(buf, str) {
        for (let i = 0; i < str.length; i++)
            write8(buf + BigInt(i), BigInt(str.charCodeAt(i)));
        write8(buf + BigInt(str.length), 0n);
    }
    function prepPacket(buf, tag0, tag1, words) {
        for (let i = 0n; i < 0x200n; i += 8n) write64(buf + i, 0n);
        write32(buf, BigInt(tag0 >>> 0));
        write32(buf + 4n, BigInt(tag1 >>> 0));
        for (const [off, v] of words)
            write32(buf + BigInt(off), BigInt(v >>> 0));
    }
    function sendIPC(handle, buf) {
        return call_rop(IPC_SEND_DISPATCHER, BigInt(handle), buf, 0x1000n);
    }
    function closeHandle(handle) {
        return call_rop(F_CloseHandle, BigInt(handle));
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

    // openFspSession — verbatim from civfs src/core/ipc/sessions.js
    // (SM connect + SetCurrentProcess cmd 1 with send_pid special header).
    // Returns { handle, rc, setResult } — handle 0 on failure.
    function openFspSession() {
        call_rop(SM_Initialize);
        const name = malloc(16);
        writeStr(name, "fsp-srv");
        const out = malloc(16);
        write64(out, 0n);
        const rc = call_rop(SM_GetService, out, name);
        call_rop(SM_Finalize);
        if (rc !== 0n) return { handle: 0, rc, setResult: null };
        const handle = Number(read32(out)) >>> 0;
        if (!handle) return { handle: 0, rc, setResult: null };
        const buf = allocPage(0x2000);
        prepPacket(buf, 4, (10 | 0x80000000) >>> 0, []);
        write32(buf + 0x08n, 1n);
        write64(buf + 0x0Cn, 0n);
        write32(buf + 0x20n, 0x49434653n);
        write32(buf + 0x28n, 1n);
        sendIPC(handle, buf);
        const reply = cmifReply(buf);
        return { handle, rc, setResult: reply.result };
    }

    // getMountHandle chain walk from civfs src/core/ipc/mount.js, with
    // plausibility gates so a broken chain logs partial info instead of
    // dereferencing null.
    function plausible(p) {
        return p !== 0n && p < (1n << 48n);
    }
    function inspectMount(name) {
        const nameBuf = malloc(16);
        writeStr(nameBuf, name);
        const accOut = malloc(8);
        write64(accOut, 0n);
        const r = call_rop(F_FindMount, accOut, nameBuf);
        const a = read64(accOut);
        const info = { name, rc: r, acc: a };
        if (r !== 0n || a === 0n) return info;
        if (!plausible(a)) { info.chain = "broken-at-acc"; return info; }
        const impl = read64(a + 0x28n);
        info.impl = impl;
        if (!plausible(impl)) { info.chain = "broken-at-impl"; return info; }
        const service = read64(impl + 0x10n);
        info.service = service;
        if (!plausible(service)) { info.chain = "broken-at-service"; return info; }
        info.objId = Number(read32(service + 0x18n)) >>> 0;
        const manager = read64(service + 0x10n);
        info.manager = manager;
        if (!plausible(manager)) { info.chain = "broken-at-manager"; return info; }
        const slots = read64(manager + 0x10n);
        info.slots = slots;
        if (!plausible(slots)) { info.chain = "broken-at-slots"; return info; }
        info.handle = Number(read32(slots)) >>> 0;
        info.chain = "full";
        return info;
    }

    // openContentStorage — verbatim from civfs src/core/ipc/storage.js.
    function openContentStorage(rootSession) {
        const pkt = allocPage(0x2000);
        prepPacket(pkt, 4, 8, [[16, 0x49434653], [24, 200]]);
        sendIPC(rootSession, pkt);
        const reply = cmifReply(pkt);
        if (reply.result !== 0 || reply.moves.length !== 1) {
            for (let i = 0; i < reply.moves.length; i++) closeHandle(reply.moves[i]);
            for (let i = 0; i < reply.copies.length; i++) closeHandle(reply.copies[i]);
            return { handle: 0, result: reply.result };
        }
        return { handle: reply.moves[0], result: reply.result };
    }

    // ipcStorageGetSize — verbatim (cmd 4).
    function ipcStorageGetSize(storageHandle) {
        const pkt = allocPage(0x2000);
        prepPacket(pkt, 4, 8, [[16, 0x49434653], [24, 4]]);
        sendIPC(storageHandle, pkt);
        const reply = cmifReply(pkt);
        if (reply.result !== 0) return { error: reply.result, size: 0 };
        const lo = Number(read32(pkt + BigInt(reply.data))) >>> 0;
        const hi = Number(read32(pkt + BigInt(reply.data + 4))) >>> 0;
        return { error: 0, size: lo + hi * 0x100000000 };
    }

    // ipcStorageRead — verbatim packet shape (cmd 0, B descriptor),
    // simplified return for the probe.
    function ipcStorageRead(storageHandle, offset, size, outputBuf) {
        const pkt = allocPage(0x2000);
        prepPacket(pkt, (4 | (1 << 24)) >>> 0, 0x0C, []);
        write32(pkt + 8n, BigInt(size));
        write32(pkt + 12n, BigInt(Number(outputBuf & 0xFFFFFFFFn)));
        write32(pkt + 16n, BigInt(((1 |
            (Number((outputBuf >> 36n) & 7n) << 2) |
            (Number((outputBuf >> 32n) & 15n) << 28)) >>> 0)));
        write32(pkt + 0x20n, 0x49434653n);
        write32(pkt + 0x28n, 0n);
        write64(pkt + 0x30n, BigInt(offset));
        write64(pkt + 0x38n, BigInt(size));
        const transport = Number(sendIPC(storageHandle, pkt)) >>> 0;
        if (transport !== 0) return { error: transport, transport };
        const reply = cmifReply(pkt);
        return { error: reply.result, transport: 0 };
    }

    // ---- reporting helpers -------------------------------------------------
    function hx(v) {
        try { return "0x" + BigInt(v).toString(16); }
        catch (e) { return "?(" + String(v) + ")"; }
    }
    function fp16(addr) {
        // First 16 bytes at addr as hex — fingerprint record.
        try {
            const lo = read64(addr), hi = read64(addr + 8n);
            return hx(lo) + " " + hx(hi);
        } catch (e) { return "READ-FAIL"; }
    }

    // ========================================================================
    await log("[P0] === bedrop-fs phase 0 probe ===");
    results.env.sdk_base = sdk_base;
    results.env.main_base = main_base;
    await log("[P0] env: sdk_base=" + hx(sdk_base) + " main_base=" + hx(main_base));

    // -- step 0: primitive self-check (malloc/write/read/free round trip) ---
    try {
        const b = malloc(0x100);
        write64(b, 0x1122334455667788n);
        const v = read64(b);
        writeStr(b + 8n, "text");
        const s = read64(b + 8n);
        free(b);
        const ok = v === 0x1122334455667788n && (s & 0xffffffffn) === 0x74786574n;
        await log("[P0] selfcheck: " + (ok ? "OK" : "SUSPECT (v=" + hx(v) + ")"));
    } catch (e) {
        await log("[P0] selfcheck: FAILED " + e.message);
    }

    // -- step 1: SDK fingerprint (pure reads; safe even if offsets are off
    //    as long as they land inside the mapped SDK image) ------------------
    await log("[P0] fp: IPC_SEND_DISPATCHER +0x14ba90 = " + fp16(IPC_SEND_DISPATCHER));
    await log("[P0] fp: F_FindMount         +0x0aaf10 = " + fp16(F_FindMount));
    await log("[P0] fp: SM_Initialize       +0x14c960 = " + fp16(SM_Initialize));
    await log("[P0] fp: SM_GetService       +0x14cab0 = " + fp16(SM_GetService));
    await log("[P0] fp: SM_Finalize         +0x14c990 = " + fp16(SM_Finalize));
    await log("[P0] fp: F_CloseHandle       +0x168be4 = " + fp16(F_CloseHandle));
    await log("[P0] fp: F_Tick              +0x137240 = " + fp16(F_Tick));
    await log("[P0] fp: THREAD_MANAGER_PTR  +0xb22280 = " + fp16(THREAD_MANAGER_PTR));

    // -- step 2: F_Tick functional check (direct call) ----------------------
    try {
        const t1 = call_rop(F_Tick);
        const t2 = call_rop(F_Tick);
        results.tick = "ok";
        await log("[P0] tick: t1=" + hx(t1) + " t2=" + hx(t2) +
            (t2 > t1 ? " (monotonic)" : " (NOT monotonic - suspect)"));
    } catch (e) {
        results.tick = "error";
        await log("[P0] tick: ERROR " + e.message);
    }

    // -- step 3: thread manager pointer check (one level, no walk) ----------
    try {
        const mgr = read64(THREAD_MANAGER_PTR);
        let list = 0n;
        if (plausible(mgr)) list = read64(mgr + 0xF0n);
        await log("[P0] threadmgr: ptr=" + hx(mgr) +
            (plausible(mgr) ? " list=" + hx(list) : " (implausible ptr)"));
    } catch (e) {
        await log("[P0] threadmgr: ERROR " + e.message);
    }

    // -- step 4: mount discovery (direct F_FindMount calls; no IPC) ---------
    const MOUNT_CANDIDATES = [
        "save", "user0", "user", "user1", "card", "card0", "sdmc", "sdcard",
        "bcat", "gamecard", "host", "application", "ro", "safe", "cal",
        "lgc", "btm", "ncs", "friend", "activity", "account", "set",
        "system", "guest", "cache", "data"
    ];
    await log("[P0] mounts: probing " + MOUNT_CANDIDATES.length + " candidates");
    for (const name of MOUNT_CANDIDATES) {
        let info;
        try {
            info = inspectMount(name);
        } catch (e) {
            await log("[P0] mount \"" + name + "\": EXC " + e.message);
            continue;
        }
        if (info.rc !== 0n || info.acc === 0n) {
            await log("[P0] mount \"" + name + "\": not found (rc=" + hx(info.rc) + ")");
            continue;
        }
        results.mounts.push(name);
        await log("[P0] mount \"" + name + "\": FOUND chain=" + (info.chain || "?") +
            " acc=" + hx(info.acc) +
            (info.impl !== undefined ? " impl=" + hx(info.impl) : "") +
            (info.service !== undefined ? " svc=" + hx(info.service) : "") +
            (info.objId !== undefined ? " objId=" + hx(info.objId) : "") +
            (info.handle !== undefined ? " handle=" + hx(info.handle) : ""));
    }
    if (results.mounts.length === 0)
        await log("[P0] mounts: NONE resolved - mount table differs or F_FindMount offset wrong");

    // -- step 5: fsp-srv session (verifies SM offsets + IPC dispatcher) -----
    let sessionHandle = 0;
    try {
        const s = openFspSession();
        sessionHandle = s.handle;
        if (s.handle) {
            results.session = "ok";
            await log("[P0] session: OK handle=" + hx(s.handle) +
                " GetService rc=" + hx(s.rc) + " SetCurrentProcess=" + hx(s.setResult));
        } else {
            results.session = "fail rc=" + hx(s.rc) + " setResult=" + hx(s.setResult);
            await log("[P0] session: FAIL GetService rc=" + hx(s.rc) +
                " SetCurrentProcess=" + hx(s.setResult));
        }
    } catch (e) {
        results.session = "error";
        await log("[P0] session: ERROR " + e.message);
    }

    // -- step 6: content storage (cmd 200 open, cmd 4 size, cmd 0 read) -----
    let storageHandle = 0;
    if (sessionHandle) {
        try {
            const st = openContentStorage(sessionHandle);
            storageHandle = st.handle;
            if (st.handle) {
                const sz = ipcStorageGetSize(st.handle);
                const NEED = 0x1400000 + 0x200000; // alias offset + 2 MiB window
                const sizeOk = sz.error === 0 && sz.size > NEED;
                results.storage = "ok size=" + sz.size;
                await log("[P0] storage: open OK handle=" + hx(st.handle) +
                    " size=" + hx(sz.size) + " (" + sz.size + " bytes; need >" +
                    hx(NEED) + ": " + (sizeOk ? "PASS" : "FAIL") + ")");

                if (sizeOk) {
                    const outBuf = allocPage(0x1000);
                    const rd = ipcStorageRead(st.handle, 0, 0x100, outBuf);
                    if (rd.error === 0) {
                        let head = "";
                        for (let i = 0; i < 32; i++)
                            head += ("0" + Number(read8(outBuf + BigInt(i))).toString(16)).slice(-2);
                        await log("[P0] storage read@0: OK first32=" + head);
                    } else {
                        await log("[P0] storage read@0: FAIL error=" + hx(rd.error) +
                            (rd.transport ? " transport=" + hx(rd.transport) : ""));
                    }
                }
            } else {
                results.storage = "fail result=" + hx(st.result);
                await log("[P0] storage: open FAIL result=" + hx(st.result));
            }
        } catch (e) {
            results.storage = "error";
            await log("[P0] storage: ERROR " + e.message);
        }
    } else {
        await log("[P0] storage: skipped (no session)");
    }

    // -- step 7: cleanup (close kernel handles; buffers are few and small) --
    try {
        if (storageHandle) {
            const rc = closeHandle(storageHandle);
            await log("[P0] cleanup: storage closed rc=" + hx(rc));
        }
        if (sessionHandle) {
            const rc = closeHandle(sessionHandle);
            await log("[P0] cleanup: session closed rc=" + hx(rc));
        }
    } catch (e) {
        await log("[P0] cleanup: ERROR " + e.message);
    }

    // -- summary -------------------------------------------------------------
    await log("[P0] === SUMMARY ===");
    await log("[P0] fsp_session: " + results.session);
    await log("[P0] mounts_found: " +
        (results.mounts.length ? results.mounts.join(", ") : "NONE"));
    await log("[P0] content_storage: " + results.storage);
    await log("[P0] tick: " + results.tick);
    await log("[P0] PHASE0 COMPLETE");
})();