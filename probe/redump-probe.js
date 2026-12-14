// bedrop-fs targeted re-dump probe — resolves the dump-vs-symbol-table divergence.
//
// Re-reads specific SDK pages that the symbol table claims are function entries
// (memcpy/socket/GetSystemTick/SleepThread/SM_*/SendSyncRequest/Find) PLUS
// known-clean control pages (mkdir/commitSaveData/svc-stub table) so the
// re-dump method itself can be validated.
//
// All offsets are sdk_base-relative and lie inside [0x94000, 0x585000), which
// v3 already dumped successfully -> guaranteed mapped, low fault risk.
//
// Wire protocol (same as sdk-dump-probe v5):
//   payload -> PC: [24B header: total u64, sdk_base u64, main_base u64]
//                  then raw chunk bytes (64 KiB chunks; tail chunks smaller)
//   PC -> payload: [8B LE ack: cumulative confirmed bytes] per chunk
(async () => {
    const PORT = 9028;
    // MUST match tools/run-redump.mjs SEGMENTS exactly (label/off/size).
    const SEGMENTS = [
        {label: "ctl_mkdir",  off: 0x094000n, size: 0x2000n}, // mkdir @0x94be0        (control)
        {label: "ctl_commit", off: 0x0ab000n, size: 0x2000n}, // commitSaveData @0xab580 (control)
        {label: "find",       off: 0x0ae000n, size: 0x2000n}, // fs::detail::Find @0xae940
        {label: "tick",       off: 0x140000n, size: 0x2000n}, // GetSystemTick/SleepThread
        {label: "ipc_sock",   off: 0x157000n, size: 0x4000n}, // SendSyncReq/SM_*/socket cluster
        {label: "ctl_svc",    off: 0x16e000n, size: 0x2000n}, // svc stub table @0x16e330 (control)
        {label: "memcpy",     off: 0x583000n, size: 0x2000n}, // memcpy/memset cluster
    ];
    const TOTAL = SEGMENTS.reduce((a, s) => a + s.size, 0n);
    const CHUNK = 0x10000;

    await log("[RD] === bedrop-fs targeted re-dump ===");
    await log("[RD] sdk_base=" + toHex(sdk_base) + " main_base=" + toHex(main_base));
    for (const s of SEGMENTS) {
        await log("[RD] seg " + s.label + ": sdk+0x" + s.off.toString(16) +
            " size=0x" + s.size.toString(16));
    }

    // --- socket setup (proven v5 pattern) ------------------------------------
    const sa = malloc(16);
    const enable = malloc(4);
    for (let i = 0; i < 16; i++) write8(sa + BigInt(i), 0);
    const fd = socket(2, 1, 0);
    if (fd === -1n) { await log("[RD] FATAL: socket() failed"); return; }
    write32(enable, 1);
    setsockopt(fd, 0xffff, 4, enable, 4);
    write8(sa, 16n);
    write8(sa + 1n, 2n);
    write16(sa + 2n, BigInt(((PORT & 0xff) << 8) | (PORT >> 8)));
    write32(sa + 4n, 0n);
    const br = bind(fd, sa, 16);
    if (br === -1n) { await log("[RD] FATAL: bind() failed " + toHex(br)); close(fd); return; }
    const lr = listen(fd, 3);
    if (lr === -1n) { await log("[RD] FATAL: listen() failed " + toHex(lr)); close(fd); return; }
    await log("[RD] listening on :" + PORT);
    const addrlen = malloc(8);
    write32(addrlen, 16);
    const cli = accept(fd, sa, addrlen);
    if (cli === -1n) { await log("[RD] FATAL: accept() failed"); close(fd); return; }
    await log("[RD] PC receiver connected");

    const sendAll = async (addr, len) => {
        let sent = 0n;
        const want = BigInt(len);
        while (sent < want) {
            const s = send(cli, addr + sent, want - sent, 0);
            if (s <= 0n) return {ok: false, sent, err: s};
            sent += s;
        }
        return {ok: true, sent};
    };

    // --- 24B header ----------------------------------------------------------
    const hdr = malloc(24);
    write32(hdr, BigInt(TOTAL & 0xffffffffn));
    write32(hdr + 4n, BigInt(Number((TOTAL >> 32n) & 0xffffffffn)));
    write32(hdr + 8n, sdk_base & 0xffffffffn);
    write32(hdr + 12n, (sdk_base >> 32n) & 0xffffffffn);
    write32(hdr + 16n, main_base & 0xffffffffn);
    write32(hdr + 20n, (main_base >> 32n) & 0xffffffffn);
    let r = await sendAll(hdr, 24);
    if (!r.ok) { await log("[RD] FATAL: header send failed"); close(cli); close(fd); return; }

    const ackBuf = malloc(8);
    let fileOff = 0;
    const t0 = Date.now();

    for (const seg of SEGMENTS) {
        await log("[RD] segment " + seg.label + " from sdk+0x" + seg.off.toString(16));
        let off = 0n;
        while (off < seg.size) {
            const len = Number(seg.size - off) < CHUNK ? Number(seg.size - off) : CHUNK;
            r = await sendAll(sdk_base + seg.off + off, len);
            if (!r.ok) {
                await log("[RD] SEND FAULT in " + seg.label + " at seg+0x" + off.toString(16) +
                    " err=" + toHex(r.err) + " (partial " + r.sent + "/" + len + ")");
                close(cli); close(fd);
                await log("[RD] RD ABORTED seg=" + seg.label + " off=0x" + off.toString(16) +
                    " fileOff=" + fileOff);
                return;
            }
            off += BigInt(len);
            fileOff += len;
            let got = 0n;
            while (got < 8n) {
                const n = recv(cli, ackBuf + got, 8n - got, 0);
                if (n <= 0n) {
                    await log("[RD] connection lost waiting ACK in " + seg.label);
                    close(cli); close(fd);
                    await log("[RD] RD ACK-LOST fileOff=" + fileOff);
                    return;
                }
                got += n;
            }
            let ack = 0n;
            for (let k = 0; k < 8; k++) ack |= BigInt(read8(ackBuf + BigInt(k))) << (8n * BigInt(k));
            if (ack !== BigInt(fileOff)) {
                await log("[RD] ACK MISMATCH: expected " + fileOff + " got " + ack);
                close(cli); close(fd);
                await log("[RD] RD MISMATCH");
                return;
            }
        }
        await log("[RD] segment " + seg.label + " COMPLETE (" + fileOff + "/" + TOTAL +
            ", " + ((Date.now() - t0) / 1000).toFixed(1) + "s)");
    }

    await log("[RD] DUMP COMPLETE: " + fileOff + "/" + TOTAL + " bytes in " +
        ((Date.now() - t0) / 1000).toFixed(1) + "s");
    close(cli);
    close(fd);
    await log("[RD] RD DONE");
})();