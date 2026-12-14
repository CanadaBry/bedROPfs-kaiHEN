// bedrop-fs FULL current-image re-dump probe (image B).
//
// Dumps the entire nnSdk module [0, 0xB90000) from CURRENT live memory, so we
// can (a) re-derive offsets.js and (b) verify bedROPfs's gadget/SVC offsets.
// Image A (v3/v4/v5) was the same module at the same sdk_base but different
// code bytes; standby-resume swapped it. This captures image B in full.
//
// [0, 0xB90000) was the contiguous mapped range in image A (v5 faulted exactly
// at 0xB90000 = mapped end). send() is fault-tolerant (EFAULT on unmapped), so
// worst case we stop-on-fault and learn image B's true extent.
//
// Wire protocol (same as sdk-dump-probe v5 / redump):
//   payload -> PC: [24B header: total u64, sdk_base u64, main_base u64]
//                  then raw chunk bytes (64 KiB chunks; tail chunk smaller)
//   PC -> payload: [8B LE ack: cumulative confirmed bytes] per chunk
(async () => {
    const PORT = 9029;
    // MUST match tools/run-fulldump.mjs SEGMENTS exactly (label/off/size).
    const SEGMENTS = [
        {label: "full", off: 0n, size: 0xB90000n},
    ];
    const TOTAL = SEGMENTS.reduce((a, s) => a + s.size, 0n);
    const CHUNK = 0x10000;

    await log("[FD] === bedrop-fs FULL current-image re-dump ===");
    await log("[FD] sdk_base=" + toHex(sdk_base) + " main_base=" + toHex(main_base));
    await log("[FD] target=[0,0x" + TOTAL.toString(16) + ") in " +
        Number(TOTAL / BigInt(CHUNK)) + " chunks");

    // --- socket setup (proven v5/redump pattern) ----------------------------
    const sa = malloc(16);
    const enable = malloc(4);
    for (let i = 0; i < 16; i++) write8(sa + BigInt(i), 0);
    const fd = socket(2, 1, 0);
    if (fd === -1n) { await log("[FD] FATAL: socket() failed"); return; }
    write32(enable, 1);
    setsockopt(fd, 0xffff, 4, enable, 4);
    write8(sa, 16n);
    write8(sa + 1n, 2n);
    write16(sa + 2n, BigInt(((PORT & 0xff) << 8) | (PORT >> 8)));
    write32(sa + 4n, 0n);
    const br = bind(fd, sa, 16);
    if (br === -1n) { await log("[FD] FATAL: bind() failed " + toHex(br)); close(fd); return; }
    const lr = listen(fd, 3);
    if (lr === -1n) { await log("[FD] FATAL: listen() failed " + toHex(lr)); close(fd); return; }
    await log("[FD] listening on :" + PORT);
    const addrlen = malloc(8);
    write32(addrlen, 16);
    const cli = accept(fd, sa, addrlen);
    if (cli === -1n) { await log("[FD] FATAL: accept() failed"); close(fd); return; }
    await log("[FD] PC receiver connected");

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
    if (!r.ok) { await log("[FD] FATAL: header send failed"); close(cli); close(fd); return; }

    const ackBuf = malloc(8);
    let fileOff = 0;
    const t0 = Date.now();

    for (const seg of SEGMENTS) {
        await log("[FD] segment " + seg.label + " from sdk+0x" + seg.off.toString(16));
        let off = 0n;
        while (off < seg.size) {
            const len = Number(seg.size - off) < CHUNK ? Number(seg.size - off) : CHUNK;
            r = await sendAll(sdk_base + seg.off + off, len);
            if (!r.ok) {
                await log("[FD] SEND FAULT at sdk+0x" + (seg.off + off).toString(16) +
                    " err=" + toHex(r.err) + " (partial " + r.sent + "/" + len + ")");
                close(cli); close(fd);
                await log("[FD] FD ABORTED off=0x" + (seg.off + off).toString(16) +
                    " fileOff=" + fileOff + " (mapped extent likely 0x" +
                    (seg.off + off).toString(16) + ")");
                return;
            }
            off += BigInt(len);
            fileOff += len;
            let got = 0n;
            while (got < 8n) {
                const n = recv(cli, ackBuf + got, 8n - got, 0);
                if (n <= 0n) {
                    await log("[FD] connection lost waiting ACK at sdk+0x" + (seg.off + off).toString(16));
                    close(cli); close(fd);
                    await log("[FD] FD ACK-LOST fileOff=" + fileOff);
                    return;
                }
                got += n;
            }
            let ack = 0n;
            for (let k = 0; k < 8; k++) ack |= BigInt(read8(ackBuf + BigInt(k))) << (8n * BigInt(k));
            if (ack !== BigInt(fileOff)) {
                await log("[FD] ACK MISMATCH: expected " + fileOff + " got " + ack);
                close(cli); close(fd);
                await log("[FD] FD MISMATCH");
                return;
            }
            if (fileOff % 0x400000 === 0) {
                await log("[FD]   " + fileOff + "/" + TOTAL + " (" +
                    ((Date.now() - t0) / 1000).toFixed(1) + "s)");
            }
        }
        await log("[FD] segment " + seg.label + " COMPLETE (" + fileOff + "/" + TOTAL +
            ", " + ((Date.now() - t0) / 1000).toFixed(1) + "s)");
    }

    await log("[FD] DUMP COMPLETE: " + fileOff + "/" + TOTAL + " bytes in " +
        ((Date.now() - t0) / 1000).toFixed(1) + "s");
    close(cli);
    close(fd);
    await log("[FD] FD DONE");
})();
