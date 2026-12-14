// bedrop-fs SDK dump probe — v5 (extended range + main module neighborhood).
//
// Learnings:
//   - nnSdk module: custom MOD0 record format (not ELF). Real ARM64 code
//     confirmed (STP/ADRP/BL/RET wrappers). No strings in [0, 0x680000).
//   - 24-byte record table at sdk+0x663060 references 0xb361a0-0xb68b58
//     -> module is >= ~0xC00000; real content (tables/strings?) beyond dump.
//   - main_base also starts with 01 00 00 00 (same header family); 64 KB
//     neighborhood may hold main's module record / named symbols.
//
// v5 segments (risk-ordered, ACKed, stop-on-fault):
//   seg1 "main":   [main_base,      main_base+0x10000)   64 KiB (safe:
//                  main_base+0 proven readable; contiguous neighborhood)
//   seg2 "sdkext": [sdk_base+0x680000, sdk_base+0xC00000) 5.5 MiB
//                  (covers all known table references + margin; capped at
//                  0xC00000 to bound the unmapped-end risk)
//
// Wire protocol:
//   payload -> PC: [24B header: total u64, sdk_base u64, main_base u64]
//                  then raw chunk bytes (64 KiB chunks)
//   PC -> payload: [8B LE ack: cumulative confirmed bytes] per chunk
(async () => {
    const PORT = 9027;
    const SEGMENTS = [
        {label: "main", base: main_base, size: 0x10000},
        {label: "sdkext", base: sdk_base + 0x680000n, size: 0x580000},
    ];
    const TOTAL = SEGMENTS.reduce((a, s) => a + s.size, 0);
    const CHUNK = 0x10000;

    await log("[DK5] === bedrop-fs dump probe v5 ===");
    await log("[DK5] sdk_base=" + toHex(sdk_base) + " main_base=" + toHex(main_base));
    for (const s of SEGMENTS) {
        await log("[DK5] seg " + s.label + ": base=" + toHex(s.base) + " size=0x" + s.size.toString(16));
    }

    // --- socket setup (proven pattern) --------------------------------------
    const sa = malloc(16);
    const enable = malloc(4);
    for (let i = 0; i < 16; i++) write8(sa + BigInt(i), 0);
    const fd = socket(2, 1, 0);
    if (fd === -1n) { await log("[DK5] FATAL: socket() failed"); return; }
    write32(enable, 1);
    setsockopt(fd, 0xffff, 4, enable, 4);
    write8(sa, 16n);
    write8(sa + 1n, 2n);
    write16(sa + 2n, BigInt(((PORT & 0xff) << 8) | (PORT >> 8)));
    write32(sa + 4n, 0n);
    const br = bind(fd, sa, 16);
    if (br === -1n) { await log("[DK5] FATAL: bind() failed " + toHex(br)); close(fd); return; }
    const lr = listen(fd, 3);
    if (lr === -1n) { await log("[DK5] FATAL: listen() failed " + toHex(lr)); close(fd); return; }
    await log("[DK5] listening on :" + PORT);
    const addrlen = malloc(8);
    write32(addrlen, 16);
    const cli = accept(fd, sa, addrlen);
    if (cli === -1n) { await log("[DK5] FATAL: accept() failed"); close(fd); return; }
    await log("[DK5] PC receiver connected");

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
    write32(hdr, BigInt(TOTAL & 0xffffffff));
    write32(hdr + 4n, BigInt(Math.floor(TOTAL / 0x100000000)));
    write32(hdr + 8n, sdk_base & 0xffffffffn);
    write32(hdr + 12n, (sdk_base >> 32n) & 0xffffffffn);
    write32(hdr + 16n, main_base & 0xffffffffn);
    write32(hdr + 20n, (main_base >> 32n) & 0xffffffffn);
    let r = await sendAll(hdr, 24);
    if (!r.ok) { await log("[DK5] FATAL: header send failed"); close(cli); close(fd); return; }

    const ackBuf = malloc(8);
    let fileOff = 0;
    const t0 = Date.now();

    for (const seg of SEGMENTS) {
        await log("[DK5] segment " + seg.label + " from " + toHex(seg.base));
        let off = 0;
        while (off < seg.size) {
            const len = Math.min(CHUNK, seg.size - off);
            r = await sendAll(seg.base + BigInt(off), len);
            if (!r.ok) {
                await log("[DK5] SEND FAULT in " + seg.label + " at seg+0x" + off.toString(16) +
                    " err=" + toHex(r.err) + " (partial " + r.sent + "/" + len + ")");
                close(cli); close(fd);
                await log("[DK5] DK5 ABORTED seg=" + seg.label + " off=0x" + off.toString(16) +
                    " fileOff=" + fileOff);
                return;
            }
            off += len;
            fileOff += len;
            let got = 0n;
            while (got < 8n) {
                const n = recv(cli, ackBuf + got, 8n - got, 0);
                if (n <= 0n) {
                    await log("[DK5] connection lost waiting ACK in " + seg.label +
                        " at seg+0x" + off.toString(16));
                    close(cli); close(fd);
                    await log("[DK5] DK5 ACK-LOST fileOff=" + fileOff);
                    return;
                }
                got += n;
            }
            let ack = 0n;
            for (let k = 0; k < 8; k++) ack |= BigInt(read8(ackBuf + BigInt(k))) << (8n * BigInt(k));
            if (ack !== BigInt(fileOff)) {
                await log("[DK5] ACK MISMATCH: expected " + fileOff + " got " + ack);
                close(cli); close(fd);
                await log("[DK5] DK5 MISMATCH");
                return;
            }
            if (off % 0x100000 === 0) {
                await log("[DK5]   " + seg.label + " seg+0x" + off.toString(16) +
                    " (" + fileOff + "/" + TOTAL + ", " +
                    ((Date.now() - t0) / 1000).toFixed(1) + "s)");
            }
        }
        await log("[DK5] segment " + seg.label + " COMPLETE");
    }

    await log("[DK5] DUMP COMPLETE: " + fileOff + "/" + TOTAL + " bytes in " +
        ((Date.now() - t0) / 1000).toFixed(1) + "s");
    close(cli);
    close(fd);
    await log("[DK5] DK5 DONE");
})();