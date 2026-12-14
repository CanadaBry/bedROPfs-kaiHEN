// bedrop-fs ELF symbol-table probe — pure reads only, no call_rop, no sockets.
// Parses the SDK module ELF at sdk_base: header -> phdrs -> PT_DYNAMIC ->
// hash table -> .dynsym/.dynstr, then logs every exported function symbol
// with its sdk_base-relative offset. This re-derives the real offsets for
// MC's SDK build (contingency 3) without guessing.
//
// Output lands in the normal BedROP log stream. Pure memory reads, so an
// unmapped/garbage region stops the payload gracefully instead of crashing.
(async () => {
    const u32 = (a) => read32(a);
    const u64 = (a) => read64(a);
    const u16 = (a) => read16(a);

    await log("[ES] === bedrop-fs ELF symbol probe ===");
    await log("[ES] sdk_base=" + toHex(sdk_base) + " main_base=" + toHex(main_base));

    // --- 1. ELF header ------------------------------------------------------
    const ident = read_buffer(sdk_base, 16);
    if (!(ident[0] === 0x7f && ident[1] === 0x45 && ident[2] === 0x4c && ident[3] === 0x46)) {
        await log("[ES] FATAL: no ELF magic at sdk_base (got " + toHex(BigInt(ident[0])) + ")");
        return;
    }
    const elfClass = ident[4];   // 2 = 64-bit
    const elfData = ident[5];   // 1 = little-endian
    await log("[ES] ELF: class=" + elfClass + " data=" + elfData +
        (elfClass !== 2 || elfData !== 1 ? " (expected 64-bit LE - ABORT)" : ""));
    if (elfClass !== 2 || elfData !== 1) return;

    const e_type = u16(sdk_base + 0x10n);
    const e_machine = u16(sdk_base + 0x12n);
    const e_entry = u64(sdk_base + 0x18n);
    const e_phoff = u64(sdk_base + 0x20n);
    const e_shoff = u64(sdk_base + 0x28n);
    const e_phentsize = u16(sdk_base + 0x36n);
    const e_phnum = u16(sdk_base + 0x38n);
    const e_shnum = u16(sdk_base + 0x3cn);
    await log("[ES] type=" + e_type + " machine=0x" + e_machine.toString(16) +
        " entry=0x" + e_entry.toString(16));
    await log("[ES] phoff=" + e_phoff + " phnum=" + e_phnum +
        " phentsize=" + e_phentsize + " shoff=" + e_shoff + " shnum=" + e_shnum);
    if (e_phnum === 0 || e_phnum > 64 || e_phoff === 0n || e_phoff > 0x10000n) {
        await log("[ES] FATAL: phdrs look invalid - ABORT");
        return;
    }

    // --- 2. program headers ------------------------------------------------
    // find PT_DYNAMIC, first PT_LOAD vaddr (load-bias reference), extent
    let firstLoadVaddr = null;
    let dynAddr = 0n, dynSize = 0n;
    const phBase = sdk_base + e_phoff;
    for (let i = 0; i < e_phnum; i++) {
        const p = phBase + BigInt(i) * BigInt(e_phentsize);
        const p_type = u32(p);
        const p_offset = u64(p + 0x08n);
        const p_vaddr = u64(p + 0x10n);
        const p_filesz = u64(p + 0x20n);
        const p_memsz = u64(p + 0x28n);
        let tag = "?";
        if (p_type === 1) tag = "LOAD";
        else if (p_type === 2) tag = "DYNAMIC";
        else if (p_type === 4) tag = "NOTE";
        else if (p_type === 6) tag = "PHDR";
        else if (p_type === 0x6474e550) tag = "GNU_EH_FRAME";
        else if (p_type === 0x6474e551) tag = "GNU_STACK";
        else if (p_type === 0x6474e552) tag = "GNU_RELRO";
        await log("[ES] ph[" + i + "] " + tag + " vaddr=0x" + p_vaddr.toString(16) +
            " memsz=0x" + p_memsz.toString(16) + " filesz=0x" + p_filesz.toString(16));
        if (p_type === 1 && firstLoadVaddr === null) firstLoadVaddr = p_vaddr;
        if (p_type === 2) { dynAddr = p_vaddr; dynSize = p_memsz; }
    }
    if (firstLoadVaddr === null) { await log("[ES] FATAL: no PT_LOAD - ABORT"); return; }
    // memory address of a module vaddr V:
    const bias = sdk_base - firstLoadVaddr;
    await log("[ES] load bias=0x" + bias.toString(16) +
        (firstLoadVaddr === 0n ? " (vaddr0-based)" : " (NONZERO first vaddr - check)"));

    // --- 3. dynamic section -------------------------------------------------
    let hashAddr = 0n, strtabAddr = 0n, symtabAddr = 0n, strsz = 0n, gnuHashAddr = 0n;
    if (dynAddr === 0n) { await log("[ES] FATAL: no PT_DYNAMIC - ABORT"); return; }
    const dynBase = bias + dynAddr;
    for (let i = 0n; i < 256n; i++) {   // hard cap on entries
        const e = dynBase + i * 16n;
        const tag = u64(e);
        const val = u64(e + 0x08n);
        if (tag === 0n) break;          // DT_NULL
        let name = "tag=0x" + tag.toString(16);
        if (tag === 4n) { name = "HASH"; hashAddr = val; }
        else if (tag === 5n) { name = "STRTAB"; strtabAddr = val; }
        else if (tag === 6n) { name = "SYMTAB"; symtabAddr = val; }
        else if (tag === 10n) { name = "STRSZ"; strsz = val; }
        else if (tag === 11n) name = "SYMENT=" + val;
        else if (tag === 0x6ffffef5n) { name = "GNU_HASH"; gnuHashAddr = val; }
        else if (tag === 0x6ffffffen) name = "VERSYM";
        else if (tag === 0x6ffffffbn) name = "FLAGS_1";
        if (name.startsWith("HASH") || name.startsWith("STRTAB") || name.startsWith("SYMTAB") ||
            name.startsWith("STRSZ") || name.startsWith("GNU_HASH")) {
            await log("[ES] dyn: " + name + " vaddr=0x" + val.toString(16));
        }
    }
    if (symtabAddr === 0n || strtabAddr === 0n) {
        await log("[ES] FATAL: no SYMTAB/STRTAB - ABORT");
        return;
    }
    const symBase = bias + symtabAddr;
    const strBase = bias + strtabAddr;
    await log("[ES] symtab mem=0x" + symBase.toString(16) +
        " strtab mem=0x" + strBase.toString(16) + " strsz=" + strsz);

    // --- 4. symbol count via hash table ------------------------------------
    let nsyms = 0n;
    if (hashAddr !== 0n) {
        const h = bias + hashAddr;
        const nbucket = u32(h);
        const nchain = u32(h + 4n);
        nsyms = BigInt(nchain);
        await log("[ES] DT_HASH: nbucket=" + nbucket + " nchain=" + nchain + " -> nsyms=" + nsyms);
    } else if (gnuHashAddr !== 0n) {
        const g = bias + gnuHashAddr;
        const nbuckets = u32(g);
        const symoffset = u32(g + 4n);
        const bloomSize = u32(g + 8n);
        const shift = u32(g + 12n);
        await log("[ES] GNU_HASH: nbuckets=" + nbuckets + " symoffset=" + symoffset +
            " bloom=" + bloomSize + " shift=" + shift);
        // walk chains to find max symbol index
        // layout: header(16) | bloom(bloomSize*8) | buckets(nbuckets*4) | chains
        const bucketsBase = g + 16n + BigInt(bloomSize * 8);
        const chainsBase = bucketsBase + BigInt(nbuckets * 4);
        let maxIdx = BigInt(symoffset);
        for (let b = 0; b < nbuckets; b++) {
            let idx = BigInt(u32(bucketsBase + BigInt(b * 4)));
            if (idx < BigInt(symoffset)) continue;
            // walk chain
            let guard = 0;
            while (guard++ < 1000000n) {
                const rel = idx - BigInt(symoffset);
                const chainVal = u32(chainsBase + rel * 4n);
                if (idx > maxIdx) maxIdx = idx;
                if ((chainVal & 0x80000000) !== 0) break;  // chain end
                idx++;
            }
        }
        nsyms = maxIdx + 1n;
        await log("[ES] GNU_HASH walk: nsyms~=" + nsyms);
    } else {
        await log("[ES] FATAL: no hash table - cannot count symbols - ABORT");
        return;
    }
    if (nsyms === 0n || nsyms > 200000n) {
        await log("[ES] FATAL: nsyms out of range (" + nsyms + ") - ABORT");
        return;
    }

    // --- 5. walk symtab, log function symbols ------------------------------
    // Elf64_Sym = 24 bytes: st_name u32, st_info u8, st_other u8, st_shndx u16,
    //                        st_value u64, st_size u64
    const SYM_SZ = 24n;
    const CHUNK_SYMS = 256n;             // 6 KB reads
    let funcCount = 0n, total = 0n;
    const KEEP_PATTERNS = [
        "2nn2sm", "2nn2fs", "2nn2os", "2nn2hipc", "2nn2srv",
        "Ipc", "ipc", "Dispatcher", "Mount", "mount", "Tick", "Fsp", "fsp",
        "OpenFile", "CreateFile", "ReadFile", "WriteFile", "CloseFile",
        "CommitSaveData", "SaveData", "Directory", "GetService", "Initialize",
        "Finalize", "CloseHandle", "ResolveUser", "UserInterface", "Socket",
    ];
    const matchAll = nsyms <= 20000n;   // log everything only if list is small

    for (let base = 0n; base < nsyms; base += CHUNK_SYMS) {
        const n = (nsyms - base < CHUNK_SYMS) ? nsyms - base : CHUNK_SYMS;
        const buf = read_buffer(symBase + base * SYM_SZ, Number(n * SYM_SZ));
        for (let i = 0n; i < n; i++) {
            const s = base + i;
            const off = i * SYM_SZ;
            const stName = (BigInt(buf[off]) ) |
                           (BigInt(buf[off + 1]) << 8n) |
                           (BigInt(buf[off + 2]) << 16n) |
                           (BigInt(buf[off + 3]) << 24n);
            const stInfo = buf[off + 4];
            const stType = stInfo & 0xf;
            const stValue = (BigInt(buf[off + 8])) |
                            (BigInt(buf[off + 9]) << 8n) |
                            (BigInt(buf[off + 10]) << 16n) |
                            (BigInt(buf[off + 11]) << 24n) |
                            (BigInt(buf[off + 12]) << 32n) |
                            (BigInt(buf[off + 13]) << 40n) |
                            (BigInt(buf[off + 14]) << 48n) |
                            (BigInt(buf[off + 15]) << 56n);
            total++;
            if (stType !== 2 || stValue === 0n) continue;   // STT_FUNC only, defined only
            funcCount++;
            let name = null;
            try {
                name = read_null_terminated_string(strBase + stName);
            } catch (err) { name = "<name-read-fail>"; }
            if (matchAll) {
                await log("[SE] 0x" + stValue.toString(16) + " " + name);
            } else {
                for (const pat of KEEP_PATTERNS) {
                    if (name.indexOf(pat) !== -1) {
                        await log("[SE] 0x" + stValue.toString(16) + " " + name);
                        break;
                    }
                }
            }
        }
        if (base % (CHUNK_SYMS * 16n) === 0n) {
            await log("[ES] progress: " + (base + n) + "/" + nsyms +
                " symbols scanned, " + funcCount + " functions so far");
        }
    }

    await log("[ES] DONE: scanned=" + total + " functions=" + funcCount +
        (matchAll ? " (FULL list logged)" : " (FILTERED list logged)"));
    await log("[ES] ES COMPLETE");
})();