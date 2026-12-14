// bedrop-fs main-module import probe — pure reads, no call_rop, no sockets.
// sdk_base turned out NOT to be an ELF base (no magic), so we pivot:
// parse the MAIN module ELF at main_base, walk its dynamic section, and
// resolve every GLOB_DAT/JUMP_SLOT import (symbol name -> resolved address
// in the SDK module). This yields the real addresses of nn::sm / nn::fs /
// nn::ipc / nn::os functions WITHOUT needing the sdk module's own headers.
//
// Safety: every dereference is bounds-checked against main's PT_LOAD image
// extent; garbage header fields abort gracefully instead of faulting.
(async () => {
    const u16 = (a) => read16(a);
    const u32 = (a) => read32(a);
    const u64 = (a) => read64(a);

    await log("[IM] === bedrop-fs main import-table probe ===");
    await log("[IM] main_base=" + toHex(main_base) + " sdk_base=" + toHex(sdk_base));

    // --- 1. ELF header at main_base ----------------------------------------
    const ident = read_buffer(main_base, 16);
    if (!(ident[0] === 0x7f && ident[1] === 0x45 && ident[2] === 0x4c && ident[3] === 0x46)) {
        await log("[IM] FATAL: no ELF magic at main_base; first bytes: " +
            Array.from(ident.slice(0, 8)).map(b => b.toString(16).padStart(2, "0")).join(" "));
        return;
    }
    if (ident[4] !== 2 || ident[5] !== 1) {
        await log("[IM] FATAL: not 64-bit LE (class=" + ident[4] + " data=" + ident[5] + ")");
        return;
    }
    const e_phoff = u64(main_base + 0x20n);
    const e_phentsize = u16(main_base + 0x36n);
    const e_phnum = u16(main_base + 0x38n);
    await log("[IM] ELF64 OK: phoff=" + e_phoff + " phnum=" + e_phnum +
        " phentsize=" + e_phentsize);
    if (e_phnum === 0 || e_phnum > 64 || e_phoff === 0n || e_phoff > 0x10000n ||
        e_phentsize < 56n) {
        await log("[IM] FATAL: phdrs invalid - ABORT");
        return;
    }

    // --- 2. program headers: bias + image extent + PT_DYNAMIC --------------
    const phBase = main_base + e_phoff;
    let bias = null;             // memory = bias + vaddr
    let imgMin = nulln(), imgMax = nulln();
    let dynVaddr = 0n, dynMemsz = 0n;
    function nulln() { return null; }
    for (let i = 0; i < e_phnum; i++) {
        const p = phBase + BigInt(i) * e_phentsize;
        const p_type = u32(p);
        const p_vaddr = u64(p + 0x10n);
        const p_memsz = u64(p + 0x28n);
        if (p_type === 1) {                       // PT_LOAD
            if (bias === null) bias = main_base - p_vaddr;
            if (imgMin === null || p_vaddr < imgMin) imgMin = p_vaddr;
            const end = p_vaddr + p_memsz;
            if (imgMax === null || end > imgMax) imgMax = end;
        } else if (p_type === 2) {               // PT_DYNAMIC
            dynVaddr = p_vaddr; dynMemsz = p_memsz;
        }
    }
    if (bias === null || dynVaddr === 0n) {
        await log("[IM] FATAL: no PT_LOAD/PT_DYNAMIC - ABORT");
        return;
    }
    await log("[IM] bias=" + toHex(bias) + " image=[0x" + imgMin.toString(16) +
        ",0x" + imgMax.toString(16) + ") dyn vaddr=0x" + dynVaddr.toString(16));
    const inImage = (v, sz) => v >= imgMin && (sz === undefined ? v < imgMax : v + sz <= imgMax);

    // --- 3. dynamic section -------------------------------------------------
    let symtabV = 0n, strtabV = 0n, strsz = 0n, hashV = 0n, gnuHashV = 0n;
    let relaV = 0n, relaSz = 0n, relaEnt = 0n, jmprelV = 0n, pltrelSz = 0n, pltrel = 0n;
    const dynBase = bias + dynVaddr;
    if (!inImage(dynVaddr, dynMemsz)) { await log("[IM] FATAL: dyn outside image"); return; }
    const dynCap = dynMemsz / 16n;
    for (let i = 0n; i < dynCap; i++) {
        const e = dynBase + i * 16n;
        const tag = u64(e);
        const val = u64(e + 0x08n);
        if (tag === 0n) break;
        if (tag === 3n) await log("[IM] dyn: PLTGOT vaddr=0x" + val.toString(16));
        else if (tag === 4n) { hashV = val; await log("[IM] dyn: HASH vaddr=0x" + val.toString(16)); }
        else if (tag === 5n) { strtabV = val; await log("[IM] dyn: STRTAB vaddr=0x" + val.toString(16)); }
        else if (tag === 6n) { symtabV = val; await log("[IM] dyn: SYMTAB vaddr=0x" + val.toString(16)); }
        else if (tag === 7n) { relaV = val; await log("[IM] dyn: RELA vaddr=0x" + val.toString(16)); }
        else if (tag === 8n) { relaSz = val; await log("[IM] dyn: RELASZ=" + val); }
        else if (tag === 9n) { relaEnt = val; await log("[IM] dyn: RELAENT=" + val); }
        else if (tag === 10n) { strsz = val; await log("[IM] dyn: STRSZ=" + val); }
        else if (tag === 11n) await log("[IM] dyn: SYMENT=" + val);
        else if (tag === 20n) pltrel = val;
        else if (tag === 23n) { jmprelV = val; await log("[IM] dyn: JMPREL vaddr=0x" + val.toString(16)); }
        else if (tag === 26n) { pltrelSz = val; await log("[IM] dyn: PLTRELSZ=" + val); }
        else if (tag === 0x6ffffef5n) { gnuHashV = val; await log("[IM] dyn: GNU_HASH vaddr=0x" + val.toString(16)); }
    }
    if (symtabV === 0n || strtabV === 0n) { await log("[IM] FATAL: no SYMTAB/STRTAB"); return; }
    if (!inImage(symtabV) || !inImage(strtabV)) {
        await log("[IM] FATAL: symtab/strtab outside image - ABORT"); return;
    }
    const symBase = bias + symtabV;
    const strBase = bias + strtabV;

    // --- 4. symbol count via hash ------------------------------------------
    let nsyms = 0n;
    if (hashV !== 0n && inImage(hashV)) {
        const h = bias + hashV;
        nsyms = BigInt(u32(h + 4n));            // nchain
        await log("[IM] DT_HASH nchain -> nsyms=" + nsyms);
    } else if (gnuHashV !== 0n && inImage(gnuHashV)) {
        const g = bias + gnuHashV;
        const nbuckets = u32(g);
        const symoffset = u32(g + 4n);
        const bloomSize = u32(g + 8n);
        const bucketsBase = g + 16n + BigInt(bloomSize * 8);
        const chainsBase = bucketsBase + BigInt(nbuckets * 4);
        let maxIdx = BigInt(symoffset);
        for (let b = 0; b < nbuckets; b++) {
            let idx = BigInt(u32(bucketsBase + BigInt(b * 4)));
            if (idx < BigInt(symoffset)) continue;
            let guard = 0n;
            while (guard++ < 2000000n) {
                const cv = u32(chainsBase + (idx - BigInt(symoffset)) * 4n);
                if (idx > maxIdx) maxIdx = idx;
                if ((cv & 0x80000000) !== 0) break;
                idx++;
            }
        }
        nsyms = maxIdx + 1n;
        await log("[IM] GNU_HASH walk -> nsyms~=" + nsyms);
    }
    if (nsyms === 0n || nsyms > 300000n) {
        await log("[IM] FATAL: nsyms invalid (" + nsyms + ") - ABORT"); return;
    }

    // --- 5. walk symtab: count defined functions ---------------------------
    const SYM_SZ = 24n;
    let definedFuncs = 0n;
    const CHUNK = 512n;
    for (let base = 0n; base < nsyms; base += CHUNK) {
        const n = (nsyms - base < CHUNK) ? nsyms - base : CHUNK;
        const buf = read_buffer(symBase + base * SYM_SZ, Number(n * SYM_SZ));
        for (let i = 0n; i < n; i++) {
            const off = i * SYM_SZ;
            const stInfo = buf[off + 4];
            const stType = stInfo & 0xf;
            if (stType !== 2) continue;
            // st_value u64 @ +8
            let v = 0n;
            for (let k = 8n; k < 16n; k++) v |= BigInt(buf[off + Number(k)]) << (8n * (k - 8n));
            if (v !== 0n) definedFuncs++;
        }
    }
    await log("[IM] nsyms=" + nsyms + " definedFuncs=" + definedFuncs);

    // --- 6. resolve imports (GLOB_DAT / JUMP_SLOT) -------------------------
    const GLOB_DAT = 1025n, JUMP_SLOT = 1026n;
    const KEEP = ["2nn2sm", "2nn2fs", "2nn2os", "2nn2hipc", "2nn2srv", "Ipc", "ipc",
        "Mount", "Tick", "Fsp", "fsp", "OpenFile", "CreateFile", "ReadFile",
        "WriteFile", "CloseFile", "Commit", "SaveData", "Directory", "GetService",
        "Initialize", "Finalize", "CloseHandle", "ResolveUser", "UserInterface",
        "Socket", "Send", "Receive", "Control", "FileUtil", "fs::", "sm::"];
    let logged = 0n, imports = 0n;
    let minAddr = nulln(), maxAddr = nulln();
    const logImport = (name, addr) => {
        if (minAddr === null || addr < minAddr) minAddr = addr;
        if (maxAddr === null || addr > maxAddr) maxAddr = addr;
        if (imports <= 4000n) {
            log("[IM] 0x" + addr.toString(16) + " " + name);
            logged++;
        } else {
            for (const pat of KEEP) {
                if (name.indexOf(pat) !== -1) {
                    log("[IM] 0x" + addr.toString(16) + " " + name);
                    logged++;
                    break;
                }
            }
        }
    };

    const resolveRela = async (relaBase, count) => {
        for (let i = 0n; i < count; i++) {
            const e = relaBase + i * 24n;
            const rOffset = u64(e);
            const rInfo = u64(e + 0x08n);
            const type = rInfo & 0xffffffffn;
            const symidx = rInfo >> 32n;
            imports++;
            if (type !== GLOB_DAT && type !== JUMP_SLOT) continue;
            if (symidx >= nsyms) continue;
            // read sym entry
            const se = symBase + symidx * SYM_SZ;
            let stName = 0n;
            for (let k = 0n; k < 4n; k++) stName |= BigInt(read8(se + k)) << (8n * k);
            if (stName >= strsz) continue;
            let name;
            try { name = read_null_terminated_string(strBase + stName); }
            catch (err) { name = "<bad-name>"; }
            // resolved address from GOT slot (bounds-checked: rOffset is a vaddr)
            if (!inImage(rOffset)) continue;
            const addr = read64(bias + rOffset);
            if (addr === 0n) continue;
            logImport(name, addr);
        }
    };

    if (relaV !== 0n && relaSz > 0n && relaEnt === 24n && inImage(relaV, relaSz)) {
        await log("[IM] walking DT_RELA: " + (relaSz / 24n) + " entries");
        await resolveRela(bias + relaV, relaSz / 24n);
    }
    if (jmprelV !== 0n && pltrelSz > 0n && pltrel === 7n && inImage(jmprelV, pltrelSz)) {
        await log("[IM] walking DT_JMPREL: " + (pltrelSz / 24n) + " entries");
        await resolveRela(bias + jmprelV, pltrelSz / 24n);
    }

    await log("[IM] imports=" + imports + " logged=" + logged);
    if (minAddr !== null) {
        await log("[IM] resolved addr range: 0x" + minAddr.toString(16) +
            " .. 0x" + maxAddr.toString(16));
        await log("[IM] sdk extent guess: main=" + toHex(main_base) +
            " sdk_imports_within=" + (minAddr > main_base + imgMin ? "yes" : "CHECK"));
    }
    await log("[IM] IM COMPLETE");
})();