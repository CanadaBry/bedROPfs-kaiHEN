(async () => {
  // ============================================================================
  // SAVE-READ BENCH — verifies the fread offset in isolation.  READ-ONLY.
  // SEND TO: BedROP runner at <console-ip>:9026  (while Minecraft is running).
  //
  // PURPOSE
  //   The save-first persistence gate needs to read core.js from the save on the
  //   next boot.  That requires fread, which the static runner does NOT ship.
  //   fread = sdk_base + 0x5970e0n was derived + triple-verified offline (symbol
  //   table name, image-B disasm of the real fread body, GOT cross-check slot
  //   0xb6cf08).  This bench exercises it LIVE against two known save files and
  //   logs the bytes back, so we can confirm it returns real contents (and does
  //   not crash) before building the upgraded runner around it.
  //
  // SAFETY
  //   READ-ONLY: fopen "rb" + fread + fclose only.  No fwrite, no mkdir, no
  //   delete, no commitSaveData — the save is not modified.  The only new call is
  //   fread itself.  Reads are capped at 64 KB so a wrong return value cannot
  //   exhaust memory.  If fread's offset were wrong the process could crash ->
  //   hard reboot (15 s power) + re-exploit, same as any chain failure.
  //
  // SUCCESS LOOKS LIKE
  //   global_resource_packs.json  -> the compact JSON BedROP's installer writes:
  //     [{"pack_id":"555251d1-365e-45ea-a334-ec71dd3d0f0c","version":[0,0,1]}]
  //   manifest.json               -> the pack manifest JSON (format_version 2...).
  //   If those bytes come back readable, fread 0x5970e0 is verified.
  // ============================================================================

  const F_fopen  = sdk_base + 0x56de90n;  // FILE* fopen(const char*, const char*)
  const F_fread  = sdk_base + 0x5970e0n;  // size_t fread(void*, size_t, size_t, FILE*)  <-- NEW
  const F_fclose = sdk_base + 0x595b00n;  // int fclose(FILE*)

  function fopen(filename, mode) {
    const a = alloc_string(filename);
    const b = alloc_string(mode);
    const r = call_rop(F_fopen, a, b);
    free(a);
    free(b);
    return r;
  }
  function fread(ptr, size, nmemb, stream) {
    return call_rop(F_fread, ptr, BigInt(size), BigInt(nmemb), stream);
  }
  function fclose(stream) {
    return call_rop(F_fclose, stream);
  }

  // Read up to maxBytes via fread-until-EOF (avoids needing fseek/ftell).
  // Returns Uint8Array, or null if fopen failed.
  function readSaveFile(path, maxBytes) {
    const fh = fopen(path, "rb");
    if (!fh) return null;
    const buf = malloc(maxBytes);
    let total = 0;
    const CHUNK = 0x1000;
    while (total < maxBytes) {
      const chunk = Math.min(CHUNK, maxBytes - total);
      const n = fread(buf + BigInt(total), 1, chunk, fh);
      const nn = Number(BigInt.asUintN(64, n));   // interpret as unsigned size_t
      if (nn === 0 || nn > chunk) break;          // EOF, or anomalous return
      total += nn;
      if (nn < chunk) break;                      // partial read = EOF
    }
    const out = new Uint8Array(total);
    for (let i = 0; i < total; i++) out[i] = Number(read8(buf + BigInt(i)));
    fclose(fh);
    free(buf);
    return out;
  }

  function toHex(bytes, limit) {
    const n = (limit === undefined) ? bytes.length : Math.min(limit, bytes.length);
    let s = "";
    for (let i = 0; i < n; i++) s += bytes[i].toString(16).padStart(2, "0") + (i < n - 1 ? " " : "");
    return s;
  }
  function toText(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  const MAX = 0x10000;  // 64 KB hard cap per file

  await log("=== save-read bench (fread verification) ===");
  await log("sdk_base = 0x" + sdk_base.toString(16) + "  (decimal " + sdk_base + ")");
  await log("fread    = 0x" + (sdk_base + 0x5970e0n).toString(16) + "  (sdk_base + 0x5970e0)");

  // ---- Target 1: global_resource_packs.json (known expected content) ----
  const p1 = "user0:/minecraftpe/global_resource_packs.json";
  await log("--- reading " + p1 + " ---");
  const b1 = readSaveFile(p1, MAX);
  if (b1 === null) {
    await log("  fopen returned null (file missing?  not conclusive for fread)");
  } else {
    await log("  bytes: " + b1.length);
    await log("  text : " + toText(b1));
    await log("  hex  : " + toHex(b1, 96) + (b1.length > 96 ? " ..." : ""));
    const expected = '[{"pack_id":"555251d1-365e-45ea-a334-ec71dd3d0f0c","version":[0,0,1]}]';
    const txt = toText(b1);
    await log("  exact match vs BedROP installer entry: " + (txt === expected ? "YES (definitive PASS)" : "no (file may differ — inspect text above)"));
  }

  // ---- Target 2: the payload pack manifest.json (known repo content) ----
  const p2 = "user0:/games/com.mojang/resource_packs/payload/manifest.json";
  await log("--- reading " + p2 + " ---");
  const b2 = readSaveFile(p2, MAX);
  if (b2 === null) {
    await log("  fopen returned null (pack not installed?)");
  } else {
    await log("  bytes: " + b2.length);
    await log("  text : " + toText(b2));
    await log("  hex  : " + toHex(b2, 96) + (b2.length > 96 ? " ..." : ""));
    await log("  looks like manifest JSON: " + (toText(b2).indexOf("format_version") !== -1 ? "YES" : "NO"));
  }

  await log("=== read bench done ===");
  await log("If the bytes above are real, readable file contents, fread 0x5970e0 is VERIFIED.");
  await log("If this crashed the console: hard reboot (15 s power) + re-exploit, then re-check the offset.");
})();