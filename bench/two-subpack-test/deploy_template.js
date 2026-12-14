(async () => {
  // ============================================================================
  // TWO-SUBPACK BENCH TEST — deploy payload.
  // SEND TO: BedROP runner at <console-ip>:9026  (while Minecraft is running).
  //
  // QUESTION: does a SECOND, EMPTY subpack ("no subpack") give a slider position
  //   that runs the ROOT files?  (The single-subpack test showed only ONE slider
  //   position and no "no subpack" option — the wiki's claim is wrong in practice.)
  //
  // Deploys into the "Payload runner" global pack:
  //   subpacks/test/hbui/main.js   = marker (overrides hbui/main.js -> red screen)
  //   subpacks/nosubpack/          = EMPTY folder (overrides nothing -> root runs)
  //   manifest.json                = OVERWRITE, registers BOTH subpacks:
  //       "OVERLAY TEST"  folder=test      memory_tier 0   (slider-DOWN -> marker)
  //       "no subpack"    folder=nosubpack memory_tier 1   (DEFAULT, highest
  //                                                        qualifying tier -> root)
  // then deletes resource_init_lock and commits user0.
  //
  // WHY DIFFERENT TIERS: Microsoft — "In the case of a tie, the system selects the
  //   last subpack listed of that tier... avoid multiple subpacks of the same tier."
  //   Default = highest tier the device qualifies for (Switch qualifies <= 11), so
  //   tier 1 ("no subpack") is the DEFAULT and the player slides DOWN to tier 0
  //   ("OVERLAY TEST").  Different tiers => two clean, movable slider positions.
  //
  // AFTER IT COMPLETES: fully restart Minecraft, then press Play.
  //   Default selection = "no subpack" (empty) -> expect NORMAL BedROP (root runs).
  //   Gear -> slider should show BOTH "no subpack" and "OVERLAY TEST".
  //   Slide to "OVERLAY TEST" -> Play -> expect RED marker.
  //
  // SAFETY: marker is inert DOM; the empty folder overrides nothing; manifest is the
  //   same proven v2 shape.  Rollback = slide to "no subpack", or restore the
  //   pre-test save state.
  // ============================================================================

  const F_fopen  = sdk_base + 0x56de90n;  // FILE* fopen(const char*, const char*)
  const F_fwrite = sdk_base + 0x646770n;  // size_t fwrite(const void*, size_t, size_t, FILE*)
  const F_fclose = sdk_base + 0x595b00n;  // int fclose(FILE*)
  const F_mkdir  = sdk_base + 0x094be0n;  // int mkdir(const char*)

  function fopen(filename, mode) {
    const a = alloc_string(filename);
    const b = alloc_string(mode);
    const r = call_rop(F_fopen, a, b);
    free(a);
    free(b);
    return r;
  }
  function fwrite(ptr, size, nmemb, stream) {
    return call_rop(F_fwrite, ptr, BigInt(size), BigInt(nmemb), stream);
  }
  function fclose(stream) {
    return call_rop(F_fclose, stream);
  }
  function mkdir(path) {
    const a = alloc_string(path);
    const r = call_rop(F_mkdir, a);
    free(a);
    return r;
  }
  function base64ToUint8Array(base64) {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const lookup = new Uint8Array(128);
    for (let i = 0; i < chars.length; i++) lookup[chars.charCodeAt(i)] = i;
    const clean = base64.replace(/[\s=]/g, "");
    const byteLength = (clean.length * 3) >> 2;
    const bytes = new Uint8Array(byteLength);
    let p = 0;
    for (let i = 0; i < clean.length; i += 4) {
      const c1 = lookup[clean.charCodeAt(i)];
      const c2 = lookup[clean.charCodeAt(i + 1)];
      const c3 = lookup[clean.charCodeAt(i + 2)];
      const c4 = lookup[clean.charCodeAt(i + 3)];
      bytes[p++] = (c1 << 2) | (c2 >> 4);
      if (i + 2 < clean.length) bytes[p++] = ((c2 & 15) << 4) | (c3 >> 2);
      if (i + 3 < clean.length) bytes[p++] = ((c3 & 3) << 6) | c4;
    }
    return bytes;
  }
  function writeB64(path, b64) {
    const bytes = base64ToUint8Array(b64);
    const buf = malloc(bytes.length);
    for (let i = 0; i < bytes.length; i++) write8(buf + BigInt(i), BigInt(bytes[i]));
    const fh = fopen(path, "wb");
    if (!fh) throw new Error("fopen failed: " + path);
    const written = fwrite(buf, 1, bytes.length, fh);
    fclose(fh);
    free(buf);
    return Number(written);
  }

  const BASE     = "user0:/games/com.mojang/resource_packs/payload/";
  const MARKER   = "__MARKER_B64__";
  const MANIFEST = "__MANIFEST_B64__";

  try {
    await log("=== two-subpack bench test: deploy start ===");

    // subpack tree.  "nosubpack" is created EMPTY (mkdir only, no files inside) —
    // that is the whole point: a subpack with no hbui/main.js override runs root.
    mkdir(BASE + "subpacks");
    mkdir(BASE + "subpacks/test");
    mkdir(BASE + "subpacks/test/hbui");
    mkdir(BASE + "subpacks/nosubpack");

    // marker FIRST (orphaned subpack folder is harmless if the manifest step fails)
    await log("writing subpacks/test/hbui/main.js");
    const mw = writeB64(BASE + "subpacks/test/hbui/main.js", MARKER);
    await log("  marker bytes written: " + mw);

    // manifest LAST (registers both subpacks; overwrites the existing one)
    await log("overwriting manifest.json (two subpacks)");
    const fw = writeB64(BASE + "manifest.json", MANIFEST);
    await log("  manifest bytes written: " + fw);

    // force the game to re-initialize resource packs so the new manifest is read
    delete_file("user0:/minecraftpe/resource_init_lock");
    commitSaveData("user0");

    await log("=== committed. Fully restart Minecraft, then press Play. ===");
    await log("Default 'no subpack' (empty) should run ROOT (normal BedROP).");
    await log("Gear -> slider should show BOTH positions; slide to 'OVERLAY TEST' for the red marker.");
  } catch (e) {
    await log("DEPLOY ERROR: " + e.message);
    await log(e.stack);
  }
})();