(async () => {
  // ============================================================================
  // SUBPACK OVERLAY BENCH TEST — deploy payload.
  // SEND TO: BedROP runner at <console-ip>:9026  (while Minecraft is running).
  //
  // Deploys into the already-installed "Payload runner" global pack:
  //   user0:/games/com.mojang/resource_packs/payload/subpacks/test/hbui/main.js
  //   user0:/games/com.mojang/resource_packs/payload/manifest.json   (OVERWRITE)
  // then deletes resource_init_lock and commits user0 save data.
  //
  // AFTER IT COMPLETES: fully restart Minecraft, then press Play.
  //   RED "SUBPACK OVERLAY ACTIVE" screen => the hbui loader HONORS subpack
  //                                          overlays.  Subpack delivery WORKS.
  //   Normal BedROP screen                 => overlay bypassed, OR the subpack
  //                                          was not selected.  Check
  //                                          Settings > Global Resource Packs >
  //                                          "Payload runner" > gear > slider.
  //
  // SAFETY: pure file I/O through the runner's existing, field-proven ROP
  // primitives (identical wrappers to bedROP/tools/world_installer.js).  No new
  // exploit, no memory corruption beyond what BedROP already does every run.
  // The marker file is inert DOM code; worst case the pack reverts to root-only.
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
    await log("=== subpack overlay bench test: deploy start ===");

    // create the subpack tree one level at a time (mkdir is single-level POSIX)
    mkdir(BASE + "subpacks");
    mkdir(BASE + "subpacks/test");
    mkdir(BASE + "subpacks/test/hbui");

    // marker FIRST — an orphaned subpack folder is harmless if the manifest
    // step fails (root-only pack still loads cleanly).
    await log("writing subpacks/test/hbui/main.js");
    const mw = writeB64(BASE + "subpacks/test/hbui/main.js", MARKER);
    await log("  marker bytes written: " + mw);

    // manifest LAST — overwrites the existing one (adds the subpacks array).
    await log("overwriting manifest.json");
    const fw = writeB64(BASE + "manifest.json", MANIFEST);
    await log("  manifest bytes written: " + fw);

    // force the game to re-initialize resource packs so the new manifest is
    // read on next Play (same mechanism BedROP uses before every payload).
    delete_file("user0:/minecraftpe/resource_init_lock");
    commitSaveData("user0");

    await log("=== committed. Fully restart Minecraft, then press Play. ===");
    await log("RED screen = subpack overlay WORKS.  Normal BedROP = bypassed / not selected.");
  } catch (e) {
    await log("DEPLOY ERROR: " + e.message);
    await log(e.stack);
  }
})();