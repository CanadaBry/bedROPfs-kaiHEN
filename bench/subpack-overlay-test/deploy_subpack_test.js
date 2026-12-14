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
  const MARKER   = "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBCRU5DSCBURVNUIE1BUktFUiDigJQgc3VicGFjayBvdmVybGF5IHByb2JlLiAgTk9UIHRoZSBCZWRST1AgcnVubmVyLgovLwovLyBEZXBsb3llZCB0bzoKLy8gICB1c2VyMDovZ2FtZXMvY29tLm1vamFuZy9yZXNvdXJjZV9wYWNrcy9wYXlsb2FkL3N1YnBhY2tzL3Rlc3QvaGJ1aS9tYWluLmpzCi8vCi8vIFBVUlBPU0UKLy8gICBUaGUgQmVkUk9QIHJ1bm5lciBleGVjdXRlcyBiZWNhdXNlIGhidWkvaW5kZXguaHRtbCBoYXMKLy8gICA8c2NyaXB0IHNyYz0iL2hidWkvbWFpbi5qcyI+LiAgQSBzdWJwYWNrIGNhbiBvbmx5IGNoYW5nZSB3aGF0IHJ1bnMgYnkKLy8gICBPVkVSUklESU5HIHRoYXQgc2FtZSBwYXRoIChzdWJwYWNrcyBvdmVycmlkZSBieSBwYXRoOyB0aGV5IGFkZCBub3RoaW5nKS4KLy8gICBUaGlzIG1hcmtlciBvdmVycmlkZXMgaGJ1aS9tYWluLmpzLiAgSWYgdGhlIGdhbWUncyBoYnVpIGxvYWRlciBhcHBsaWVzCi8vICAgU1VCUEFDSyBPVkVSTEFZUywgc2VsZWN0aW5nIHRoZSAiT1ZFUkxBWSBURVNUIiBzdWJwYWNrIGxvYWRzIFRISVMgZmlsZSBhbmQKLy8gICB0aGUgcmVkIHNjcmVlbiBiZWxvdyByZW5kZXJzLiAgSWYgdGhlIGxvYWRlciBieXBhc3NlcyBzdWJwYWNrIG92ZXJsYXlzLCB0aGUKLy8gICByb290IHJ1bm5lciBsb2FkcyBhbmQgeW91IGdldCB0aGUgbm9ybWFsIEJlZFJPUCBzY3JlZW4uCi8vCi8vIFNBRkVUWQovLyAgIFB1cmUgRE9NIGNvZGUuICBObyBleHBsb2l0LCBubyBuYXRpdmUgbWVtb3J5IHdyaXRlcywgbm8gc29ja2V0cywgbm8gUk9QLgovLyAgIEl0IGNhbm5vdCBjb3JydXB0IHRoZSBwcm9jZXNzLiAgUmV2ZXJ0aW5nID0gc3dpdGNoIHRoZSBzbGlkZXIgdG8KLy8gICAibm8gc3VicGFjayIgKG9yIGRlbGV0ZSB0aGUgc3VicGFjayBmb2xkZXIgKyByZXN0b3JlIG1hbmlmZXN0Lmpzb24pLgovLwovLyBOT1RFOiB0aGUgZGVwbG95IHBheWxvYWQgd3JpdGVzIHRoZXNlIGV4YWN0IGJ5dGVzIChiYXNlNjQgcm91bmQtdHJpcCksIHNvIHRoZQovLyAgICAgICBjb250ZW50IGlzIHdyaXR0ZW4gdmVyYmF0aW0g4oCUIG5vIGVzY2FwaW5nIGFzc3VtcHRpb25zLgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CihmdW5jdGlvbiAoKSB7CiAgICB2YXIgTVNHID0KICAgICAgICAiU1VCUEFDSyBPVkVSTEFZIEFDVElWRVxuIiArCiAgICAgICAgIihtYXJrZXIgdjEg4oCUIHRoZSBzdWJwYWNrJ3MgaGJ1aS9tYWluLmpzIHdhcyBsb2FkZWQpXG5cbiIgKwogICAgICAgICJJZiB5b3UgY2FuIHJlYWQgdGhpcywgdGhlIGdhbWUgcmVzb2x2ZWQgaGJ1aS9tYWluLmpzIHRocm91Z2ggdGhlXG4iICsKICAgICAgICAic3VicGFjayBvdmVybGF5LiAgU3VicGFjayBkZWxpdmVyeSBXT1JLUy5cblxuIiArCiAgICAgICAgIlN3aXRjaCB0aGUgc2xpZGVyIGJhY2sgdG8gJ25vIHN1YnBhY2snIHRvIHJlc3RvcmUgdGhlIHJ1bm5lci4iOwoKICAgIGZ1bmN0aW9uIHBhaW50KCkgewogICAgICAgIHZhciBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgicHJlIik7CiAgICAgICAgZC50ZXh0Q29udGVudCA9IE1TRzsKICAgICAgICBPYmplY3QuYXNzaWduKGQuc3R5bGUsIHsKICAgICAgICAgICAgcG9zaXRpb246ICJmaXhlZCIsCiAgICAgICAgICAgIHRvcDogIjAiLAogICAgICAgICAgICBsZWZ0OiAiMCIsCiAgICAgICAgICAgIHJpZ2h0OiAiMCIsCiAgICAgICAgICAgIGJvdHRvbTogIjAiLAogICAgICAgICAgICBtYXJnaW46ICIwIiwKICAgICAgICAgICAgcGFkZGluZzogIjI0cHgiLAogICAgICAgICAgICBiYWNrZ3JvdW5kOiAiI2MwMDAwMCIsCiAgICAgICAgICAgIGNvbG9yOiAiI2ZmZmZmZiIsCiAgICAgICAgICAgIGZvbnRGYW1pbHk6ICJtb25vc3BhY2UiLAogICAgICAgICAgICBmb250U2l6ZTogIjM0cHgiLAogICAgICAgICAgICBmb250V2VpZ2h0OiAiYm9sZCIsCiAgICAgICAgICAgIHdoaXRlU3BhY2U6ICJwcmUtd3JhcCIsCiAgICAgICAgICAgIHpJbmRleDogIjIxNDc0ODM2NDciLAogICAgICAgIH0pOwogICAgICAgIChkb2N1bWVudC5ib2R5IHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQoZCk7CiAgICB9CgogICAgaWYgKGRvY3VtZW50LmJvZHkpIHsKICAgICAgICBwYWludCgpOwogICAgfSBlbHNlIHsKICAgICAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCJET01Db250ZW50TG9hZGVkIiwgcGFpbnQpOwogICAgfQp9KSgpOw==";
  const MANIFEST = "ewogICAgImZvcm1hdF92ZXJzaW9uIjogMiwKICAgICJoZWFkZXIiOiB7CiAgICAgICAgImRlc2NyaXB0aW9uIjogIlBheWxvYWQgcnVubmVyIHBhY2siLAogICAgICAgICJuYW1lIjogIlBheWxvYWQgcnVubmVyIiwKICAgICAgICAidXVpZCI6ICI1NTUyNTFkMS0zNjVlLTQ1ZWEtYTMzNC1lYzcxZGQzZDBmMGMiLAogICAgICAgICJ2ZXJzaW9uIjogWzAsIDAsIDFdLAogICAgICAgICJtaW5fZW5naW5lX3ZlcnNpb24iOiBbIDEsIDI2LCA1MCBdCiAgICB9LAogICAgIm1vZHVsZXMiOiBbCiAgICAgICAgewogICAgICAgICAgICAiZGVzY3JpcHRpb24iOiAiUGF5bG9hZCBydW5uZXIgcGFjayIsCiAgICAgICAgICAgICJ0eXBlIjogInJlc291cmNlcyIsCiAgICAgICAgICAgICJ1dWlkIjogImE0MWM2NWNhLWYxMGQtNDMzOC1iNTU5LThlZTk4ZDUwZDU3MiIsCiAgICAgICAgICAgICJ2ZXJzaW9uIjogWzAsIDAsIDFdCiAgICAgICAgfQogICAgXSwKICAgICJzdWJwYWNrcyI6IFsKICAgICAgICB7CiAgICAgICAgICAgICJmb2xkZXJfbmFtZSI6ICJ0ZXN0IiwKICAgICAgICAgICAgIm5hbWUiOiAiT1ZFUkxBWSBURVNUIiwKICAgICAgICAgICAgIm1lbW9yeV90aWVyIjogMAogICAgICAgIH0KICAgIF0KfQ==";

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