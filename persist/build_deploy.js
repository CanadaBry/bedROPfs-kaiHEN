#!/usr/bin/env node
// ============================================================================
// build_deploy.js — generate the S1–S6 persistence deploy payload.
//
//   node build_deploy.js
//
// Inputs (all read-only):
//   bedrop-fs/persist/upgraded_main.js          (artifact 1 — save-first gate runner)
//   core.js (this dir)                         (part 1, bundled copy of the CivSwitchFS
//                                               dist build; staged into the kaihen subpack)
//   bedrop/bedROP/payload/manifest.json         (original v2 pack manifest)
//
// Outputs:
//   bedrop-fs/persist/persist_deploy.js         SEND TO :9026 (S1–S6 orchestrator
//                                               + FS wrappers + :9027 receiver)
//   bedrop-fs/persist/production_manifest.json  two-subpack manifest (reference copy;
//                                               ALSO embedded byte-identically in the
//                                               deploy via files.json streaming)
//   bedrop-fs/persist/files.json                sender file list (persist_send.py)
//
// Enforced at build time:
//   * upgraded_main.js carries its marker AND "SAVE_FIRST_EXPECTED_BYTES = <core size>"
//     (cross-check baked into the deploy script as a runtime gate too)
//   * core.js carries __CIVSWITCHFS_PAYLOAD__
//   * production manifest = original manifest + subpacks array ONLY
//     (header + modules byte-identical; JSON.parse + structure asserted)
//   * deploy script is ASCII-only and parses (vm.Script)
// ============================================================================
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "../..");
const UPGRADED_MAIN = path.join(__dirname, "upgraded_main.js");
// Bundled copy of the CivSwitchFS dist part-1 build (315,397 B,
// sha256 5e987d8c27e7d536bf9a4bd890a3584ca93440f5ee59248d1a248dff1c87bcf4).
const CORE_JS = path.join(__dirname, "core.js");
const ORIG_MANIFEST = path.resolve(ROOT, "bedrop/bedROP/payload/manifest.json");

const OUT_DEPLOY = path.join(__dirname, "persist_deploy.js");
const OUT_MANIFEST = path.join(__dirname, "production_manifest.json");
const OUT_FILES = path.join(__dirname, "files.json");

const PACK_UUID = "555251d1-365e-45ea-a334-ec71dd3d0f0c";
const BASE = "user0:/games/com.mojang/resource_packs/payload/";
const MAIN_MARKER = "save-first gate";
const CORE_MARKER = "__CIVSWITCHFS_PAYLOAD__";

function sha256(buf) { return crypto.createHash("sha256").update(buf).digest("hex"); }

// ---- inputs + build-time gates ---------------------------------------------
const mainBuf = fs.readFileSync(UPGRADED_MAIN);
const mainText = mainBuf.toString("utf8");
const coreBuf = fs.readFileSync(CORE_JS);
const coreText = coreBuf.toString("utf8");
const origManifest = fs.readFileSync(ORIG_MANIFEST, "utf8");

if (!mainText.includes(MAIN_MARKER))
    throw new Error("upgraded_main.js missing marker '" + MAIN_MARKER + "'");
const crossRe = mainText.match(/SAVE_FIRST_EXPECTED_BYTES = (\d+)/);
if (!crossRe) throw new Error("upgraded_main.js: SAVE_FIRST_EXPECTED_BYTES not found");
if (Number(crossRe[1]) !== coreBuf.length)
    throw new Error("upgraded_main.js expects core.js = " + crossRe[1] +
                    " B but dist/core.js is " + coreBuf.length + " B — rebuild artifact 1");
if (!coreText.includes(CORE_MARKER))
    throw new Error("dist/core.js missing marker " + CORE_MARKER);
if (origManifest.includes("\r"))
    throw new Error("original manifest has CRLF — anchor assumption broken");

// ---- production manifest = original + subpacks array (string surgery) -------
const SUBPACKS_BLOCK =
    '    "subpacks": [\n' +
    '        {\n' +
    '            "folder_name": "net",\n' +
    '            "name": "Net Runner",\n' +
    '            "memory_tier": 0\n' +
    '        },\n' +
    '        {\n' +
    '            "folder_name": "kaihen",\n' +
    '            "name": "FS-kaiHEN",\n' +
    '            "memory_tier": 1\n' +
    '        }\n' +
    '    ]\n';

const anchor = "    ]\n}";
const anchorCount = origManifest.split(anchor).length - 1;
if (anchorCount !== 1)
    throw new Error("manifest anchor '" + JSON.stringify(anchor) + "' found " + anchorCount + " times (want 1)");
const prodManifest = origManifest.replace(anchor, "    ],\n" + SUBPACKS_BLOCK + "}");

// manifest structure assertions (mirror the deploy script's runtime gate)
const man = JSON.parse(prodManifest);
if (man.format_version !== 2) throw new Error("prod manifest: format_version != 2");
if (!man.header || man.header.uuid !== PACK_UUID) throw new Error("prod manifest: uuid mismatch");
if (!Array.isArray(man.subpacks) || man.subpacks.length !== 2) throw new Error("prod manifest: want 2 subpacks");
const kSub = man.subpacks.find(s => s.folder_name === "kaihen");
const nSub = man.subpacks.find(s => s.folder_name === "net");
if (!kSub || kSub.memory_tier !== 1) throw new Error("prod manifest: kaihen subpack wrong");
if (!nSub || nSub.memory_tier !== 0) throw new Error("prod manifest: net subpack wrong");
// header + modules must be byte-identical to the original (only the subpacks insert differs)
const origHead = origManifest.slice(0, origManifest.indexOf(anchor));
const prodHead = prodManifest.slice(0, prodManifest.indexOf("    ],\n"));
if (origHead !== prodHead) throw new Error("prod manifest: header/modules region changed");

// ---- mkdir level list (world_installer per-level pattern, dedup, parents first)
function mkdirLevels(dirs) {
    const set = new Set();
    for (const d of dirs) {                       // d ends with "/"
        const parts = d.split("/");              // ["user0:", "games", ..., "hbui", ""]
        let cur = parts[0] + "/";                // "user0:/" — the mount prefix is part of the path
        for (let i = 1; i < parts.length - 1; i++) {
            cur += parts[i] + "/";
            set.add(cur);
        }
    }
    return Array.from(set);
}
const DIRS_TO_CREATE = [
    BASE + "subpacks/kaihen/hbui/",
    BASE + "subpacks/net/",
];
const mkdirs = mkdirLevels(DIRS_TO_CREATE);

// ---- save paths (full user0:/ paths — wire filenames match these exactly) ---
const SAVE_MAIN = BASE + "subpacks/kaihen/hbui/main.js";
const SAVE_CORE = BASE + "subpacks/kaihen/hbui/core.js";
const SAVE_MANIFEST = BASE + "manifest.json";

// ---- render the deploy script ------------------------------------------------
const DEPLOY_TEMPLATE = `(async () => {
  // ============================================================================
  // FS-kaiHEN PERSISTENCE DEPLOY (S1-S6) - send to :9026
  //
  // Deploys on-device persistence into the "Payload runner" global pack:
  //   subpacks/kaihen/hbui/main.js  = upgraded runner (save-first gate)
  //   subpacks/kaihen/hbui/core.js  = part 1 (unreferenced data file; the gate
  //                                   reads + validates + evals it next boot)
  //   subpacks/net/                 = EMPTY escape-hatch subpack (runs root)
  //   manifest.json                 = OVERWRITTEN: registers BOTH subpacks
  //                                   (kaihen tier 1 = DEFAULT, net tier 0)
  //   then deletes resource_init_lock + ONE commitSaveData("user0")
  //
  // DELIVERY: this script opens a second listener on :9027 (world_installer wire
  // format: [u64 fnlen][fn][u64 dlen][data], fnlen 0 = end). Files are received
  // into RAM (native buffers); the WHOLE set is validated; only THEN does any
  // write happen (S1). Data files are written first, manifest LAST. Every write
  // is read-back verified with fread BEFORE the single commit (S5/S6).
  //
  // SAFETY (S1-S6):
  //   S1 destructive steps only after a fully validated RAM candidate
  //   S2 one code path for fresh install + re-stage (unconditional delete+write)
  //   S3 idempotent (duplicate path in one run -> throw, no partial writes)
  //   S4 PUBLISH=false -> dry-run (receive + validate, zero writes)
  //   S5 single commitSaveData at the very end; failure before it => save unchanged
  //   S6 integrity gates: path allowlist + exact sizes + markers + manifest
  //      structure + core-size cross-check + fread read-back byte comparison
  //
  // AFTER IT COMPLETES: fully restart Minecraft (subpack selection only takes
  // effect after a full close + reopen). Default slider position = FS-kaiHEN
  // (on-device mode). Slide to "Net Runner" = root runner = :9026 listener mode.
  // ============================================================================

  const PUBLISH = true; // S4: false = dry-run (receive + validate only, zero writes)

  // ---- FS wrappers (offsets live-proven; the runner does not define these) ----
  const F_fopen  = sdk_base + 0x56de90n;  // FILE*  fopen(const char*, const char*)
  const F_fwrite = sdk_base + 0x646770n;  // size_t fwrite(const void*, size_t, size_t, FILE*)
  const F_fread  = sdk_base + 0x5970e0n;  // size_t fread(void*, size_t, size_t, FILE*)
  const F_fclose = sdk_base + 0x595b00n;  // int    fclose(FILE*)
  const F_mkdir  = sdk_base + 0x094be0n;  // int    mkdir(const char*)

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
  function fread(ptr, size, nmemb, stream) {
    return call_rop(F_fread, ptr, BigInt(size), BigInt(nmemb), stream);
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

  // ---- write + read-back helpers (S6 integrity) ----
  function writeNative(savePath, buf, len) {
    const fh = fopen(savePath, "wb");
    if (!fh) throw new Error("fopen(wb) failed: " + savePath);
    let off = 0;
    try {
      while (off < len) {
        const chunk = Math.min(0x10000, len - off);
        const w = fwrite(buf + BigInt(off), 1, chunk, fh);
        const nw = Number(BigInt.asUintN(64, w));
        if (nw !== chunk)
          throw new Error("fwrite short/error at " + savePath + " off " + off + ": " + nw + " != " + chunk);
        off += chunk;
      }
    } finally {
      fclose(fh);
    }
  }

  function verifyWritten(savePath, expectedBuf, expectedLen) {
    const fh = fopen(savePath, "rb");
    if (!fh) throw new Error("read-back: fopen(rb) failed: " + savePath);
    const scratch = malloc(0x1000);
    if (!scratch) { fclose(fh); throw new Error("read-back: malloc failed"); }
    let total = 0;
    try {
      while (total < expectedLen) {
        const chunk = Math.min(0x1000, expectedLen - total);
        const n = fread(scratch, 1, chunk, fh);
        const nn = Number(BigInt.asUintN(64, n));
        if (nn === 0 || nn > chunk)
          throw new Error("read-back: bad fread return at " + savePath + " off " + total + ": " + nn);
        for (let i = 0; i < nn; i++) {
          const a = Number(read8(scratch + BigInt(i)));
          const b = Number(read8(expectedBuf + BigInt(total + i)));
          if (a !== b)
            throw new Error("read-back: byte mismatch in " + savePath + " at offset " + (total + i));
        }
        total += nn;
        if (nn < chunk) break;
      }
    } finally {
      fclose(fh);
      free(scratch);
    }
    if (total !== expectedLen)
      throw new Error("read-back: short file " + savePath + ": " + total + " != " + expectedLen);
  }

  // ---- candidate set (baked at build time; every field is an S6 gate) ----
  const CANDIDATES = [
    { save: "__SAVE_MAIN__", size: __MAIN_SIZE__, marker: "__MAIN_MARKER__" },
    { save: "__SAVE_CORE__", size: __CORE_SIZE__, marker: "__CORE_MARKER__" },
    { save: "__SAVE_MANIFEST__", size: __MANIFEST_SIZE__, json: true },
  ];
  const MKDIRS = __MKDIRS__;
  const CROSS_CHECK = "SAVE_FIRST_EXPECTED_BYTES = __CORE_SIZE__";
  const PACK_UUID = "__PACK_UUID__";

  // ---- :9027 receiver (world_installer wire format) ----
  const WORLD_PORT = 9027;
  const sockaddr_in2 = malloc(16);
  const enable2 = malloc(4);

  function create_socket2() {
    for (let i = 0; i < 16; i++) write8(sockaddr_in2 + BigInt(i), 0);
    const sock_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sock_fd === -1n) throw new Error("Socket creation failed: " + toHex(sock_fd));
    write32(enable2, 1);
    setsockopt(sock_fd, SOL_SOCKET, SO_REUSEADDR, enable2, 4);
    write8(sockaddr_in2, 16n);
    write8(sockaddr_in2 + 1n, 2n);
    write16(sockaddr_in2 + 2n, BigInt(((WORLD_PORT & 0xff) << 8) | (WORLD_PORT >> 8)));
    write32(sockaddr_in2 + 4n, 0n);
    const bind_ret = bind(sock_fd, sockaddr_in2, 16);
    if (bind_ret === -1n) { close(sock_fd); throw new Error("Bind failed: " + toHex(bind_ret)); }
    const listen_ret = listen(sock_fd, 3);
    if (listen_ret === -1n) { close(sock_fd); throw new Error("Listen failed: " + toHex(listen_ret)); }
    return sock_fd;
  }

  function recv_all(fd, buf, len) {
    let total = 0n;
    const want = BigInt(len);
    while (total < want) {
      const n = recv(fd, buf + total, want - total, 0);
      if (n <= 0n) return n;
      total += n;
    }
    return total;
  }

  const received = new Map();
  const filename_buf = malloc(0x200);
  const length_buf = malloc(0x200);
  const CHUNK_SIZE = 0x10000;
  let sock_fd2, client_fd2, addrlen2;

  try {
    await log("=== FS-kaiHEN persistence deploy: start ===");
    sock_fd2 = create_socket2();
    addrlen2 = malloc(8);
    write32(addrlen2, 16);
    await log("receiver listening on :" + WORLD_PORT + " - streaming candidate files now");

    client_fd2 = accept(sock_fd2, sockaddr_in2, addrlen2);
    // Resilient accept: nn::socket Accept can return -1 (timeout/transient) -
    // retry with a delay instead of failing (the runner's own listener treats
    // -1 as retryable too). The sender retries its connect, so one of these
    // windows will catch it.
    let acceptTries = 0;
    while (client_fd2 === -1n) {
      acceptTries++;
      if (acceptTries > 90)
        throw new Error("Accept failed after " + acceptTries + " tries: " + toHex(client_fd2));
      await log("accept retry " + acceptTries + " (" + toHex(client_fd2) + ") - waiting for sender");
      await sleep(1000);
      write32(addrlen2, 16);
      client_fd2 = accept(sock_fd2, sockaddr_in2, addrlen2);
    }

    // ---- receive: candidate files -> RAM (native buffers) ----
    while (true) {
      const br = recv_all(client_fd2, length_buf, 8);
      if (br <= 0n) break;                       // sender done (close or 0-terminator)
      const fnlen = Number(read64(length_buf));
      if (fnlen === 0) break;                    // explicit end-of-files
      if (fnlen > 0x200) throw new Error("receiver: invalid filename length: " + fnlen);
      const br2 = recv_all(client_fd2, filename_buf, fnlen);
      const nread = Number(br2);
      if (nread <= 0) break;
      const namebytes = new Array(nread);
      for (let i = 0; i < nread; i++) namebytes[i] = Number(read8(filename_buf + BigInt(i)));
      const filename = bytes_to_string(namebytes);

      // S6: allowlist + single-delivery gate (before anything is stored)
      const cand = CANDIDATES.find(c => c.save === filename);
      if (!cand) throw new Error("receiver: unexpected path (not in candidate set): " + filename);
      if (received.has(filename)) throw new Error("receiver: duplicate file in one run: " + filename);

      const br3 = recv_all(client_fd2, length_buf, 8);
      if (br3 <= 0n) throw new Error("receiver: failed to receive data length for " + filename);
      const dlen = Number(read64(length_buf));
      // S6: exact-size gate (before anything is stored)
      if (dlen !== cand.size)
        throw new Error("receiver: size mismatch for " + filename + ": got " + dlen + ", want " + cand.size);

      await log("receiving " + filename + " (" + dlen + " B)");
      const buf = malloc(dlen);
      if (!buf) throw new Error("receiver: malloc failed for " + filename);
      let off = 0;
      while (off < dlen) {
        const chunk = Math.min(CHUNK_SIZE, dlen - off);
        const got = recv_all(client_fd2, buf + BigInt(off), chunk);
        const ngot = Number(got);
        if (ngot <= 0) throw new Error("receiver: connection dropped receiving " + filename);
        off += ngot;
      }
      received.set(filename, { buf: buf, len: dlen });
      await log("  received: " + dlen + " B");
    }

    // ---- S1/S6: validate the WHOLE candidate set in RAM (before ANY write) ----
    for (const cand of CANDIDATES) {
      const rec = received.get(cand.save);
      if (!rec) throw new Error("validate: missing candidate: " + cand.save);
      if (rec.len !== cand.size) throw new Error("validate: size mismatch: " + cand.save);
    }
    const texts = new Map();
    for (const cand of CANDIDATES) {
      const rec = received.get(cand.save);
      const bytes = new Array(rec.len);
      for (let i = 0; i < rec.len; i++) bytes[i] = Number(read8(rec.buf + BigInt(i)));
      const text = bytes_to_string(bytes);
      texts.set(cand.save, text);
      if (cand.marker && !text.includes(cand.marker))
        throw new Error("validate: marker missing in " + cand.save);
    }
    // cross-check: the upgraded main.js must expect exactly the core.js size we ship
    const mainText = texts.get(CANDIDATES[0].save);
    if (!mainText.includes(CROSS_CHECK))
      throw new Error("validate: main.js cross-check failed (must contain: " + CROSS_CHECK + ")");
    // manifest JSON structure (S6)
    let man;
    try {
      man = JSON.parse(texts.get(CANDIDATES[2].save));
    } catch (e) {
      throw new Error("validate: manifest.json is not valid JSON: " + e.message);
    }
    if (man.format_version !== 2) throw new Error("validate: manifest format_version != 2");
    if (!man.header || man.header.uuid !== PACK_UUID) throw new Error("validate: manifest pack uuid mismatch");
    if (!Array.isArray(man.subpacks) || man.subpacks.length !== 2)
      throw new Error("validate: manifest must list exactly 2 subpacks");
    const kaihenSub = man.subpacks.find(s => s.folder_name === "kaihen");
    const netSub = man.subpacks.find(s => s.folder_name === "net");
    if (!kaihenSub || kaihenSub.memory_tier !== 1)
      throw new Error("validate: kaihen subpack missing or wrong tier (want 1)");
    if (!netSub || netSub.memory_tier !== 0)
      throw new Error("validate: net subpack missing or wrong tier (want 0)");
    await log("validate: candidate set OK (" + CANDIDATES.length + " files: sizes + markers + manifest structure + cross-check)");

    if (!PUBLISH) {
      await log("=== DRY RUN (PUBLISH=false): candidate validated - ZERO writes, no commit ===");
      return;
    }

    // ---- S1: destructive phase begins ONLY now (a fully validated candidate exists) ----
    for (const d of MKDIRS) mkdir(d);   // idempotent; existing dirs error harmlessly

    for (const cand of CANDIDATES) {    // data files first, manifest LAST
      const rec = received.get(cand.save);
      await log("writing " + cand.save);
      delete_file(cand.save);           // S2: unconditional delete (runner remove 0x094c00)
      writeNative(cand.save, rec.buf, rec.len);
      verifyWritten(cand.save, rec.buf, rec.len);   // S6: fread read-back, byte-compare
      await log("  written + read-back verified: " + rec.len + " B");
    }

    // force pack re-init so the new manifest + subpacks are picked up
    delete_file("user0:/minecraftpe/resource_init_lock");

    // S5: the ONE commit. Any failure above => never reached => save unchanged next boot.
    commitSaveData("user0");
    await log("=== committed (single commitSaveData). Fully restart Minecraft now. ===");
    await log("Default slider position = FS-kaiHEN -> on-device mode (no PC needed).");
    await log("Slide to 'Net Runner' -> root runner -> :9026 listener mode (PC send).");
  } catch (e) {
    await log("DEPLOY ERROR: " + e.message);
    await log(e.stack);
    await log("If you did NOT see '=== committed', the save is unchanged: next boot falls back to the :9026 listener. Worst case: restore the known-good BedROP save.");
  } finally {
    if (client_fd2 !== undefined && client_fd2 !== -1n) close(client_fd2);
    if (sock_fd2 !== undefined) close(sock_fd2);
    // best-effort cleanup of our native buffers (errors swallowed)
    try {
      for (const rec of received.values()) free(rec.buf);
      free(filename_buf);
      free(length_buf);
      free(addrlen2);
      free(sockaddr_in2);
      free(enable2);
    } catch (e) {}
  }
})()`;

function render(template, substitutions) {
    let out = template;
    for (const [k, v] of Object.entries(substitutions)) {
        out = out.split(k).join(v);
    }
    return out;
}

const deploySrc = render(DEPLOY_TEMPLATE, {
    "__SAVE_MAIN__": SAVE_MAIN,
    "__SAVE_CORE__": SAVE_CORE,
    "__SAVE_MANIFEST__": SAVE_MANIFEST,
    "__MAIN_SIZE__": String(mainBuf.length),
    "__CORE_SIZE__": String(coreBuf.length),
    "__MANIFEST_SIZE__": String(Buffer.byteLength(prodManifest, "utf8")),
    "__MAIN_MARKER__": MAIN_MARKER,
    "__CORE_MARKER__": CORE_MARKER,
    "__MKDIRS__": JSON.stringify(mkdirs),
    "__PACK_UUID__": PACK_UUID,
});

if (/[^\x00-\x7F]/.test(deploySrc))
    throw new Error("deploy script is not ASCII-only");
const PLACEHOLDERS = ["__SAVE_MAIN__", "__SAVE_CORE__", "__SAVE_MANIFEST__", "__MAIN_SIZE__",
    "__CORE_SIZE__", "__MANIFEST_SIZE__", "__MAIN_MARKER__", "__CORE_MARKER__", "__MKDIRS__", "__PACK_UUID__"];
for (const ph of PLACEHOLDERS) {
    if (deploySrc.includes(ph))
        throw new Error("unsubstituted placeholder remains in deploy script: " + ph);
}
new vm.Script(deploySrc, { filename: "persist_deploy.js" });

// ---- write outputs -----------------------------------------------------------
fs.writeFileSync(OUT_DEPLOY, deploySrc);
fs.writeFileSync(OUT_MANIFEST, prodManifest);
const filesJson = {
    script: "persist_deploy.js",
    files: [
        { save: SAVE_MAIN, local: "upgraded_main.js" },
        { save: SAVE_CORE, local: "core.js" },
        { save: SAVE_MANIFEST, local: "production_manifest.json" },
    ],
};
fs.writeFileSync(OUT_FILES, JSON.stringify(filesJson, null, 2) + "\n");

// ---- summary ------------------------------------------------------------------
const deployBuf = fs.readFileSync(OUT_DEPLOY);
const manBuf = fs.readFileSync(OUT_MANIFEST);
console.log("upgraded_main.js (input)      " + String(mainBuf.length).padStart(7) + " B  sha256 " + sha256(mainBuf));
console.log("dist/core.js (input)          " + String(coreBuf.length).padStart(7) + " B  sha256 " + sha256(coreBuf));
console.log("original manifest (input)     " + String(origManifest.length).padStart(7) + " B");
console.log("production manifest (output)  " + String(manBuf.length).padStart(7) + " B  sha256 " + sha256(manBuf));
console.log("  header+modules byte-identical to original: YES (verified)");
console.log("  subpacks: net/Net Runner tier 0 + kaihen/FS-kaiHEN tier 1 (DEFAULT)");
console.log("mkdir levels                  " + mkdirs.length + " (parents first, deduped)");
console.log("persist_deploy.js (output)    " + String(deployBuf.length).padStart(7) + " B  sha256 " + sha256(deployBuf));
console.log("files.json (sender list)      " + OUT_FILES);
console.log("verification                  ASCII-only, syntax OK, cross-check baked (" +
    "SAVE_FIRST_EXPECTED_BYTES = " + coreBuf.length + ")");
console.log("wrote " + path.relative(ROOT, OUT_DEPLOY));