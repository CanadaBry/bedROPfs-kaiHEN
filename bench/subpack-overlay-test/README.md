# Subpack Overlay Bench Test

**Question this answers:** Does Minecraft's `hbui` loader apply **subpack overlays**
when resolving `hbui/main.js`? If yes, resource-pack **subpacks** can carry the
persistence code (pristine root, one-slider rollback). If no, subpack delivery is
silently dead and we fall back to T3 (in-place root `main.js` overwrite).

This is the linchpin unknown for the subpack approach. The bedrock wiki says Ore UI
is "hard-coded," yet BedROP demonstrably overrides `hbui/` from a pack — so the strict
claim is already bent, but whether the **subpack overlay** is in that resolution path
is unverified. One cheap bench test settles it.

---

## What the test does

A single `:9026` payload deploys, into the already-installed **"Payload runner"**
global pack (`user0:/games/com.mojang/resource_packs/payload/`):

| File | Action | Content |
| --- | --- | --- |
| `subpacks/test/hbui/main.js` | **create** | inert red-screen DOM marker (`marker-main.js`) |
| `manifest.json` | **overwrite** | original manifest + `subpacks:[{folder_name:"test", name:"OVERLAY TEST", memory_tier:0}]` |

then deletes `user0:/minecraftpe/resource_init_lock` and `commitSaveData("user0")`
(the runner's own proven re-read mechanism).

The marker overrides `hbui/main.js` — the only file the game executes (via
`hbui/index.html`'s `<script src="/hbui/main.js">`). Subpacks override **by path**, so
the marker can only take effect if the loader consults the subpack overlay.

**The marker is inert DOM code** — no exploit, no ROP, no sockets, no native writes.
It cannot corrupt the process. Worst case the pack reverts to root-only.

---

## Artifacts (this directory)

| File | Role | sha256 (first 16) |
| --- | --- | --- |
| `marker-main.js` | the overriding `hbui/main.js` (red screen) | `3275f478bf8de5df` |
| `manifest-subpack.json` | new pack manifest (v2 + subpacks) | `bc5b91c18ff77248` |
| `deploy_template.js` | payload skeleton (token-substituted) | — |
| `gen_deploy.js` | builds `deploy_subpack_test.js` (verifies base64 round-trip) | — |
| **`deploy_subpack_test.js`** | **← send this to `:9026`** (8,954 B) | — |

Regenerate any time with `node gen_deploy.js`. The generator verifies the base64
round-trip is lossless and syntax-checks the output, so on-device bytes == repo bytes.

---

## Prereq

- BedROP already installed and working: the "Payload runner" global pack loads and the
  runner opens `:9026` (you can already send it payloads).
- You know how to send a `.js` file to `<console-ip>:9026`.

---

## Procedure

1. **Send** `deploy_subpack_test.js` to `<console-ip>:9026`.
   - Watch the `:9026` log. Success looks like:
     ```
     === subpack overlay bench test: deploy start ===
     writing subpacks/test/hbui/main.js
       marker bytes written: 2347
     overwriting manifest.json
       manifest bytes written: 625
     === committed. Fully restart Minecraft, then press Play. ===
     ```
   - If you see `DEPLOY ERROR: ...`, stop and report the full log.
2. **Fully restart Minecraft** (close the game completely, relaunch). The game must
   re-initialize resource packs to read the new manifest.
3. **Press Play.** Observe the screen:
   - **RED "SUBPACK OVERLAY ACTIVE"** → see result A.
   - **Normal BedROP banner** → see result B.
   - **Plain vanilla Minecraft (no BedROP at all)** → see result C.
4. *(Only if you got normal BedROP)* open **Settings → Global Resource Packs →
   "Payload runner" → gear icon**. Is there a **slider** with an **"OVERLAY TEST"**
   position?
   - If yes: select it, press Play again. Red screen → result A. Still normal → result B.
   - If no slider appears: note it (that itself is a finding) → result B.

---

## Interpreting results

| Result | Screen | Meaning | Verdict |
| --- | --- | --- | --- |
| **A** | Red "SUBPACK OVERLAY ACTIVE" | The hbui loader **honors subpack overlays**; the subpack's `main.js` ran. | **Subpack delivery WORKS.** Roll back via slider, then build the real persistence runner as the subpack's `hbui/main.js`. |
| **B** | Normal BedROP banner | Overlay **bypassed** (root `main.js` ran), or the subpack wasn't selected. If the slider exists and selecting it changes nothing → definitively bypassed. | **Subpacks can't carry hbui code.** Fall back to **T3** (in-place root overwrite). |
| **C** | Vanilla MC, no BedROP | The pack **failed to load** — likely the `subpacks` array was rejected, or the pack got disabled. | Not conclusive about overlays. Re-enable the pack; if still broken, reinstall BedROP or restore the manifest via microSD. Re-test. |

---

## Rollback

- **Primary (instant, no payload):** Settings → Global Resource Packs → "Payload runner"
  → gear → move the slider to **"no subpack"**. This loads root-only (the normal runner)
  regardless of what the subpack contains. One subpack always yields two slider positions.
- **If the pack won't load at all (result C):** reinstall BedROP through the normal flow
  (join the exploit world → auto-install rewrites the pack with the original manifest), or
  restore `manifest.json` / delete `subpacks/` via microSD + save-data management.
- **Cleanup after a conclusive test:** a restore payload (original manifest bytes) can be
  generated on request; not needed for the slider rollback.

> Note: when the marker **is** loaded (result A), the BedROP runner is **not** running, so
> `:9026` is closed. That's expected — roll back with the slider, not a payload.

---

## What a "YES" unlocks (next step, not built yet)

If result A: the persistence artifact becomes a **full upgraded runner** (BedROP's live-proven
offsets verbatim + `fread = sdk_base + 0x5970e0n` + guarded save-first persistence gate) placed at
`subpacks/<name>/hbui/main.js`, with the root left pristine. Rollback = one slider move. This is
strictly cleaner than T3's in-place overwrite **if and only if** the overlay is honored — which is
exactly what this test proves.