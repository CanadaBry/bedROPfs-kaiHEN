# Two-Subpack Bench Test — does an EMPTY "no subpack" subpack run root?

**Context:** the single-subpack test (`../subpack-overlay-test/`) returned the **RED
"SUBPACK OVERLAY ACTIVE" screen** → the hbui loader **honors subpack overlays**. But the
slider showed only **one** position ("OVERLAY TEST") with **no "no subpack" option** — the
wiki's claim that "one subpack ⇒ two positions" is wrong in practice on this build.

**Question this answers:** does a **second, empty subpack** named "no subpack" give a slider
position that runs the **root** files (the real runner)? If yes, we get a clean in-game
rollback/disable switch for subpack-delivered persistence.

---

## Design

Deploys into the "Payload runner" global pack:

| Path | Content | Effect when selected |
| --- | --- | --- |
| `subpacks/test/hbui/main.js` | marker (red screen) | overrides `hbui/main.js` → **RED** |
| `subpacks/nosubpack/` | **EMPTY** (mkdir only, no files) | overrides nothing → **ROOT runs** |
| `manifest.json` | overwrite, registers **both** subpacks | — |

```json
"subpacks": [
  { "folder_name": "test",      "name": "OVERLAY TEST", "memory_tier": 0 },
  { "folder_name": "nosubpack", "name": "no subpack",   "memory_tier": 1 }
]
```

**Why different `memory_tier`s (0 vs 1):** Microsoft — *"In the case of a tie, the system
selects the last subpack listed of that tier… avoid multiple subpacks of the same tier"* and
*"Players can change the subpack selection to one **lower** than the default."* Default =
highest tier the device qualifies for (Switch qualifies ≤ 11), so:

- **Default = "no subpack" (tier 1)** → root runs on a plain Play (safe baseline).
- **Slide DOWN to "OVERLAY TEST" (tier 0)** → red marker.

Two distinct tiers ⇒ two clean, movable slider positions.

---

## Procedure

> Prereq: BedROP running (`:9026` reachable). After your save rollback, re-establish the
> runner (reinstall/rejoin the exploit world if the rollback removed the pack).

1. Send `deploy_two_subpack_test.js` to `<console-ip>:9026`. Expect:
   ```
   === two-subpack bench test: deploy start ===
   writing subpacks/test/hbui/main.js
     marker bytes written: 2347
   overwriting manifest.json (two subpacks)
     manifest bytes written: 749
   === committed. ... ===
   ```
2. **Fully restart Minecraft**, press Play.
3. Open **Settings → Global Resource Packs → Payload runner → gear**. **How many slider
   positions are there, and what are they labeled?**
4. Play with the **default** selection (expected: "no subpack").
5. Slide to **"OVERLAY TEST"**, Play again.

---

## Interpreting

| Observation | Meaning |
| --- | --- |
| Slider shows **both** "no subpack" + "OVERLAY TEST"; default/"no subpack" → **normal BedROP**; "OVERLAY TEST" → **red** | **EMPTY SUBPACK WORKS.** Clean in-game root/rollback switch confirmed. |
| Slider shows both positions, but selecting "no subpack" → **red or nothing** | Empty folder is NOT running root — needs content (see Fallback). |
| Slider still shows **only one** position | The empty subpack isn't being listed — needs content (see Fallback). |
| **Vanilla MC** (pack won't load) | The empty `nosubpack/` folder (or 2-subpack manifest) broke pack load → Fallback / restore save. |

### Fallback if the EMPTY folder is rejected

A truly empty folder is the risk here (unknown whether the loader lists/accepts it). If the
test above fails, the fix is to make `nosubpack/` **non-empty but non-overriding** — e.g. add
a harmless `placeholder.txt` (root has no such file, so it overrides nothing and root still
runs), or explicitly copy the original runner to `nosubpack/hbui/main.js`. Tell me which
observation you got and I'll rebuild the deploy accordingly.

---

## Artifacts

| File | Role |
| --- | --- |
| **`deploy_two_subpack_test.js`** | **← send to `:9026`** (9,817 B) |
| `marker-main.js` | overriding `hbui/main.js` (red screen) — sha256 `3275f478…` |
| `manifest-two-subpacks.json` | manifest with both subpacks — sha256 `222dd3ca…` |
| `deploy_template.js` / `gen_deploy.js` | regenerate with `node gen_deploy.js` |

---

## Production implication (if EMPTY SUBPACK WORKS)

The persistence pack becomes: root = pristine original runner; a **"persistence" subpack**
carries the upgraded runner (`fread` + save-first gate); an **empty "no subpack" subpack** is
the in-game disable/rollback switch. Tier order decides which is default — for persistence you
'd make "persistence" the default (higher tier) and "no subpack" the slider-down escape hatch.
This is strictly cleaner than T3's in-place overwrite **and** gives a UI rollback instead of a
save reload.