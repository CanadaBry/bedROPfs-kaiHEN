# Save-Read Bench — `fread` verification (plan step 3 / R1)

**Question this answers:** Does `fread = sdk_base + 0x5970e0n` work **live** on the
console? The save-first persistence gate must read `core.js` from the save on the next
boot, and the static runner ships **no** `fread`. The offset was derived + triple-verified
offline (symbol-table name; image-B disasm of the real fread body with `mul x25,x24,x21`
= nmemb×size; GOT cross-check slot `0xb6cf08`). This bench exercises it live before we
build the upgraded runner around it.

## What it does — READ-ONLY

`read_bench.js` is a single `:9026` payload. It opens two **known** save files with
`fopen("rb")`, reads them with `fread`-until-EOF, and logs the bytes back over the socket:

| File | Why |
| --- | --- |
| `user0:/minecraftpe/global_resource_packs.json` | tiny, **known exact content** (the compact JSON BedROP's installer writes) → definitive match check |
| `user0:/games/com.mojang/resource_packs/payload/manifest.json` | real pack manifest → "looks like JSON" sanity check |

It defines its own `fopen`/`fread`/`fclose` (reusing the runner's `call_rop`, `sdk_base`,
`malloc`, `free`, `read8`, `log`). **No `fwrite`, no `mkdir`, no `delete`, no
`commitSaveData` — the save is not modified.** Reads are capped at 64 KB so a bad return
value can't exhaust memory.

## Safety

The only new call is `fread` itself. If the offset were wrong, `call_rop` could jump to a
bad address and crash the process → **hard reboot (15 s power) + re-exploit**, same as any
chain failure. The offset is well-verified offline, so this is expected to be clean; the
bench is the confirmation, not the discovery.

## Procedure

1. BedROP running (`:9026` reachable). Send `read_bench.js` to `<console-ip>:9026`.
2. Read the `:9026` log.

## Interpreting

- **`global_resource_packs.json` text == `[{"pack_id":"555251d1-365e-45ea-a334-ec71dd3d0f0c","version":[0,0,1]}]`**
  → **"exact match … YES (definitive PASS)"**. `fread` returns correct bytes. Verified.
- **Readable JSON for both files** (even if not an exact match — e.g. the manifest is the
  subpack variant after the overlay test) → `fread` works; contents just differ from the
  default. Verified.
- **`fopen returned null`** → that file is missing (not conclusive about `fread`; check the
  other target). If **both** are null, the paths/state are off, not necessarily `fread`.
- **Garbage / all-zero bytes / crash** → `fread` offset suspect. Do **not** proceed to build
  the upgraded runner; re-derive against image B first. (Crash → hard reboot + re-exploit.)

## Relationship to the other bench

This is the **read-side** verification. The `../subpack-overlay-test/` bench is the
**write-side / overlay** probe. Both are prerequisites for the persistence build:
- overlay honored → persistence runner lands in a **subpack** (pristine root).
- overlay bypassed → persistence runner lands **in-place** at root `hbui/main.js` (T3).
Either way the upgraded `main.js` needs `fread`, which this bench proves out.