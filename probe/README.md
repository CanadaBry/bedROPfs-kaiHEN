# Phase 0 recon probe

Safe reconnaissance payload for the BedROP Remote JS Loader. No race, no
fsp-srv heap writes, no save writes — only service connects, mount-table
lookups, and read-only content-storage queries. All handles are closed at
the end.

## Run

Prereqs: Switch 2 on the same LAN as this machine, Minecraft Bedrock world
loaded, BedROP loader at its "Awaiting payload at <ip>:9026" screen.

```sh
node ../tools/send-file.mjs phase0-probe.js <console-ip> --save-logs
```

Logs stream to the terminal and save under `../logs/`. Expected runtime:
under a minute (~100 `call_rop` dispatches).

If the game **crashes** mid-probe: an offsets.js constant didn't transfer to
Minecraft's SDK build (contingency 3 in the plan — re-derive offsets).
The lines logged before the crash still carry information. Reload BedROP;
the probe wrote nothing persistent.

## What it checks (in order)

| Step | Log prefix | Verifies |
|---|---|---|
| 0 | `selfcheck` | malloc/RW primitives round-trip |
| 1 | `fp:` | first 16 bytes at 8 key offsets (fingerprint record for future comparison) |
| 2 | `tick` | `F_Tick` functional (monotonic u64) |
| 3 | `threadmgr` | `THREAD_MANAGER_PTR` reads a plausible pointer |
| 4 | `mount` | `F_FindMount` over 26 candidate names; walks accessor→impl→service→manager→slots chain for hits (struct-layout check for civfs's `getMountHandle`) |
| 5 | `session` | `SM_Initialize`/`SM_GetService`/`SM_Finalize` + `IPC_SEND_DISPATCHER` via SetCurrentProcess |
| 6 | `storage` | cmd 200 open, cmd 4 size (must exceed 0x1600000), cmd 0 read of 0x100 bytes @ offset 0 |
| 7 | `cleanup`/`SUMMARY` | handle closure + go/no-go verdicts |

## Go/no-go for Phase 1

- **GO:** session OK + at least one mount with `chain=full` (note its name —
  that parameterizes civfs's `getMountHandle("save")`) + storage size PASS.
- **Partial:** session OK but no mount → contingency 1 (open save directly
  via fsp-srv instead of the mount table).
- **NO-GO:** session FAIL with sane rc values → SM/IPC offsets wrong →
  contingency 3 (re-derive offsets.js against MC's SDK).
- Mount resolves but chain breaks → struct layout differs → investigate
  before Phase 1.

The `fp:` lines are the durable fingerprint: if offsets must ever be
re-derived, compare against these bytes (and against a Civ 7 dump if one is
ever available).