# bedROPfs-kaiHEN

> ## ⚠️ DISCLAIMER — RUN AT YOUR OWN RISK
>
> This project is **research / exploit tooling**, published for **educational purposes only**.
> It is considered **UNSAFE**: it modifies an unsupported console and game environment through
> unofficial methods. By using this code you acknowledge and agree that:
>
> - **You use it entirely at your own risk.** The author assumes **no responsibility or
>   liability whatsoever** for any consequences — including but not limited to console or
>   account bans, save-data loss or corruption, device damage or bricking, or any other harm
>   to you or any third party.
> - The software is provided **"AS IS"**, WITHOUT WARRANTY OF ANY KIND, either express or
>   implied, including but not limited to the warranties of merchantability, fitness for a
>   particular purpose, and noninfringement (see LICENSE).
> - **All liability rests with the user.** No support, maintenance, or assistance is provided
>   or implied.
> - Using exploits on a console — especially one connected online — **may violate the terms of
>   service** of the device, game, or network providers and **may result in bans**. You are
>   responsible for understanding and complying with the laws and terms applicable in your
>   jurisdiction.
> - This project is **not affiliated with, endorsed by, or connected to** Nintendo, Mojang
>   Studios, or Microsoft. All trademarks are the property of their respective owners.
>
> **If you do not accept these terms, do not use this software.**

Persistent on-device CivSwitchFS → kaiHEN chain for **Minecraft Bedrock on Nintendo Switch
(fw 23.0.1)**, delivered through BedROP resource-pack subpacks. After a one-time deploy from a
PC, the console boots straight into HEN from the game's own pack — no PC or network needed on
subsequent runs.

## How it works

The BedROP runner lives in a Minecraft resource pack ("Payload runner", uuid
`555251d1-365e-45ea-a334-ec71dd3d0f0c`). The deploy overwrites the pack manifest to register
**two subpacks**, selectable in Minecraft's resource-pack slider (full game restart required
after changing selection):

| Slider position | Runs | Behavior |
|---|---|---|
| **FS-kaiHEN** (tier 1, default) | upgraded runner + `core.js` | **On-device mode**: save-first gate reads `core.js` (CivSwitchFS part 1, 315,397 B) from the pack's own save area, validates exact size + marker, and evals it. `core.js` then chain-loads kaiHEN part 2 from microSD (`/kaihen/payload.js` + `/kaihen/bin`). Any gate failure falls through to the untouched BedROP `:9026` listener (network recovery path preserved). |
| **Net Runner** (tier 0, empty subpack) | root runner | **Listener mode**: standard BedROP runner with `:9026` payload listener — the built-in rollback / PC-control switch. |

### One-time deploy (from PC)

```
python3 persist/persist_send.py <console-ip>
```

1. Sends `persist/persist_deploy.js` to the runner's `:9026` payload port.
2. The deploy script opens a second receiver on `:9027` and streams in three files
   (upgraded `main.js`, `core.js`, production `manifest.json`).
3. The **whole candidate set is validated in RAM before anything is written** (path allowlist,
   exact sizes, markers, manifest JSON structure, runner↔core size cross-check).
4. Only then: mkdir levels → delete + write data files first, manifest **last** → every write
   read-back verified byte-for-byte with `fread` → delete `resource_init_lock` →
   **one single `commitSaveData`**. Any failure before the commit leaves the save byte-identical.

Fully restart Minecraft afterwards; the default slider position (FS-kaiHEN) engages on-device
mode on the next boot.

Dry run (receive + validate, zero writes): set `PUBLISH = false` at the top of
`persist/persist_deploy.js`.

## Requirements

- **The [kaiHEN release](https://github.com/s8n/CivSwitchFS-kaiHEN/releases)** — **only
  tested with the `kaiHEN-20261201-civswitchfs` release**; other releases may not work.
  Copy its `sdcard/kaihen/` tree to the microSD card (it becomes `/kaihen/…` on-device).
- **The custom `payload.js` bundled in this repo** — `kaihen/kaihen-payload.js`
  (165,822 B, sha256 `ff0abd683418bf5a8d62202c4132e3610977a59c595f1b39a86a666aa8b60897`;
  built from the CivSwitchFS fork — its builder `tools/build-kaihen.mjs` lives in that
  repo, not this one).
  **Replacement step**: after copying the release tree to the microSD card, overwrite
  `/kaihen/payload.js` with this repo's `kaihen/kaihen-payload.js`. The chain expects
  this custom build, **not** the stock file from the release.

  > Note: the CivSwitchFS fork this payload was built from is currently **not published**;
  > it will be published soon.
- Minecraft Bedrock on Switch, **fw 23.0.1** (all ROP offsets are firmware-specific —
  see `offsets/mc-offsets.json`)
- BedROP runner installed (the pack above)
- For deploy only: a PC on the same network with Python 3

### Expected `/kaihen/` tree on the microSD card

The release tree (stock), with `payload.js` replaced by this repo's custom build:

```
/kaihen/
├── bin/                     (stock, from release)
├── lib/                     (stock, from release)
├── kaihen-civswitch.json    (stock, from release)
├── system.json              (stock, from release)
└── payload.js               <-- CUSTOM: kaihen/kaihen-payload.js from this repo
```

## Repository layout

```
persist/    publish artifacts + reproducible builders + offline benches
            build_main.js / build_deploy.js  -> upgraded_main.js / persist_deploy.js
            persist_send.py                  -> two-connection sender (recycle-tolerant)
            test_gate.js (6/6), test_deploy.js (47/47, 9 scenarios)
kaihen/     kaihen-payload.js — the CUSTOM part-2 payload for the microSD card
            (/kaihen/payload.js); replaces the stock release file; REQUIRED
bench/      on-console bench harnesses (subpack overlay, two-subpack slider, save read-back)
offsets/    mc-offsets.json — canonical fw 23.0.1 MC SDK offsets (all live-proven)
probe/      memory/dump probe scripts used during offset derivation
tools/      analysis & verification tooling (capstone-wasm); nintendo-block-*.txt are
            ban-protection domain blocklists for offline operation
```

## Safety notes

- Deploy is fail-safe by construction: validation precedes all destructive steps; a single
  commit at the very end; read-back verification before commit.
- Gate failure at boot falls through to the listener; the Net Runner subpack position is a
  physical rollback switch; worst case, restore a known-good BedROP save from the profile.
- Subpack selection changes (and any pack edit) require a **full game close + reopen**.

## Verification status

- Offline: gate logic 6/6; deploy bench 47/47 checks across 9 scenarios (happy path, six
  failure gates, dry run, duplicate guard — every failure path leaves the save untouched).
- On console (fw 23.0.1, 2026-12-14): deploy committed, slider toggle regression passed,
  full on-device chain reached HEN with no network involved.

## Credits

- [bedROP](https://github.com/falsidge/bedROP) (falsidge) — runner + payload delivery mechanism
- [CivSwitchFS](https://github.com/ItsNerisma/CivSwitchFS) (ItsNerisma) — race/promotion core
- [CivSwitchFS-kaiHEN](https://github.com/s8n/CivSwitchFS-kaiHEN) (s8n) — kaiHEN chain reference

## License

GPL-2.0 — see [LICENSE](LICENSE).