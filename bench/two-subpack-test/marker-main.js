// ============================================================================
// BENCH TEST MARKER — subpack overlay probe.  NOT the BedROP runner.
//
// Deployed to:
//   user0:/games/com.mojang/resource_packs/payload/subpacks/test/hbui/main.js
//
// PURPOSE
//   The BedROP runner executes because hbui/index.html has
//   <script src="/hbui/main.js">.  A subpack can only change what runs by
//   OVERRIDING that same path (subpacks override by path; they add nothing).
//   This marker overrides hbui/main.js.  If the game's hbui loader applies
//   SUBPACK OVERLAYS, selecting the "OVERLAY TEST" subpack loads THIS file and
//   the red screen below renders.  If the loader bypasses subpack overlays, the
//   root runner loads and you get the normal BedROP screen.
//
// SAFETY
//   Pure DOM code.  No exploit, no native memory writes, no sockets, no ROP.
//   It cannot corrupt the process.  Reverting = switch the slider to
//   "no subpack" (or delete the subpack folder + restore manifest.json).
//
// NOTE: the deploy payload writes these exact bytes (base64 round-trip), so the
//       content is written verbatim — no escaping assumptions.
// ============================================================================
(function () {
    var MSG =
        "SUBPACK OVERLAY ACTIVE\n" +
        "(marker v1 — the subpack's hbui/main.js was loaded)\n\n" +
        "If you can read this, the game resolved hbui/main.js through the\n" +
        "subpack overlay.  Subpack delivery WORKS.\n\n" +
        "Switch the slider back to 'no subpack' to restore the runner.";

    function paint() {
        var d = document.createElement("pre");
        d.textContent = MSG;
        Object.assign(d.style, {
            position: "fixed",
            top: "0",
            left: "0",
            right: "0",
            bottom: "0",
            margin: "0",
            padding: "24px",
            background: "#c00000",
            color: "#ffffff",
            fontFamily: "monospace",
            fontSize: "34px",
            fontWeight: "bold",
            whiteSpace: "pre-wrap",
            zIndex: "2147483647",
        });
        (document.body || document.documentElement).appendChild(d);
    }

    if (document.body) {
        paint();
    } else {
        document.addEventListener("DOMContentLoaded", paint);
    }
})();