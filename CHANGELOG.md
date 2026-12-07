# Changelog

## 0.1.0-beta (2026-12-07)

First public beta.

- HEAP: the game's arena memory manager decided "the new block fits" with a 32-bit sum that can wrap around, and then
  placed large blocks (for example the two big ones made at every mission start) on top of live data. The check is
  now 64-bit. This is the cause found in all five crash recordings we had.
- P8A: Shinobi Dojo menu and ranking screen no longer wait forever for a leaderboard that never answers (timeout,
  default 10 s; late answers are ignored).
- CG_A, CG_B, CG_C: crash guards for the three crash places seen in the recordings (skip or redirect a missing
  object instead of crashing). Second line of defence; they never had to act in testing.
- Crash code: after a crash the game cannot survive, a short block is added to `skevfix_crashreport.txt` for bug
  reports (no names, folders or IDs).
- DIAG_P5: optional log lines for the 60 FPS tutorial freeze, off by default.
- Every fix checks every byte it changes and is skipped (and logged) on any mismatch; unknown game exe = nothing is
  changed.
