Windows build of Robot vs exMBO v0.8.0-rc12 with the fork's fixes:

- Online determinism: rewrite the approximate reciprocal and reciprocal-square-root instructions (`rcpss`/`rcpps`/`rsqrtss`/`rsqrtps` and their VEX, 128/256-bit forms) into exact `1.0f / x` and `1.0f / sqrtf(x)` stubs at load time, so Intel and AMD CPUs produce identical results during lockstep online play. Set `EXMBO_FP_DETERMINIZE=0` to disable the rewrite.
- Launcher: keep the Home Player name and profile 1 in `profiles.txt` in sync both ways (Home edits update profile 1, profile 1 renames update Home); the saved Home name is applied on startup. `run.py` also syncs the Home name into profile 1 before `exmbo` starts, so the game shows the launcher's player name.
- Launcher: create the missing 2 MiB zero `user/savedata/<profile>/<TITLE_ID>/sce_sdmemory/memory.dat` before launching for every profile in `profiles.txt`, avoiding the first-run black screen after the save dialog. Existing saves are never overwritten and other titles are left alone.
- np_matching2: queue peer handshakes instead of blocking the ShadNet reader thread, so `RequestSignalingInfosDetailed` no longer times out on room joins / ranked searches.
- Recognize the Asia release `CUSA15006` in the game profile, patch list, `MBON.xml`, Rust port/launcher, and runtime title tables (DLC probe, menu pointer, rollback diagnostics).
- `link_modules`: round each executable/module segment's absolute end and the linked image to PS4 16 KiB pages in both the Python and Rust linkers, fixing the battle-start write fault at guest offset `0xf06cc0` on `CUSA15006` and unaligned segment starts.
- CI: install the ASCII-armored LLVM apt key correctly, refresh the pinned MSYS2 download snapshot through the verified mirror, and build the pinned Windows network dependency prefix.

Install: `bin/exmbo.exe` and `bin/gpu/exmbonet.dll` are a matched pair (the loader pins the DLL's SHA-256), so replace both files in the existing `GVG-rc12` directory; also replace `exMBO-Launcher.exe`, `run.py`, `scripts/` and `patches/` from the zip. Keep `game/`, `user/`, `out/` and `settings.json` as they are.
