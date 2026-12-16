Windows build of Robot vs exMBO v0.8.0-rc12 with the fork's fixes:

- np_matching2: queue peer handshakes instead of blocking the ShadNet reader thread, so `RequestSignalingInfosDetailed` no longer times out on room joins / ranked searches.
- Recognize the Asia release `CUSA15006` in the game profile, patch list and `MBON.xml`.
- `link_modules`: round executable/module segments and the linked image to PS4 16 KiB pages, fixing the battle-start write fault at guest offset `0xf06cc0` on `CUSA15006`.
- CI: install the ASCII-armored LLVM apt key correctly, refresh the pinned MSYS2 download snapshot through the verified mirror, and build the pinned Windows network dependency prefix.

Install: `bin/exmbo.exe` and `bin/gpu/exmbonet.dll` are a matched pair (the loader pins the DLL's SHA-256), so replace both files in the existing `GVG-rc12` directory. Keep `game/`, `user/`, `out/` and `settings.json` as they are.
