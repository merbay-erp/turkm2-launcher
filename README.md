# TurkM2 Launcher

A small, self-contained Windows game updater/launcher for the TurkM2 Metin2 server.

- Fetches a version manifest over **HTTPS** (TLS-validated) from the patch server
- Computes each local file's **SHA-256** and downloads only the changed packs
- Verifies every download against the manifest hash before use (a bad file never reaches the game)
- Launches the game client when up to date

Single C source, no external dependencies — links only against Windows system DLLs
(`winhttp`, `comctl32`, `gdi32`, `user32`, `kernel32`). Cross-compiled to a 32-bit
Windows executable with mingw-w64.

## Build

```sh
i686-w64-mingw32-windres resource.rc resource.o
i686-w64-mingw32-gcc -O2 -s -mwindows -D_WIN32_WINNT=0x0601 \
  launcher.c resource.o -o TurkM2Patcher.exe \
  -lwinhttp -lcomctl32 -lgdi32 -luser32 -lkernel32
```

Or run `./build.sh` (installs mingw-w64 on Debian/Ubuntu if missing).

## Files

| File | Purpose |
|------|---------|
| `launcher.c` | Win32 GUI + worker thread (WinHTTP download, SHA-256 verify, launch) |
| `sha256.h` | Compact public-domain SHA-256 (verified against coreutils `sha256sum`) |
| `resource.rc` | Icon, background bitmap, manifest, version info |
| `app.manifest` | `asInvoker` (no UAC), comctl6 visual styles |
| `turkm2.ico`, `bg.bmp` | UI assets |

## Code signing

Release binaries are signed via **[SignPath Foundation](https://signpath.org)** free
code signing for open-source projects. See `.github/workflows/build.yml`.

## License

[MIT](LICENSE) © 2026 TurkM2
