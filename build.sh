#!/bin/sh
# Cross-compile the TurkM2 launcher to a 32-bit Windows .exe with mingw-w64.
set -e
if ! command -v i686-w64-mingw32-gcc >/dev/null 2>&1; then
  echo "installing mingw-w64..."
  sudo apt-get update -qq
  sudo apt-get install -y -qq gcc-mingw-w64-i686 binutils-mingw-w64-i686
fi
i686-w64-mingw32-windres resource.rc resource.o
i686-w64-mingw32-gcc -O2 -s -mwindows -D_WIN32_WINNT=0x0601 \
  launcher.c resource.o -o TurkM2Patcher.exe \
  -lwinhttp -lcomctl32 -lgdi32 -luser32 -lkernel32
echo "built: TurkM2Patcher.exe ($(stat -c%s TurkM2Patcher.exe 2>/dev/null || stat -f%z TurkM2Patcher.exe) bytes)"
