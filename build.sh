#!/bin/sh
# 重新编译 deploy_runner.exe（在 Linux + mingw-w64 环境下）
set -e
cd "$(dirname "$0")"

x86_64-w64-mingw32-windres resource.rc -O coff -o resource.o

x86_64-w64-mingw32-g++ -mwindows -O2 -std=c++17 -static \
  -finput-charset=UTF-8 -fexec-charset=UTF-8 \
  deploy_runner.cpp resource.o -o deploy_runner.exe \
  -lshlwapi -lshell32 -lole32 -ladvapi32 -luuid -luser32 -lgdi32

echo "BUILD OK: deploy_runner.exe"
