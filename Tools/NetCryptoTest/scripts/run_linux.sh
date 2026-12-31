#!/bin/bash
# NET-04 Linux host validation pipeline. Does NOT touch the original game repo.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[1/4] regenerate synthetic fixtures (keys + vectors)"
python3 Reference/gen_fixture.py

echo "[2/4] build C++ oracle"
g++ -std=c++17 -O2 -Wall -Wextra -o Cpp/SimpleModulusOracle/oracle \
    Cpp/SimpleModulusOracle/SimpleModulusOracle.cpp Cpp/SimpleModulusOracle/main.cpp

echo "[3/4] run C++ oracle vs vectors"
./Cpp/SimpleModulusOracle/oracle TestVectors/vectors.txt | tee Results/cpp-test.log

echo "[4/4] run OpenMU reference + byte-for-byte compare"
python3 Reference/reference_openmu.py | tee Results/python-parity.log
python3 Reference/compare_cipher.py | tee Results/parity-compare.log
