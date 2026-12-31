#!/bin/bash
# NET-04 Linux host validation pipeline. Does NOT touch the original game repo.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[1/9] regenerate synthetic fixtures (keys + vectors)"
python3 Reference/gen_fixture.py

echo "[2/9] build C++ oracle"
g++ -std=c++17 -O2 -Wall -Wextra -o Cpp/SimpleModulusOracle/oracle \
    Cpp/SimpleModulusOracle/SimpleModulusOracle.cpp Cpp/SimpleModulusOracle/main.cpp

echo "[3/9] run C++ oracle vs vectors"
./Cpp/SimpleModulusOracle/oracle TestVectors/vectors.txt | tee Results/cpp-test.log

echo "[4/9] run OpenMU reference + C++ vs reference compare"
python3 Reference/reference_openmu.py | tee Results/python-parity.log
python3 Reference/compare_cipher.py | tee Results/parity-compare.log

echo "[5/9] C# build/run + cross-language C++<->C# check"
if command -v dotnet >/dev/null 2>&1 || [ -n "${DOTNET_ROOT:-}" -a -x "$DOTNET_ROOT/dotnet" ]; then
    (cd CSharp/SimpleModulusPort && dotnet build -v q)
    (cd CSharp/SimpleModulusPort && dotnet run --no-build -- ../../TestVectors/vectors.txt) \
        | tee Results/csharp-test.log
    python3 Reference/cross_language_check.py
    python3 Reference/stream_check.py
else
    echo "dotnet not found; skip C# / cross-language stage"
fi

echo "[6/9] packet framing check (reference model: C3/C4 envelope, serial, size)"
python3 Reference/framing_check.py | tee Results/framing-check.log

echo "[7/9] key-file chunk parser check (reference model: LoadKey id/size/fields)"
python3 Reference/keyload_check.py | tee Results/keyload-check.log

echo "[8/9] SPE chained-XOR assembly/extract check (reference model: StreamPacketEngine/Spe)"
python3 Reference/spe_xor_check.py | tee Results/spe-xor-check.log

echo "[9/9] end-to-end layering check: SPE -> serial -> crypto -> C3/C4 -> reverse"
python3 Reference/integration_check.py | tee Results/integration-check.log
