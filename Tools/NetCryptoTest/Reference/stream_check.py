#!/usr/bin/env python3
"""Multi-block framing parity: C++ oracle / C# port vs OpenMU reference.

Covers the outer Encrypt()/Decrypt() block loop (not exercised by the single-block
vectors). Each fixture is an 8-aligned synthetic buffer; the final block's trailing
bytes are deterministic 0xAA padding. Writes Results/stream-check.log.

Requires:
  C++ oracle: Cpp/SimpleModulusOracle/oracle
  C# dll:     CSharp/SimpleModulusPort/bin/Debug/net8.0/SimpleModulusPort.dll
  dotnet on PATH (or DOTNET_ROOT/dotnet).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")
CPP_BIN = os.path.join(ROOT, "Cpp/SimpleModulusOracle/oracle")
CS_DLL = os.path.join(
    ROOT, "CSharp/SimpleModulusPort/bin/Debug/net8.0/SimpleModulusPort.dll")

# (name, plaintext hex, valid length) - plaintext buffer is 8-aligned.
STREAMS = [
    ("M2-FULL", "1122334455667788AABBCCDDEEFF0011", 16),
    ("M-TAIL4", "112233445566778801020304AAAAAAAA", 12),
    ("M-TAIL1", "112233445566778801AAAAAAAAAAAAAA", 9),
]


def load_ref():
    fx = json.load(open(os.path.join(ROOT, "TestVectors/algorithm-vectors.json")))
    sys.path.insert(0, HERE)
    from reference_openmu import Ref
    return Ref(fx["keys"]["modulus"], fx["keys"]["enc"],
               fx["keys"]["dec"], fx["keys"]["xor"])


def dotnet():
    root = os.environ.get("DOTNET_ROOT")
    if root and os.path.exists(os.path.join(root, "dotnet")):
        return os.path.join(root, "dotnet")
    return "dotnet"


def run_stream(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("STREAM")), "")
    plain = cipher = dec = ""
    declen = -99
    ok = False
    for tok in line.split():
        if tok.startswith("plain="):
            plain = tok[6:]
        elif tok.startswith("cipher="):
            cipher = tok[7:]
        elif tok.startswith("dec="):
            dec = tok[4:]
        elif tok.startswith("declen="):
            declen = int(tok[7:])
        elif tok.startswith("status="):
            ok = tok[7:] == "PASS"
    return plain, cipher, dec, declen, ok


def main():
    ref = load_ref()
    lines = []
    fails = 0

    for name, plain_hex, length in STREAMS:
        plain = bytes.fromhex(plain_hex)
        ref_ct = ref.encrypt_stream(plain, length).hex().upper()

        _, cpp_ct, cpp_dec, cpp_dl, cpp_ok = run_stream(
            [CPP_BIN, "--stream", plain_hex, str(length)])
        _, cs_ct, cs_dec, cs_dl, cs_ok = run_stream(
            [dotnet(), CS_DLL, "--stream", plain_hex, str(length)])

        cpp_match = cpp_ct == ref_ct
        cs_match = cs_ct == ref_ct
        block_ok = cpp_ok and cs_ok and cpp_match and cs_match
        fails += 0 if block_ok else 1

        lines.append(
            f"STREAM name={name} len={length} ref={ref_ct} "
            f"cpp={cpp_ct} cs={cs_ct} "
            f"cpp_status={'PASS' if cpp_ok else 'FAIL'} "
            f"cs_status={'PASS' if cs_ok else 'FAIL'} "
            f"status={'MATCH' if block_ok else 'MISMATCH'}")

    lines.append(f"STREAM total={len(STREAMS)} fails={fails}")
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "stream-check.log"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
