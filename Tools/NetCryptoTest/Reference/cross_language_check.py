#!/usr/bin/env python3
"""Cross-language check for NET-04: 3-way ciphertext parity + C++<->C# decrypt swap.

Reads Results/cpp-test.log, Results/csharp-test.log, Results/python-parity.log.
Writes:
  Results/csharp-parity-compare.log    ciphertext match across C# / C++ / Python
  Results/cross-language-decrypt.log  C++->C# and C#->C++ decrypt swap

Requires:
  C++ oracle: Cpp/SimpleModulusOracle/oracle  (built by run_linux.sh)
  C# dll:     CSharp/SimpleModulusPort/bin/Debug/net8.0/SimpleModulusPort.dll
  dotnet on PATH (or DOTNET_ROOT/dotnet).
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")
CPP_BIN = os.path.join(ROOT, "Cpp/SimpleModulusOracle/oracle")
CS_DLL = os.path.join(
    ROOT, "CSharp/SimpleModulusPort/bin/Debug/net8.0/SimpleModulusPort.dll")


def read_results(path):
    out = {}
    with open(path) as f:
        for line in f:
            m = re.search(r"RESULT name=([^ ]+) .*plain=([0-9A-F]+) .*len=(\d+)"
                          r".*cipher=([0-9A-F]+)", line)
            if m:
                out[m.group(1)] = (m.group(2), int(m.group(3)), m.group(4))
    return out


def read_cipher(path):
    out = {}
    with open(path) as f:
        for line in f:
            m = re.search(r"RESULT name=([^ ]+) .*cipher=([0-9A-F]+)", line)
            if m:
                out[m.group(1)] = m.group(2)
    return out


def run(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    m = re.search(r"plain=([0-9A-F]+) declen=(-?\d+)", r.stdout)
    return (m.group(1), int(m.group(2))) if m else ("", -99)


def main():
    cpp = read_results(os.path.join(RES, "cpp-test.log"))
    cs = read_results(os.path.join(RES, "csharp-test.log"))
    ref_ct = read_cipher(os.path.join(RES, "python-parity.log"))

    # --- 3-way ciphertext parity ---
    cpp_ct = {k: v[2] for k, v in cpp.items()}
    cs_ct = {k: v[2] for k, v in cs.items()}
    names = sorted(set(cs_ct) & set(cpp_ct) & set(ref_ct))
    fails = 0
    lines = []
    for n in names:
        ok = cs_ct[n] == cpp_ct[n] == ref_ct[n]
        fails += 0 if ok else 1
        lines.append(f"COMPARE name={n} csharp={cs_ct[n]} cpp={cpp_ct[n]} "
                     f"ref={ref_ct[n]} status={'MATCH' if ok else 'MISMATCH'}")
    lines.append(f"COMPARE cross-language total={len(names)} fails={fails}")
    with open(os.path.join(RES, "csharp-parity-compare.log"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))

    # --- C++ <-> C# decrypt swap ---
    swap_fails = 0
    swap_lines = []
    root = os.environ.get("DOTNET_ROOT")
    dotnet = os.path.join(root, "dotnet") if root and \
        os.path.exists(os.path.join(root, "dotnet")) else "dotnet"
    exe = [dotnet, CS_DLL]
    for n in sorted(set(cpp) & set(cs)):
        plain, plen, cpp_c = cpp[n]
        _, _, cs_c = cs[n]
        cs_pt, cs_dl = run(exe + ["--decrypt", cpp_c])   # C++ cipher -> C#
        cpp_pt, cpp_dl = run([CPP_BIN, "--decrypt", cs_c])  # C# cipher -> C++
        ok = (cs_pt == plain and cs_dl == plen) and \
             (cpp_pt == plain and cpp_dl == plen)
        swap_fails += 0 if ok else 1
        swap_lines.append(
            f"SWAP name={n} plain={plain} plen={plen} "
            f"C++->C# plain={cs_pt} dl={cs_dl} "
            f"C#->C++ plain={cpp_pt} dl={cpp_dl} "
            f"status={'PASS' if ok else 'FAIL'}")
    swap_lines.append(f"CROSS-LANGUAGE total={len(set(cpp) & set(cs))} "
                      f"fails={swap_fails}")
    with open(os.path.join(RES, "cross-language-decrypt.log"), "w") as f:
        f.write("\n".join(swap_lines) + "\n")
    print("\n".join(swap_lines))

    return 1 if (fails or swap_fails) else 0


if __name__ == "__main__":
    raise SystemExit(main())
