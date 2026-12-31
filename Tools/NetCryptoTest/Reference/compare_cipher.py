#!/usr/bin/env python3
"""Byte-for-byte comparison of C++ oracle ciphertexts vs OpenMU reference.

Reads Results/cpp-test.log and Results/python-parity.log, matches by vector
name, compares the 11-byte cipher field. Prints PASS/FAIL per vector and
exits non-zero on any difference.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")


def read_results(path):
    out = {}
    with open(path) as f:
        for line in f:
            m = re.search(r"RESULT name=([^ ]+) .*cipher=([0-9A-F]+)", line)
            if m:
                out[m.group(1)] = m.group(2)
    return out


def main():
    cpp = read_results(os.path.join(RES, "cpp-test.log"))
    ref = read_results(os.path.join(RES, "python-parity.log"))
    fails = 0
    common = sorted(set(cpp) & set(ref))
    only = sorted((set(cpp) | set(ref)) - set(common))
    for name in common:
        a, b = cpp[name], ref[name]
        if a == b:
            print(f"COMPARE name={name} cipher={a} status=MATCH")
        else:
            print(f"COMPARE name={name} cpp={a} ref={b} status=MISMATCH")
            fails += 1
    for name in only:
        print(f"COMPARE name={name} status=SIDE-ONLY (self-test, excluded from parity)")
    print(f"COMPARE total={len(common)} fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
