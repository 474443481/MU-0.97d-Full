#!/usr/bin/env python3
"""Randomized 4-way ciphertext parity: C++ oracle / C# port / Python reference / server .lib.

The fixed 12 vectors only cover 12 hand-picked blocks. This harness generates
deterministic pseudo-random cases (seed is fixed, so the run is reproducible) and
compares the ciphertext BYTE FOR BYTE across every implementation that is present:

  - C++ oracle      Cpp/SimpleModulusOracle/oracle[.exe]   --stream HEX LEN
  - C# port         CSharp/SimpleModulusPort/bin/Debug/net8.0/SimpleModulusPort.dll --stream HEX LEN
  - Python ref      Reference/reference_openmu.py (in-process)
  - server .lib     server-lib-probe/probe_lib_vectors.exe --stream HEX LEN  (Windows only)

Any missing engine is reported as SKIP, never silently counted as a pass.
Writes Results/fuzz-parity.log (and a copy under Results/windows/ when on Windows).

Scope note: this is still an offline algorithm-level check on synthetic keys.
It says nothing about the live C3/C4 protocol.
"""
import json
import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")
sys.path.insert(0, HERE)

from reference_openmu import Ref

SEED = 20261231
N_SINGLE = 150
N_MULTI = 30
EXE = ".exe" if os.name == "nt" else ""


def find_engines():
    cpp = os.path.join(ROOT, "Cpp", "SimpleModulusOracle", "oracle" + EXE)
    cs = os.path.join(ROOT, "CSharp", "SimpleModulusPort", "bin", "Debug",
                      "net8.0", "SimpleModulusPort.dll")
    lib = os.path.join(ROOT, "server-lib-probe", "probe_lib_vectors" + EXE)
    root = os.environ.get("DOTNET_ROOT")
    dotnet = os.path.join(root, "dotnet") if root and \
        os.path.exists(os.path.join(root, "dotnet")) else "dotnet"
    engines = {}
    if os.path.exists(cpp):
        engines["cpp"] = [cpp]
    if os.path.exists(cs):
        engines["cs"] = [dotnet, cs]
    if os.path.exists(lib):
        engines["lib"] = [lib]
    return engines


def parse_stream(stdout):
    """Return (cipher, dec, declen, status) from a STREAM line, or None."""
    line = next((ln for ln in stdout.splitlines() if ln.startswith("STREAM")), "")
    if not line:
        return None
    got = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            got[k] = v
    return (got.get("cipher", ""), got.get("dec", ""),
            int(got.get("declen", "-99")), got.get("status", ""))


def run(argv, hexbuf, length):
    try:
        r = subprocess.run(argv + ["--stream", hexbuf, str(length)],
                           capture_output=True, text=True, timeout=120)
    except Exception as exc:  # noqa: BLE001 - report, never mask
        return ("", "", -99, "ERROR:" + type(exc).__name__)
    return parse_stream(r.stdout)


def make_cases(rng):
    """(name, 8-aligned hex buffer, valid length). Padding bytes are random too,
    because the repo's checksum covers the whole 8-byte block."""
    cases = []
    for i in range(N_SINGLE):
        buf = bytes(rng.randrange(256) for _ in range(8))
        cases.append((f"S{i:03d}", buf.hex().upper(), rng.randrange(1, 9)))
    for i in range(N_MULTI):
        nblocks = rng.randrange(2, 5)          # 16 / 24 / 32 bytes
        buf = bytes(rng.randrange(256) for _ in range(8 * nblocks))
        top = 8 * nblocks - 8 + 8              # valid len can reach the last block
        cases.append((f"M{i:03d}", buf.hex().upper(), rng.randrange(8 * nblocks - 7, top + 1)))
    return cases


def parse_decrypt(stdout):
    line = next((ln for ln in stdout.splitlines() if ln.startswith("DECRYPT")), "")
    if not line:
        return None
    got = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            got[k] = v
    return (got.get("plain", ""), int(got.get("declen", "-99")))


def run_decrypt(argv, ct_hex):
    try:
        r = subprocess.run(argv + ["--decrypt", ct_hex],
                           capture_output=True, text=True, timeout=120)
    except Exception:  # noqa: BLE001
        return None
    return parse_decrypt(r.stdout)


def phase_corrupt(engines, ref, rng, lines, n=60):
    """Flip one random bit in a valid ciphertext and require every engine to reach
    the SAME verdict as the reference model (accept/reject + declen)."""
    fails = 0
    rejected = 0
    accepted = 0
    disagree = 0
    for i in range(n):
        buf = bytes(rng.randrange(256) for _ in range(8))
        ct = bytearray(bytes.fromhex(ref.encrypt_stream(buf, 8).hex()))
        pos = rng.randrange(11)
        ct[pos] ^= 1 << rng.randrange(8)
        ct_hex = ct.hex().upper()
        ref_pt, ref_dl = ref.decrypt_stream(bytes(ct))
        ref_verdict = (ref_dl < 0)
        rejected += 1 if ref_verdict else 0
        accepted += 0 if ref_verdict else 1
        for key, argv in engines.items():
            got = run_decrypt(argv, ct_hex)
            if got is None:
                disagree += 1
                lines.append(f"CORRUPT name=C{i:03d} engine={key} status=NO-OUTPUT")
                fails += 1
                continue
            _, dl = got
            if (dl < 0) != ref_verdict or (not ref_verdict and dl != ref_dl):
                disagree += 1
                fails += 1
                lines.append(f"CORRUPT name=C{i:03d} engine={key} ct={ct_hex} "
                             f"ref_declen={ref_dl} declen={dl} status=DISAGREE")
    lines.append(f"CORRUPT total={n} reference_rejected={rejected} "
                 f"reference_accepted={accepted} disagreements={disagree} fails={fails}")
    if accepted:
        lines.append("CORRUPT NOTE some single-bit flips still passed the checksum; "
                     "recorded as observation, not treated as failure.")
    return fails


def main():
    fx = json.load(open(os.path.join(ROOT, "TestVectors", "algorithm-vectors.json")))
    ref = Ref(fx["keys"]["modulus"], fx["keys"]["enc"],
              fx["keys"]["dec"], fx["keys"]["xor"])
    engines = find_engines()

    missing = [e for e in ("cpp", "cs", "lib") if e not in engines]
    rng = random.Random(SEED)
    cases = make_cases(rng)

    lines = []
    lines.append(f"FUZZ seed={SEED} single={N_SINGLE} multi={N_MULTI} "
                 f"total={len(cases)}")
    lines.append("FUZZ engines=" + ",".join(sorted(engines)) +
                 ("  missing=" + ",".join(missing) if missing else ""))

    counts = {k: 0 for k in engines}
    fails = 0
    shown = 0

    for name, hexbuf, length in cases:
        data = bytes.fromhex(hexbuf)
        ref_ct = ref.encrypt_stream(data, length).hex().upper()
        ref_pt, ref_dl = ref.decrypt_stream(bytes.fromhex(ref_ct))

        detail = {}
        bad = []
        for key, argv in engines.items():
            ct, dec, declen, status = run(argv, hexbuf, length)
            detail[key] = ct
            if ct != ref_ct or declen != length or status != "PASS":
                bad.append(f"{key}(ct={'diff' if ct != ref_ct else 'ok'},"
                           f"declen={declen},status={status})")
            else:
                counts[key] += 1

        ok = not bad and ref_dl == length
        if not ok:
            fails += 1
            if shown < 20:
                lines.append(f"FUZZ name={name} len={length} buf={hexbuf} "
                             f"ref={ref_ct} " +
                             " ".join(f"{k}={v}" for k, v in detail.items()) +
                             " BAD=" + ";".join(bad))
                shown += 1

    for key in engines:
        lines.append(f"FUZZ engine={key} matched={counts[key]}/{len(cases)}")
    lines.append(f"FUZZ total={len(cases)} fails={fails} "
                 f"engines={len(engines)}" +
                 (f" skipped={','.join(missing)}" if missing else ""))

    # Phase 2: single-bit corruption -> every engine must reach the same verdict
    corrupt_fails = phase_corrupt(engines, ref, rng, lines)
    fails += corrupt_fails

    lines.append("NOTE offline algorithm-level only; synthetic keys; "
                 "live C3/C4 protocol NOT VERIFIED.")

    text = "\n".join(lines) + "\n"
    with open(os.path.join(RES, "fuzz-parity.log"), "w") as f:
        f.write(text)
    if os.name == "nt":
        wdir = os.path.join(RES, "windows")
        if os.path.isdir(wdir):
            with open(os.path.join(wdir, "fuzz-parity.log"), "w") as f:
                f.write(text)
    print(text, end="")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
