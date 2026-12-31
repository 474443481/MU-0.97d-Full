#!/usr/bin/env python3
"""Key-file chunk parser parity for LoadKey / LoadKeyFromBuffer (reference model).

Mirrors the client Source/Client/Main/src/Net/SimpleModulus.cpp LoadKey():
  - packed 6-byte header: u16 m_sID, u32 m_iSize
  - size = present_fields * 16 + 6
  - present field order: modulus, encryption, decryption, xor
  - each stored DWORD = plain DWORD XOR s_dwSaveLoadXOR[i]

Synthetic fixture keys only. No Enc1.dat/Dec1.dat/Enc2.dat/Dec2.dat is read.
Writes Results/keyload-check.log.
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")

# s_dwSaveLoadXOR from SimpleModulus.cpp:0x0055DD34
SAVE_XOR = [0x3F08A79B, 0xE25CC287, 0x93D27AB9, 0x20DEA7BF]
CHUNKID_ONEKEY = 0x1112
HEADER_BYTES = 6
FIELD_BYTES = 16
FIELD_ORDER = ["modulus", "enc", "dec", "xor"]


def encode_field(key4):
    return b"".join(
        struct.pack("<I", (key4[i] ^ SAVE_XOR[i]) & 0xFFFFFFFF) for i in range(4))


def build_chunk(flags, keys):
    """flags: dict modulus/enc/dec/xor present. Returns packed blob."""
    present = [f for f in FIELD_ORDER if flags[f]]
    size = len(present) * FIELD_BYTES + HEADER_BYTES
    blob = struct.pack("<HI", CHUNKID_ONEKEY, size)
    for f in present:
        blob += encode_field(keys[f])
    return blob


def parse_chunk(blob, flags):
    """Mirror LoadKey. Returns decoded keys dict, or None when rejected."""
    present = [f for f in FIELD_ORDER if flags[f]]
    expected_size = len(present) * FIELD_BYTES + HEADER_BYTES
    if len(blob) < HEADER_BYTES:
        return None
    cid, size = struct.unpack("<HI", blob[:HEADER_BYTES])
    if cid != CHUNKID_ONEKEY:
        return None
    if size != expected_size:
        return None
    if len(blob) < size:
        return None
    off = HEADER_BYTES
    decoded = {}
    for f in present:
        stored = struct.unpack("<IIII", blob[off:off + FIELD_BYTES])
        decoded[f] = [(stored[i] ^ SAVE_XOR[i]) & 0xFFFFFFFF for i in range(4)]
        off += FIELD_BYTES
    return decoded


def load_fixture():
    fx = json.load(open(os.path.join(ROOT, "TestVectors/algorithm-vectors.json")))
    return fx["keys"]


def main():
    keys = load_fixture()
    lines = []
    fails = 0

    def check(name, ok, detail):
        nonlocal fails
        lines.append(f"RESULT name={name} status={'PASS' if ok else 'FAIL'} {detail}")
        if not ok:
            fails += 1

    enc1_flags = {"modulus": True, "enc": True, "dec": False, "xor": True}
    dec2_flags = {"modulus": True, "enc": False, "dec": True, "xor": True}

    # 1. Enc1-style chunk: modulus + encryption + xor, parsed back, matches fixture.
    blob = build_chunk(enc1_flags, keys)
    dec = parse_chunk(blob, enc1_flags)
    ok = (dec is not None and dec["modulus"] == keys["modulus"]
          and dec["enc"] == keys["enc"] and dec["xor"] == keys["xor"])
    check("K-ENC1", ok, f"fields=mod,enc,xor size={len(blob)}")

    # 2. Dec2-style chunk: modulus + decryption + xor, parsed back, matches fixture.
    blob = build_chunk(dec2_flags, keys)
    dec = parse_chunk(blob, dec2_flags)
    ok = (dec is not None and dec["modulus"] == keys["modulus"]
          and dec["dec"] == keys["dec"] and dec["xor"] == keys["xor"])
    check("K-DEC2", ok, f"fields=mod,dec,xor size={len(blob)}")

    # 3. Wrong chunk id -> rejected.
    bad = struct.pack("<HI", 0x1111, 16 + HEADER_BYTES) + blob[HEADER_BYTES:]
    check("K-ID", parse_chunk(bad, enc1_flags) is None, "chunk id=0x1111")

    # 4. Declared size mismatch -> rejected.
    bad = struct.pack("<HI", CHUNKID_ONEKEY, 1) + blob[HEADER_BYTES:]
    check("K-SIZE", parse_chunk(bad, enc1_flags) is None, "declared size=1")

    # 5. Truncated blob -> rejected.
    check("K-TRUNC", parse_chunk(blob[:-3], enc1_flags) is None, "blob cut 3 bytes")

    # 6. Field-selection mismatch: decode Enc1 bytes as if decryption were present.
    enc1_blob = build_chunk(enc1_flags, keys)
    mis = parse_chunk(enc1_blob, dec2_flags)
    ok = mis is None or mis.get("dec") != keys["dec"]
    check("K-FIELD", ok, "field selection misaligned, decoded dec != fixture")

    lines.append(f"KEYLOAD total=6 fails={fails}")
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "keyload-check.log"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
