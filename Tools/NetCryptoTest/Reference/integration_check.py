#!/usr/bin/env python3
"""End-to-end offline layering parity (reference model only, synthetic keys).

Chains the three layers exactly in the order observed in the client/server source:

  Outgoing (client)
    1. StreamPacketEngine.h  CStreamPacketEngine: build C1/C2 plaintext, chained XOR body
    2. wsclientinline.h      SendPacket: serial byte, SimpleModulusCS.Encrypt body
    3. C3/C4 envelope        SendPacket branch on encrypted length
  Incoming (server, giocp.cpp RecvDataParse)
    1. SimpleModulusCS.Decrypt ciphertext
    2. rebuild C1/C2 header, serial check
    3. Spe.h                 ExtractPacket: reverse chained XOR, recover plaintext

No Enc/Dec.dat, no server, no network packet. Synthetic fixture keys only.
Writes Results/integration-check.log.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")
sys.path.insert(0, HERE)

from reference_openmu import Ref
from spe_xor_check import ClientEngine, server_extract

BLOCK = 8
ENC_BLOCK = 11


def load_ref():
    fx = json.load(open(os.path.join(ROOT, "TestVectors/algorithm-vectors.json")))
    return Ref(fx["keys"]["modulus"], fx["keys"]["enc"],
               fx["keys"]["dec"], fx["keys"]["xor"])


def send_integration(ref, kind, headcode, body_chunks, serial, size_endian="be"):
    """Layer 1-3: SPE build -> serial -> crypto -> C3/C4 frame."""
    eng = ClientEngine()
    eng.init(kind, headcode)
    for chunk in body_chunks:
        eng.add_data(chunk, b_xor=True)
    plain = bytearray(eng.end(size_endian=size_endian))

    i_skip = 2 if kind == 0xC1 else 3
    plain[i_skip - 1] = serial & 0xFF
    i_skip -= 1
    body = bytes(plain[i_skip:])
    padded = body + b"\xAA" * ((BLOCK - len(body) % BLOCK) % BLOCK)
    ct = ref.encrypt_stream(padded, len(body))
    S = len(ct)
    if S < 256:
        frame = bytes([0xC3, S + 2]) + ct
    else:
        ilen = S + 3
        frame = bytes([0xC4, ilen // 256, ilen % 256]) + ct
    return frame, S, body, eng.size


def recv_integration(ref, frame, expected_serial):
    """Layer 1-3 reverse: decrypt -> rebuild SPE header -> reverse XOR."""
    head = frame[0]
    if head == 0xC3:
        size = frame[1]
        ct = frame[2:size]
    elif head == 0xC4:
        size = (frame[1] << 8) + frame[2]
        ct = frame[3:size]
    else:
        return {"rejected": True, "reason": "unknown-header"}

    plain, i_size = ref.decrypt_stream(ct)
    if plain is None:
        return {"rejected": True, "reason": "checksum", "size": size}
    plain = plain[:i_size]

    serial = plain[0]
    headcode = plain[1]
    payload = plain[2:]

    if head == 0xC3:
        # C1 size field = total packet length (engine.end() semantics). The
        # giocp.cpp:474 iSize+2 bookkeeping is covered by framing_check.py.
        rebuilt = bytearray(bytes([0xC1, 0, headcode]) + payload)
        rebuilt[1] = len(rebuilt)
        rebuilt = bytes(rebuilt)
    else:
        # C2 size field = total packet length, written BE to match the server
        # ExtractPacket parser. The source LE/BE deviation is flagged in
        # audit-notes.txt and NOT VERIFIED online.
        rebuilt = bytearray(bytes([0xC2, 0, 0, headcode]) + payload)
        w = len(rebuilt)
        rebuilt[1], rebuilt[2] = w // 256, w % 256
        rebuilt = bytes(rebuilt)

    st, recovered = server_extract(rebuilt)
    return {
        "rejected": False, "kind": "C3" if head == 0xC3 else "C4",
        "serial": serial, "headcode": headcode, "payload": payload,
        "i_size": i_size, "serial_ok": expected_serial == serial,
        "spe_status": st, "recovered": recovered,
    }


def main():
    ref = load_ref()
    lines = []
    fails = 0

    def check(name, ok, detail):
        nonlocal fails
        lines.append(f"RESULT name={name} status={'PASS' if ok else 'FAIL'} {detail}")
        if not ok:
            fails += 1

    # 1. C1 short body -> C3 envelope; full SPE + crypto round-trip.
    body1 = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    frame, S, _, plen = send_integration(ref, 0xC1, 0x71, [body1], 0x20)
    r = recv_integration(ref, frame, 0x20)
    exp_recv = bytes([0x71]) + body1
    check("I-C1-C3",
          not r["rejected"] and r["kind"] == "C3" and r["serial_ok"]
          and r["spe_status"] == 0 and r["recovered"][2:] == exp_recv,
          f"kind={r['kind']} S={S} serial={r['serial']:02X} head={r['headcode']:02X} "
          f"spe_status={r['spe_status']} recovered_len={len(r['recovered'])}")

    # 2. C2 long body crossing the C4 boundary (>=256 cipher bytes).
    body2 = bytes((i * 7 + 3) & 0xFF for i in range(190))
    frame, S, _, plen2 = send_integration(ref, 0xC2, 0x02, [body2], 0x99)
    r2 = recv_integration(ref, frame, 0x99)
    check("I-C2-C4",
          not r2["rejected"] and r2["kind"] == "C4" and r2["serial_ok"]
          and r2["spe_status"] == 0 and r2["recovered"][3:] == bytes([0x02]) + body2,
          f"kind={r2['kind']} S={S} i_size={r2['i_size']} spe_status={r2['spe_status']}")

    # 3. Multi-chunk body: SPE recurrence must carry across chunk boundaries,
    #    then crypto preserves the XORed buffer.
    body_a = bytes([0x01, 0x02, 0x03, 0x04])
    body_b = bytes([0x05, 0x06, 0x07, 0x08, 0x09])
    frame, S, _, _ = send_integration(ref, 0xC1, 0x31, [body_a, body_b], 0x55)
    r3 = recv_integration(ref, frame, 0x55)
    check("I-C1-MULTI",
          not r3["rejected"] and r3["spe_status"] == 0
          and r3["recovered"][2:] == bytes([0x31]) + body_a + body_b,
          f"chunks=4+5 S={S} spe_status={r3['spe_status']}")

    # 4. Corrupted ciphertext rejected by crypto checksum before SPE extract.
    frame, _, _, _ = send_integration(ref, 0xC1, 0x71, [body1], 0x20)
    bad = bytearray(frame)
    bad[4] ^= 0xFF
    r4 = recv_integration(ref, bytes(bad), 0x20)
    check("I-CORRUPT", r4["rejected"] and r4["reason"] == "checksum",
          f"reason={r4['reason']}")

    lines.append("NOTE: C2 size endianness kept server-parser BE; wire LE/BE compatibility NOT VERIFIED.")
    lines.append(f"INTEGRATION total=4 fails={fails}")
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "integration-check.log"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
