#!/usr/bin/env python3
"""Packet framing parity for the C3/C4 envelope (reference model only).

Reconstructs the two framing paths read from the client source, without any real
key, server or network packet:

  Send   Source/Client/Main/src/Net/wsclientinline.h  SendPacket()
  Recv   Source/Client/Main/src/WSclient.cpp         ProtocolRecvDispatch()

The crypto body itself is already cross-checked C++/C#/Python by stream_check.py;
this stage validates the envelope only: header code, serial offset, C3/C4 branch,
size fields, serial round-trip and checksum rejection on the receive side.

Synthetic packets and synthetic fixture keys only. No Enc/Dec.dat is read.
Writes Results/framing-check.log.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")

BLOCK = 8
ENC_BLOCK = 11


def enc_size(body_len: int) -> int:
    """Original Encrypt() dry-run: ceil(body/8)*11 (line 0x00537850)."""
    return ((body_len + BLOCK - 1) // BLOCK) * ENC_BLOCK


def send(ref, plain: bytes, serial: int):
    """Mirror SendPacket: insert serial, branch C3/C4, build envelope.

    plain is the assembled plaintext packet; plain[0] selects the C1 offset.
    Returns (frame, S, body).
    """
    L = len(plain)
    buf = bytearray(plain)
    # wsclientinline.h: buf[L] = rand() & 0xFF; that scratch byte is outside the
    # encrypted body (Encrypt source size is len - iSkip), see send-path-risk.txt.
    i_skip = 2 if plain[0] == 0xC1 else 3
    buf[i_skip - 1] = serial & 0xFF
    i_skip -= 1
    body = bytes(buf[i_skip:])
    padded = body + b"\xAA" * ((BLOCK - len(body) % BLOCK) % BLOCK)
    ct = ref.encrypt_stream(padded, len(body))
    S = len(ct)
    if S < 256:  # C3: up to 255 encrypted bytes
        frame = bytes([0xC3, S + 2]) + ct
    else:        # C4
        ilen = S + 3
        frame = bytes([0xC4, ilen // 256, ilen % 256]) + ct
    return frame, S, body


def recv(ref, frame: bytes, expected_serial: int):
    """Mirror ProtocolRecvDispatch: parse C3/C4, decrypt, check serial.

    Returns a result dict. rejected=True when the checksum fails.
    """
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
    serial_ok = expected_serial == serial

    if head == 0xC3:
        # byDec[2]=iSize (serial overwritten), byDec[1]=0xC1, HeadCode=byDec[3].
        rebuilt = bytes([0xC1, i_size, headcode]) + payload
    else:
        rebuilt = bytes([0xC2, i_size // 256, i_size % 256, headcode]) + payload

    return {
        "rejected": False, "kind": "C3" if head == 0xC3 else "C4",
        "size": size, "serial": serial, "headcode": headcode,
        "payload": payload, "i_size": i_size, "serial_ok": serial_ok,
        "rebuilt": rebuilt,
    }


def load_ref():
    fx = json.load(open(os.path.join(ROOT, "TestVectors/algorithm-vectors.json")))
    sys.path.insert(0, HERE)
    from reference_openmu import Ref
    return Ref(fx["keys"]["modulus"], fx["keys"]["enc"],
               fx["keys"]["dec"], fx["keys"]["xor"])


def make_packet(headcode: int, payload: bytes, total_len: int) -> bytes:
    body = bytes([0xC1, 0x00, headcode]) + payload
    if len(body) < total_len:
        body += bytes([0xAA]) * (total_len - len(body))
    return body


def main():
    ref = load_ref()
    lines = []
    fails = 0

    def check(name, ok, detail):
        nonlocal fails
        lines.append(f"RESULT name={name} status={'PASS' if ok else 'FAIL'} {detail}")
        if not ok:
            fails += 1

    # 1. short C1 packet -> C3, serial/headcode/payload round-trip.
    p1 = make_packet(0x71, bytes([0x00, 0x11]), 5)
    frame, S, body = send(ref, p1, 0x20)
    assert enc_size(len(body)) == S, "Encrypt dry-run size mismatch"
    r = recv(ref, frame, 0x20)
    check("F-C1-SHORT",
          r["kind"] == "C3" and r["serial"] == 0x20 and r["headcode"] == 0x71
          and r["payload"] == bytes([0x00, 0x11]) and r["i_size"] == len(body)
          and r["size"] == S + 2 and len(frame) == S + 2,
          f"kind={r['kind']} S={S} size={r['size']} serial={r['serial']:02X} "
          f"head={r['headcode']:02X} payload={r['payload'].hex().upper()}")

    # 2. two-block C1 packet -> C3.
    p2 = make_packet(0x31, bytes(range(9)), 12)
    frame, S, body = send(ref, p2, 0x55)
    r = recv(ref, frame, 0x55)
    check("F-C1-2BLK",
          r["kind"] == "C3" and r["headcode"] == 0x31
          and r["payload"] == bytes(range(9)) and r["i_size"] == len(body),
          f"kind={r['kind']} S={S} i_size={r['i_size']}")

    # 3. C3 boundary: body 184 = 23 blocks -> 23*11=253 (<256) stays C3.
    p3 = make_packet(0x01, bytes(range(182)), 185)
    frame, S, body = send(ref, p3, 0x77)
    r = recv(ref, frame, 0x77)
    check("F-C3-BOUNDARY",
          len(body) == 184 and S == 253 and r["kind"] == "C3"
          and r["headcode"] == 0x01 and r["i_size"] == 184,
          f"body={len(body)} S={S} kind={r['kind']}")

    # 4. C4 boundary: body 192 = 24 blocks -> 24*11=264 (>=256) goes C4.
    p4 = make_packet(0x02, bytes(range(190)), 193)
    frame, S, body = send(ref, p4, 0x99)
    r = recv(ref, frame, 0x99)
    check("F-C4-BOUNDARY",
          len(body) == 192 and S == 264 and r["kind"] == "C4"
          and r["headcode"] == 0x02 and r["i_size"] == 192
          and r["size"] == S + 3 and len(frame) == S + 3,
          f"body={len(body)} S={S} kind={r['kind']} size={r['size']}")

    # 5. Serial mismatch: wrong expected serial -> flagged, serial reset to frame.
    p5 = make_packet(0x71, bytes([0x00, 0x11]), 5)
    frame, _, _ = send(ref, p5, 0x20)
    r = recv(ref, frame, 0xFF)
    check("F-SERIAL-MISMATCH",
          r["serial"] == 0x20 and r["serial_ok"] is False,
          f"frame_serial={r['serial']:02X} serial_ok={r['serial_ok']}")

    # 6. Corrupted ciphertext -> receive-side checksum rejects.
    p6 = make_packet(0x71, bytes([0x00, 0x11]), 5)
    frame, _, _ = send(ref, p6, 0x20)
    bad = bytearray(frame)
    bad[4] ^= 0xFF
    r = recv(ref, bytes(bad), 0x20)
    check("F-CORRUPT", r["rejected"], f"reason={r['reason']}")

    lines.append(f"FRAMING total=6 fails={fails}")
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "framing-check.log"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
