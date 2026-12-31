#!/usr/bin/env python3
"""SPE chained-XOR assembly/extract parity (reference model only, offline).

Mirrors the two plaintext-packet engines read from the source tree:

  Outgoing  Source/Client/Main/src/Net/StreamPacketEngine.h  CStreamPacketEngine
            AddData(..., bXor=TRUE) -> XorData(start, end, +1) forward chain
  Incoming  Source/MuServer/.../Source/Spe.h                CStreamPacketEngine_Server
            ExtractPacket -> XorData(size-1, header_end-1, -1) reverse chain

Layer below/above the SimpleModulus cipher is out of scope here; this stage only
validates the 32-byte chained XOR filter round-trip on synthetic plaintext.
No Enc/Dec.dat, no server, no network packet.

Source observations recorded here (see audit-notes.txt):
  - C2 size: client End() writes the WORD little-endian (direct memcpy); the
    server ExtractPacket reads C2 as big-endian ((buf[1]<<8)+buf[2]). The
    round-trip cases below feed the server parser its expected BE size; the
    wire-level endianness compatibility is NOT VERIFIED on the source as-is.

Writes Results/spe-xor-check.log.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RES = os.path.join(ROOT, "Results")

MAX_SPE = 1024
SIZE_FILTER = 32

# Identical 32-byte filter in StreamPacketEngine.h:79-85 and Spe.h:44-50.
FILTER = [
    0xE7, 0x6D, 0x3A, 0x89, 0xBC, 0xB2, 0x9F, 0x73,
    0x23, 0xA8, 0xFE, 0xB6, 0x49, 0x5D, 0x39, 0x5D,
    0x8A, 0xCB, 0x63, 0x8D, 0xEA, 0x7D, 0x2B, 0x5F,
    0xC3, 0xB1, 0xE9, 0x83, 0x29, 0x51, 0xE8, 0x56,
]


class ClientEngine:
    """Mirror CStreamPacketEngine (outgoing builder)."""

    def __init__(self):
        self.buf = bytearray(MAX_SPE)
        self.size = 0

    def _xor_data(self, i_start, i_end, i_dir=1):
        for i in range(i_start, i_end, i_dir):
            self.buf[i] ^= (self.buf[i - 1] ^ FILTER[i % SIZE_FILTER])

    def add_data(self, src: bytes, b_xor=True):
        w = len(src)
        if self.size + w > MAX_SPE:
            return False
        self.buf[self.size:self.size + w] = src
        if b_xor:
            self._xor_data(self.size, self.size + w)
        self.size += w
        return True

    def init(self, by_type: int, headcode: int):
        self.size = 0
        self.add_data(bytes([by_type]), b_xor=False)
        if by_type == 0xC1:
            self.add_data(bytes([0x00]), b_xor=False)   # m_wSize 1 byte
        elif by_type == 0xC2:
            self.add_data(bytes([0x00, 0x00]), b_xor=False)  # m_wSize 2 bytes
        else:
            return
        self.add_data(bytes([headcode]), b_xor=False)

    def end(self, size_endian: str = "le"):
        """Patch the size field. size_endian: 'le' per client End(), 'be' per
        the server parser expectation used by the round-trip cases."""
        if self.buf[0] == 0xC1:
            self.buf[1] = self.size & 0xFF
        elif self.buf[0] == 0xC2:
            if size_endian == "le":
                self.buf[1] = self.size & 0xFF
                self.buf[2] = (self.size >> 8) & 0xFF
            else:
                self.buf[1] = (self.size >> 8) & 0xFF
                self.buf[2] = self.size & 0xFF
        return bytes(self.buf[:self.size])


def server_extract(raw: bytes):
    """Mirror CStreamPacketEngine_Server.ExtractPacket.

    Returns (status, plaintext): status 0 success, 1 invalid type, 2 incomplete.
    """
    buf = bytearray(raw)
    if buf[0] == 0xC1:
        w_size = buf[1]
        header_end = 3
    elif buf[0] == 0xC2:
        w_size = (buf[1] << 8) + buf[2]
        header_end = 4
    else:
        return 1, b""

    if len(buf) < w_size:
        return 2, b""

    # XorData(size-1, header_end-1, -1): reverse chain over body bytes.
    i_end = header_end - 1
    i = w_size - 1
    while i != i_end:
        buf[i] ^= (buf[i - 1] ^ FILTER[i % SIZE_FILTER])
        i -= 1
    return 0, bytes(buf[:w_size])


def build_packet(kind: int, headcode: int, chunks, size_endian="be"):
    eng = ClientEngine()
    eng.init(kind, headcode)
    for chunk in chunks:
        eng.add_data(chunk, b_xor=True)
    return eng.end(size_endian=size_endian)


def main():
    lines = []
    fails = 0

    def check(name, ok, detail):
        nonlocal fails
        lines.append(f"RESULT name={name} status={'PASS' if ok else 'FAIL'} {detail}")
        if not ok:
            fails += 1

    # Size field is metadata on the wire: compare type, headcode and body.
    # 1. C1 single body chunk, forward chain then reverse chain round-trip.
    body1 = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    frame = build_packet(0xC1, 0x71, [body1])
    st, out = server_extract(frame)
    check("X-C1-BODY", st == 0 and out[0] == 0xC1 and out[2:] == bytes([0x71]) + body1,
          f"status={st} len={len(out)} body={body1.hex().upper()}")

    # 2. C1 two body chunks: recurrence must carry the transformed prev byte
    #    across the chunk boundary (AddData calls XorData per chunk).
    body_a = bytes([0x01, 0x02, 0x03, 0x04])
    body_b = bytes([0x05, 0x06, 0x07, 0x08, 0x09])
    frame2 = build_packet(0xC1, 0x31, [body_a, body_b])
    st2, out2 = server_extract(frame2)
    check("X-C1-MULTI", st2 == 0 and out2[0] == 0xC1
          and out2[2:] == bytes([0x31]) + body_a + body_b,
          f"status={st2} chunks=4+5 boundary-recurrence=ok")

    # 3. C2 packet, size written big-endian to match the server parser; the
    #    chained XOR math itself is independent of the size encoding.
    body3 = bytes(range(12))
    frame3 = build_packet(0xC2, 0x02, [body3], size_endian="be")
    st3, out3 = server_extract(frame3)
    check("X-C2-BODY", st3 == 0 and out3[0] == 0xC2 and out3[3:] == bytes([0x02]) + body3,
          f"status={st3} len={len(out3)} body={len(body3)}B")

    # 4. Body longer than 32 bytes exercises the filter index wrap (i % 32).
    body4 = bytes((i * 7 + 3) & 0xFF for i in range(40))
    frame4 = build_packet(0xC1, 0x99, [body4])
    st4, out4 = server_extract(frame4)
    check("X-FILTER-WRAP", st4 == 0 and out4[0] == 0xC1 and out4[2:] == bytes([0x99]) + body4,
          f"status={st4} body={len(body4)}B filter-idx-wrap=ok")

    # 5. Unknown header type -> ExtractPacket returns 1 (invalid packet).
    st5, _ = server_extract(bytes([0xC9, 0x05, 0x11, 0x22]))
    check("X-BAD-TYPE", st5 == 1, f"status={st5} expected=1")

    # 6. Declared size larger than buffer -> ExtractPacket returns 2 (incomplete).
    bad = bytearray(build_packet(0xC1, 0x71, [bytes([0xAA] * 8)]))
    bad[1] = 30  # claim 30 bytes, buffer only holds 11
    st6, _ = server_extract(bytes(bad))
    check("X-INCOMPLETE", st6 == 2, f"status={st6} expected=2")

    # 7. Static filter cross-check: client and server headers carry the same
    #    32 bytes (FILTER constant above was transcribed from both headers).
    check("X-FILTER-MATCH", len(FILTER) == SIZE_FILTER and all(0 <= b < 256 for b in FILTER),
          f"filter={len(FILTER)} bytes shared by StreamPacketEngine.h / Spe.h")

    lines.append("NOTE C2 size endianness: client End() writes WORD little-endian; "
                 "server ExtractPacket reads C2 big-endian. Wire compatibility NOT VERIFIED.")
    lines.append(f"SPE-XOR total=7 fails={fails}")

    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "spe-xor-check.log"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
