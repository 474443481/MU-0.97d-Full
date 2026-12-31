#!/usr/bin/env python3
"""Reference mirror of the proven OpenMU SimpleModulus model (Encryptor/Decryptor/
EncryptionBase, MUnique/OpenMU commit a1b07df0). Byte-level ShiftRight/ShiftLeft/
InternalShiftBytes pipeline reproduced 1:1. Independent cross-check baseline.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def u32(x):
    return x & 0xFFFFFFFF


def get_shift_size(length, offset):
    return ((length + offset - 1) // 8) + (1 - offset // 8)


def shift_right(data, size, shift):
    if shift == 0:
        return
    for i in range(1, size):
        data[i - 1] = ((data[i - 1] << shift) | (data[i] >> (8 - shift))) & 0xFF
    data[size - 1] = (data[size - 1] << shift) & 0xFF


def shift_left(data, size, shift):
    if shift == 0:
        return
    for i in range(1, size):
        data[size - i] = ((data[size - i] >> shift) | (data[size - i - 1] << (8 - shift))) & 0xFF
    data[0] = (data[0] >> shift) & 0xFF


def internal_shift(out, out_offset, src_array, src_offset, size):
    s = list(src_array[:size]) + [0] * 4
    shift_right(s, size, src_offset & 7)
    shift_left(s, size + 1, out_offset & 7)
    if (out_offset & 7) > (src_offset & 7):
        size += 1
    off = out_offset // 8
    for i in range(size):
        out[off + i] |= s[i]


def encoder_shift(out, out_offset, value, src_offset, length):
    size = get_shift_size(length, src_offset)
    buf = [0, 0, 0, 0]
    for i in range(size):
        buf[i] = (value >> (8 * (src_offset // 8 + i))) & 0xFF
    tail = (length + src_offset) & 7
    if tail != 0:
        buf[size - 1] &= 0xFF << (8 - tail)
    internal_shift(out, out_offset, buf, src_offset, size)


def decoder_shift(out_buf, out_offset, src_input, src_offset, length):
    size = get_shift_size(length, src_offset)
    buf = [0, 0, 0, 0]
    for i in range(size):
        buf[i] = src_input[src_offset // 8 + i]
    tail = (length + src_offset) & 7
    if tail != 0:
        buf[size - 1] &= 0xFF << (8 - tail)
    internal_shift(out_buf, out_offset, buf, src_offset, size)


# encoder field layout: (out_offset, src_offset, length), repeated per ring entry
ENC_FIELDS = [
    (0x00, 0x00, 0x10), (0x10, 0x16, 0x02),
    (0x12, 0x00, 0x10), (0x22, 0x16, 0x02),
    (0x24, 0x00, 0x10), (0x34, 0x16, 0x02),
    (0x36, 0x00, 0x10), (0x46, 0x16, 0x02),
]
# decoder field layout: (target DWORD offset, source stream offset, length)
DEC_FIELDS = [
    (0x00, 0x00, 0x10), (0x16, 0x10, 0x02),
    (0x00, 0x12, 0x10), (0x16, 0x22, 0x02),
    (0x00, 0x24, 0x10), (0x16, 0x34, 0x02),
    (0x00, 0x36, 0x10), (0x16, 0x46, 0x02),
]


class Ref:
    def __init__(self, mod, enc, dec, xor):
        self.mod, self.enc, self.dec, self.xor = mod, enc, dec, xor

    def encrypt_block(self, src: bytes, nsize: int):
        crypt = [src[2 * i] | src[2 * i + 1] << 8 for i in range(4)]
        ring = [0] * 4
        prev = 0
        for i in range(4):
            ring[i] = u32((self.xor[i] ^ crypt[i] ^ prev) * self.enc[i]) % self.mod[i]
            prev = ring[i] & 0xFFFF
        ring[0] ^= self.xor[0] ^ (ring[1] & 0xFFFF)
        ring[1] ^= self.xor[1] ^ (ring[2] & 0xFFFF)
        ring[2] ^= self.xor[2] ^ (ring[3] & 0xFFFF)

        out = bytearray(11)
        for idx, (out_off, src_off, length) in enumerate(ENC_FIELDS):
            encoder_shift(out, out_off, ring[idx // 2], src_off, length)

        checksum = 0xF8
        for b in src:  # repo semantics: full 8 bytes, not only the valid prefix
            checksum ^= b
        size = nsize ^ 0x3D
        size ^= checksum
        encoder_shift(out, 0x48, (checksum << 8) | size, 0x00, 0x10)
        return bytes(out)

    def encrypt_stream(self, data: bytes, valid_len: int):
        """Multi-block framing mirroring original Encrypt(). data is an 8-aligned
        buffer (final block padded with deterministic bytes); returns cipher bytes."""
        out = bytearray()
        for i in range(0, len(data), 8):
            block = data[i:i + 8]
            nsize = min(8, valid_len - i)
            out += self.encrypt_block(block, nsize)
        return bytes(out)

    def decrypt_stream(self, ct: bytes):
        """Multi-block framing mirroring original Decrypt(). Returns (plain, total_len)
        or (None, -1) when any block fails checksum."""
        plain = bytearray()
        total = 0
        for i in range(0, len(ct), 11):
            pt, dl = self.decrypt_block(ct[i:i + 11])
            if dl < 0:
                return None, -1
            plain += pt
            total += dl
        return bytes(plain), total

    def decrypt_block(self, ct: bytes):
        ring = [0] * 4
        for idx, (out_off, src_off, length) in enumerate(DEC_FIELDS):
            t = bytearray(4)
            decoder_shift(t, out_off, ct, src_off, length)
            ring[idx // 2] |= t[0] | t[1] << 8 | t[2] << 16 | t[3] << 24

        ring[2] ^= self.xor[2] ^ (ring[3] & 0xFFFF)
        ring[1] ^= self.xor[1] ^ (ring[2] & 0xFFFF)
        ring[0] ^= self.xor[0] ^ (ring[1] & 0xFFFF)

        crypt = [0] * 4
        prev = 0
        for i in range(4):
            w = u32(self.dec[i] * ring[i]) % self.mod[i]
            crypt[i] = (self.xor[i] ^ w ^ prev) & 0xFFFF
            prev = ring[i] & 0xFFFF

        tail = bytearray(4)
        decoder_shift(tail, 0x00, ct, 0x48, 0x10)
        stored = tail[1]
        size = tail[0] ^ tail[1] ^ 0x3D
        pt = bytearray(8)
        for i in range(4):
            pt[2 * i] = crypt[i] & 0xFF
            pt[2 * i + 1] = crypt[i] >> 8
        checksum = 0xF8
        for i in range(8):  # repo semantics: checksum over all 8 decrypted bytes
            checksum ^= pt[i]
        if stored != checksum:
            return None, -1
        return bytes(pt), size


def main():
    fx = json.load(open(os.path.join(ROOT, "TestVectors/algorithm-vectors.json")))
    ref = Ref(fx["keys"]["modulus"], fx["keys"]["enc"], fx["keys"]["dec"], fx["keys"]["xor"])
    fails = 0
    for v in fx["vectors"]:
        plain = bytes.fromhex(v["plain"])
        ct = ref.encrypt_block(plain, v["len"])
        pt, dl = ref.decrypt_block(ct)
        ok = pt == plain and dl == v["len"]
        print(f"RESULT name={v['name']} plain={v['plain']} len={v['len']} "
              f"cipher={ct.hex().upper()} dec={pt.hex().upper() if pt else '-'} "
              f"declen={dl} status={'PASS' if ok else 'FAIL'}")
        fails += 0 if ok else 1
    print(f"OPENMU-REFERENCE fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
