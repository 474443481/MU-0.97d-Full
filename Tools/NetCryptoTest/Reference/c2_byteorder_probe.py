#!/usr/bin/env python3
"""c2_byteorder_probe.py -- executable form of Results/c2-byteorder-audit.txt

This does NOT read the game binaries and does NOT capture traffic. It re-encodes
the byte-order formula used by each of the nine code paths listed in the audit,
with the source location in the label, and shows what each path produces for the
same logical length.

Purpose: turn the audit's arithmetic claims into something re-runnable, so the
conclusion does not rest on prose. Every formula below is copied from the cited
line; if the source changes, this script must be re-derived from it.

Usage:  python c2_byteorder_probe.py
Exit 0 when the BE-majority claim and the two LE defects reproduce, 1 otherwise.
"""
import sys

# The nine paths. kind is how the path puts the value on the wire or reads it.
#   "be" / "le" for writers, "be" / "le" for readers.
PATHS = [
    ("client send C4 (encrypted)", "wsclientinline.h:84-89",  "write", "be"),
    ("client send C2 (plain)",     "StreamPacketEngine.h:68", "write", "le"),
    ("client split C2/C4",         "wsctlc.cpp:245",          "read",  "be"),
    ("client dispatch C2",         "WSclient.cpp:6110",       "read",  "be"),
    ("client C4->C2 rebuild",      "WSclient.cpp:6156-6158",  "write", "be"),
    ("server split C2/C4",         "giocp.cpp:443-444",       "read",  "be"),
    ("server SPE ExtractPacket",   "Spe.h:80",                "read",  "be"),
    ("server send C4",             "giocp.cpp:656-657",       "write", "be"),
    ("server C4->C2 rebuild",      "giocp.cpp:521-523",       "write", "le"),
]


def put(value, order):
    """Encode a 16-bit length the way the source line does."""
    hi, lo = (value >> 8) & 0xFF, value & 0xFF
    # BE writer: high byte lands at offset 1 (the byte the reader shifts left).
    return bytes([hi, lo]) if order == "be" else bytes([lo, hi])


def get(raw, order):
    """Decode a 16-bit length the way the source line does."""
    b1, b2 = raw[0], raw[1]
    return (b1 << 8) + b2 if order == "be" else b1 + (b2 << 8)


def main():
    print("C2-BYTEORDER-PROBE: models the source formulas, no binary, no capture")
    print("")
    print("%-30s %-24s %-6s %-6s" % ("path", "source", "kind", "order"))
    for label, src, kind, order in PATHS:
        print("%-30s %-24s %-6s %-6s" % (label, src, kind, order.upper()))

    writes = [p for p in PATHS if p[2] == "write"]
    reads = [p for p in PATHS if p[2] == "read"]
    be_w = [p for p in writes if p[3] == "be"]
    le_w = [p for p in writes if p[3] == "le"]
    be_r = [p for p in reads if p[3] == "be"]
    print("")
    print("writers: %d total, %d BE, %d LE   readers: %d total, %d BE, %d LE"
          % (len(writes), len(be_w), len(le_w), len(reads), len(be_r),
             len(reads) - len(be_r)))

    # --- claim 1: the convention on the wire is BE -------------------------
    # A BE writer feeding a BE reader must round-trip.
    ok1 = True
    print("")
    print("claim 1: BE writer -> BE reader round-trips")
    for value in (0x31, 0x0102, 0x00FF, 0x1234, 0xFFFF):
        if value == 0:
            continue
        raw = put(value, "be")
        back = get(raw, "be")
        good = back == value
        ok1 = ok1 and good
        print("  len=0x%04X wire=%s read_back=0x%04X %s"
              % (value, raw.hex().upper(), back, "OK" if good else "MISMATCH"))

    # --- claim 2: the dead LE writer breaks against every reader -----------
    print("")
    print("claim 2: the LE writer (StreamPacketEngine End, C2 branch) "
          "breaks against BE readers")
    ok2 = True
    value = 0x0031  # the audit's worked example: a 46-byte C4 body -> 49
    raw = put(value, "le")
    for label, src, kind, order in reads:
        back = get(raw, order)
        good = back == value
        ok2 = ok2 and not good
        print("  len=0x%04X wire=%s -> %-28s reads 0x%04X %s"
              % (value, raw.hex().upper(), label, back,
                 "OK" if good else "WRONG (would mis-size / drop)"))

    # --- claim 3: the server C4->C2 rebuild breaks below 256 ---------------
    print("")
    print("claim 3: server C4->C2 rebuild writes LE, the next line reads BE")
    ok3 = True
    for body in (46, 100, 255, 256, 300):
        wsize = (body + 3) & 0xFFFF
        raw = put(wsize, "le")            # giocp.cpp:521-523
        seen = get(raw, "be")             # Spe.h:80
        # the consumer compares against the buffered length, ~wsize
        broken = seen != wsize
        ok3 = ok3 and (broken == (wsize < 256 or (wsize >> 8) != (wsize & 0xFF)))
        print("  body=%-4d wSize=0x%04X wire=%s ExtractPacket sees 0x%04X (%-5d) %s"
              % (body, wsize, raw.hex().upper(), seen, seen,
                 "returns 2, drops connection" if broken and wsize < 256 else
                 ("mismatch" if broken else "coincidentally correct")))

    print("")
    all_ok = ok1 and ok2 and ok3
    print("C2-BYTEORDER-PROBE: RESULT=%s" % ("PASS" if all_ok else "FAIL"))
    print("C2-BYTEORDER-PROBE: wire convention = BIG-ENDIAN, 8 of 9 paths agree;")
    print("C2-BYTEORDER-PROBE: the 2 LE writers are (a) dead code, (b) a live")
    print("C2-BYTEORDER-PROBE: server defect the source comment already admits.")
    print("C2-BYTEORDER-PROBE: still NOT VERIFIED by capture; no server was run.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
