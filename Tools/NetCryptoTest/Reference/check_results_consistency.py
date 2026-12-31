#!/usr/bin/env python3
"""check_results_consistency.py -- cross-check the logs committed on this branch.

Why this exists
---------------
The branch ships two kinds of logs:

  Results/*.log            "canonical" logs committed earlier (Linux baseline)
  Results/windows/*.log    logs produced by the actual Windows/MSVC run

Four of the canonical logs (stream/framing/keyload/spe-xor) advertise case counts
(6/6, 11/11, 9/9, 8/8) that the current Reference/*.py scripts do not emit
(they emit 3, 6, 6, 7).  Those numbers were introduced by commit da571f0, which
touched only the .log files and no .py file.

This script does not rewrite any log.  It answers one question mechanically:

    does the case-name set and the reported total in a canonical log match
    what the current scripts actually produce today?

If a canonical log contains a case name that the fresh run never emits, the
canonical log was not produced by the current tree and cannot be reproduced.

Usage:
    python check_results_consistency.py [--canonical DIR] [--fresh DIR]

Exit code 0 if every pair is consistent, 1 if any pair drifts.
"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# (label, canonical log name, fresh log name)
PAIRS = [
    ("C++ oracle",          "cpp-test.log",             "cpp-test.log"),
    ("C# official vectors", "csharp-test.log",          "csharp-test.log"),
    ("compare_cipher",      "parity-compare.log",       "parity-compare.log"),
    ("cross_language",      "cross-language-decrypt.log", "cross-language-decrypt.log"),
    ("stream_check",        "stream-check.log",         "stream-check.log"),
    ("framing_check",       "framing-check.log",        "framing-check.log"),
    ("keyload_check",       "keyload-check.log",        "keyload-check.log"),
    ("spe_xor_check",       "spe-xor-check.log",        "spe-xor-check.log"),
    ("integration_check",   "integration-check.log",    "integration-check.log"),
]

NAME_RE = re.compile(r"name=([A-Za-z0-9_.:-]+)")
TOTAL_RE = re.compile(r"\b(total|pass|TOTAL)\s*=\s*(\d+)")
FAIL_RE = re.compile(r"\bfails?\s*=\s*(\d+)")

# counts stated in the prose docs, for the four drifting logs
DOC_CLAIMS = {
    "stream-check.log":   {"README.md": 3, "parity-report.txt": 3},
    "framing-check.log":  {"README.md": 6, "parity-report.txt": 6},
    "keyload-check.log":  {"README.md": 6, "parity-report.txt": 6},
    "spe-xor-check.log":  {"README.md": 7, "parity-report.txt": 7},
}


def read(path):
    for enc in ("utf-8", "utf-8-sig", "cp1252", "latin-1"):
        try:
            with open(path, "r", encoding=enc) as fh:
                return fh.read()
        except UnicodeDecodeError:
            continue
    raise SystemExit("cannot decode %s" % path)


def parse(text):
    names = sorted(set(NAME_RE.findall(text)))
    totals = [int(m.group(2)) for m in TOTAL_RE.finditer(text)]
    fails = [int(m.group(1)) for m in FAIL_RE.finditer(text)]
    return {
        # the last numeric total/pass in the file is the summary line
        "total": totals[-1] if totals else None,
        "fails": fails[-1] if fails else None,
        "names": names,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--canonical", default=os.path.join(ROOT, "Results"))
    ap.add_argument("--fresh", default=os.path.join(ROOT, "Results", "windows"))
    args = ap.parse_args()

    print("RESULTS-CONSISTENCY: canonical=%s" % args.canonical)
    print("RESULTS-CONSISTENCY: fresh    =%s" % args.fresh)
    print("")

    drifted = []
    for label, canon_name, fresh_name in PAIRS:
        cpath = os.path.join(args.canonical, canon_name)
        fpath = os.path.join(args.fresh, fresh_name)
        if not os.path.exists(cpath):
            print("SKIP  %-20s canonical log missing: %s" % (label, canon_name))
            continue
        if not os.path.exists(fpath):
            print("SKIP  %-20s fresh log missing: %s" % (label, fresh_name))
            continue

        c = parse(read(cpath))
        f = parse(read(fpath))
        only_canon = [n for n in c["names"] if n not in f["names"]]
        only_fresh = [n for n in f["names"] if n not in c["names"]]

        # totals equal, name sets equal, no extra canonical cases -> consistent
        ok = (c["total"] == f["total"]
              and not only_canon
              and not only_fresh)

        verdict = "MATCH" if ok else "DRIFT"
        if not ok:
            drifted.append((label, canon_name, c, f, only_canon, only_fresh))

        print("%-6s %-20s canonical total=%-4s cases=%-3d | fresh total=%-4s cases=%-3d"
              % (verdict, label,
                 "n/a" if c["total"] is None else c["total"], len(c["names"]),
                 "n/a" if f["total"] is None else f["total"], len(f["names"])))
        if only_canon:
            print("       extra cases present ONLY in the canonical log "
                  "(not emitted by current scripts):")
            for n in only_canon:
                print("         - %s" % n)
        if only_fresh:
            print("       cases present ONLY in the fresh run:")
            for n in only_fresh:
                print("         - %s" % n)

    print("")
    print("doc claims vs current scripts:")
    for log, claims in DOC_CLAIMS.items():
        for doc, n in claims.items():
            print("  %-20s %-18s claims %d" % (log, doc, n))

    print("")
    total_checked = len(PAIRS)
    if drifted:
        print("RESULTS-CONSISTENCY: RESULT=DRIFT  drifted=%d of %d pairs"
              % (len(drifted), total_checked))
        print("RESULTS-CONSISTENCY: the drifted logs were NOT produced by the current")
        print("                     tree; do not cite their totals as reproducible.")
        return 1

    print("RESULTS-CONSISTENCY: RESULT=CONSISTENT  drifted=0 of %d pairs"
          % total_checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
