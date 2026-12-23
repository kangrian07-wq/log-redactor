#!/usr/bin/env python3
"""Redact personal data and secrets from log files before sharing them.

Bug reports need logs; logs contain emails, IPs, phone numbers, and
occasionally a leaked token. This replaces each with a typed placeholder
([EMAIL], [IP], [PHONE], [SECRET]) and reports counts per type.
Standard library only, nothing leaves your machine.
"""
import argparse, re, sys
from collections import Counter

PATTERNS = [
    ("SECRET", re.compile(r"(?i)\b(?:api[_-]?key|token|secret|password|passwd|authorization)\b\s*[:=]\s*\S+")),
    ("SECRET", re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+\d{1,3}[\s-]?)?(?:\(?\d{3,4}\)?[\s-])\d{3,4}[\s-]\d{3,4}(?!\d)")),
]

def redact(text):
    counts = Counter()
    for label, pat in PATTERNS:
        def repl(m, label=label):
            counts[label] += 1
            if label == "SECRET" and ("=" in m.group(0) or ":" in m.group(0)):
                head = re.split(r"[:=]", m.group(0))[0]
                return f"{head}=[SECRET]"
            return f"[{label}]"
        text = pat.sub(repl, text)
    return text, counts

def main(argv=None):
    p = argparse.ArgumentParser(description="Redact emails, IPs, phones, secrets from logs.")
    p.add_argument("files", nargs="*", help="log files (default: stdin)")
    a = p.parse_args(argv)
    total = Counter()
    sources = [(f, open(f, encoding="utf-8", errors="replace").read()) for f in a.files] or [("stdin", sys.stdin.read())]
    for _, text in sources:
        clean, counts = redact(text)
        total.update(counts)
        sys.stdout.write(clean)
    print("redacted: " + (", ".join(f"{k}={v}" for k, v in sorted(total.items())) or "nothing"), file=sys.stderr)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
