"""hash-id: identify what kind of hash (or encoded token) a string is.

Recognises ~40 formats by structure: prefixes ($2b$, $argon2id$, pbkdf2_sha256$ ...),
length + alphabet (md5/sha1/sha256/ntlm ...), and common encodings (base64, jwt, uuid).
Ranks candidates by how likely they are in the wild.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass

__version__ = "0.1.0"


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: str
    score: int          # higher = more common in practice
    hashcat: int | None = None
    john: str | None = None


R = Rule
RULES = [
    # self-describing (modular crypt & friends): very reliable
    R("bcrypt", r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}", 100, 3200, "bcrypt"),
    R("argon2", r"\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+", 100, 34000, "argon2"),
    R("scrypt (modular)", r"\$7\$[./A-Za-z0-9]{11,}\$[./A-Za-z0-9]{43}", 100, None, "scrypt"),
    R("yescrypt", r"\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43}", 100, None, "crypt"),
    R("sha512crypt (linux shadow)", r"\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}", 100, 1800, "sha512crypt"),
    R("sha256crypt", r"\$5\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}", 100, 7400, "sha256crypt"),
    R("md5crypt", r"\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}", 100, 500, "md5crypt"),
    R("apache apr1", r"\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}", 100, 1600, "md5crypt"),
    R("phpass (wordpress / phpbb)", r"\$[PH]\$[./A-Za-z0-9]{31}", 100, 400, "phpass"),
    R("django pbkdf2_sha256", r"pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]{44}", 100, 10000, "django"),
    R("werkzeug pbkdf2", r"pbkdf2:sha256:\d+\$[^$]+\$[a-f0-9]{64}", 100, None, None),
    R("werkzeug scrypt", r"scrypt:\d+:\d+:\d+\$[^$]+\$[a-f0-9]{128}", 100, None, None),
    R("drupal 7", r"\$S\$[./A-Za-z0-9]{52}", 100, 7900, "drupal7"),
    R("mysql 4.1+", r"\*[A-F0-9]{40}", 95, 300, "mysql-sha1"),
    R("ldap {SSHA}", r"\{SSHA\}[A-Za-z0-9+/=]{28,}", 100, 111, "nsldaps"),
    R("ldap {SHA}", r"\{SHA\}[A-Za-z0-9+/=]{28}", 100, 101, "nsldap"),
    R("cisco type 8", r"\$8\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}", 100, 9200, None),
    R("cisco type 9", r"\$9\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}", 100, 9300, None),
    R("mssql 2012+", r"0x0200[A-Fa-f0-9]{136}", 100, 1731, "mssql12"),
    R("postgres md5", r"md5[a-f0-9]{32}", 95, 12, "postgres"),
    R("ntlmv2 (netntlmv2)", r"[^:]+::[^:]*:[a-fA-F0-9]{16}:[a-fA-F0-9]{32}:[a-fA-F0-9]+", 100, 5600, "netntlmv2"),
    # bare hex by length: ambiguous, ranked by commonness
    R("md5", r"[a-f0-9]{32}", 90, 0, "raw-md5"),
    R("ntlm", r"[a-f0-9]{32}", 70, 1000, "nt"),
    R("md4", r"[a-f0-9]{32}", 20, 900, "raw-md4"),
    R("lm", r"[a-f0-9]{32}", 15, 3000, "lm"),
    R("sha1", r"[a-f0-9]{40}", 90, 100, "raw-sha1"),
    R("ripemd-160", r"[a-f0-9]{40}", 20, 6000, "ripemd-160"),
    R("sha224", r"[a-f0-9]{56}", 40, 1300, "raw-sha224"),
    R("sha256", r"[a-f0-9]{64}", 90, 1400, "raw-sha256"),
    R("sha3-256 / keccak-256", r"[a-f0-9]{64}", 40, 17400, "raw-sha3"),
    R("sha384", r"[a-f0-9]{96}", 50, 10800, "raw-sha384"),
    R("sha512", r"[a-f0-9]{128}", 80, 1700, "raw-sha512"),
    R("sha3-512 / whirlpool", r"[a-f0-9]{128}", 30, 17600, "raw-sha3"),
    R("crc32", r"[a-f0-9]{8}", 40, 11500, "crc32"),
    R("mysql323", r"[a-f0-9]{16}", 30, 200, "mysql"),
    R("sha1 (base64)", r"[A-Za-z0-9+/]{27}=", 60, None, None),
    R("sha256 (base64)", r"[A-Za-z0-9+/]{43}=", 60, None, None),
    R("md5 (base64)", r"[A-Za-z0-9+/]{22}==", 60, None, None),
    # not hashes, but people paste them anyway
    R("jwt (json web token)", r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", 100, 16500, None),
    R("uuid", r"[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", 100, None, None),
    R("bitcoin txid / block hash", r"0{8,}[a-f0-9]{56}|[a-f0-9]{64}", 10, None, None),
]


def identify(s: str) -> list[dict]:
    s = s.strip()
    hits = []
    for r in RULES:
        flags = re.I if r.pattern.startswith("[a-f0-9]") or "a-fA-F" in r.pattern else 0
        if re.fullmatch(r.pattern, s, flags):
            hits.append({"name": r.name, "hashcat": r.hashcat, "john": r.john, "score": r.score})
    if s.isupper() and hits and all(h["name"] in ("md5", "ntlm", "md4", "lm") for h in hits):
        # uppercase 32-hex is usually NTLM/LM dumps (secretsdump, pwdump)
        for h in hits:
            if h["name"] in ("ntlm", "lm"):
                h["score"] += 30
    return sorted(hits, key=lambda h: -h["score"])


def decode_hint(s: str) -> str | None:
    """If it looks like base64 text, show what it decodes to (often not a hash at all)."""
    if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s) or len(s) < 8:
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    if raw and all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode()
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hash-id", description="identify hash types")
    ap.add_argument("hashes", nargs="*", help="hashes (or pipe a file in)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)
    items = a.hashes or [l.strip() for l in sys.stdin if l.strip()]
    res = [{"input": h, "candidates": identify(h), "decodes_to": decode_hint(h)} for h in items]
    if a.json:
        print(json.dumps(res, indent=2)); return 0
    for r in res:
        print(f"\n{r['input'][:80]}{'…' if len(r['input']) > 80 else ''}")
        if not r["candidates"]:
            print("  unknown format")
        for i, c in enumerate(r["candidates"][:5]):
            tag = "  ← most likely" if i == 0 and len(r["candidates"]) > 1 else ""
            hc = f"hashcat -m {c['hashcat']}" if c["hashcat"] is not None else ""
            jn = f"john --format={c['john']}" if c["john"] else ""
            print(f"  {c['name']:<30}{hc:<20}{jn}{tag}")
        if r["decodes_to"]:
            print(f"  base64 → {r['decodes_to'][:70]!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
