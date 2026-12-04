import hashlib

from hash_id import decode_hint, identify


def top(s):
    return identify(s)[0]["name"]


def test_hex_lengths():
    assert top(hashlib.md5(b"x").hexdigest()) == "md5"
    assert top(hashlib.sha1(b"x").hexdigest()) == "sha1"
    assert top(hashlib.sha256(b"x").hexdigest()) == "sha256"
    assert top(hashlib.sha512(b"x").hexdigest()) == "sha512"


def test_uppercase_32_hex_prefers_ntlm():
    assert top("8846F7EAEE8FB117AD06BDD830B7586C") == "ntlm"


def test_modular_crypt():
    assert top("$2b$12$KIXQJ0Vb0cG6rBUZ5tQ1uOq6j2uIvJ8k8m1fM9yV0bqQKJx6Gc1Hm") == "bcrypt"
    assert top("$1$abc$CXmTnyJ6bSHeh0z3m1vyx/") == "md5crypt"
    assert top("$P$B12345678901234567890123456789A") == "phpass (wordpress / phpbb)"
    assert top("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG") == "argon2"


def test_tokens():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc_DEF-123"
    assert top(jwt) == "jwt (json web token)"
    assert top("123e4567-e89b-12d3-a456-426614174000") == "uuid"


def test_unknown():
    assert identify("hello world") == []


def test_decode_hint():
    assert decode_hint("aGVsbG8gd29ybGQ=") == "hello world"
    assert decode_hint(hashlib.md5(b"x").hexdigest()) is None
