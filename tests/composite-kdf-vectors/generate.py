#!/usr/bin/env python3
"""Synthetic review vectors only; no production cryptographic implementation."""
import hashlib
import hmac
import json
import struct

def derive(p, h, salt, info):
    if len(p) != 32 or len(h) != 32 or len(salt) != 32:
        raise ValueError("fixed factor and salt lengths required")
    prk = hmac.digest(salt, p + h, "sha256")
    return prk, hmac.digest(prk, info + b"\x01", "sha256")

def context(ns, vault, generation, method, policy, binding):
    assert 1 <= len(ns) <= 96 and 1 <= len(binding) <= 4096
    assert len(vault) == len(generation) == len(method) == 16
    assert policy in (1, 2)
    return (b"credentials-d:composite:kek:v2" +
            struct.pack("<5H", 2, 1, 1, 1, len(ns)) + ns +
            vault + generation + method +
            struct.pack("<2H", policy, len(binding)) + binding)

def main():
    # RFC 5869 Appendix A.1, independent reference sanity check.
    prk = hmac.digest(bytes(range(13)), b"\x0b" * 22, "sha256")
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    info = bytes(range(0xf0, 0xfa))
    t1 = hmac.digest(prk, info + b"\x01", "sha256")
    t2 = hmac.digest(prk, t1 + info + b"\x02", "sha256")
    assert (t1+t2)[:42].hex() == ("3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    p, h, salt = bytes(range(32)), bytes(range(32,64)), bytes(range(64,96))
    args = [b"org.example.composite", bytes(range(16)), bytes(range(16,32)),
            bytes(range(32,48)), 1, b"synthetic-binding-not-wire-format"]
    info = context(*args)
    prk, kek = derive(p,h,salt,info)
    for a,b in [(bytes(32),h),(p,bytes(32)),(h,p)]:
        assert derive(a,b,salt,info)[1] != kek
    for i, replacement in enumerate([b"org.example.other", b"v"*16, b"g"*16,
                                     b"m"*16, 2, b"other-binding"]):
        changed = args.copy()
        changed[i] = replacement
        assert derive(p,h,salt,context(*changed))[1] != kek
    assert derive(p,h,b"s"*32,info)[1] != kek
    print(json.dumps({k:v.hex() for k,v in dict(p=p,h=h,salt=salt,info=info,prk=prk,kek=kek).items()}, indent=2))

if __name__ == "__main__":
    main()
