#!/usr/bin/env python3
"""Independent framing reference using Python struct, not D codec code.
Default mode emits structural placeholders; --authenticated emits real AEAD vectors.
"""
import struct
import ctypes as C
import ctypes.util
import sys

def image(namespace=b"org.example.vector", ids=(1, 2)):
    entries = []
    for i in ids:
        entries.append(struct.pack("<I16sHHHHIQ24s", 128, bytes([i])*16,
                                   1, 1, 1, 0, 3, 64*1024*1024, bytes([i+10])*24)
                       + bytes([i+20])*16 + bytes([i+30])*48)
    manifest = b"".join(entries)
    payload = bytes(range(24))
    header = struct.pack("<8sHHHHHHIQ16s16sQ24sI", b"CREDVLT2", 2, 1, 1, 0,
                         len(namespace), len(ids), len(manifest), len(payload),
                         b"V"*16, b"G"*16, 1, b"N"*24, 0)
    assert len(header) == 100
    return header + namespace + manifest + payload

def authenticated():
    # Fixed public test material ONLY. Never reuse these nonces/keys in production.
    lib = C.CDLL(ctypes.util.find_library("sodium"))
    if lib.sodium_init() < 0:
        raise RuntimeError("sodium_init failed")
    encrypt = lib.crypto_aead_xchacha20poly1305_ietf_encrypt
    encrypt.argtypes = [C.c_void_p, C.POINTER(C.c_ulonglong), C.c_void_p,
                        C.c_ulonglong, C.c_void_p, C.c_ulonglong,
                        C.c_void_p, C.c_void_p, C.c_void_p]
    encrypt.restype = C.c_int
    pwhash = lib.crypto_pwhash
    pwhash.argtypes = [C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_ulonglong,
                       C.c_void_p, C.c_ulonglong, C.c_size_t, C.c_int]
    pwhash.restype = C.c_int
    def seal(message, aad, nonce, key):
        out = C.create_string_buffer(len(message)+16)
        n = C.c_ulonglong()
        if encrypt(out, C.byref(n), message, len(message), aad, len(aad),
                   None, nonce, key) != 0 or n.value != len(message)+16:
            raise RuntimeError("AEAD failed")
        return out.raw
    frame = bytearray(image())
    key = bytes(range(32))
    vectors = {}
    for i, password in enumerate((b"public-vector-a", b"public-vector-b")):
        pos = 118 + i*128
        desc = bytes(frame[pos:pos+80])
        aad = b"credentials-d:wrap:v2" + frame[8:14] + frame[16:18] + frame[100:118] + frame[32:64] + desc
        kek = C.create_string_buffer(32)
        if pwhash(kek, 32, password, len(password), desc[64:80],
                  3, 64*1024*1024, 2) != 0:
            raise RuntimeError("Argon2id failed")
        frame[pos+80:pos+128] = seal(key, aad, desc[40:64], kek.raw)
        vectors[f"wrap-aad-{i}"] = bytes(aad)
    plaintext = b"PLD1" + struct.pack("<I", 1) + bytes(range(16)) + struct.pack("<I", 4) + bytes([0x41, 0, 0xff, 0x42])
    struct.pack_into("<Q", frame, 24, len(plaintext)+16)
    prefix = bytes(frame[:374])
    aad = b"credentials-d:payload:v2" + prefix
    vectors["payload-aad"] = aad
    vectors["authenticated"] = prefix + seal(plaintext, aad, prefix[72:96], key)
    vectors["plaintext"] = plaintext
    return vectors

def verify_writer(path):
    # Independent decoder for the single-method writer qualification case.
    from pathlib import Path
    raw = Path(path).read_bytes()
    h = struct.unpack_from("<8sHHHHHHIQ16s16sQ24sI", raw)
    magic, version, suite, codec, flags, n, count, m, c, vid, gen, rev, nonce, reserved = h
    if (magic, version, suite, codec, flags, count, m, rev, reserved) != (b"CREDVLT2", 2, 1, 1, 0, 1, 128, 1, 0):
        raise ValueError("unexpected header")
    ns = raw[100:100+n]
    if ns != b"org.example.writer" or vid != b"B"*16 or not any(gen) or len(raw) != 100+n+m+c:
        raise ValueError("identity or length mismatch")
    entry = raw[100+n:100+n+m]
    length, mid, kind, revision, kdf, flags, ops, mem, wn = struct.unpack_from("<I16sHHHHIQ24s", entry)
    if (length, kind, revision, kdf, flags, ops, mem) != (128, 1, 1, 1, 0, 3, 64*1024*1024) or not any(mid):
        raise ValueError("unexpected method")
    lib = C.CDLL(ctypes.util.find_library("sodium"))
    if lib.sodium_init() < 0:
        raise RuntimeError("sodium_init failed")
    pwhash = lib.crypto_pwhash
    pwhash.argtypes = [C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_ulonglong, C.c_size_t, C.c_int]
    pwhash.restype = C.c_int
    decrypt = lib.crypto_aead_xchacha20poly1305_ietf_decrypt
    decrypt.argtypes = [C.c_void_p, C.POINTER(C.c_ulonglong), C.c_void_p, C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_void_p]
    decrypt.restype = C.c_int
    def open_aead(cipher, aad, nonce, key):
        if len(cipher) < 16:
            raise ValueError("short ciphertext")
        out = C.create_string_buffer(len(cipher)-16)
        actual = C.c_ulonglong()
        if decrypt(out, C.byref(actual), None, cipher, len(cipher), aad, len(aad), nonce, key) != 0 or actual.value != len(cipher)-16:
            raise ValueError("authentication failed")
        return out.raw
    password = b"public-writer-password"
    kek = C.create_string_buffer(32)
    if pwhash(kek, 32, password, len(password), entry[64:80], ops, mem, 2) != 0:
        raise RuntimeError("KDF failed")
    wrap = b"credentials-d:wrap:v2" + raw[8:14] + raw[16:18] + ns + vid + gen + entry[:80]
    key = open_aead(entry[80:], wrap, wn, kek.raw)
    pos = 100+n+m
    plain = open_aead(raw[pos:], b"credentials-d:payload:v2"+raw[:pos], nonce, key)
    expected = bytes.fromhex("504c443101000000000102030405060708090a0b0c0d0e0f040000004100ff42")
    if plain != expected:
        raise ValueError("payload mismatch")
    print("Python v2 writer interoperability PASS")

if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(image().hex())
    elif sys.argv[1:] == ["--authenticated"]:
        for name, value in authenticated().items():
            print(name, value.hex())
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-writer":
        verify_writer(sys.argv[2])
    else:
        raise SystemExit("usage: generate.py [--authenticated | --verify-writer path]")
