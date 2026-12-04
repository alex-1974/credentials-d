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

if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(image().hex())
    elif sys.argv[1:] == ["--authenticated"]:
        for name, value in authenticated().items():
            print(name, value.hex())
    else:
        raise SystemExit("usage: generate.py [--authenticated]")
