#!/usr/bin/env python3
"""Independent framing reference using Python struct, not D codec code.
Only synthetic bytes; ciphertext fields are placeholders, not AEAD vectors.
"""
import struct
import pathlib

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

if __name__ == "__main__":
    print(image().hex())
