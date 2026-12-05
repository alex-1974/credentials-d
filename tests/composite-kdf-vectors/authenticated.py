#!/usr/bin/env python3
"""Public synthetic AEAD review vectors. Not production enrollment or unlock."""
import ctypes as C
import ctypes.util
import json
import struct
from generate import context, derive
from manifest import NS, VAULT, GEN, binding, method, image

lib = C.CDLL(ctypes.util.find_library("sodium"))
lib.sodium_init.restype = C.c_int
if lib.sodium_init() < 0:
    raise RuntimeError("sodium initialization failed")
enc = lib.crypto_aead_xchacha20poly1305_ietf_encrypt
dec = lib.crypto_aead_xchacha20poly1305_ietf_decrypt
enc.argtypes = [C.c_void_p, C.POINTER(C.c_ulonglong), C.c_void_p,
                C.c_ulonglong, C.c_void_p, C.c_ulonglong, C.c_void_p,
                C.c_void_p, C.c_void_p]
dec.argtypes = [C.c_void_p, C.POINTER(C.c_ulonglong), C.c_void_p,
                C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_ulonglong,
                C.c_void_p, C.c_void_p]
enc.restype = dec.restype = C.c_int

def encrypt(plain, aad, nonce, key):
    assert len(key)==32 and len(nonce)==24
    out=C.create_string_buffer(len(plain)+16)
    n=C.c_ulonglong()
    if enc(out,C.byref(n),plain,len(plain),aad,len(aad),None,nonce,key)!=0:
        raise RuntimeError("encrypt failed")
    assert n.value==len(plain)+16
    return out.raw[:n.value]

def decrypt(cipher, aad, nonce, key):
    assert len(key)==32 and len(nonce)==24 and len(cipher)>=16
    out=C.create_string_buffer(len(cipher)-16)
    n=C.c_ulonglong()
    if dec(out,C.byref(n),None,cipher,len(cipher),aad,len(aad),nonce,key)!=0:
        return None
    assert n.value==len(cipher)-16
    return out.raw[:n.value]

def wrap_aad(entry):
    return (b"credentials-d:wrap:v2"+struct.pack("<4H",2,1,1,len(NS))
            +NS+VAULT+GEN+entry[:-48])

def make_entry(i,p,h,key):
    mid=bytes([i])*16
    bind=binding(b"synthetic-key-"+bytes([48+i]),i)
    entry=bytearray(method(mid,bind))
    # Distinct fixed values for reproducible synthetic vectors only.
    entry[40:64]=bytes([i+10])*24
    entry[64:80]=bytes([i+20])*16
    entry[80:112]=bytes([i+30])*32
    entry[112:144]=bytes([i+40])*32
    info=context(NS,VAULT,GEN,mid,i,bind)
    _,kek=derive(p,h,bytes(entry[112:144]),info)
    aad=wrap_aad(entry)
    entry[-48:]=encrypt(key,aad,bytes(entry[40:64]),kek)
    return bytes(entry)

def make_image(entries,plain,key):
    prefix=bytearray(image(entries)[:-24])
    struct.pack_into("<Q",prefix,24,len(plain)+16)
    prefix[72:96]=bytes([90])*24
    return bytes(prefix)+encrypt(plain,b"credentials-d:payload:v2"+prefix,
                                bytes(prefix[72:96]),key)

def open_fixture(blob,index,p,h):
    # This is a fixed-fixture authentication driver, not a general parser.
    # Structural admission is separately tested by manifest.d.
    if p is None or h is None or len(p)!=32 or len(h)!=32:
        return None
    if blob[14:16]!=b"\x01\x00":
        return None
    pos=100+len(NS)
    count=struct.unpack_from("<H",blob,18)[0]
    end=pos+struct.unpack_from("<I",blob,20)[0]
    entries=[]
    for _ in range(count):
        n=struct.unpack_from("<I",blob,pos)[0]
        if n<212 or pos+n>end:
            return None
        e=blob[pos:pos+n]
        if e[20:26]!=struct.pack("<3H",0xfffe,1,1):
            return None
        entries.append(e)
        pos+=n
    if pos!=end or not 0<=index<len(entries):
        return None
    e=entries[index]
    bind=e[146:-48]
    policy=bind[10]
    info=context(NS,blob[32:48],blob[48:64],e[4:20],policy,bind)
    _,kek=derive(p,h,e[112:144],info)
    # Use observed identity in AAD, not constants.
    aad=(b"credentials-d:wrap:v2"+blob[8:14]+blob[16:18]+NS+
         blob[32:64]+e[:-48])
    key=decrypt(e[-48:],aad,e[40:64],kek)
    if key is None:
        return None
    return decrypt(blob[end:],b"credentials-d:payload:v2"+blob[:end],blob[72:96],key)

def main():
    p1,p2=bytes(range(32)),bytes(range(96,128))
    h1,h2=bytes(range(32,64)),bytes(range(128,160))
    key=bytes(range(160,192))
    plain=b"PLD1"+struct.pack("<I",1)+bytes(range(16))+struct.pack("<I",4)+b"A\x00\xffB"
    a,b=make_entry(1,p1,h1,key),make_entry(2,p2,h2,key)
    blob=make_image([a,b],plain,key)
    assert open_fixture(blob,0,p1,h1)==plain
    assert open_fixture(blob,1,p2,h2)==plain
    for p,h in [(None,h1),(p1,None),(bytes(32),h1),(p1,bytes(32)),
                (p2,h1),(p1,h2),(h1,p1)]:
        assert open_fixture(blob,0,p,h) is None
    first=100+len(NS)
    second=first+len(a)
    for off in [14,32,48,64,72,first+40,first+64,first+80,
                first+112,first+146+16+len(NS),first+len(a)-1,
                second+len(b)-1,len(blob)-17,len(blob)-1]:
        changed=bytearray(blob)
        changed[off]^=1
        assert open_fixture(bytes(changed),0,p1,h1) is None,off
    swapped=bytearray(blob)
    swapped[first+len(a)-48:first+len(a)]=b[-48:]
    assert open_fixture(bytes(swapped),0,p1,h1) is None
    print(json.dumps({"candidate_only":True,"image":blob.hex(),
        "payload":plain.hex(),"p1":p1.hex(),"h1":h1.hex(),
        "p2":p2.hex(),"h2":h2.hex(),"wrap_aad_1":wrap_aad(a).hex(),
        "wrap_aad_2":wrap_aad(b).hex()},sort_keys=True,indent=2))

if __name__=="__main__":
    main()
