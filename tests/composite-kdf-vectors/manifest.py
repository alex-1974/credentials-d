#!/usr/bin/env python3
"""Independent structural review fixtures. Not an admitted format or production parser."""
import json
import struct
from generate import context, derive

NS = b"org.example.composite"
VAULT = bytes(range(1, 17))
GEN = bytes(range(17, 33))
# Reserved for this test generator only; not an assigned protector ID.
COMPOSITE = 0xfffe

def binding(credential, policy=1, rp=NS):
    return struct.pack("<8sHBBHH", b"FIDOVLT1", 1, policy, 0,
                       len(rp), len(credential)) + rp + credential

def method(mid, bind, kind=COMPOSITE, revision=1):
    return (struct.pack("<I16sHHHHIQ24s", 194+len(bind), mid, kind,
                        revision, 1, 0, 3, 64*1024*1024, bytes(range(24))) +
            bytes(range(16)) + bytes(range(32)) + bytes(range(64,96)) +
            struct.pack("<H", len(bind)) + bind + bytes(48))

def password(mid):
    return (struct.pack("<I16sHHHHIQ24s",128,mid,1,1,1,0,3,
                        64*1024*1024,bytes(24))+bytes(16)+bytes(48))

def image(entries, flags=1):
    manifest = b"".join(entries)
    return (struct.pack("<8sHHHHHHIQ16s16sQ24sI",b"CREDVLT2",2,1,1,flags,
                        len(NS),len(entries),len(manifest),24,VAULT,GEN,1,
                        bytes(24),0)+NS+manifest+bytes(24))

def main():
    a,b = bytes([1])*16,bytes([2])*16
    ba,bb = binding(b"credential-A"),binding(b"credential-B",2)
    ma,mb = method(a,ba),method(b,bb)
    assert len(ma)==194+len(ba)
    assert len(ba)==16+len(NS)+len(b"credential-A")
    good=image([ma,mb])
    assert len(good)==100+len(NS)+len(ma)+len(mb)+24
    cases={
        "touch":(True,image([ma])),
        "verified":(True,image([mb])),
        "backup":(True,good),
        "password_alternative":(False,image([ma,password(b)])),
        "hardware_alternative":(False,image([ma,method(b,bb,kind=0xfffd)])),
        "duplicate_method":(False,image([ma,method(a,bb)])),
        "duplicate_credential":(False,image([ma,method(b,ba)])),
        "duplicate_credential_other_uv":(False,image([ma,method(b,binding(b"credential-A",2))])),
        "unsorted":(False,image([mb,ma])),
        "unknown_revision":(False,image([method(a,ba,revision=2)])),
        "wrong_rp":(False,image([method(a,binding(b"credential-A",rp=b"org.example.other"))])),
        "unknown_uv":(False,image([method(a,binding(b"credential-A",3))])),
        "empty_credential":(False,image([method(a,binding(b""))])),
        "oversized_credential":(False,image([method(a,binding(b"x"*1025))])),
        "unknown_flags":(False,image([ma],flags=3)),
        "password_flags":(False,image([ma],flags=0)),
        "truncated":(False,good[:-1]),
        "trailing":(False,good+b"\x00"),
        "wrong_binding_length":(False,image([ma[:144]+struct.pack("<H",len(ba)+1)+ma[146:]])),
    }
    # The ciphertext fields are placeholders: accepted means structurally
    # valid under the proposed policy, NEVER an authenticated unlock.
    info=context(NS,VAULT,GEN,a,1,ba)
    prk,kek=derive(bytes(range(32)),bytes(range(32,64)),bytes(range(64,96)),info)
    wrap_aad=b"credentials-d:wrap:v2"+struct.pack("<4H",2,1,1,len(NS))+NS+VAULT+GEN+ma[:-48]
    print(json.dumps({"candidate_only":True,"test_protector_id":COMPOSITE,
        "binding":ba.hex(),"info":info.hex(),"prk":prk.hex(),"kek":kek.hex(),
        "wrap_aad":wrap_aad.hex(),"payload_aad":(b"credentials-d:payload:v2"+good[:-24]).hex(),
        "cases":{k:{"structural_accept":v[0],"image":v[1].hex()} for k,v in cases.items()}},
        indent=2,sort_keys=True))

if __name__=="__main__":
    main()
