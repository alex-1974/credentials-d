// Qualification-only reader of public synthetic fixtures, not a production API.
module authenticated;
import std.file : read;
import std.json : parseJSON;
import std.exception : enforce;
import std.stdio : writeln;
extern(C) @nogc nothrow {
    int sodium_init();
    void sodium_memzero(void*, size_t);
    int crypto_kdf_hkdf_sha256_extract(ubyte*, const(ubyte)*, size_t, const(ubyte)*, size_t);
    int crypto_kdf_hkdf_sha256_expand(ubyte*, size_t, const(char)*, size_t, const(ubyte)*);
    int crypto_aead_xchacha20poly1305_ietf_decrypt(ubyte*, ulong*, ubyte*, const(ubyte)*, ulong,
        const(ubyte)*, ulong, const(ubyte)*, const(ubyte)*);
}
private ubyte[] unhex(string s) {
    enforce(s.length%2==0);
    auto b=new ubyte[s.length/2];
    foreach(i;0..b.length) {
        uint v;
        foreach(c;s[2*i..2*i+2]) {
            enforce((c>='0'&&c<='9')||(c>='a'&&c<='f'));
            v=v*16+(c<='9'?c-'0':c-'a'+10);
        }
        b[i]=cast(ubyte)v;
    }
    return b;
}
private ulong le(scope const(ubyte)[] b) @safe {
    ulong v;
    foreach(i,x;b) v|=cast(ulong)x<<(8*i);
    return v;
}
private ubyte[] u16(size_t n) @safe { return [cast(ubyte)n,cast(ubyte)(n>>8)]; }
private bool check(scope const(ubyte)[] blob, size_t index,
    scope const(ubyte)[] p, scope const(ubyte)[] h,
    scope const(ubyte)[] expected) @trusted {
    // The test driver is intentionally limited to the known two-entry fixture.
    if(p.length!=32||h.length!=32||blob.length<100||
       le(blob[14..16])!=1||le(blob[18..20])!=2||index>1) return false;
    auto nsLen=le(blob[16..18]), mLen=le(blob[20..24]);
    if(nsLen>96||mLen>65536||100+nsLen+mLen+16>blob.length) return false;
    auto ns=blob[100..100+cast(size_t)nsLen];
    size_t pos=100+cast(size_t)nsLen, end=pos+cast(size_t)mLen;
    const(ubyte)[] chosen;
    foreach(i;0..2) {
        if(end-pos<212) return false;
        auto len=le(blob[pos..pos+4]);
        if(len<212||len>end-pos) return false;
        auto e=blob[pos..pos+cast(size_t)len];
        if(le(e[20..22])!=0xfffe||le(e[22..24])!=1||le(e[24..26])!=1||
           le(e[144..146])+194!=len) return false;
        if(i==index) chosen=e;
        pos+=cast(size_t)len;
    }
    if(pos!=end||chosen.length<212||blob.length-end!=expected.length+16) return false;
    auto e=chosen, binding=e[146..$-48];
    auto info=cast(const(ubyte)[])"credentials-d:composite:kek:v2"~
        blob[8..14]~u16(1)~u16(ns.length)~ns~blob[32..64]~e[4..20]~
        u16(binding[10])~u16(binding.length)~binding;
    auto aad=cast(const(ubyte)[])"credentials-d:wrap:v2"~
        blob[8..14]~blob[16..18]~ns~blob[32..64]~e[0..$-48];
    auto payloadAAD=cast(const(ubyte)[])"credentials-d:payload:v2"~blob[0..end];
    ubyte[64] ikm;
    ubyte[32] prk,kek,key;
    auto plain=new ubyte[expected.length];
    scope(exit) {
        sodium_memzero(ikm.ptr,ikm.length); sodium_memzero(prk.ptr,prk.length);
        sodium_memzero(kek.ptr,kek.length); sodium_memzero(key.ptr,key.length);
        sodium_memzero(plain.ptr,plain.length);
    }
    ikm[0..32]=p; ikm[32..64]=h;
    if(crypto_kdf_hkdf_sha256_extract(prk.ptr,e[112..144].ptr,32,ikm.ptr,64)!=0||
       crypto_kdf_hkdf_sha256_expand(kek.ptr,32,cast(const(char)*)info.ptr,info.length,prk.ptr)!=0) return false;
    ulong n;
    if(crypto_aead_xchacha20poly1305_ietf_decrypt(key.ptr,&n,null,e[$-48..$].ptr,48,
        aad.ptr,aad.length,e[40..64].ptr,kek.ptr)!=0||n!=32) return false;
    if(crypto_aead_xchacha20poly1305_ietf_decrypt(plain.ptr,&n,null,blob[end..$].ptr,blob.length-end,
        payloadAAD.ptr,payloadAAD.length,blob[72..96].ptr,key.ptr)!=0||n!=expected.length) return false;
    return plain==expected;
}
void main(string[] args) {
    enforce(args.length==2&&sodium_init()>=0);
    auto j=parseJSON(cast(string)read(args[1],1024*1024));
    auto b=unhex(j["image"].str), plain=unhex(j["payload"].str);
    auto p=unhex(j["p1"].str),h=unhex(j["h1"].str),p2=unhex(j["p2"].str),h2=unhex(j["h2"].str);
    enforce(check(b,0,p,h,plain)); enforce(check(b,1,p2,h2,plain));
    enforce(!check(b,0,null,h,plain)); enforce(!check(b,0,p,null,plain));
    enforce(!check(b,0,new ubyte[32],h,plain)); enforce(!check(b,0,p,new ubyte[32],plain));
    enforce(!check(b,0,p2,h,plain)); enforce(!check(b,0,p,h2,plain)); enforce(!check(b,0,h,p,plain));
    size_t first=100+cast(size_t)le(b[16..18]), second=first+cast(size_t)le(b[first..first+4]);
    size_t secondEnd=second+cast(size_t)le(b[second..second+4]);
    foreach(off; [cast(size_t)14,32,48,64,72,first+40,first+64,first+80,first+112,
        first+146+16+cast(size_t)le(b[16..18]),second-1,secondEnd-1,b.length-17,b.length-1]) {
        b[off]^=1; enforce(!check(b,0,p,h,plain),"mutation accepted"); b[off]^=1;
    }
    auto swap=b.dup; swap[second-48..second]=b[secondEnd-48..secondEnd];
    enforce(!check(swap,0,p,h,plain));
    writeln("Composite authenticated D fixtures PASS: 24");
}
