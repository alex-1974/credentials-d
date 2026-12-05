// Qualification-only structural reader; deliberately not a production registry.
module manifest;
import std.file : read;
import std.json : parseJSON;
import std.exception : enforce;
import std.stdio : writeln;
import std.algorithm.comparison : cmp;

private ulong le(scope const(ubyte)[] b) @safe pure nothrow @nogc
{
    ulong n;
    foreach (i, v; b) n |= cast(ulong)v << (8*i);
    return n;
}
private bool nonzero(scope const(ubyte)[] b) @safe pure nothrow @nogc
{
    foreach (v; b) if (v) return true;
    return false;
}
private bool rpValid(scope const(ubyte)[] b) @safe pure nothrow @nogc
{
    if (!b.length || b.length > 253) return false;
    bool start = true, hyphen;
    foreach (v; b)
    {
        if (v == '.')
        {
            if (start || hyphen) return false;
            start = true; hyphen = false;
        }
        else if ((v >= 'a' && v <= 'z') || (v >= '0' && v <= '9'))
        { start = false; hyphen = false; }
        else if (v == '-' && !start) hyphen = true;
        else return false;
    }
    return !start && !hyphen;
}
private bool valid(scope const(ubyte)[] b) @safe pure nothrow @nogc
{
    if (b.length < 100 || b[0..8] != cast(const(ubyte)[])"CREDVLT2") return false;
    if (le(b[8..10]) != 2 || le(b[10..12]) != 1 || le(b[12..14]) != 1 ||
        le(b[14..16]) != 1 || le(b[96..100]) != 0 ||
        !nonzero(b[32..48]) || !nonzero(b[48..64]) || !le(b[64..72])) return false;
    auto nsLen = le(b[16..18]), count = le(b[18..20]), manifestLen = le(b[20..24]), cipherLen = le(b[24..32]);
    if (nsLen < 1 || nsLen > 96 || count < 1 || count > 16 ||
        manifestLen > 65536 || cipherLen < 24 || cipherLen > 16777232 ||
        100+nsLen+manifestLen+cipherLen != b.length) return false;
    size_t pos = 100 + cast(size_t)nsLen;
    auto ns = b[100..pos];
    if (!rpValid(ns)) return false;
    const end = pos + cast(size_t)manifestLen;
    size_t[16] credentialPos, credentialLen;
    ubyte[16] last;
    foreach (i; 0..cast(size_t)count)
    {
        if (end-pos < 212) return false;
        auto e = b[pos..end];
        auto len = le(e[0..4]);
        if (len < 212 || len > 1487 || len > e.length) return false;
        e = e[0..cast(size_t)len];
        auto id = e[4..20];
        if (!nonzero(id) || (i && cmp(last[], id) >= 0)) return false;
        last[] = id;
        if (le(e[20..22]) != 0xfffe || le(e[22..24]) != 1 ||
            le(e[24..26]) != 1 || le(e[26..28]) != 0 ||
            le(e[28..32]) < 1 || le(e[28..32]) > 10 ||
            le(e[32..40]) < 8388608 || le(e[32..40]) > 536870912) return false;
        auto bl = le(e[144..146]);
        if (bl < 18 || bl > 1293 || len != 194+bl) return false;
        auto binding = e[146..146+cast(size_t)bl];
        if (binding[0..8] != cast(const(ubyte)[])"FIDOVLT1" ||
            le(binding[8..10]) != 1 || binding[11] != 0 ||
            (binding[10] != 1 && binding[10] != 2)) return false;
        auto rp = le(binding[12..14]), cred = le(binding[14..16]);
        if (rp != ns.length || cred < 1 || cred > 1024 || 16+rp+cred != bl ||
            binding[16..16+cast(size_t)rp] != ns) return false;
        auto cp = pos+146+16+cast(size_t)rp;
        auto cl = cast(size_t)cred;
        foreach (j; 0..i)
            if (credentialLen[j] == cl &&
                b[credentialPos[j]..credentialPos[j]+cl] == b[cp..cp+cl]) return false;
        credentialPos[i] = cp; credentialLen[i] = cl;
        pos += cast(size_t)len;
    }
    return pos == end;
}

private ubyte[] unhex(string s)
{
    enforce(s.length % 2 == 0);
    auto b = new ubyte[s.length/2];
    foreach (i; 0..b.length)
    {
        uint v;
        foreach (c; s[2*i..2*i+2])
        {
            enforce((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
            v = v*16 + (c <= '9' ? c-'0' : c-'a'+10);
        }
        b[i] = cast(ubyte)v;
    }
    return b;
}
void main(string[] args)
{
    enforce(args.length == 2);
    auto root = parseJSON(cast(string)read(args[1], 1024*1024));
    size_t n, truncations, mutations;
    foreach (name, value; root["cases"].object)
    {
        auto b = unhex(value["image"].str);
        const expected = value["structural_accept"].boolean;
        enforce(valid(b) == expected, name);
        ++n;
        if (expected)
        {
            foreach (i; 0..b.length)
            {
                enforce(!valid(b[0..i]), "truncation accepted");
                ++truncations;
            }
            // All single-bit flips in flags, suite and method count
            // must reject: none may silently admit a weaker profile.
            foreach (offset; [8,9,10,11,12,13,14,15,18,19])
                foreach (bit; 0..8)
                {
                    b[offset] ^= cast(ubyte)(1u<<bit);
                    enforce(!valid(b), "header policy mutation accepted");
                    b[offset] ^= cast(ubyte)(1u<<bit);
                    ++mutations;
                }
        }
    }
    enforce(n == 19);
    writeln("Composite structural fixtures PASS: ",n,
        "; truncations: ",truncations,"; header mutations: ",mutations);
}
