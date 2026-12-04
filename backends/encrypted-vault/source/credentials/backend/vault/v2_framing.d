/** Internal structural validator. Success does not authenticate any bytes. */
module credentials.backend.vault.v2_framing;

import credentials.backend.vault.suites : acceptsV2Suite, acceptsV2Protector;
import credentials.backend.vault.kdf_policy : KdfProfile, acceptsLegacyRead;

package(credentials.backend.vault):

enum size_t v2HeaderBytes = 100;
enum size_t v2PasswordEntryBytes = 128;
enum size_t v2MaxMethods = 16;
enum size_t v2MaxCipherBytes = 16 * 1024 * 1024 + 16;

struct V2Layout
{
    size_t namespaceLength;
    size_t methodCount;
    size_t manifestOffset;
    size_t payloadOffset;
    size_t payloadLength;
}

private ulong le(scope const(ubyte)[] bytes) @safe pure nothrow @nogc
{
    ulong result;
    foreach (i, b; bytes)
        result |= cast(ulong)b << (8 * i);
    return result;
}

private bool nonzero(scope const(ubyte)[] bytes) @safe pure nothrow @nogc
{
    foreach (b; bytes)
        if (b != 0) return true;
    return false;
}

private bool increasing(scope const(ubyte)[] a, scope const(ubyte)[] b)
    @safe pure nothrow @nogc
{
    foreach (i; 0 .. a.length)
    {
        if (a[i] < b[i]) return true;
        if (a[i] > b[i]) return false;
    }
    return false;
}

private bool canonicalNamespace(scope const(ubyte)[] bytes)
    @safe pure nothrow @nogc
{
    if (bytes.length == 0 || bytes.length > 96) return false;
    bool start = true, hyphen;
    foreach (b; bytes)
    {
        if (b == '.')
        {
            if (start || hyphen) return false;
            start = true;
            hyphen = false;
        }
        else if ((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9'))
        {
            start = false;
            hyphen = false;
        }
        else if (b == '-' && !start) hyphen = true;
        else return false;
    }
    return !start && !hyphen;
}

bool inspectV2Framing(scope const(ubyte)[] image, out V2Layout layout)
    @safe pure nothrow @nogc
{
    layout = V2Layout.init;
    if (image.length < v2HeaderBytes) return false;
    if (image[0 .. 8] != cast(const(ubyte)[]) "CREDVLT2") return false;
    if (!acceptsV2Suite(cast(ushort)le(image[8 .. 10]),
        cast(ushort)le(image[10 .. 12]), cast(ushort)le(image[12 .. 14])))
        return false;
    if (le(image[14 .. 16]) != 0 || le(image[96 .. 100]) != 0 ||
        !nonzero(image[32 .. 48]) || !nonzero(image[48 .. 64]) ||
        le(image[64 .. 72]) == 0) return false;
    const ns = cast(size_t)le(image[16 .. 18]);
    const count = cast(size_t)le(image[18 .. 20]);
    const manifest = le(image[20 .. 24]);
    const cipher = le(image[24 .. 32]);
    if (ns == 0 || ns > 96 || count == 0 || count > v2MaxMethods ||
        manifest != count * v2PasswordEntryBytes ||
        cipher < 24 || cipher > v2MaxCipherBytes) return false;
    const manifestOffset = v2HeaderBytes + ns;
    const payloadOffset = manifestOffset + cast(size_t)manifest;
    if (payloadOffset > image.length || cipher != image.length - payloadOffset)
        return false;
    if (!canonicalNamespace(image[v2HeaderBytes .. manifestOffset])) return false;
    foreach (i; 0 .. count)
    {
        const pos = manifestOffset + i * v2PasswordEntryBytes;
        const entry = image[pos .. pos + v2PasswordEntryBytes];
        if (le(entry[0 .. 4]) != v2PasswordEntryBytes ||
            !nonzero(entry[4 .. 20]) ||
            !acceptsV2Protector(cast(ushort)le(entry[20 .. 22]),
                cast(ushort)le(entry[22 .. 24]), cast(ushort)le(entry[24 .. 26])) ||
            le(entry[26 .. 28]) != 0 ||
            !acceptsLegacyRead(KdfProfile(cast(uint)le(entry[28 .. 32]), le(entry[32 .. 40]))))
            return false;
        if (i != 0 && !increasing(image[pos - v2PasswordEntryBytes + 4 ..
            pos - v2PasswordEntryBytes + 20], entry[4 .. 20])) return false;
    }
    layout = V2Layout(ns, count, manifestOffset, payloadOffset, cast(size_t)cipher);
    return true;
}

@("v2 framing rejects truncation and unknown fields without allocation")
unittest
{
    ubyte[253] image; // 100 + 1 + 128 + 24
    image[0 .. 8] = cast(const(ubyte)[]) "CREDVLT2";
    image[8] = 2; image[10] = 1; image[12] = 1;
    image[16] = 1; image[18] = 1; image[20] = 128; image[24] = 24;
    image[32] = 1; image[48] = 2; image[64] = 1; image[100] = 'a';
    image[101] = 128; image[105] = 1;
    image[121] = 1; image[123] = 1; image[125] = 1;
    image[129] = 3; image[135] = 0x80; // memory = 8 MiB
    V2Layout layout;
    assert(inspectV2Framing(image[], layout));
    assert(layout.payloadOffset == 229 && layout.payloadLength == 24);
    foreach (n; 0 .. image.length)
    {
        assert(!inspectV2Framing(image[0 .. n], layout));
        assert(layout == V2Layout.init);
    }
    foreach (offset; [8, 10, 12, 14, 18, 20, 24, 32, 48, 64, 96, 101, 105, 121, 123, 125, 129, 135])
    {
        auto changed = image;
        changed[offset] = 0;
        if (image[offset] == 0) changed[offset] = 1;
        assert(!inspectV2Framing(changed[], layout));
    }
}

@("independent two-method framing vector and canonical ordering")
unittest
{
    immutable ubyte[] golden = x"43524544564c5432020001000100000012000200000100001800000000000000565656565656565656565656565656564747474747474747474747474747474701000000000000004e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e000000006f72672e6578616d706c652e766563746f72800000000101010101010101010101010101010101000100010000000300000000000004000000000b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b151515151515151515151515151515151f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f800000000202020202020202020202020202020201000100010000000300000000000004000000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c16161616161616161616161616161616202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020000102030405060708090a0b0c0d0e0f1011121314151617";
    V2Layout layout;
    assert(inspectV2Framing(golden, layout));
    assert(layout == V2Layout(18, 2, 118, 374, 24));
    auto duplicate = golden.dup;
    duplicate[250 .. 266] = duplicate[122 .. 138];
    assert(!inspectV2Framing(duplicate, layout));
    auto reversed = golden.dup;
    reversed[118 .. 246] = golden[246 .. 374];
    reversed[246 .. 374] = golden[118 .. 246];
    assert(!inspectV2Framing(reversed, layout));
    auto trailing = golden.dup ~ cast(ubyte)0;
    assert(!inspectV2Framing(trailing, layout));
    auto badNamespace = golden.dup;
    badNamespace[100] = 'O';
    assert(!inspectV2Framing(badNamespace, layout));
}
