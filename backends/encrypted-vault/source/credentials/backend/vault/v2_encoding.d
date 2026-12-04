/** Internal candidate encoding. No encryption or authorization. */
module credentials.backend.vault.v2_encoding;

import credentials.backend.vault.v2_framing :
    V2Layout, inspectV2Framing, v2HeaderBytes, v2PasswordEntryBytes,
    v2MaxMethods, v2MaxCipherBytes;
import credentials.backend.vault.suites :
    vaultV2Version, xchacha20Poly1305IetfId, payloadPld1Id,
    passwordProtectorId, passwordProtectorVersion, argon2id13Id;
import credentials.backend.vault.kdf_policy : KdfProfile, structurallyValid;

package(credentials.backend.vault):

struct V2PasswordMethod
{
    ubyte[16] id;
    KdfProfile profile;
    ubyte[24] nonce;
    ubyte[16] salt;
    ubyte[48] wrappedKey;
}

struct V2Identity
{
    ubyte[16] vaultId;
    ubyte[16] generation;
    ulong policyRevision;
}

private void putLE(scope ubyte[] dest, ulong value) @safe pure nothrow @nogc
{
    foreach (ref b; dest)
    {
        b = cast(ubyte)value;
        value >>= 8;
    }
}

private ubyte[80] descriptor(scope const ref V2PasswordMethod method)
    @safe pure nothrow @nogc
{
    ubyte[80] result;
    putLE(result[0 .. 4], v2PasswordEntryBytes);
    result[4 .. 20] = method.id[];
    putLE(result[20 .. 22], passwordProtectorId);
    putLE(result[22 .. 24], passwordProtectorVersion);
    putLE(result[24 .. 26], argon2id13Id);
    putLE(result[28 .. 32], method.profile.ops);
    putLE(result[32 .. 40], method.profile.memory);
    result[40 .. 64] = method.nonce[];
    result[64 .. 80] = method.salt[];
    return result;
}

// Caller supplies ciphertext and methods in canonical ID order. No sorting
// or normalization of invalid input. No plaintext or key bytes accepted.
bool encodeV2Image(scope const(ubyte)[] ns, scope const ref V2Identity identity,
    scope const ubyte[24] payloadNonce, scope const V2PasswordMethod[] methods,
    scope const(ubyte)[] ciphertext, out ubyte[] image) @safe
{
    image = null;
    if (ns.length == 0 || ns.length > 96 ||
        methods.length == 0 || methods.length > v2MaxMethods ||
        ciphertext.length < 24 || ciphertext.length > v2MaxCipherBytes)
        return false;
    const manifestBytes = methods.length * v2PasswordEntryBytes;
    const start = v2HeaderBytes + ns.length;
    const payload = start + manifestBytes;
    auto candidate = new ubyte[payload + ciphertext.length];
    candidate[0 .. 8] = cast(const(ubyte)[]) "CREDVLT2";
    putLE(candidate[8 .. 10], vaultV2Version);
    putLE(candidate[10 .. 12], xchacha20Poly1305IetfId);
    putLE(candidate[12 .. 14], payloadPld1Id);
    putLE(candidate[16 .. 18], ns.length);
    putLE(candidate[18 .. 20], methods.length);
    putLE(candidate[20 .. 24], manifestBytes);
    putLE(candidate[24 .. 32], ciphertext.length);
    candidate[32 .. 48] = identity.vaultId[];
    candidate[48 .. 64] = identity.generation[];
    putLE(candidate[64 .. 72], identity.policyRevision);
    candidate[72 .. 96] = payloadNonce[];
    candidate[v2HeaderBytes .. start] = ns;
    foreach (i, ref method; methods)
    {
        const pos = start + i * v2PasswordEntryBytes;
        auto d = descriptor(method);
        candidate[pos .. pos + 80] = d[];
        candidate[pos + 80 .. pos + 128] = method.wrappedKey[];
    }
    candidate[payload .. $] = ciphertext;
    V2Layout layout;
    if (!inspectV2Framing(candidate, layout)) return false;
    image = candidate;
    return true;
}

// The input must pass framing; offsets are never caller-supplied.
bool buildV2WrapAAD(scope const(ubyte)[] image, size_t index,
    out ubyte[] aad) @safe
{
    aad = null;
    V2Layout layout;
    if (!inspectV2Framing(image, layout) || index >= layout.methodCount)
        return false;
    const pos = layout.manifestOffset + index * v2PasswordEntryBytes;
    const domain = cast(const(ubyte)[]) "credentials-d:wrap:v2";
    auto bytes = new ubyte[domain.length + 8 + layout.namespaceLength + 32 + 80];
    size_t cursor = domain.length;
    bytes[0 .. cursor] = domain;
    bytes[cursor .. cursor + 6] = image[8 .. 14];
    cursor += 6;
    bytes[cursor .. cursor + 2] = image[16 .. 18];
    cursor += 2;
    bytes[cursor .. cursor + layout.namespaceLength] = image[v2HeaderBytes .. layout.manifestOffset];
    cursor += layout.namespaceLength;
    bytes[cursor .. cursor + 32] = image[32 .. 64];
    cursor += 32;
    bytes[cursor .. cursor + 80] = image[pos .. pos + 80];
    aad = bytes;
    return true;
}

bool buildV2PayloadAAD(scope const(ubyte)[] image, out ubyte[] aad) @safe
{
    aad = null;
    V2Layout layout;
    if (!inspectV2Framing(image, layout)) return false;
    const domain = cast(const(ubyte)[]) "credentials-d:payload:v2";
    auto bytes = new ubyte[domain.length + layout.payloadOffset];
    bytes[0 .. domain.length] = domain;
    bytes[domain.length .. $] = image[0 .. layout.payloadOffset];
    aad = bytes;
    return true;
}

@("canonical candidate encoder and AAD boundaries")
unittest
{
    V2Identity id;
    id.vaultId[] = 'V';
    id.generation[] = 'G';
    id.policyRevision = 1;
    ubyte[24] nonce;
    nonce[] = 'N';
    V2PasswordMethod[2] methods;
    foreach (i, ref m; methods)
    {
        m.id[] = cast(ubyte)(i + 1);
        m.profile = KdfProfile(3, 64 * 1024 * 1024);
        m.nonce[] = cast(ubyte)(i + 11);
        m.salt[] = cast(ubyte)(i + 21);
        m.wrappedKey[] = cast(ubyte)(i + 31);
    }
    ubyte[24] cipher;
    foreach (i, ref b; cipher) b = cast(ubyte)i;
    ubyte[] image, wrap, payload;
    assert(encodeV2Image(cast(const(ubyte)[]) "org.example.vector", id, nonce, methods[], cipher[], image));
    assert(image.length == 398);
    assert(buildV2WrapAAD(image, 0, wrap));
    assert(wrap.length == 21 + 8 + 18 + 32 + 80);
    assert(buildV2PayloadAAD(image, payload));
    assert(payload[24 .. $] == image[0 .. 374]);
    assert(!buildV2WrapAAD(image, 2, wrap) && wrap is null);
    methods[1].id = methods[0].id;
    assert(!encodeV2Image(cast(const(ubyte)[]) "org.example.vector", id, nonce, methods[], cipher[], image));
    assert(image is null);
}
