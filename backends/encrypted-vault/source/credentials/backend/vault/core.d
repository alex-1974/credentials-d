/**
 * Bounded in-memory encrypted-vault format and cryptographic core.
 *
 * No filesystem persistence lives in this module.
 */
module credentials.backend.vault.core;

import credentials.backend.vault.sodium;
import credentials.backend.vault.kdf_policy : KdfProfile, legacyWriteProfile, acceptsLegacyRead, tryAdmitKdf, releaseKdf;
import credentials.backend.vault.suites : legacyVaultVersion, argon2id13Id, acceptsLegacyVault;
import credentials.backend.vault.session : VaultSession;
import credentials.namespace : CredentialNamespace;
import credentials.secret : SecretBuffer;
import credentials.store : SecretCallback;

enum VaultCoreStatus
{
    ok,
    notFound,
    locked,
    unavailable,
    permissionDenied,
    tooLarge,
    corruptData,
    invalidInput,
    backendFailure
}

private:
enum ushort formatVersion = legacyVaultVersion;
enum ushort kdfArgon2id = argon2id13Id;
enum uint defaultOps = legacyWriteProfile.ops;
enum ulong defaultMemBytes = legacyWriteProfile.memory;
enum size_t maxRecords = 4096;
enum size_t maxSecretBytes = 64 * 1024;
enum size_t maxPayloadBytes = 16 * 1024 * 1024;
enum size_t fixedHeaderBytes =
    8 + 2 + 2 + 2 + 2 + 4 + 8 +
    pwhashSaltBytes + 16 + xNonceBytes +
    (vaultKeyBytes + aeadTagBytes) +
    xNonceBytes + 8;

enum ubyte[8] vaultMagic =
    ['C','R','E','D','V','L','T','1'];
enum ubyte[4] payloadMagic = ['P','L','D','1'];

struct HeaderView
{
    uint ops;
    ulong memBytes;
    ubyte[pwhashSaltBytes] salt;
    ubyte[16] vaultId;
    ubyte[xNonceBytes] wrapNonce;
    ubyte[vaultKeyBytes + aeadTagBytes] wrappedKey;
    ubyte[xNonceBytes] payloadNonce;
    size_t payloadCipherOffset;
    size_t payloadCipherLength;
}

struct RecordView
{
    ubyte[16] id;
    size_t secretOffset;
    size_t secretLength;
}

struct Reader
{
    const(ubyte)[] data;
    size_t pos;

    bool canRead(size_t count) const scope
        @nogc nothrow pure @safe
    {
        return pos <= data.length && count <= data.length - pos;
    }

    bool skip(size_t count) scope
        @nogc nothrow @safe
    {
        if (!canRead(count))
            return false;

        pos += count;
        return true;
    }

    bool expect(scope const(ubyte)[] expected) scope
        @nogc nothrow @safe
    {
        if (!canRead(expected.length))
            return false;

        foreach (i, value; expected)
            if (data[pos + i] != value)
                return false;

        pos += expected.length;
        return true;
    }

    bool readFixed(size_t N)(ref ubyte[N] destination) scope
        @nogc nothrow @safe
    {
        if (!canRead(N))
            return false;

        foreach (i; 0 .. N)
            destination[i] = data[pos + i];

        pos += N;
        return true;
    }

    bool readNamespace(
        size_t count,
        string expected,
        out bool matches
    ) scope @nogc nothrow @safe
    {
        matches = false;

        if (!canRead(count))
            return false;

        if (count == 0 || count > 96)
            return false;

        bool segmentStart = true;
        bool previousHyphen;

        foreach (i; 0 .. count)
        {
            const c = data[pos + i];

            if (c == '.')
            {
                if (segmentStart || previousHyphen)
                    return false;
                segmentStart = true;
                previousHyphen = false;
                continue;
            }

            const alnum =
                (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9');

            if (alnum)
            {
                segmentStart = false;
                previousHyphen = false;
                continue;
            }

            if (c == '-')
            {
                if (segmentStart)
                    return false;
                previousHyphen = true;
                continue;
            }

            return false;
        }

        if (segmentStart || previousHyphen)
            return false;

        matches = count == expected.length;

        if (matches)
        {
            foreach (i, char ch; expected)
            {
                if (data[pos + i] != cast(ubyte) ch)
                {
                    matches = false;
                    break;
                }
            }
        }

        pos += count;
        return true;
    }

    bool readU16(out ushort value) scope
        @nogc nothrow @safe
    {
        value = 0;
        if (!canRead(2))
            return false;

        value = cast(ushort)(
            cast(ushort)data[pos] |
            (cast(ushort)data[pos + 1] << 8)
        );
        pos += 2;
        return true;
    }

    bool readU32(out uint value) scope
        @nogc nothrow @safe
    {
        value = 0;
        if (!canRead(4))
            return false;

        value =
            cast(uint)data[pos] |
            (cast(uint)data[pos + 1] << 8) |
            (cast(uint)data[pos + 2] << 16) |
            (cast(uint)data[pos + 3] << 24);
        pos += 4;
        return true;
    }

    bool readU64(out ulong value) scope
        @nogc nothrow @safe
    {
        value = 0;
        if (!canRead(8))
            return false;

        foreach (i; 0 .. 8)
            value |= cast(ulong)data[pos + i] << (8 * i);

        pos += 8;
        return true;
    }
}

struct Writer
{
    ubyte[] data;
    size_t pos;

    bool put(scope const(ubyte)[] bytes) @safe
    {
        if (pos > data.length || bytes.length > data.length - pos)
            return false;
        data[pos .. pos + bytes.length] = bytes[];
        pos += bytes.length;
        return true;
    }

    bool putAscii(string text) @safe
    {
        if (pos > data.length || text.length > data.length - pos)
            return false;

        foreach (char ch; text)
            data[pos++] = cast(ubyte) ch;

        return true;
    }

    bool putU16(ushort value) @safe
    {
        ubyte[2] b = [
            cast(ubyte)value,
            cast(ubyte)(value >> 8)
        ];
        return put(b[]);
    }

    bool putU32(uint value) @safe
    {
        ubyte[4] b = [
            cast(ubyte)value,
            cast(ubyte)(value >> 8),
            cast(ubyte)(value >> 16),
            cast(ubyte)(value >> 24)
        ];
        return put(b[]);
    }

    bool putU64(ulong value) @safe
    {
        ubyte[8] b;
        foreach (i; 0 .. 8)
            b[i] = cast(ubyte)(value >> (8 * i));
        return put(b[]);
    }
}

bool validNamespaceBytes(scope const(ubyte)[] text)
    @nogc nothrow @safe
{
    if (text.length == 0 || text.length > 96)
        return false;

    bool segmentStart = true;
    bool previousHyphen;

    foreach (ubyte c; text)
    {
        if (c == '.')
        {
            if (segmentStart || previousHyphen)
                return false;
            segmentStart = true;
            previousHyphen = false;
            continue;
        }

        const alnum =
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9');

        if (alnum)
        {
            segmentStart = false;
            previousHyphen = false;
            continue;
        }

        if (c == '-')
        {
            if (segmentStart)
                return false;
            previousHyphen = true;
            continue;
        }

        return false;
    }

    return !segmentStart && !previousHyphen;
}

bool validKdf(uint ops, ulong memBytes) @nogc nothrow @safe
{
    return acceptsLegacyRead(KdfProfile(ops, memBytes));
}

VaultCoreStatus parseHeader(
    scope const(ubyte)[] image,
    CredentialNamespace expectedNamespace,
    out HeaderView header
) @safe
{
    header = HeaderView.init;

    if (!expectedNamespace.valid)
        return VaultCoreStatus.invalidInput;

    if (image.length < fixedHeaderBytes + 1 + aeadTagBytes)
        return VaultCoreStatus.corruptData;

    Reader r = Reader(image, 0);

    if (!r.expect(vaultMagic[]))
        return VaultCoreStatus.corruptData;

    ushort version_;
    ushort namespaceLength;
    ushort kdf;
    ushort reserved;

    if (!r.readU16(version_) ||
        !r.readU16(namespaceLength) ||
        !r.readU16(kdf) ||
        !r.readU16(reserved) ||
        !r.readU32(header.ops) ||
        !r.readU64(header.memBytes))
        return VaultCoreStatus.corruptData;

    if (!acceptsLegacyVault(version_, kdf) ||
        reserved != 0)
        return VaultCoreStatus.corruptData;

    // Hostile KDF parameters are rejected before any Argon2 invocation.
    if (!validKdf(header.ops, header.memBytes))
        return VaultCoreStatus.corruptData;

    if (!r.readFixed(header.salt) ||
        !r.readFixed(header.vaultId) ||
        !r.readFixed(header.wrapNonce) ||
        !r.readFixed(header.wrappedKey) ||
        !r.readFixed(header.payloadNonce))
        return VaultCoreStatus.corruptData;

    ulong payloadCipherLength;
    if (!r.readU64(payloadCipherLength))
        return VaultCoreStatus.corruptData;

    if (namespaceLength == 0 || namespaceLength > 96)
        return VaultCoreStatus.corruptData;

    if (payloadCipherLength < aeadTagBytes ||
        payloadCipherLength > maxPayloadBytes + aeadTagBytes ||
        payloadCipherLength > size_t.max)
        return VaultCoreStatus.corruptData;

    bool namespaceMatches;
    if (!r.readNamespace(
        namespaceLength,
        expectedNamespace.serialize(),
        namespaceMatches
    ))
        return VaultCoreStatus.corruptData;

    if (!namespaceMatches)
        return VaultCoreStatus.invalidInput;

    header.payloadCipherOffset = r.pos;
    header.payloadCipherLength = cast(size_t) payloadCipherLength;

    if (!r.skip(header.payloadCipherLength))
        return VaultCoreStatus.corruptData;

    if (r.pos != image.length)
        return VaultCoreStatus.corruptData;

    return VaultCoreStatus.ok;
}

ubyte[] buildWrapAd(
    CredentialNamespace ns,
    uint ops,
    ulong memBytes,
    scope const ubyte[pwhashSaltBytes] salt,
    scope const ubyte[16] vaultId
) @safe
{
    const nsText = ns.serialize();
    enum string domain = "credentials-d:wrap:v1";

    const total =
        domain.length + 2 + 2 + 4 + 8 +
        salt.length + vaultId.length + nsText.length;

    auto result = new ubyte[total];
    Writer w = Writer(result, 0);
    if (!w.putAscii(domain))
        return null;
    if (!w.putU16(formatVersion))
        return null;
    if (!w.putU16(cast(ushort)nsText.length))
        return null;
    if (!w.putU32(ops))
        return null;
    if (!w.putU64(memBytes))
        return null;
    if (!w.put(salt[]))
        return null;
    if (!w.put(vaultId[]))
        return null;
    if (!w.putAscii(nsText))
        return null;
    if (w.pos != result.length)
        return null;
    return result;
}

ubyte[] buildPayloadAd(
    CredentialNamespace ns,
    scope const ubyte[16] vaultId
) @safe
{
    const nsText = ns.serialize();
    enum string domain = "credentials-d:payload:v1";

    const total =
        domain.length + 2 + vaultId.length + nsText.length;

    auto result = new ubyte[total];
    Writer w = Writer(result, 0);
    if (!w.putAscii(domain))
        return null;
    if (!w.putU16(formatVersion))
        return null;
    if (!w.put(vaultId[]))
        return null;
    if (!w.putAscii(nsText))
        return null;
    if (w.pos != result.length)
        return null;
    return result;
}

bool deriveKekBytes(
    scope const(ubyte)[] bytes,
    scope const ubyte[pwhashSaltBytes] salt,
    uint ops,
    ulong memBytes,
    ref ubyte[vaultKeyBytes] kek
) @trusted
{
    // Output must never retain stale or partially derived key material.
    bool derived;
    scope(exit) if (!derived) zeroFixed(kek);

    const profile = KdfProfile(ops, memBytes);
    if (!tryAdmitKdf(profile))
        return false;
    scope(exit) releaseKdf(profile);

    const(char)* passwordPtr =
        bytes.length == 0 ? null : cast(const(char)*)bytes.ptr;

    derived = crypto_pwhash(
        kek.ptr,
        kek.length,
        passwordPtr,
        bytes.length,
        salt.ptr,
        ops,
        cast(size_t)memBytes,
        crypto_pwhash_alg_argon2id13()
    ) == 0;
    return derived;
}

bool deriveKek(
    scope ref const SecretBuffer passphrase,
    scope const ubyte[pwhashSaltBytes] salt,
    uint ops,
    ulong memBytes,
    ref ubyte[vaultKeyBytes] kek
) @trusted
{
    // Output must never retain stale or partially derived key material.
    bool derived;
    scope(exit) if (!derived) zeroFixed(kek);

    if (passphrase.empty || !validKdf(ops, memBytes))
        return false;

    bool success;
    passphrase.withBytes((scope const(ubyte)[] bytes) @safe
    {
        success = deriveKekBytes(
            bytes,
            salt,
            ops,
            memBytes,
            kek
        );
    });

    derived = success;
    return derived;
}

@("failed KDF requests clear caller-owned key output")
unittest
{
    ubyte[pwhashSaltBytes] salt;
    ubyte[vaultKeyBytes] key;
    ubyte[vaultKeyBytes] cleared;
    auto password = SecretBuffer(cast(const(ubyte)[]) "synthetic-kdf-output");
    key[] = 0xa5;
    assert(!deriveKekBytes(cast(const(ubyte)[]) "synthetic", salt, 0,
        64UL * 1024 * 1024, key));
    assert(key == cleared);
    key[] = 0xa5;
    assert(!deriveKek(password, salt, 0, 64UL * 1024 * 1024, key));
    assert(key == cleared);
    SecretBuffer empty;
    key[] = 0xa5;
    assert(!deriveKek(empty, salt, 3, 64UL * 1024 * 1024, key));
    assert(key == cleared);
}

VaultCoreStatus unwrapKey(
    ref const HeaderView header,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    ref ubyte[vaultKeyBytes] vaultKey
) @trusted
{
    ubyte[vaultKeyBytes] kek;
    scope(exit) zeroFixed(kek);

    if (!deriveKek(
        passphrase,
        header.salt,
        header.ops,
        header.memBytes,
        kek
    ))
        return VaultCoreStatus.backendFailure;

    auto ad = buildWrapAd(
        ns,
        header.ops,
        header.memBytes,
        header.salt,
        header.vaultId
    );

    ulong plaintextLength;
    const rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        vaultKey.ptr,
        &plaintextLength,
        null,
        header.wrappedKey.ptr,
        header.wrappedKey.length,
        ad.ptr,
        ad.length,
        header.wrapNonce.ptr,
        kek.ptr
    );

    if (rc != 0 || plaintextLength != vaultKey.length)
    {
        zeroFixed(vaultKey);
        return VaultCoreStatus.permissionDenied;
    }

    return VaultCoreStatus.ok;
}

VaultCoreStatus decryptPayload(
    scope const(ubyte)[] image,
    ref const HeaderView header,
    CredentialNamespace ns,
    scope const(ubyte)[] vaultKey,
    out ubyte[] plaintext
) @trusted
{
    plaintext = null;

    if (vaultKey.length != vaultKeyBytes)
        return VaultCoreStatus.invalidInput;

    if (header.payloadCipherOffset > image.length ||
        header.payloadCipherLength > image.length - header.payloadCipherOffset ||
        header.payloadCipherLength < aeadTagBytes)
        return VaultCoreStatus.corruptData;

    const expectedLength =
        header.payloadCipherLength - aeadTagBytes;

    if (expectedLength > maxPayloadBytes)
        return VaultCoreStatus.corruptData;

    const cipher = image[
        header.payloadCipherOffset ..
        header.payloadCipherOffset + header.payloadCipherLength
    ];

    // Build non-secret associated data before allocating plaintext.
    auto ad = buildPayloadAd(ns, header.vaultId);

    plaintext = new ubyte[expectedLength];
    scope(failure)
    {
        zero(plaintext);
        plaintext = null;
    }

    ulong actualLength;
    const rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        plaintext.length == 0 ? null : plaintext.ptr,
        &actualLength,
        null,
        cipher.ptr,
        cipher.length,
        ad.ptr,
        ad.length,
        header.payloadNonce.ptr,
        vaultKey.ptr
    );

    if (rc != 0 || actualLength != expectedLength)
    {
        zero(plaintext);
        plaintext = null;
        return VaultCoreStatus.corruptData;
    }

    return VaultCoreStatus.ok;
}

VaultCoreStatus encryptPayload(
    CredentialNamespace ns,
    scope const ubyte[16] vaultId,
    scope const(ubyte)[] vaultKey,
    scope const(ubyte)[] plaintext,
    ref ubyte[xNonceBytes] nonce,
    out ubyte[] cipher
) @trusted
{
    cipher = null;

    if (vaultKey.length != vaultKeyBytes)
        return VaultCoreStatus.invalidInput;

    if (plaintext.length > maxPayloadBytes)
        return VaultCoreStatus.tooLarge;

    randombytes_buf(nonce.ptr, nonce.length);

    cipher = new ubyte[plaintext.length + aeadTagBytes];
    auto ad = buildPayloadAd(ns, vaultId);

    ulong cipherLength;
    const rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        cipher.ptr,
        &cipherLength,
        plaintext.length == 0 ? null : plaintext.ptr,
        plaintext.length,
        ad.ptr,
        ad.length,
        null,
        nonce.ptr,
        vaultKey.ptr
    );

    if (rc != 0 || cipherLength != cipher.length)
    {
        cipher = null;
        return VaultCoreStatus.backendFailure;
    }

    return VaultCoreStatus.ok;
}

VaultCoreStatus parsePayload(
    scope const(ubyte)[] plaintext,
    out RecordView[] records
) @safe
{
    records = null;

    Reader r = Reader(plaintext, 0);

    if (!r.expect(payloadMagic[]))
        return VaultCoreStatus.corruptData;

    uint count;
    if (!r.readU32(count) || count > maxRecords)
        return VaultCoreStatus.corruptData;

    records = new RecordView[count];

    foreach (i; 0 .. count)
    {
        if (!r.readFixed(records[i].id))
            return VaultCoreStatus.corruptData;

        uint secretLength;
        if (!r.readU32(secretLength) ||
            secretLength > maxSecretBytes)
            return VaultCoreStatus.corruptData;

        records[i].secretOffset = r.pos;
        records[i].secretLength = secretLength;

        if (!r.skip(secretLength))
            return VaultCoreStatus.corruptData;

        foreach (j; 0 .. i)
        {
            if (records[j].id == records[i].id)
                return VaultCoreStatus.corruptData;
        }
    }

    if (r.pos != plaintext.length)
        return VaultCoreStatus.corruptData;

    return VaultCoreStatus.ok;
}

bool payloadSizeFor(
    scope const RecordView[] records,
    ptrdiff_t replacementIndex,
    size_t replacementLength,
    bool appendRecord,
    out size_t total
) @nogc nothrow @safe
{
    total = payloadMagic.length + 4;

    size_t count = records.length + (appendRecord ? 1 : 0);
    if (count > maxRecords)
        return false;

    foreach (i, ref const record; records)
    {
        const length =
            cast(ptrdiff_t)i == replacementIndex
            ? replacementLength
            : record.secretLength;

        if (length > maxSecretBytes)
            return false;

        const add = 16 + 4 + length;
        if (total > maxPayloadBytes ||
            add > maxPayloadBytes - total)
            return false;
        total += add;
    }

    if (appendRecord)
    {
        if (replacementLength > maxSecretBytes)
            return false;
        const add = 16 + 4 + replacementLength;
        if (total > maxPayloadBytes ||
            add > maxPayloadBytes - total)
            return false;
        total += add;
    }

    return total <= maxPayloadBytes;
}

ubyte[] buildPayload(
    scope const(ubyte)[] sourcePayload,
    scope const RecordView[] records,
    ptrdiff_t replacementIndex,
    scope const(ubyte)[] replacement,
    bool appendRecord,
    scope const ubyte[16] appendId
) @safe
{
    size_t total;
    if (!payloadSizeFor(
        records,
        replacementIndex,
        replacement.length,
        appendRecord,
        total
    ))
        return null;

    auto result = new ubyte[total];
    bool complete;
    scope(exit) if (!complete) zero(result);
    Writer w = Writer(result, 0);

    if (!w.put(payloadMagic[]))
        return null;
    const count =
        cast(uint)(records.length + (appendRecord ? 1 : 0));
    if (!w.putU32(count))
        return null;

    foreach (i, ref const record; records)
    {
        const(ubyte)[] bytes;

        if (cast(ptrdiff_t)i == replacementIndex)
        {
            bytes = replacement;
        }
        else
        {
            if (record.secretOffset > sourcePayload.length ||
                record.secretLength >
                    sourcePayload.length - record.secretOffset)
                return null;

            bytes = sourcePayload[
                record.secretOffset ..
                record.secretOffset + record.secretLength
            ];
        }

        if (!w.put(record.id[]))
            return null;
        if (!w.putU32(cast(uint)bytes.length))
            return null;
        if (!w.put(bytes))
            return null;
    }

    if (appendRecord)
    {
        if (!w.put(appendId[]))
            return null;
        if (!w.putU32(cast(uint)replacement.length))
            return null;
        if (!w.put(replacement))
            return null;
    }

    if (w.pos != result.length)
        return null;
    complete = true;
    return result;
}

ubyte[] emptyPayload() @safe
{
    auto result = new ubyte[payloadMagic.length + 4];
    Writer w = Writer(result, 0);
    if (!w.put(payloadMagic[]))
        return null;
    if (!w.putU32(0))
        return null;
    return result;
}

ubyte[] serializeImage(
    CredentialNamespace ns,
    ref const HeaderView header,
    scope const(ubyte)[] payloadCipher
) @safe
{
    const nsText = ns.serialize();

    if (payloadCipher.length > maxPayloadBytes + aeadTagBytes)
        return null;

    const total =
        fixedHeaderBytes + nsText.length + payloadCipher.length;

    auto result = new ubyte[total];
    Writer w = Writer(result, 0);

    if (!w.put(vaultMagic[]))
        return null;
    if (!w.putU16(formatVersion))
        return null;
    if (!w.putU16(cast(ushort)nsText.length))
        return null;
    if (!w.putU16(kdfArgon2id))
        return null;
    if (!w.putU16(0))
        return null;
    if (!w.putU32(header.ops))
        return null;
    if (!w.putU64(header.memBytes))
        return null;
    if (!w.put(header.salt[]))
        return null;
    if (!w.put(header.vaultId[]))
        return null;
    if (!w.put(header.wrapNonce[]))
        return null;
    if (!w.put(header.wrappedKey[]))
        return null;
    if (!w.put(header.payloadNonce[]))
        return null;
    if (!w.putU64(payloadCipher.length))
        return null;
    if (!w.putAscii(nsText))
        return null;
    if (!w.put(payloadCipher))
        return null;
    if (w.pos != result.length)
        return null;

    return result;
}

bool parseLocator(string locator, ref ubyte[16] id)
    @nogc nothrow @safe
{
    if (locator.length != 32)
        return false;

    foreach (i; 0 .. 16)
    {
        const hi = hexNibble(locator[i * 2]);
        const lo = hexNibble(locator[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        id[i] = cast(ubyte)((hi << 4) | lo);
    }

    return true;
}

int hexNibble(char c) @nogc nothrow @safe
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

string locatorOf(scope const ubyte[16] id) @safe
{
    enum string digits = "0123456789abcdef";
    char[32] chars;

    foreach (i; 0 .. 16)
    {
        chars[i * 2] = digits[id[i] >> 4];
        chars[i * 2 + 1] = digits[id[i] & 0x0f];
    }

    return chars[].idup;
}

ptrdiff_t findRecord(
    scope const RecordView[] records,
    scope const ubyte[16] id
) @nogc nothrow @safe
{
    foreach (i, ref const record; records)
        if (record.id == id)
            return cast(ptrdiff_t)i;
    return -1;
}

bool generateUniqueId(
    scope const RecordView[] records,
    ref ubyte[16] id
) @trusted
{
    foreach (_; 0 .. 4)
    {
        randombytes_buf(id.ptr, id.length);
        if (findRecord(records, id) < 0)
            return true;
    }
    return false;
}

VaultCoreStatus openPayload(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    out HeaderView header,
    out ubyte[] plaintext,
    out RecordView[] records,
    ref ubyte[vaultKeyBytes] vaultKey
) @safe
{
    plaintext = null;
    records = null;

    // Ownership transfers only on a successful return. Also wipe when
    // parsing/allocation throws after authenticated plaintext is produced.
    scope(failure)
    {
        if (plaintext !is null) zero(plaintext);
        plaintext = null;
        records = null;
    }

    auto status = parseHeader(image, ns, header);
    if (status != VaultCoreStatus.ok)
        return status;

    status = unwrapKey(header, ns, passphrase, vaultKey);
    if (status != VaultCoreStatus.ok)
        return status;

    status = decryptPayload(image, header, ns, vaultKey, plaintext);
    if (status != VaultCoreStatus.ok)
        return status;

    status = parsePayload(plaintext, records);
    if (status != VaultCoreStatus.ok)
    {
        zero(plaintext);
        plaintext = null;
        records = null;
        return status;
    }

    return VaultCoreStatus.ok;
}


package(credentials.backend.vault):

version (VaultPayloadFuzzQualification)
{
    // Test-only bridge to the actual private parser. No production API.
    VaultCoreStatus qualifyPayloadParser(scope const(ubyte)[] input) @safe
    {
        RecordView[] records;
        return parsePayload(input, records);
    }
}


// Candidate v2 verification only. Do not populate a v1 VaultSession:
// generation-aware retained sessions are a separate migration prerequisite.
// Caller must keep the image immutable for the duration of this operation.
private VaultCoreStatus authenticateV2Password(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    scope const ubyte[16] methodId,
    scope ref const SecretBuffer passphrase,
    scope SecretCallback visitor,
    VaultSession session
) @trusted
{
    import credentials.backend.vault.v2_framing :
        V2Layout, inspectV2Framing, v2PasswordEntryBytes;
    import credentials.backend.vault.v2_encoding :
        buildV2WrapAAD, buildV2PayloadAAD;
    if (!ns.valid || passphrase.empty || (visitor is null && session is null) ||
        (visitor !is null && session !is null))
        return VaultCoreStatus.invalidInput;
    V2Layout layout;
    if (!inspectV2Framing(image, layout))
        return VaultCoreStatus.corruptData;
    if (image[100 .. layout.manifestOffset] != cast(const(ubyte)[])ns.serialize())
        return VaultCoreStatus.invalidInput;
    size_t index = layout.methodCount;
    foreach (i; 0 .. layout.methodCount)
    {
        const pos = layout.manifestOffset + i * v2PasswordEntryBytes;
        if (image[pos + 4 .. pos + 20] == methodId[])
        {
            index = i;
            break;
        }
    }
    if (index == layout.methodCount)
        return VaultCoreStatus.permissionDenied;
    if (!sodiumReady())
        return VaultCoreStatus.unavailable;
    const pos = layout.manifestOffset + index * v2PasswordEntryBytes;
    const entry = image[pos .. pos + v2PasswordEntryBytes];
    uint ops;
    ulong memory;
    foreach (i; 0 .. 4) ops |= cast(uint)entry[28 + i] << (8 * i);
    foreach (i; 0 .. 8) memory |= cast(ulong)entry[32 + i] << (8 * i);
    ubyte[pwhashSaltBytes] salt;
    salt[] = entry[64 .. 80];
    ubyte[] wrapAAD, payloadAAD;
    if (!buildV2WrapAAD(image, index, wrapAAD) ||
        !buildV2PayloadAAD(image, payloadAAD))
        return VaultCoreStatus.corruptData;
    ubyte[vaultKeyBytes] kek, key;
    scope(exit)
    {
        zeroFixed(kek);
        zeroFixed(key);
    }
    if (!deriveKek(passphrase, salt, ops, memory, kek))
        return VaultCoreStatus.backendFailure;
    ulong actual;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
        key.ptr, &actual, null, entry[80 .. 128].ptr, 48,
        wrapAAD.ptr, wrapAAD.length, entry[40 .. 64].ptr, kek.ptr) != 0 ||
        actual != key.length)
        return VaultCoreStatus.permissionDenied;
    zeroFixed(kek);
    auto plaintext = new ubyte[layout.payloadLength - aeadTagBytes];
    scope(exit) zero(plaintext);
    actual = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
        plaintext.ptr, &actual, null, image[layout.payloadOffset .. $].ptr,
        layout.payloadLength, payloadAAD.ptr, payloadAAD.length,
        image[72 .. 96].ptr, key.ptr) != 0 || actual != plaintext.length)
        return VaultCoreStatus.corruptData;
    RecordView[] records;
    const status = parsePayload(plaintext, records);
    if (status != VaultCoreStatus.ok)
        return status;
    if (session !is null)
    {
        ubyte[16] vaultId, generation;
        vaultId[] = image[32 .. 48];
        generation[] = image[48 .. 64];
        ulong revision;
        foreach (i; 0 .. 8) revision |= cast(ulong)image[64 + i] << (8 * i);
        if (!session.setV2(key[], vaultId, generation, revision))
            return VaultCoreStatus.backendFailure;
    }
    zeroFixed(key);
    if (visitor !is null) visitor(plaintext);
    return VaultCoreStatus.ok;
}

// Separate verification and session admission; neither is a public API.
VaultCoreStatus verifyV2Password(
    scope const(ubyte)[] image, CredentialNamespace ns,
    scope const ubyte[16] methodId, scope ref const SecretBuffer passphrase,
    scope SecretCallback visitor) @safe
{
    if (visitor is null) return VaultCoreStatus.invalidInput;
    return authenticateV2Password(image, ns, methodId, passphrase, visitor, null);
}

VaultCoreStatus unlockV2PasswordSession(
    scope const(ubyte)[] image, CredentialNamespace ns,
    scope const ubyte[16] methodId, scope ref const SecretBuffer passphrase,
    VaultSession session) @safe
{
    if (session is null) return VaultCoreStatus.invalidInput;
    // Explicit fail-closed admission, even when replacing an unlocked session.
    session.clear();
    return authenticateV2Password(image, ns, methodId, passphrase, null, session);
}

// Internal candidate writer for one password method. No persistence or
// consumer admission. Source plaintext must remain stable during the call.
VaultCoreStatus createV2PasswordImage(
    CredentialNamespace ns,
    scope const ubyte[16] vaultId,
    scope ref const SecretBuffer passphrase,
    scope const(ubyte)[] plaintext,
    out ubyte[] image
) @trusted
{
    import credentials.backend.vault.v2_encoding :
        V2Identity, V2PasswordMethod, encodeV2Image,
        buildV2WrapAAD, buildV2PayloadAAD;
    image = null;
    if (!ns.valid || passphrase.empty)
        return VaultCoreStatus.invalidInput;
    bool nonzeroId;
    foreach (b; vaultId) if (b != 0) nonzeroId = true;
    if (!nonzeroId) return VaultCoreStatus.invalidInput;
    if (plaintext.length > maxPayloadBytes)
        return VaultCoreStatus.tooLarge;
    RecordView[] records;
    auto status = parsePayload(plaintext, records);
    if (status != VaultCoreStatus.ok) return status;
    if (!sodiumReady()) return VaultCoreStatus.unavailable;

    V2Identity identity;
    identity.vaultId[] = vaultId[];
    identity.policyRevision = 1;
    V2PasswordMethod[1] methods;
    methods[0].profile = legacyWriteProfile;
    ubyte[xNonceBytes] nonce;
    ubyte[vaultKeyBytes] key, kek;
    scope(exit)
    {
        zeroFixed(key);
        zeroFixed(kek);
    }
    randombytes_buf(identity.generation.ptr, identity.generation.length);
    randombytes_buf(methods[0].id.ptr, methods[0].id.length);
    randombytes_buf(methods[0].salt.ptr, methods[0].salt.length);
    randombytes_buf(methods[0].nonce.ptr, methods[0].nonce.length);
    randombytes_buf(nonce.ptr, nonce.length);
    randombytes_buf(key.ptr, key.length);

    // Placeholder ciphertext is internal only; it establishes the canonical
    // descriptor and exact final payload length before encryption.
    auto cipher = new ubyte[plaintext.length + aeadTagBytes];
    ubyte[] candidate, aad;
    const nsBytes = cast(const(ubyte)[])ns.serialize();
    if (!encodeV2Image(nsBytes, identity, nonce, methods[], cipher, candidate) ||
        !buildV2WrapAAD(candidate, 0, aad))
        return VaultCoreStatus.backendFailure;
    if (!deriveKek(passphrase, methods[0].salt, methods[0].profile.ops,
        methods[0].profile.memory, kek))
        return VaultCoreStatus.backendFailure;
    ulong actual;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
        methods[0].wrappedKey.ptr, &actual, key.ptr, key.length,
        aad.ptr, aad.length, null, methods[0].nonce.ptr, kek.ptr) != 0 ||
        actual != methods[0].wrappedKey.length)
        return VaultCoreStatus.backendFailure;
    zeroFixed(kek);
    if (!encodeV2Image(nsBytes, identity, nonce, methods[], cipher, candidate) ||
        !buildV2PayloadAAD(candidate, aad))
        return VaultCoreStatus.backendFailure;
    actual = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
        cipher.ptr, &actual, plaintext.ptr, plaintext.length,
        aad.ptr, aad.length, null, nonce.ptr, key.ptr) != 0 ||
        actual != cipher.length)
        return VaultCoreStatus.backendFailure;
    zeroFixed(key);
    if (!encodeV2Image(nsBytes, identity, nonce, methods[], cipher, candidate))
        return VaultCoreStatus.backendFailure;
    image = candidate;
    return VaultCoreStatus.ok;
}

@("candidate v2 writer roundtrip uses fresh generation, salts and nonces")
unittest
{
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    auto ns = CredentialNamespace("org.example.writer");
    auto password = SecretBuffer(cast(const(ubyte)[]) "public-writer-password");
    immutable ubyte[] payload = x"504c443101000000000102030405060708090a0b0c0d0e0f040000004100ff42";
    ubyte[16] vaultId;
    vaultId[] = 0x42;
    ubyte[] a, b;
    assert(createV2PasswordImage(ns, vaultId, password, payload, a) == VaultCoreStatus.ok);
    assert(createV2PasswordImage(ns, vaultId, password, payload, b) == VaultCoreStatus.ok);
    V2Layout layout;
    assert(inspectV2Framing(a, layout));
    assert(a[32 .. 48] == vaultId[]);
    assert(b[32 .. 48] == vaultId[]);
    assert(a[48 .. 64] != b[48 .. 64]);
    assert(a[72 .. 96] != b[72 .. 96]);
    const pos = layout.manifestOffset;
    assert(a[pos + 40 .. pos + 64] != b[pos + 40 .. pos + 64]);
    assert(a[pos + 64 .. pos + 80] != b[pos + 64 .. pos + 80]);
    foreach (image; [a, b])
    {
        ubyte[16] method;
        method[] = image[pos + 4 .. pos + 20];
        bool called;
        assert(verifyV2Password(image, ns, method, password,
            (scope const(ubyte)[] bytes) @safe {
                assert(bytes == payload);
                called = true;
            }) == VaultCoreStatus.ok);
        assert(called);
    }
    assert(createV2PasswordImage(ns, vaultId, password, payload[0 .. 7], a)
        != VaultCoreStatus.ok);
    assert(a is null);
}

// Explicit single-password migration preparation. The source must have
// been unlocked by the caller, with all external protector/recovery decisions
// made separately. This function never persists or modifies the source.
VaultCoreStatus prepareV1PasswordMigration(
    scope const(ubyte)[] source,
    CredentialNamespace ns,
    VaultSession sourceSession,
    scope ref const SecretBuffer destinationPassword,
    out ubyte[] candidate
) @safe
{
    candidate = null;
    if (destinationPassword.empty) return VaultCoreStatus.invalidInput;
    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    scope(exit)
    {
        if (plaintext !is null) zero(plaintext);
    }
    auto status = openPayloadUnlocked(source, ns, sourceSession,
        header, plaintext, records);
    if (status != VaultCoreStatus.ok) return status;
    ubyte[] next;
    status = createV2PasswordImage(ns, header.vaultId,
        destinationPassword, plaintext, next);
    if (status != VaultCoreStatus.ok) return status;

    // Authenticate the newly constructed candidate before returning it.
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    V2Layout layout;
    if (!inspectV2Framing(next, layout) || layout.methodCount != 1)
        return VaultCoreStatus.backendFailure;
    if (next[32 .. 48] != header.vaultId[])
        return VaultCoreStatus.backendFailure;
    ubyte[16] method;
    method[] = next[layout.manifestOffset + 4 .. layout.manifestOffset + 20];
    bool equal;
    status = verifyV2Password(next, ns, method, destinationPassword,
        (scope const(ubyte)[] bytes) @safe { equal = bytes == plaintext; });
    if (status != VaultCoreStatus.ok) return status;
    if (!equal) return VaultCoreStatus.backendFailure;
    candidate = next;
    return VaultCoreStatus.ok;
}

// Private authenticated ownership transfer. The caller must install a wipe
// guard before calling; no plaintext is transferred on failure.
private VaultCoreStatus decryptV2SessionPayload(
    scope const(ubyte)[] image, CredentialNamespace ns,
    VaultSession session, out ubyte[] output) @safe
{
    output = null;
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    import credentials.backend.vault.v2_encoding : buildV2PayloadAAD;
    if (session is null || !session.unlocked) return VaultCoreStatus.locked;
    if (!ns.valid) return VaultCoreStatus.invalidInput;
    V2Layout layout;
    if (!inspectV2Framing(image, layout) ||
        image[100 .. layout.manifestOffset] != cast(const(ubyte)[])ns.serialize())
    {
        session.clear();
        return VaultCoreStatus.corruptData;
    }
    ubyte[16] id, generation;
    id[] = image[32 .. 48];
    generation[] = image[48 .. 64];
    ulong revision;
    foreach (i; 0 .. 8) revision |= cast(ulong)image[64+i] << (8*i);
    if (!session.matchesV2(id, generation, revision))
    {
        session.clear();
        return VaultCoreStatus.locked;
    }
    ubyte[] aad;
    if (!buildV2PayloadAAD(image, aad))
    {
        session.clear();
        return VaultCoreStatus.corruptData;
    }
    auto plaintext = new ubyte[layout.payloadLength - aeadTagBytes];
    bool transferred;
    scope(exit) if (!transferred) zero(plaintext);
    bool authenticated;
    session.withKey((scope const(ubyte)[] key) @trusted {
        ulong actual;
        authenticated = crypto_aead_xchacha20poly1305_ietf_decrypt(
            plaintext.ptr, &actual, null, image[layout.payloadOffset .. $].ptr,
            layout.payloadLength, aad.ptr, aad.length, image[72 .. 96].ptr,
            key.ptr) == 0 && actual == plaintext.length;
    });
    RecordView[] records;
    if (!authenticated || parsePayload(plaintext, records) != VaultCoreStatus.ok)
    {
        session.clear();
        return VaultCoreStatus.corruptData;
    }
    output = plaintext;
    transferred = true;
    return VaultCoreStatus.ok;
}

// Revalidate the authoritative image on every v2 session access. The
// callback receives only a scoped view; plaintext is wiped even if it throws.
VaultCoreStatus verifyV2SessionPayload(
    scope const(ubyte)[] image, CredentialNamespace ns,
    VaultSession session, scope SecretCallback visitor) @safe
{
    if (session is null || !session.unlocked) return VaultCoreStatus.locked;
    if (visitor is null || !ns.valid) return VaultCoreStatus.invalidInput;
    ubyte[] plaintext;
    scope(exit) if (plaintext !is null) zero(plaintext);
    const status = decryptV2SessionPayload(image, ns, session, plaintext);
    if (status != VaultCoreStatus.ok) return status;
    visitor(plaintext);
    return VaultCoreStatus.ok;
}

// Single-method rotation only. Multi-method policies require a separate
// explicit retained-factor plan; do not silently discard alternatives.
VaultCoreStatus prepareV2PasswordRotation(
    scope const(ubyte)[] source, CredentialNamespace ns, VaultSession session,
    scope ref const SecretBuffer destinationPassword, out ubyte[] candidate) @safe
{
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    candidate = null;
    V2Layout layout;
    if (!inspectV2Framing(source, layout)) return VaultCoreStatus.corruptData;
    if (layout.methodCount != 1 || destinationPassword.empty)
        return VaultCoreStatus.invalidInput;
    ubyte[16] id;
    id[] = source[32 .. 48];
    // Transfer the authenticated plaintext allocation directly into this
    // scope; do not duplicate it or capture the password in a delegate.
    ubyte[] plain;
    scope(exit) { if (plain !is null) zero(plain); }
    auto status = decryptV2SessionPayload(source, ns, session, plain);
    if (status != VaultCoreStatus.ok) return status;
    ubyte[] next;
    status = createV2PasswordImage(ns, id, destinationPassword, plain, next);
    if (status != VaultCoreStatus.ok) return status;
    if (!inspectV2Framing(next, layout) || next[48 .. 64] == source[48 .. 64])
        return VaultCoreStatus.backendFailure;
    ubyte[16] method;
    method[] = next[layout.manifestOffset+4 .. layout.manifestOffset+20];
    bool equal;
    status = verifyV2Password(next, ns, method, destinationPassword,
        (scope const(ubyte)[] bytes) @safe { equal = bytes == plain; });
    if (status != VaultCoreStatus.ok) return status;
    if (!equal) return VaultCoreStatus.backendFailure;
    candidate = next;
    return VaultCoreStatus.ok;
}

// Receipt holds authenticated encrypted snapshots only. Equality identifies
// the prepared transaction, not arbitrary authenticated competing images.
final class MigrationReceipt
{
    private immutable(ubyte)[] original_;
    private immutable(ubyte)[] destination_;
    private CredentialNamespace ns_;

    private this(immutable(ubyte)[] original,
        immutable(ubyte)[] destination, CredentialNamespace ns) @safe
    {
        original_ = original;
        destination_ = destination;
        ns_ = ns;
    }

    bool matchesOriginal(scope const(ubyte)[] image, CredentialNamespace ns)
        const @safe
    {
        return ns.serialize() == ns_.serialize() && image == original_;
    }

    bool matchesDestination(scope const(ubyte)[] image, CredentialNamespace ns)
        const @safe
    {
        return ns.serialize() == ns_.serialize() && image == destination_;
    }
}

// Internal one-shot plan. Owns independent encrypted snapshots, never
// plaintext or passwords. No filesystem operation is authorized by this type.
final class V1PasswordMigrationPlan
{
    private immutable(ubyte)[] source_;
    private immutable(ubyte)[] target_;
    private CredentialNamespace namespace_;
    private bool consumed_;
    private VaultSession authorizedSession_;
    private ulong admissionEpoch_;

    private this(immutable(ubyte)[] source, immutable(ubyte)[] target,
        CredentialNamespace ns, VaultSession session) @safe
    {
        source_ = source;
        target_ = target;
        namespace_ = ns;
        authorizedSession_ = session;
        admissionEpoch_ = session.admissionEpoch;
    }

    bool matchesSource(scope const(ubyte)[] observed, CredentialNamespace ns)
        const @safe
    {
        return !consumed_ && ns.serialize() == namespace_.serialize() &&
            observed == source_;
    }

    bool authorizedBy(VaultSession session) const @safe
    {
        return !consumed_ && session !is null &&
            session is authorizedSession_ && session.unlocked &&
            session.admissionEpoch == admissionEpoch_;
    }

    // Retain a receipt before consuming the plan. It cannot authorize a
    // write or restore an older image.
    MigrationReceipt receipt() @safe
    {
        if (consumed_) return null;
        return new MigrationReceipt(source_, target_, namespace_);
    }

    // Must run under the persistence adapter's stable exclusive lock.
    // Consumes the plan even on conflict. Caller must reconcile an uncertain
    // write separately, never blindly retry this plan.
    bool takeCandidate(scope const(ubyte)[] observed, CredentialNamespace ns,
        VaultSession session, out immutable(ubyte)[] candidate) @safe
    {
        candidate = null;
        if (consumed_) return false;
        const matches = authorizedBy(session) && matchesSource(observed, ns);
        consumed_ = true;
        if (matches) candidate = target_;
        source_ = null;
        target_ = null;
        authorizedSession_ = null;
        return matches;
    }
}

// Legacy envelopes are external to the authoritative v1 image. The
// caller supplies an explicit inventory; this core cannot discover copies.
enum LegacyInventoryState : ubyte { unspecified, reviewed }
enum LegacyRecoveryDisposition : ubyte { unspecified, retain, retire }
struct LegacyRecoveryMethod
{
    // Opaque caller-assigned identifier, not a credential, PIN or key.
    string identifier;
    LegacyRecoveryDisposition disposition;
}
struct LegacyRecoveryPlan
{
    LegacyInventoryState inventory;
    const(LegacyRecoveryMethod)[] methods;

    // A deliberately named empty-inventory decision, not a default value.
    static LegacyRecoveryPlan noKnownExternalMethods() @safe
    {
        return LegacyRecoveryPlan(LegacyInventoryState.reviewed, null);
    }

    bool permitsPasswordOnlyTarget() const scope @safe
    {
        if (inventory != LegacyInventoryState.reviewed || methods.length > 64)
            return false;
        foreach (i, ref method; methods)
        {
            if (method.identifier.length == 0 || method.identifier.length > 128 ||
                method.disposition != LegacyRecoveryDisposition.retire)
                return false;
            foreach (c; method.identifier)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
                    return false;
            foreach (j; 0 .. i)
                if (methods[j].identifier == method.identifier) return false;
        }
        return true;
    }
}

@("legacy recovery inventory fails closed on unsupported or ambiguous decisions")
unittest
{
    assert(!LegacyRecoveryPlan.init.permitsPasswordOnlyTarget());
    assert(LegacyRecoveryPlan.noKnownExternalMethods().permitsPasswordOnlyTarget());
    auto plan = LegacyRecoveryPlan(LegacyInventoryState.reviewed,
        [LegacyRecoveryMethod("hardware-a", LegacyRecoveryDisposition.retire)]);
    assert(plan.permitsPasswordOnlyTarget());
    assert(!LegacyRecoveryPlan(LegacyInventoryState.reviewed,
        [LegacyRecoveryMethod("hardware-a", LegacyRecoveryDisposition.retain)])
        .permitsPasswordOnlyTarget());
    assert(!LegacyRecoveryPlan(LegacyInventoryState.reviewed,
        [LegacyRecoveryMethod("hardware-a", LegacyRecoveryDisposition.unspecified)])
        .permitsPasswordOnlyTarget());
    assert(!LegacyRecoveryPlan(LegacyInventoryState.reviewed,
        [LegacyRecoveryMethod("hardware-a", LegacyRecoveryDisposition.retire),
         LegacyRecoveryMethod("hardware-a", LegacyRecoveryDisposition.retire)])
        .permitsPasswordOnlyTarget());
    assert(!LegacyRecoveryPlan(LegacyInventoryState.reviewed,
        [LegacyRecoveryMethod("", LegacyRecoveryDisposition.retire)])
        .permitsPasswordOnlyTarget());
}

// Explicit password-only transition. The caller must attest that all known
// external methods have been inventoried and authorized for retirement.
// This does not discover external envelopes or prove recovery usability.
VaultCoreStatus planV1PasswordMigration(
    scope const(ubyte)[] source, CredentialNamespace ns,
    VaultSession sourceSession, scope ref const SecretBuffer destinationPassword,
    scope const LegacyRecoveryPlan recovery,
    out V1PasswordMigrationPlan plan) @safe
{
    plan = null;
    if (!recovery.permitsPasswordOnlyTarget())
        return VaultCoreStatus.invalidInput;
    if (source.length > maximumVaultImageBytes)
        return VaultCoreStatus.tooLarge;
    auto snapshot = source.idup;
    ubyte[] target;
    auto status = prepareV1PasswordMigration(snapshot, ns, sourceSession,
        destinationPassword, target);
    if (status != VaultCoreStatus.ok) return status;
    plan = new V1PasswordMigrationPlan(snapshot, target.idup, ns, sourceSession);
    return VaultCoreStatus.ok;
}

VaultCoreStatus planV2PasswordRotation(
    scope const(ubyte)[] source, CredentialNamespace ns,
    VaultSession session, scope ref const SecretBuffer destinationPassword,
    out V1PasswordMigrationPlan plan) @safe
{
    import credentials.backend.vault.v2_framing :
        v2HeaderBytes, v2MaxMethods, v2PasswordEntryBytes, v2MaxCipherBytes;
    plan = null;
    if (source.length > v2HeaderBytes + 96 +
        v2MaxMethods * v2PasswordEntryBytes + v2MaxCipherBytes)
        return VaultCoreStatus.tooLarge;
    auto snapshot = source.idup;
    ubyte[] target;
    auto status = prepareV2PasswordRotation(snapshot, ns, session,
        destinationPassword, target);
    if (status != VaultCoreStatus.ok) return status;
    plan = new V1PasswordMigrationPlan(snapshot, target.idup, ns, session);
    return VaultCoreStatus.ok;
}

@("rotation preserves payload and rejects stale sessions")
unittest
{
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    auto ns = CredentialNamespace("org.example.rotation");
    auto oldPassword = SecretBuffer(cast(const(ubyte)[]) "old-rotation-password");
    auto newPassword = SecretBuffer(cast(const(ubyte)[]) "new-rotation-password");
    immutable ubyte[] payload = x"504c443101000000000102030405060708090a0b0c0d0e0f040000004100ff42";
    ubyte[16] id, method;
    id[] = 1;
    ubyte[] source;
    assert(createV2PasswordImage(ns, id, oldPassword, payload, source) == VaultCoreStatus.ok);
    V2Layout layout;
    assert(inspectV2Framing(source, layout));
    method[] = source[layout.manifestOffset+4 .. layout.manifestOffset+20];
    auto session = new VaultSession;
    scope(exit) session.clear();
    assert(unlockV2PasswordSession(source, ns, method, oldPassword, session) == VaultCoreStatus.ok);
    V1PasswordMigrationPlan plan;
    assert(planV2PasswordRotation(source, ns, session, newPassword, plan) == VaultCoreStatus.ok);
    immutable(ubyte)[] target;
    assert(plan.takeCandidate(source, ns, session, target));
    assert(source[32 .. 48] == target[32 .. 48]);
    assert(source[48 .. 64] != target[48 .. 64]);
    bool called;
    assert(verifyV2SessionPayload(target, ns, session,
        (scope const(ubyte)[]) @safe { called = true; }) == VaultCoreStatus.locked);
    assert(!called && !session.unlocked);
    assert(inspectV2Framing(target, layout));
    method[] = target[layout.manifestOffset+4 .. layout.manifestOffset+20];
    assert(unlockV2PasswordSession(target, ns, method, oldPassword, session) == VaultCoreStatus.permissionDenied);
    assert(unlockV2PasswordSession(target, ns, method, newPassword, session) == VaultCoreStatus.ok);
    assert(verifyV2SessionPayload(target, ns, session,
        (scope const(ubyte)[] bytes) @safe { called = bytes == payload; }) == VaultCoreStatus.ok);
    assert(called);

    // A corrupted source must not transfer plaintext or yield a candidate.
    // The session is invalidated just as with ordinary v2 verification.
    auto tampered = target.dup;
    tampered[$ - 1] ^= 1;
    ubyte[] rejected;
    assert(prepareV2PasswordRotation(tampered, ns, session, oldPassword, rejected)
        == VaultCoreStatus.corruptData);
    assert(rejected is null && !session.unlocked);
}

@("migration authorization is bound to the exact session admission")
unittest
{
    auto ns = CredentialNamespace("org.example.authorization");
    auto password = SecretBuffer(cast(const(ubyte)[]) "synthetic-authorization");
    auto session = new VaultSession;
    auto foreign = new VaultSession;
    scope(exit) { session.clear(); foreign.clear(); }
    ubyte[] source;
    assert(createEmptyVaultImage(ns, password, source) == VaultCoreStatus.ok);
    assert(unlockVaultSession(source, ns, password, session) == VaultCoreStatus.ok);
    assert(unlockVaultSession(source, ns, password, foreign) == VaultCoreStatus.ok);
    V1PasswordMigrationPlan plan;
    immutable(ubyte)[] candidate;
    assert(planV1PasswordMigration(source, ns, session, password, LegacyRecoveryPlan.noKnownExternalMethods(), plan) == VaultCoreStatus.ok);
    assert(plan.authorizedBy(session));
    assert(!plan.authorizedBy(foreign));
    assert(!plan.takeCandidate(source, ns, foreign, candidate));
    assert(candidate is null);
    assert(!plan.takeCandidate(source, ns, session, candidate));
    assert(planV1PasswordMigration(source, ns, session, password, LegacyRecoveryPlan.noKnownExternalMethods(), plan) == VaultCoreStatus.ok);
    session.clear();
    assert(!plan.authorizedBy(session));
    assert(unlockVaultSession(source, ns, password, session) == VaultCoreStatus.ok);
    assert(!plan.authorizedBy(session));
    assert(!plan.takeCandidate(source, ns, session, candidate));
    assert(candidate is null);
}

@("migration plan binds exact source and is consumed on conflict or success")
unittest
{
    auto ns = CredentialNamespace("org.example.plan");
    auto other = CredentialNamespace("org.example.other");
    auto oldPassword = SecretBuffer(cast(const(ubyte)[]) "old-plan-password");
    auto newPassword = SecretBuffer(cast(const(ubyte)[]) "new-plan-password");
    auto session = new VaultSession;
    scope(exit) session.clear();
    ubyte[] source;
    assert(createEmptyVaultImage(ns, oldPassword, source) == VaultCoreStatus.ok);
    assert(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
    V1PasswordMigrationPlan plan;
    assert(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.init, plan)
        == VaultCoreStatus.invalidInput);
    assert(plan is null);
    assert(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.noKnownExternalMethods(), plan)
        == VaultCoreStatus.ok);
    assert(plan.matchesSource(source, ns));
    assert(!plan.matchesSource(source, other));
    auto changed = source.dup;
    changed[$-1] ^= 1;
    immutable(ubyte)[] candidate;
    assert(!plan.takeCandidate(changed, ns, session, candidate));
    assert(candidate is null);
    assert(!plan.takeCandidate(source, ns, session, candidate));
    assert(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.noKnownExternalMethods(), plan)
        == VaultCoreStatus.ok);
    assert(plan.takeCandidate(source, ns, session, candidate));
    assert(candidate.length > 100);
    assert(!plan.takeCandidate(source, ns, session, candidate));
    assert(candidate is null);
}

@("v1 migration preserves vault identity and complete record bytes")
unittest
{
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    auto ns = CredentialNamespace("org.example.migration");
    auto oldPassword = SecretBuffer(cast(const(ubyte)[]) "old-public-password");
    auto newPassword = SecretBuffer(cast(const(ubyte)[]) "new-public-password");
    auto secret = SecretBuffer(cast(const(ubyte)[]) [0x41, 0, 0xff, 0x42]);
    auto session = new VaultSession;
    scope(exit) session.clear();
    ubyte[] source, candidate;
    assert(createEmptyVaultImage(ns, oldPassword, source) == VaultCoreStatus.ok);
    assert(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
    string locator;
    assert(vaultPutUnlocked(source, ns, session, secret, locator) == VaultCoreStatus.ok);
    auto snapshot = source.dup;
    HeaderView header;
    ubyte[] plain;
    RecordView[] records;
    scope(exit) { if (plain !is null) zero(plain); }
    assert(openPayloadUnlocked(source, ns, session, header, plain, records) == VaultCoreStatus.ok);
    assert(prepareV1PasswordMigration(source, ns, session, newPassword, candidate) == VaultCoreStatus.ok);
    assert(source == snapshot);
    assert(session.matchesVault(header.vaultId));
    V2Layout layout;
    assert(inspectV2Framing(candidate, layout));
    assert(candidate[32 .. 48] == header.vaultId[]);
    ubyte[16] method;
    method[] = candidate[layout.manifestOffset + 4 .. layout.manifestOffset + 20];
    bool matched;
    assert(verifyV2Password(candidate, ns, method, newPassword,
        (scope const(ubyte)[] bytes) @safe { matched = bytes == plain; }) == VaultCoreStatus.ok);
    assert(matched);
    assert(verifyV2Password(candidate, ns, method, oldPassword,
        (scope const(ubyte)[]) @safe { assert(0); }) == VaultCoreStatus.permissionDenied);
    auto changed = source.dup;
    changed[$-1] ^= 1;
    assert(prepareV1PasswordMigration(changed, ns, session, newPassword, candidate) != VaultCoreStatus.ok);
    assert(candidate is null);
    session.clear();
    assert(prepareV1PasswordMigration(source, ns, session, newPassword, candidate) == VaultCoreStatus.locked);
    assert(candidate is null);
}

@("v2 session admission authenticates complete policy before retaining key")
unittest
{
    import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
    auto ns = CredentialNamespace("org.example.session");
    auto password = SecretBuffer(cast(const(ubyte)[]) "public-session-password");
    auto wrong = SecretBuffer(cast(const(ubyte)[]) "incorrect");
    immutable ubyte[] payload = x"504c443100000000";
    ubyte[16] id, generation, method;
    id[] = 1;
    ubyte[] image;
    assert(createV2PasswordImage(ns, id, password, payload, image) == VaultCoreStatus.ok);
    V2Layout layout;
    assert(inspectV2Framing(image, layout));
    generation[] = image[48 .. 64];
    method[] = image[layout.manifestOffset + 4 .. layout.manifestOffset + 20];
    auto session = new VaultSession;
    scope(exit) session.clear();
    assert(unlockV2PasswordSession(image, ns, method, password, session) == VaultCoreStatus.ok);
    assert(session.matchesV2(id, generation, 1));
    assert(!session.matchesVault(id));
    auto changed = image.dup;
    changed[64] ^= 2;
    assert(unlockV2PasswordSession(changed, ns, method, password, session) != VaultCoreStatus.ok);
    assert(!session.unlocked);
    assert(unlockV2PasswordSession(image, ns, method, password, session) == VaultCoreStatus.ok);
    assert(unlockV2PasswordSession(image, ns, method, wrong, session) == VaultCoreStatus.permissionDenied);
    assert(!session.unlocked);
}

@("v2 independent authenticated vector and full policy validation")
unittest
{
    import credentials.backend.vault.v2_encoding :
        buildV2WrapAAD, buildV2PayloadAAD;
    immutable ubyte[] image = x"43524544564c5432020001000100000012000200000100003000000000000000565656565656565656565656565656564747474747474747474747474747474701000000000000004e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e000000006f72672e6578616d706c652e766563746f72800000000101010101010101010101010101010101000100010000000300000000000004000000000b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b15151515151515151515151515151515571a5079d1f7b2c0e3a3911e0904470eb6bcce042ecf09c34e2217278de9d785aa92a1c264964f5264235a42bfb6c337800000000202020202020202020202020202020201000100010000000300000000000004000000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c161616161616161616161616161616169411ecc019426432e5d7dd934cadc835ce246567ca8bc321ba13f860a93097a914ec1d2fa47cb04c95966853dad0371bebead329f460237171c41e738e45186c7c1637b91bbe357864d1ac24f87f383123efbea9d7a8c1d243ee4848f8d80d33";
    immutable ubyte[] expected = x"504c443101000000000102030405060708090a0b0c0d0e0f040000004100ff42";
    ubyte[] aad;
    assert(buildV2WrapAAD(image, 0, aad));
    assert(aad == x"63726564656e7469616c732d643a777261703a763202000100010012006f72672e6578616d706c652e766563746f725656565656565656565656565656565647474747474747474747474747474747800000000101010101010101010101010101010101000100010000000300000000000004000000000b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b15151515151515151515151515151515");
    assert(buildV2WrapAAD(image, 1, aad));
    assert(aad == x"63726564656e7469616c732d643a777261703a763202000100010012006f72672e6578616d706c652e766563746f725656565656565656565656565656565647474747474747474747474747474747800000000202020202020202020202020202020201000100010000000300000000000004000000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c16161616161616161616161616161616");
    assert(buildV2PayloadAAD(image, aad));
    assert(aad == x"63726564656e7469616c732d643a7061796c6f61643a763243524544564c5432020001000100000012000200000100003000000000000000565656565656565656565656565656564747474747474747474747474747474701000000000000004e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e000000006f72672e6578616d706c652e766563746f72800000000101010101010101010101010101010101000100010000000300000000000004000000000b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b15151515151515151515151515151515571a5079d1f7b2c0e3a3911e0904470eb6bcce042ecf09c34e2217278de9d785aa92a1c264964f5264235a42bfb6c337800000000202020202020202020202020202020201000100010000000300000000000004000000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c161616161616161616161616161616169411ecc019426432e5d7dd934cadc835ce246567ca8bc321ba13f860a93097a914ec1d2fa47cb04c95966853dad0371b");
    auto ns = CredentialNamespace("org.example.vector");
    auto a = SecretBuffer(cast(const(ubyte)[]) "public-vector-a");
    auto b = SecretBuffer(cast(const(ubyte)[]) "public-vector-b");
    ubyte[16] id;
    bool called;
    SecretCallback check = (scope const(ubyte)[] bytes) @safe {
        assert(bytes == expected);
        called = true;
    };
    id[] = 1;
    assert(verifyV2Password(image, ns, id, a, check) == VaultCoreStatus.ok);
    assert(called);
    called = false;
    id[] = 2;
    assert(verifyV2Password(image, ns, id, b, check) == VaultCoreStatus.ok);
    assert(called);
    called = false;
    assert(verifyV2Password(image, ns, id, a, check) == VaultCoreStatus.permissionDenied);
    assert(!called);
    id[] = 1;
    foreach (offset; [64, 72, 326, 421])
    {
        auto changed = image.dup;
        changed[offset] ^= 2;
        assert(verifyV2Password(changed, ns, id, a, check) != VaultCoreStatus.ok);
        assert(!called);
    }
}

enum size_t maximumVaultImageBytes =
    fixedHeaderBytes + 96 + maxPayloadBytes + aeadTagBytes;

VaultCoreStatus validateVaultImageHeader(
    scope const(ubyte)[] image,
    CredentialNamespace ns
) @safe
{
    HeaderView header;
    return parseHeader(image, ns, header);
}

/**
 * Read the non-secret vault identifier after structural validation.
 */
VaultCoreStatus vaultIdFromImage(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    out ubyte[16] vaultId
) @safe
{
    vaultId[] = 0;

    HeaderView header;
    const status = parseHeader(image, ns, header);
    if (status != VaultCoreStatus.ok)
        return status;

    vaultId[] = header.vaultId[];
    return VaultCoreStatus.ok;
}

/**
 * Unlock a session from an already recovered 256-bit vault key.
 *
 * The candidate key is not trusted merely because an external protector
 * returned it. The authenticated vault payload must decrypt and parse before
 * the session is populated.
 */
VaultCoreStatus unlockVaultSessionWithKey(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    scope const(ubyte)[] vaultKey,
    VaultSession session
) @safe
{
    if (session is null || vaultKey.length != vaultKeyBytes)
        return VaultCoreStatus.invalidInput;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    auto status = parseHeader(image, ns, header);
    if (status != VaultCoreStatus.ok)
        return status;

    ubyte[] plaintext;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
    }

    status = decryptPayload(
        image,
        header,
        ns,
        vaultKey,
        plaintext
    );
    if (status != VaultCoreStatus.ok)
        return status;

    RecordView[] records;
    status = parsePayload(plaintext, records);
    if (status != VaultCoreStatus.ok)
        return status;

    if (!session.set(vaultKey, header.vaultId))
        return VaultCoreStatus.backendFailure;
    return VaultCoreStatus.ok;
}

VaultCoreStatus unlockVaultSession(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    VaultSession session
) @safe
{
    if (session is null)
        return VaultCoreStatus.invalidInput;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    auto status = parseHeader(image, ns, header);
    if (status != VaultCoreStatus.ok)
        return status;

    ubyte[vaultKeyBytes] vaultKey;
    scope(exit) zeroFixed(vaultKey);

    status = unwrapKey(header, ns, passphrase, vaultKey);
    if (status != VaultCoreStatus.ok)
        return status;

    ubyte[] plaintext;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
    }

    status = decryptPayload(
        image,
        header,
        ns,
        vaultKey[],
        plaintext
    );
    if (status != VaultCoreStatus.ok)
        return status;

    RecordView[] records;
    status = parsePayload(plaintext, records);
    if (status != VaultCoreStatus.ok)
        return status;

    if (!session.set(vaultKey[], header.vaultId))
        return VaultCoreStatus.backendFailure;
    return VaultCoreStatus.ok;
}

VaultCoreStatus openPayloadUnlocked(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    VaultSession session,
    out HeaderView header,
    out ubyte[] plaintext,
    out RecordView[] records
) @safe
{
    plaintext = null;
    records = null;

    // Ownership transfers only on a successful return. Also wipe when
    // parsing/allocation throws after authenticated plaintext is produced.
    scope(failure)
    {
        if (plaintext !is null) zero(plaintext);
        plaintext = null;
        records = null;
    }

    if (session is null || !session.unlocked)
        return VaultCoreStatus.locked;

    auto status = parseHeader(image, ns, header);
    if (status != VaultCoreStatus.ok)
        return status;

    if (!session.matchesVault(header.vaultId))
        return VaultCoreStatus.locked;

    status = VaultCoreStatus.backendFailure;
    session.withKey((scope const(ubyte)[] key) @safe
    {
        status = decryptPayload(
            image,
            header,
            ns,
            key,
            plaintext
        );
    });

    if (status != VaultCoreStatus.ok)
        return status;

    status = parsePayload(plaintext, records);
    if (status != VaultCoreStatus.ok)
    {
        zero(plaintext);
        plaintext = null;
        records = null;
        return status;
    }

    return VaultCoreStatus.ok;
}

VaultCoreStatus encryptPayloadUnlocked(
    VaultSession session,
    CredentialNamespace ns,
    scope const ubyte[16] vaultId,
    scope const(ubyte)[] plaintext,
    ref ubyte[xNonceBytes] nonce,
    out ubyte[] cipher
) @safe
{
    cipher = null;

    if (session is null || !session.unlocked)
        return VaultCoreStatus.locked;

    if (!session.matchesVault(vaultId))
        return VaultCoreStatus.locked;

    auto status = VaultCoreStatus.backendFailure;
    session.withKey((scope const(ubyte)[] key) @safe
    {
        status = encryptPayload(
            ns,
            vaultId,
            key,
            plaintext,
            nonce,
            cipher
        );
    });

    return status;
}

VaultCoreStatus vaultPutUnlocked(
    ref ubyte[] image,
    CredentialNamespace ns,
    VaultSession session,
    scope ref const SecretBuffer secret,
    out string locator
) @safe
{
    locator = null;

    if (secret.length > maxSecretBytes)
        return VaultCoreStatus.tooLarge;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
    }

    auto status = openPayloadUnlocked(
        image,
        ns,
        session,
        header,
        plaintext,
        records
    );
    if (status != VaultCoreStatus.ok)
        return status;

    ubyte[16] id;
    if (!generateUniqueId(records, id))
        return VaultCoreStatus.backendFailure;

    ubyte[] nextPayload;
    secret.withBytes((scope const(ubyte)[] bytes) @safe
    {
        nextPayload = buildPayload(
            plaintext,
            records,
            -1,
            bytes,
            true,
            id
        );
    });
    if (nextPayload is null)
        return VaultCoreStatus.tooLarge;
    scope(exit) zero(nextPayload);

    ubyte[] nextCipher;
    status = encryptPayloadUnlocked(
        session,
        ns,
        header.vaultId,
        nextPayload,
        header.payloadNonce,
        nextCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    auto nextImage = serializeImage(ns, header, nextCipher);
    if (nextImage is null)
        return VaultCoreStatus.backendFailure;

    image = nextImage;
    locator = locatorOf(id);
    return VaultCoreStatus.ok;
}

VaultCoreStatus vaultAcquireUnlocked(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    VaultSession session,
    string locator,
    scope SecretCallback visitor
) @safe
{
    if (visitor is null)
        return VaultCoreStatus.invalidInput;

    ubyte[16] id;
    if (!parseLocator(locator, id))
        return VaultCoreStatus.invalidInput;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
    }

    auto status = openPayloadUnlocked(
        image,
        ns,
        session,
        header,
        plaintext,
        records
    );
    if (status != VaultCoreStatus.ok)
        return status;

    const index = findRecord(records, id);
    if (index < 0)
        return VaultCoreStatus.notFound;

    const record = records[cast(size_t)index];
    if (record.secretOffset > plaintext.length ||
        record.secretLength > plaintext.length - record.secretOffset)
        return VaultCoreStatus.corruptData;

    visitor(plaintext[
        record.secretOffset ..
        record.secretOffset + record.secretLength
    ]);
    return VaultCoreStatus.ok;
}

VaultCoreStatus vaultReplaceUnlocked(
    ref ubyte[] image,
    CredentialNamespace ns,
    VaultSession session,
    string locator,
    scope ref const SecretBuffer replacement
) @safe
{
    if (replacement.length > maxSecretBytes)
        return VaultCoreStatus.tooLarge;

    ubyte[16] id;
    if (!parseLocator(locator, id))
        return VaultCoreStatus.invalidInput;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
    }

    auto status = openPayloadUnlocked(
        image,
        ns,
        session,
        header,
        plaintext,
        records
    );
    if (status != VaultCoreStatus.ok)
        return status;

    const index = findRecord(records, id);
    if (index < 0)
        return VaultCoreStatus.notFound;

    ubyte[] nextPayload;
    replacement.withBytes((scope const(ubyte)[] bytes) @safe
    {
        nextPayload = buildPayload(
            plaintext,
            records,
            index,
            bytes,
            false,
            id
        );
    });
    if (nextPayload is null)
        return VaultCoreStatus.tooLarge;
    scope(exit) zero(nextPayload);

    ubyte[] nextCipher;
    status = encryptPayloadUnlocked(
        session,
        ns,
        header.vaultId,
        nextPayload,
        header.payloadNonce,
        nextCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    auto nextImage = serializeImage(ns, header, nextCipher);
    if (nextImage is null)
        return VaultCoreStatus.backendFailure;

    image = nextImage;
    return VaultCoreStatus.ok;
}

VaultCoreStatus vaultRemoveUnlocked(
    ref ubyte[] image,
    CredentialNamespace ns,
    VaultSession session,
    string locator
) @safe
{
    ubyte[16] id;
    if (!parseLocator(locator, id))
        return VaultCoreStatus.invalidInput;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
    }

    auto status = openPayloadUnlocked(
        image,
        ns,
        session,
        header,
        plaintext,
        records
    );
    if (status != VaultCoreStatus.ok)
        return status;

    const index = findRecord(records, id);
    if (index < 0)
        return VaultCoreStatus.notFound;

    size_t total = payloadMagic.length + 4;
    foreach (i, ref const record; records)
    {
        if (i == cast(size_t)index)
            continue;

        const add = 16 + 4 + record.secretLength;
        if (add > maxPayloadBytes - total)
            return VaultCoreStatus.corruptData;
        total += add;
    }

    auto nextPayload = new ubyte[total];
    scope(exit) zero(nextPayload);
    Writer w = Writer(nextPayload, 0);
    if (!w.put(payloadMagic[]))
        return VaultCoreStatus.backendFailure;
    if (!w.putU32(cast(uint)(records.length - 1)))
        return VaultCoreStatus.backendFailure;

    foreach (i, ref const record; records)
    {
        if (i == cast(size_t)index)
            continue;

        if (record.secretOffset > plaintext.length ||
            record.secretLength > plaintext.length - record.secretOffset)
            return VaultCoreStatus.corruptData;

        if (!w.put(record.id[]))
            return VaultCoreStatus.backendFailure;
        if (!w.putU32(cast(uint)record.secretLength))
            return VaultCoreStatus.backendFailure;
        if (!w.put(plaintext[
            record.secretOffset ..
            record.secretOffset + record.secretLength
        ]))
            return VaultCoreStatus.backendFailure;
    }

    ubyte[] nextCipher;
    status = encryptPayloadUnlocked(
        session,
        ns,
        header.vaultId,
        nextPayload,
        header.payloadNonce,
        nextCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    auto nextImage = serializeImage(ns, header, nextCipher);
    if (nextImage is null)
        return VaultCoreStatus.backendFailure;

    image = nextImage;
    return VaultCoreStatus.ok;
}

private:

public:

/**
 * Create a version-1 empty encrypted vault image.
 */
VaultCoreStatus createEmptyVaultImage(
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    out ubyte[] image
) @trusted
{
    image = null;

    if (!ns.valid || passphrase.empty)
        return VaultCoreStatus.invalidInput;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    header.ops = defaultOps;
    header.memBytes = defaultMemBytes;

    ubyte[vaultKeyBytes] vaultKey;
    ubyte[vaultKeyBytes] kek;
    scope(exit)
    {
        zeroFixed(vaultKey);
        zeroFixed(kek);
    }

    randombytes_buf(header.salt.ptr, header.salt.length);
    randombytes_buf(header.vaultId.ptr, header.vaultId.length);
    randombytes_buf(header.wrapNonce.ptr, header.wrapNonce.length);
    randombytes_buf(vaultKey.ptr, vaultKey.length);

    if (!deriveKek(
        passphrase,
        header.salt,
        header.ops,
        header.memBytes,
        kek
    ))
        return VaultCoreStatus.backendFailure;

    auto wrapAd = buildWrapAd(
        ns,
        header.ops,
        header.memBytes,
        header.salt,
        header.vaultId
    );

    ulong wrappedLength;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
        header.wrappedKey.ptr,
        &wrappedLength,
        vaultKey.ptr,
        vaultKey.length,
        wrapAd.ptr,
        wrapAd.length,
        null,
        header.wrapNonce.ptr,
        kek.ptr
    ) != 0 ||
        wrappedLength != header.wrappedKey.length)
        return VaultCoreStatus.backendFailure;

    auto payload = emptyPayload();
    scope(exit) zero(payload);

    ubyte[] payloadCipher;
    auto status = encryptPayload(
        ns,
        header.vaultId,
        vaultKey,
        payload,
        header.payloadNonce,
        payloadCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    image = serializeImage(ns, header, payloadCipher);
    if (image is null)
        return VaultCoreStatus.backendFailure;

    return VaultCoreStatus.ok;
}

/**
 * Add a credential to an encrypted in-memory vault image.
 */
VaultCoreStatus vaultPut(
    ref ubyte[] image,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    scope ref const SecretBuffer secret,
    out string locator
) @safe
{
    locator = null;

    if (secret.length > maxSecretBytes)
        return VaultCoreStatus.tooLarge;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    ubyte[vaultKeyBytes] vaultKey;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
        zeroFixed(vaultKey);
    }

    auto status = openPayload(
        image,
        ns,
        passphrase,
        header,
        plaintext,
        records,
        vaultKey
    );
    if (status != VaultCoreStatus.ok)
        return status;

    ubyte[16] id;
    if (!generateUniqueId(records, id))
        return VaultCoreStatus.backendFailure;

    ubyte[] nextPayload;
    secret.withBytes((scope const(ubyte)[] bytes) @safe
    {
        nextPayload = buildPayload(
            plaintext,
            records,
            -1,
            bytes,
            true,
            id
        );
    });
    if (nextPayload is null)
        return VaultCoreStatus.tooLarge;
    scope(exit) zero(nextPayload);

    ubyte[] nextCipher;
    status = encryptPayload(
        ns,
        header.vaultId,
        vaultKey,
        nextPayload,
        header.payloadNonce,
        nextCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    auto nextImage = serializeImage(ns, header, nextCipher);
    if (nextImage is null)
        return VaultCoreStatus.backendFailure;

    image = nextImage;
    locator = locatorOf(id);
    return VaultCoreStatus.ok;
}

/**
 * Acquire one credential from an encrypted image.
 */
VaultCoreStatus vaultAcquire(
    scope const(ubyte)[] image,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    string locator,
    scope SecretCallback visitor
) @safe
{
    if (visitor is null)
        return VaultCoreStatus.invalidInput;

    ubyte[16] id;
    if (!parseLocator(locator, id))
        return VaultCoreStatus.invalidInput;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    ubyte[vaultKeyBytes] vaultKey;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
        zeroFixed(vaultKey);
    }

    auto status = openPayload(
        image,
        ns,
        passphrase,
        header,
        plaintext,
        records,
        vaultKey
    );
    if (status != VaultCoreStatus.ok)
        return status;

    const index = findRecord(records, id);
    if (index < 0)
        return VaultCoreStatus.notFound;

    const record = records[cast(size_t)index];

    if (record.secretOffset > plaintext.length ||
        record.secretLength > plaintext.length - record.secretOffset)
        return VaultCoreStatus.corruptData;

    visitor(plaintext[
        record.secretOffset ..
        record.secretOffset + record.secretLength
    ]);
    return VaultCoreStatus.ok;
}

/**
 * Replace one credential without changing its locator.
 */
VaultCoreStatus vaultReplace(
    ref ubyte[] image,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    string locator,
    scope ref const SecretBuffer replacement
) @safe
{
    if (replacement.length > maxSecretBytes)
        return VaultCoreStatus.tooLarge;

    ubyte[16] id;
    if (!parseLocator(locator, id))
        return VaultCoreStatus.invalidInput;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    ubyte[vaultKeyBytes] vaultKey;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
        zeroFixed(vaultKey);
    }

    auto status = openPayload(
        image,
        ns,
        passphrase,
        header,
        plaintext,
        records,
        vaultKey
    );
    if (status != VaultCoreStatus.ok)
        return status;

    const index = findRecord(records, id);
    if (index < 0)
        return VaultCoreStatus.notFound;

    ubyte[] nextPayload;
    replacement.withBytes((scope const(ubyte)[] bytes) @safe
    {
        nextPayload = buildPayload(
            plaintext,
            records,
            index,
            bytes,
            false,
            id
        );
    });
    if (nextPayload is null)
        return VaultCoreStatus.tooLarge;
    scope(exit) zero(nextPayload);

    ubyte[] nextCipher;
    status = encryptPayload(
        ns,
        header.vaultId,
        vaultKey,
        nextPayload,
        header.payloadNonce,
        nextCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    auto nextImage = serializeImage(ns, header, nextCipher);
    if (nextImage is null)
        return VaultCoreStatus.backendFailure;

    image = nextImage;
    return VaultCoreStatus.ok;
}

/**
 * Remove one credential from an encrypted image.
 */
VaultCoreStatus vaultRemove(
    ref ubyte[] image,
    CredentialNamespace ns,
    scope ref const SecretBuffer passphrase,
    string locator
) @safe
{
    ubyte[16] id;
    if (!parseLocator(locator, id))
        return VaultCoreStatus.invalidInput;

    if (!sodiumReady())
        return VaultCoreStatus.unavailable;

    HeaderView header;
    ubyte[] plaintext;
    RecordView[] records;
    ubyte[vaultKeyBytes] vaultKey;
    scope(exit)
    {
        if (plaintext !is null)
            zero(plaintext);
        zeroFixed(vaultKey);
    }

    auto status = openPayload(
        image,
        ns,
        passphrase,
        header,
        plaintext,
        records,
        vaultKey
    );
    if (status != VaultCoreStatus.ok)
        return status;

    const index = findRecord(records, id);
    if (index < 0)
        return VaultCoreStatus.notFound;

    size_t total = payloadMagic.length + 4;
    foreach (i, ref const record; records)
    {
        if (i == cast(size_t)index)
            continue;
        const add = 16 + 4 + record.secretLength;
        if (add > maxPayloadBytes - total)
            return VaultCoreStatus.corruptData;
        total += add;
    }

    auto nextPayload = new ubyte[total];
    scope(exit) zero(nextPayload);
    Writer w = Writer(nextPayload, 0);
    if (!w.put(payloadMagic[]))
        return VaultCoreStatus.backendFailure;
    if (!w.putU32(cast(uint)(records.length - 1)))
        return VaultCoreStatus.backendFailure;

    foreach (i, ref const record; records)
    {
        if (i == cast(size_t)index)
            continue;
        if (record.secretOffset > plaintext.length ||
            record.secretLength > plaintext.length - record.secretOffset)
            return VaultCoreStatus.corruptData;

        if (!w.put(record.id[]))
            return VaultCoreStatus.backendFailure;
        if (!w.putU32(cast(uint)record.secretLength))
            return VaultCoreStatus.backendFailure;
        if (!w.put(plaintext[
            record.secretOffset ..
            record.secretOffset + record.secretLength
        ]))
            return VaultCoreStatus.backendFailure;
    }

    ubyte[] nextCipher;
    status = encryptPayload(
        ns,
        header.vaultId,
        vaultKey,
        nextPayload,
        header.payloadNonce,
        nextCipher
    );
    if (status != VaultCoreStatus.ok)
        return status;

    auto nextImage = serializeImage(ns, header, nextCipher);
    if (nextImage is null)
        return VaultCoreStatus.backendFailure;

    image = nextImage;
    return VaultCoreStatus.ok;
}

@("vault crypto core round trip")
unittest
{
    CredentialNamespace ns;
    assert(CredentialNamespace.tryParse("org.example.vaulttest", ns));

    auto passphrase =
        SecretBuffer(cast(const(ubyte)[]) "correct horse battery staple");
    auto wrong = SecretBuffer(cast(const(ubyte)[]) "wrong passphrase");

    ubyte[] image;
    assert(createEmptyVaultImage(ns, passphrase, image) ==
        VaultCoreStatus.ok);
    assert(image.length > fixedHeaderBytes);

    ubyte[] secretBytes = [
        0x41, 0x00, 0x42, 0xff, 0x43
    ];
    auto secret = SecretBuffer(secretBytes);

    string locator;
    assert(vaultPut(image, ns, passphrase, secret, locator) ==
        VaultCoreStatus.ok);
    assert(locator.length == 32);

    bool called;
    assert(vaultAcquire(
        image,
        ns,
        passphrase,
        locator,
        (scope const(ubyte)[] bytes) @safe
        {
            assert(bytes == secretBytes);
            called = true;
        }
    ) == VaultCoreStatus.ok);
    assert(called);

    bool wrongCalled;
    assert(vaultAcquire(
        image,
        ns,
        wrong,
        locator,
        (scope const(ubyte)[]) @safe
        {
            wrongCalled = true;
        }
    ) == VaultCoreStatus.permissionDenied);
    assert(!wrongCalled);

    auto replacement =
        SecretBuffer(cast(const(ubyte)[]) "replacement");
    assert(vaultReplace(
        image,
        ns,
        passphrase,
        locator,
        replacement
    ) == VaultCoreStatus.ok);

    assert(vaultAcquire(
        image,
        ns,
        passphrase,
        locator,
        (scope const(ubyte)[] bytes) @safe
        {
            assert(bytes == cast(const(ubyte)[]) "replacement");
        }
    ) == VaultCoreStatus.ok);

    assert(vaultRemove(image, ns, passphrase, locator) ==
        VaultCoreStatus.ok);

    assert(vaultAcquire(
        image,
        ns,
        passphrase,
        locator,
        (scope const(ubyte)[]) @safe {}
    ) == VaultCoreStatus.notFound);
}

@("vault corruption never exposes plaintext")
unittest
{
    CredentialNamespace ns;
    assert(CredentialNamespace.tryParse("org.example.vaulttamper", ns));

    auto passphrase = SecretBuffer(cast(const(ubyte)[]) "passphrase");

    ubyte[] image;
    assert(createEmptyVaultImage(ns, passphrase, image) ==
        VaultCoreStatus.ok);

    auto secret = SecretBuffer(cast(const(ubyte)[]) "SENTINEL_SECRET");
    string locator;
    assert(vaultPut(image, ns, passphrase, secret, locator) ==
        VaultCoreStatus.ok);

    // Flip one ciphertext bit in the final byte. The authentication tag must
    // fail before the visitor is invoked.
    auto tampered = image.dup;
    tampered[$ - 1] ^= 0x01;

    bool called;
    assert(vaultAcquire(
        tampered,
        ns,
        passphrase,
        locator,
        (scope const(ubyte)[]) @safe
        {
            called = true;
        }
    ) == VaultCoreStatus.corruptData);
    assert(!called);
}
