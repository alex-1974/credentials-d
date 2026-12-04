/** Internal identifiers. These are not consumer-selectable algorithms. */
module credentials.backend.vault.suites;

package(credentials.backend.vault):
enum ushort legacyVaultVersion = 1;
enum ushort legacyEnvelopeVersion = 1;
enum ushort argon2id13Id = 1;
// Explicit in v2; v1 has no such field.
enum ushort xchacha20Poly1305IetfId = 1;

bool acceptsLegacyVault(ushort version_, ushort kdf)
    @safe pure nothrow @nogc
{
    return version_ == legacyVaultVersion && kdf == argon2id13Id;
}

enum ushort vaultV2Version = 2;
enum ushort payloadPld1Id = 1;
enum ushort passwordProtectorId = 1;
enum ushort passwordProtectorVersion = 1;

bool acceptsV2Suite(ushort framing, ushort suite, ushort codec)
    @safe pure nothrow @nogc
{
    return framing == vaultV2Version && suite == xchacha20Poly1305IetfId &&
        codec == payloadPld1Id;
}

bool acceptsV2Protector(ushort kind, ushort revision, ushort kdf)
    @safe pure nothrow @nogc
{
    return kind == passwordProtectorId && revision == passwordProtectorVersion &&
        kdf == argon2id13Id;
}

@("legacy registry rejects unknown identifiers")
unittest
{
    assert(acceptsLegacyVault(1, 1));
    assert(!acceptsLegacyVault(0, 1));
    assert(!acceptsLegacyVault(2, 1));
    assert(!acceptsLegacyVault(1, 0));
    assert(!acceptsLegacyVault(1, ushort.max));
}
