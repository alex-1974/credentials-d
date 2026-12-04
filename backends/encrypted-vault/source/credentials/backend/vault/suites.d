/** Internal identifiers. These are not consumer-selectable algorithms. */
module credentials.backend.vault.suites;

package(credentials.backend.vault):
enum ushort legacyVaultVersion = 1;
enum ushort legacyEnvelopeVersion = 1;
enum ushort argon2id13Id = 1;
// Reserved for a future explicit suite field; v1 has no such field.
enum ushort xchacha20Poly1305IetfId = 1;

bool acceptsLegacyVault(ushort version_, ushort kdf)
    @safe pure nothrow @nogc
{
    return version_ == legacyVaultVersion && kdf == argon2id13Id;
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
