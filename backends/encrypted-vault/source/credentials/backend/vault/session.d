/**
 * Retained unlocked-vault key state.
 */
module credentials.backend.vault.session;

import credentials.backend.memory.protected_pages : ProtectedPages, PageProtection, ProtectionEvidence;

package(credentials.backend.vault):

alias VaultKeyVisitor =
    void delegate(scope const(ubyte)[] key) @safe;

/**
 * Holds only the random vault key for an unlocked session.
 *
 * The user's passphrase is never retained. The key bytes live in
 * isolated non-GC pages and are explicitly cleared by lock().
 * Locking and dump exclusion are best effort; mapping failure is fatal
 * to unlock. No fallback to ordinary heap memory.
 *
 * Because this object is GC-managed, consumers must not rely on class
 * finalization for prompt key destruction. EncryptedCredentialVault
 * exposes explicit lock() and calls it from its own best-effort destructor.
 */
final class VaultSession
{
    private ProtectedPages key_;
    private ubyte[16] vaultId_;
    private bool unlocked_;

    @property bool unlocked() const scope @nogc nothrow @safe
    {
        return unlocked_;
    }

    bool set(
        scope const(ubyte)[] key,
        scope const ubyte[16] vaultId
    ) @safe
    {
        if (key.length != 32 || !key_.replace(key, PageProtection.bestEffort))
            return false;
        vaultId_[] = vaultId[];
        unlocked_ = true;
        return true;
    }

    @property ProtectionEvidence protection() const scope @safe nothrow @nogc
    {
        return key_.evidence;
    }

    void clear() scope @safe
    {
        key_.clear();
        vaultId_[] = 0;
        unlocked_ = false;
    }

    bool matchesVault(scope const ubyte[16] vaultId) const scope
        @nogc nothrow @safe
    {
        if (!unlocked_)
            return false;

        return vaultId_ == vaultId;
    }

    string vaultIdText() const scope @safe
    in (unlocked_)
    {
        enum string digits = "0123456789abcdef";
        char[32] encoded;

        foreach (i, value; vaultId_)
        {
            encoded[i * 2] = digits[value >> 4];
            encoded[i * 2 + 1] = digits[value & 0x0f];
        }

        return encoded[].idup;
    }

    void withKey(scope VaultKeyVisitor visitor) const scope @safe
    in (visitor !is null)
    in (unlocked_)
    {
        key_.withReadBytes(visitor);
    }

    ~this() scope @safe
    {
        clear();
    }
}

@("session replacement preserves valid key on rejected input and clears evidence")
unittest
{
    auto session = new VaultSession;
    ubyte[32] key;
    key[] = 0xA5;
    ubyte[16] id;
    id[] = 1;
    assert(session.set(key[], id));
    assert(session.unlocked && session.matchesVault(id));
    ubyte[16] other;
    other[] = 2;
    assert(!session.set(key[0 .. 31], other));
    assert(session.matchesVault(id));
    bool visited;
    session.withKey((scope const(ubyte)[] bytes) @safe {
        assert(bytes.length == 32);
        foreach (value; bytes) assert(value == 0xA5);
        visited = true;
    });
    assert(visited);
    key[] = 0x5A;
    assert(session.set(key[], other));
    assert(session.matchesVault(other) && !session.matchesVault(id));
    session.withKey((scope const(ubyte)[] bytes) @safe {
        foreach (value; bytes) assert(value == 0x5A);
    });
    session.clear();
    assert(!session.unlocked);
    assert(!session.protection.locked && !session.protection.dumpExcluded);
    session.clear();
}
