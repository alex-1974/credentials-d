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
 * Locking and dump exclusion follow the selected retained-key policy;
 * mapping failure or an unmet strict policy is fatal to unlock. No fallback to ordinary heap memory.
 *
 * Because this object is GC-managed, consumers must not rely on class
 * finalization for prompt key destruction. EncryptedCredentialVault
 * exposes explicit lock() and calls it from its own best-effort destructor.
 */
final class VaultSession
{
    private ProtectedPages key_;
    private PageProtection protectionPolicy_ = PageProtection.bestEffort;

    this(PageProtection policy = PageProtection.bestEffort) @safe
    {
        protectionPolicy_ = policy;
    }
    private ubyte[16] vaultId_;
    private bool unlocked_;
    private bool version2_;
    private ubyte[16] generation_;
    private ulong policyRevision_;
    private ulong admissionEpoch_;

    // Serialized by the owning adapter. Exhaustion fails closed rather than
    // permitting an earlier authorization to become valid again.
    @property ulong admissionEpoch() const scope @safe nothrow @nogc
    {
        return admissionEpoch_;
    }

    @property bool unlocked() const scope @nogc nothrow @safe
    {
        return unlocked_;
    }

    bool set(
        scope const(ubyte)[] key,
        scope const ubyte[16] vaultId
    ) @safe
    {
        if (admissionEpoch_ == ulong.max || key.length != 32 || !key_.replace(key, protectionPolicy_))
            return false;
        vaultId_[] = vaultId[];
        ++admissionEpoch_;
        unlocked_ = true;
        version2_ = false;
        generation_[] = 0;
        policyRevision_ = 0;
        return true;
    }

    // Internal v2 session admission. Caller must authenticate the complete
    // image and policy before invoking this method.
    bool setV2(scope const(ubyte)[] key, scope const ubyte[16] vaultId,
        scope const ubyte[16] generation, ulong policyRevision) @safe
    {
        bool validId, validGeneration;
        foreach (b; vaultId) if (b != 0) validId = true;
        foreach (b; generation) if (b != 0) validGeneration = true;
        if (admissionEpoch_ == ulong.max || !validId || !validGeneration || policyRevision == 0 ||
            key.length != 32 || !key_.replace(key, protectionPolicy_))
            return false;
        vaultId_[] = vaultId[];
        generation_[] = generation[];
        policyRevision_ = policyRevision;
        ++admissionEpoch_;
        version2_ = true;
        unlocked_ = true;
        return true;
    }

    bool matchesV2(scope const ubyte[16] vaultId,
        scope const ubyte[16] generation, ulong policyRevision) const scope
        @safe pure nothrow @nogc
    {
        return unlocked_ && version2_ && vaultId_ == vaultId &&
            generation_ == generation && policyRevision_ == policyRevision;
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
        version2_ = false;
        generation_[] = 0;
        policyRevision_ = 0;
    }

    bool matchesVault(scope const ubyte[16] vaultId) const scope
        @nogc nothrow @safe
    {
        if (!unlocked_ || version2_)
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

@("v2 sessions reject legacy access and mismatched generation or revision")
unittest
{
    auto session = new VaultSession;
    ubyte[32] key;
    ubyte[16] id, generation, other;
    key[] = 0xA5;
    id[] = 1;
    generation[] = 2;
    other[] = 3;
    assert(session.setV2(key[], id, generation, 1));
    assert(session.matchesV2(id, generation, 1));
    assert(!session.matchesVault(id));
    assert(!session.matchesV2(other, generation, 1));
    assert(!session.matchesV2(id, other, 1));
    assert(!session.matchesV2(id, generation, 2));
    assert(!session.setV2(key[], id, generation, 0));
    assert(session.matchesV2(id, generation, 1));
    assert(session.set(key[], id));
    assert(session.matchesVault(id));
    assert(!session.matchesV2(id, generation, 1));
    assert(session.setV2(key[], id, generation, 2));
    session.clear();
    assert(!session.unlocked);
    assert(!session.matchesV2(id, generation, 2));
}
