module app;

version (linux):

import core.sys.posix.sys.stat :
    S_IRUSR,
    S_IRWXU,
    S_IWUSR,
    chmod;
import core.sys.posix.unistd :
    getpid,
    symlink;
import core.thread : Thread;
import credentials :
    CredentialHandle,
    CredentialNamespace,
    CredentialStatus,
    SecretBuffer,
    SecretCallback;
import credentials.vault :
    EncryptedCredentialVault,
    VaultUnlockMethod, VaultKeyProtection;
import credentials.backend.vault.posix_protector :
    createVaultUnlockMethodForStore,
    unlockVaultWithEnvelope;
import credentials.backend.vault.protector :
    VaultWrappingKeySource,
    protectorSaltBytes;
import std.conv : to;
import std.exception : enforce;
import std.stdio : writeln;
import std.file :
    copy,
    exists,
    mkdir,
    rmdirRecurse,
    tempDir,
    write;
import std.path : buildPath;
import std.string : toStringz;

private CredentialNamespace nsOf(string text)
{
    CredentialNamespace ns;
    enforce(CredentialNamespace.tryParse(text, ns));
    return ns;
}

private void makePrivateDirectory(string path)
{
    mkdir(path);
    enforce(chmod(
        toStringz(path),
        cast(uint) S_IRWXU
    ) == 0);
}

private void makeOwnerOnly(string path)
{
    enforce(chmod(
        toStringz(path),
        cast(uint)(S_IRUSR | S_IWUSR)
    ) == 0);
}

void main(string[] args)
{
    const root = buildPath(
        tempDir(),
        "credentials-d-vault-posix-" ~ getpid().to!string
    );

    if (root.exists)
        rmdirRecurse(root);

    makePrivateDirectory(root);
    scope(exit)
    {
        if (root.exists)
            rmdirRecurse(root);
    }

    const vaultPath = buildPath(root, "primary.vault");
    auto ns = nsOf("org.example.posixvault");
    auto otherNs = nsOf("org.example.other");

    auto passphrase =
        SecretBuffer(cast(const(ubyte)[]) "correct test passphrase");
    auto wrongPassphrase =
        SecretBuffer(cast(const(ubyte)[]) "wrong test passphrase");

    if (args.length == 2 && args[1] == "--zero-memlock")
    {
        EncryptedCredentialVault strict;
        foreach (policy; [VaultKeyProtection.requireLock,
            VaultKeyProtection.requireLockAndDumpExclusion])
        {
            enforce(EncryptedCredentialVault.createNew(vaultPath, ns, passphrase,
                policy, strict) == CredentialStatus.storageFailure);
            enforce(strict is null && !vaultPath.exists);
        }
        EncryptedCredentialVault best;
        enforce(EncryptedCredentialVault.createNew(vaultPath, ns, passphrase,
            best) == CredentialStatus.ok);
        enforce(!best.isLocked && !best.keyProtectionEvidence.locked,
            "positive control: best effort must work without lock");
        ubyte[32] wrapping;
        wrapping[] = 0xA5;
        VaultWrappingKeySource source =
            (scope const ubyte[protectorSaltBytes], scope SecretCallback visitor) @safe {
                visitor(wrapping[]);
                return CredentialStatus.ok;
            };
        VaultUnlockMethod envelope;
        enforce(createVaultUnlockMethodForStore(best, "test-protector",
            cast(const(ubyte)[]) "quota-test", source, envelope) == CredentialStatus.ok);
        best.lock();
        foreach (policy; [VaultKeyProtection.requireLock,
            VaultKeyProtection.requireLockAndDumpExclusion])
        {
            enforce(EncryptedCredentialVault.openExisting(vaultPath, ns, policy,
                strict) == CredentialStatus.ok);
            enforce(strict.unlock(passphrase) == CredentialStatus.storageFailure);
            enforce(strict.isLocked && !strict.keyProtectionEvidence.locked &&
                !strict.keyProtectionEvidence.dumpExcluded);
            enforce(unlockVaultWithEnvelope(strict, envelope, source) ==
                CredentialStatus.storageFailure);
            enforce(strict.isLocked && !strict.keyProtectionEvidence.locked &&
                !strict.keyProtectionEvidence.dumpExcluded);
        }
        enforce(best.unlock(passphrase) == CredentialStatus.ok);
        best.lock();
        enforce(unlockVaultWithEnvelope(best, envelope, source) == CredentialStatus.ok);
        enforce(!best.keyProtectionEvidence.locked);
        best.lock();
        writeln("consumer zero memlock policy qualification PASS");
        return;
    }
    enforce(args.length == 1, "unexpected arguments");

    EncryptedCredentialVault store;
    enforce(EncryptedCredentialVault.createNew(
        vaultPath,
        ns,
        passphrase,
        store
    ) == CredentialStatus.ok);
    enforce(store !is null);
    enforce(!store.isLocked);

    ubyte[] binary = [0x41, 0x00, 0x42, 0xff, 0x43];
    auto secret = SecretBuffer(binary);

    CredentialHandle handle;
    enforce(store.save(secret, handle) == CredentialStatus.ok);
    enforce(handle.valid);

    bool acquired;
    enforce(store.withSecret(
        handle,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes == binary);
            acquired = true;
        }
    ) == CredentialStatus.ok);
    enforce(acquired);

    // Explicit lock destroys the retained vault key.
    store.lock();
    enforce(store.isLocked);

    bool calledWhileLocked;
    enforce(store.withSecret(
        handle,
        (scope const(ubyte)[]) @safe
        {
            calledWhileLocked = true;
        }
    ) == CredentialStatus.locked);
    enforce(!calledWhileLocked);

    enforce(store.unlock(wrongPassphrase) ==
        CredentialStatus.permissionDenied);
    enforce(store.isLocked);

    enforce(store.unlock(passphrase) == CredentialStatus.ok);
    enforce(!store.isLocked);

    enforce(!store.keyProtectionEvidence.locked || !store.isLocked);
    // Strict policies either establish actual native evidence or fail closed.
    EncryptedCredentialVault strict;
    enforce(EncryptedCredentialVault.openExisting(vaultPath, ns,
        VaultKeyProtection.requireLockAndDumpExclusion, strict) == CredentialStatus.ok);
    enforce(strict.isLocked && !strict.keyProtectionEvidence.locked &&
        !strict.keyProtectionEvidence.dumpExcluded);
    const strictStatus = strict.unlock(passphrase);
    if (strictStatus == CredentialStatus.ok)
        enforce(strict.keyProtectionEvidence.locked && strict.keyProtectionEvidence.dumpExcluded);
    else
        enforce(strictStatus == CredentialStatus.storageFailure && strict.isLocked);
    strict.lock();
    enforce(!strict.keyProtectionEvidence.locked && !strict.keyProtectionEvidence.dumpExcluded);
    EncryptedCredentialVault invalid;
    enforce(EncryptedCredentialVault.openExisting(vaultPath, ns,
        cast(VaultKeyProtection)99, invalid) == CredentialStatus.invalidInput);
    enforce(invalid is null);

    // Reopen through a new store object.
    EncryptedCredentialVault reopened;
    enforce(EncryptedCredentialVault.openExisting(
        vaultPath,
        ns,
        reopened
    ) == CredentialStatus.ok);
    enforce(reopened.isLocked);
    enforce(reopened.unlock(passphrase) == CredentialStatus.ok);

    enforce(reopened.withSecret(
        handle,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes == binary);
        }
    ) == CredentialStatus.ok);

    auto replacement =
        SecretBuffer(cast(const(ubyte)[]) "replacement");
    enforce(reopened.update(
        handle,
        replacement
    ) == CredentialStatus.ok);

    enforce(reopened.withSecret(
        handle,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes ==
                cast(const(ubyte)[]) "replacement");
        }
    ) == CredentialStatus.ok);

    // External protector envelopes wrap the same random vault key without
    // changing the vault image. Multiple wrappers can coexist and the normal
    // passphrase remains a recovery path.
    ubyte[32] wrappingKeyA;
    ubyte[32] wrappingKeyB;
    wrappingKeyA[] = 0x11;
    wrappingKeyB[] = 0x22;

    VaultWrappingKeySource sourceA =
        (scope const ubyte[protectorSaltBytes] salt,
         scope SecretCallback visitor) @safe
        {
            enforce(salt.length == protectorSaltBytes);
            visitor(wrappingKeyA[]);
            return CredentialStatus.ok;
        };

    VaultWrappingKeySource sourceB =
        (scope const ubyte[protectorSaltBytes] salt,
         scope SecretCallback visitor) @safe
        {
            enforce(salt.length == protectorSaltBytes);
            visitor(wrappingKeyB[]);
            return CredentialStatus.ok;
        };

    VaultUnlockMethod envelopeA;
    VaultUnlockMethod envelopeB;

    enforce(createVaultUnlockMethodForStore(
        reopened,
        "test-protector",
        cast(const(ubyte)[]) "binding-a",
        sourceA,
        envelopeA
    ) == CredentialStatus.ok);

    enforce(createVaultUnlockMethodForStore(
        reopened,
        "test-protector",
        cast(const(ubyte)[]) "binding-b",
        sourceB,
        envelopeB
    ) == CredentialStatus.ok);

    const serializedA = envelopeA.serialize();
    VaultUnlockMethod parsedA;
    enforce(VaultUnlockMethod.tryParse(
        serializedA,
        parsedA
    ));

    reopened.lock();
    enforce(reopened.isLocked);

    enforce(unlockVaultWithEnvelope(
        reopened,
        parsedA,
        sourceA
    ) == CredentialStatus.ok);
    enforce(!reopened.isLocked);

    enforce(reopened.withSecret(
        handle,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes ==
                cast(const(ubyte)[]) "replacement");
        }
    ) == CredentialStatus.ok);

    reopened.lock();
    enforce(unlockVaultWithEnvelope(
        reopened,
        envelopeB,
        sourceB
    ) == CredentialStatus.ok);

    // Wrong protector output fails at the envelope AEAD and never unlocks.
    reopened.lock();

    VaultWrappingKeySource wrongSource =
        (scope const ubyte[protectorSaltBytes],
         scope SecretCallback visitor) @safe
        {
            ubyte[32] wrongKey;
            wrongKey[] = 0x33;
            visitor(wrongKey[]);
            return CredentialStatus.ok;
        };

    enforce(unlockVaultWithEnvelope(
        reopened,
        envelopeA,
        wrongSource
    ) == CredentialStatus.permissionDenied);
    enforce(reopened.isLocked);

    // Protector binding bytes are authenticated associated data.
    auto tamperedEnvelopeBytes = serializedA.dup;
    tamperedEnvelopeBytes[$ - 1] ^= 0x01;

    VaultUnlockMethod tamperedEnvelope;
    enforce(VaultUnlockMethod.tryParse(
        tamperedEnvelopeBytes,
        tamperedEnvelope
    ));

    enforce(unlockVaultWithEnvelope(
        reopened,
        tamperedEnvelope,
        sourceA
    ) == CredentialStatus.permissionDenied);
    enforce(reopened.isLocked);

    // Existing passphrase recovery remains available after hardware-wrapper
    // failures.
    enforce(reopened.unlock(passphrase) ==
        CredentialStatus.ok);

    // Wrong namespace is rejected without password work.
    EncryptedCredentialVault wrongNamespace;
    enforce(EncryptedCredentialVault.openExisting(
        vaultPath,
        otherNs,
        wrongNamespace
    ) == CredentialStatus.invalidInput);
    enforce(wrongNamespace is null);

    // A vault handle is bound to the specific non-secret vault id.
    const secondPath = buildPath(root, "second.vault");
    EncryptedCredentialVault second;
    enforce(EncryptedCredentialVault.createNew(
        secondPath,
        ns,
        passphrase,
        second
    ) == CredentialStatus.ok);

    enforce(second.withSecret(
        handle,
        (scope const(ubyte)[]) @safe {}
    ) == CredentialStatus.invalidInput);

    // Replacing the underlying file with another valid vault invalidates the
    // retained session instead of applying the old key to the new vault.
    copy(secondPath, vaultPath);
    makeOwnerOnly(vaultPath);

    bool calledAfterSwap;
    enforce(reopened.withSecret(
        handle,
        (scope const(ubyte)[]) @safe
        {
            calledAfterSwap = true;
        }
    ) == CredentialStatus.locked);
    enforce(!calledAfterSwap);
    enforce(reopened.isLocked);

    // Use second.vault for the remaining file-state tests.
    second.lock();

    // Too-open vault permissions fail closed.
    enforce(chmod(
        toStringz(secondPath),
        cast(uint)(S_IRUSR | S_IWUSR | 0x20 | 0x04)
    ) == 0);

    EncryptedCredentialVault insecureMode;
    enforce(EncryptedCredentialVault.openExisting(
        secondPath,
        ns,
        insecureMode
    ) == CredentialStatus.permissionDenied);
    enforce(insecureMode is null);
    makeOwnerOnly(secondPath);

    // Final-component symlink is never followed.
    const target = buildPath(root, "target.bin");
    target.write("not a vault");
    makeOwnerOnly(target);

    const linkedVault = buildPath(root, "linked.vault");
    enforce(symlink(
        toStringz(target),
        toStringz(linkedVault)
    ) == 0);

    EncryptedCredentialVault linked;
    enforce(EncryptedCredentialVault.openExisting(
        linkedVault,
        ns,
        linked
    ) == CredentialStatus.permissionDenied);
    enforce(linked is null);

    // A malicious/pre-existing lock symlink is also rejected.
    const blockedPath = buildPath(root, "blocked.vault");
    const blockedLock = blockedPath ~ ".lock";
    enforce(symlink(
        toStringz(target),
        toStringz(blockedLock)
    ) == 0);

    EncryptedCredentialVault blocked;
    enforce(EncryptedCredentialVault.createNew(
        blockedPath,
        ns,
        passphrase,
        blocked
    ) == CredentialStatus.permissionDenied);
    enforce(blocked is null);

    // Oversized encrypted files are rejected before content allocation/parsing.
    const oversizedPath = buildPath(root, "oversized.vault");
    auto oversized = new ubyte[17 * 1024 * 1024];
    oversizedPath.write(oversized);
    makeOwnerOnly(oversizedPath);

    EncryptedCredentialVault oversizedStore;
    enforce(EncryptedCredentialVault.openExisting(
        oversizedPath,
        ns,
        oversizedStore
    ) == CredentialStatus.corruptedData);
    enforce(oversizedStore is null);

    // Independently opened store instances must serialize through the stable
    // sidecar flock. Both writes must survive; otherwise this would expose a
    // lost-update race despite each instance being internally synchronized.
    const concurrentPath = buildPath(root, "concurrent.vault");

    EncryptedCredentialVault concurrentSeed;
    enforce(EncryptedCredentialVault.createNew(
        concurrentPath,
        ns,
        passphrase,
        concurrentSeed
    ) == CredentialStatus.ok);
    concurrentSeed.lock();

    EncryptedCredentialVault writerA;
    EncryptedCredentialVault writerB;
    enforce(EncryptedCredentialVault.openExisting(
        concurrentPath,
        ns,
        writerA
    ) == CredentialStatus.ok);
    enforce(EncryptedCredentialVault.openExisting(
        concurrentPath,
        ns,
        writerB
    ) == CredentialStatus.ok);
    enforce(writerA.unlock(passphrase) == CredentialStatus.ok);
    enforce(writerB.unlock(passphrase) == CredentialStatus.ok);

    CredentialHandle concurrentHandleA;
    CredentialHandle concurrentHandleB;
    CredentialStatus concurrentStatusA = CredentialStatus.storageFailure;
    CredentialStatus concurrentStatusB = CredentialStatus.storageFailure;

    auto threadA = new Thread({
        auto threadSecret =
            SecretBuffer(cast(const(ubyte)[]) "concurrent-a");
        concurrentStatusA =
            writerA.save(threadSecret, concurrentHandleA);
    });

    auto threadB = new Thread({
        auto threadSecret =
            SecretBuffer(cast(const(ubyte)[]) "concurrent-b");
        concurrentStatusB =
            writerB.save(threadSecret, concurrentHandleB);
    });

    threadA.start();
    threadB.start();
    threadA.join();
    threadB.join();

    enforce(concurrentStatusA == CredentialStatus.ok);
    enforce(concurrentStatusB == CredentialStatus.ok);
    enforce(concurrentHandleA.valid);
    enforce(concurrentHandleB.valid);

    writerA.lock();
    writerB.lock();

    EncryptedCredentialVault concurrentCheck;
    enforce(EncryptedCredentialVault.openExisting(
        concurrentPath,
        ns,
        concurrentCheck
    ) == CredentialStatus.ok);
    enforce(concurrentCheck.unlock(passphrase) == CredentialStatus.ok);

    enforce(concurrentCheck.withSecret(
        concurrentHandleA,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes == cast(const(ubyte)[]) "concurrent-a");
        }
    ) == CredentialStatus.ok);

    enforce(concurrentCheck.withSecret(
        concurrentHandleB,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes == cast(const(ubyte)[]) "concurrent-b");
        }
    ) == CredentialStatus.ok);

    // A crash before atomic commit can leave an encrypted same-directory
    // temporary image. Such residue must never shadow or replace the committed
    // vault. Copying the committed image models encrypted temp-file contents
    // without ever creating a plaintext fixture.
    const residuePath =
        concurrentPath ~ ".tmp-00000000000000000000000000000000";
    copy(concurrentPath, residuePath);
    makeOwnerOnly(residuePath);

    EncryptedCredentialVault residueCheck;
    enforce(EncryptedCredentialVault.openExisting(
        concurrentPath,
        ns,
        residueCheck
    ) == CredentialStatus.ok);
    enforce(residueCheck.unlock(passphrase) == CredentialStatus.ok);

    enforce(residueCheck.withSecret(
        concurrentHandleA,
        (scope const(ubyte)[] bytes) @safe
        {
            enforce(bytes == cast(const(ubyte)[]) "concurrent-a");
        }
    ) == CredentialStatus.ok);

    concurrentCheck.lock();
    residueCheck.lock();

    // Logical delete survives reopen.
    EncryptedCredentialVault finalStore;
    enforce(EncryptedCredentialVault.openExisting(
        secondPath,
        ns,
        finalStore
    ) == CredentialStatus.ok);
    enforce(finalStore.unlock(passphrase) == CredentialStatus.ok);

    auto finalSecret =
        SecretBuffer(cast(const(ubyte)[]) "delete-me");
    CredentialHandle finalHandle;
    enforce(finalStore.save(
        finalSecret,
        finalHandle
    ) == CredentialStatus.ok);

    enforce(finalStore.remove(finalHandle) ==
        CredentialStatus.ok);

    bool calledAfterDelete;
    enforce(finalStore.withSecret(
        finalHandle,
        (scope const(ubyte)[]) @safe
        {
            calledAfterDelete = true;
        }
    ) == CredentialStatus.notFound);
    enforce(!calledAfterDelete);

    finalStore.lock();
    EncryptedCredentialVault afterDelete;
    enforce(EncryptedCredentialVault.openExisting(secondPath, ns, afterDelete) == CredentialStatus.ok);
    enforce(afterDelete.unlock(passphrase) == CredentialStatus.ok);
    enforce(afterDelete.withSecret(finalHandle, (scope const(ubyte)[]) @safe {
        calledAfterDelete = true;
    }) == CredentialStatus.notFound);
    enforce(!calledAfterDelete);
    afterDelete.lock();
    writeln("POSIX vault integration PASS (CRUD, reopen, protectors, concurrency)");
}
