module app;

import credentials : CredentialHandle, CredentialNamespace, CredentialStatus, SecretBuffer;
import credentials.vault : EncryptedCredentialVault, VaultUnlockMethod;
import credentials.backend.vault.posix_protector : createVaultUnlockMethodForStore, unlockVaultWithEnvelope;
import credentials.store : SecretCallback;
import credentials.backend.vault.protector : VaultWrappingKeySource;
import credentials.backend.vault.core : vaultAcquire, VaultCoreStatus;
import std.file : read, write;
import std.exception : enforce;
import std.stdio : writeln;
import std.algorithm.comparison : equal;

private CredentialStatus syntheticKey(scope const ubyte[32] salt, scope SecretCallback visitor) @safe
{
    // Public test material only; never use this protector in production.
    ubyte[32] key;
    foreach (i; 0 .. key.length)
        key[i] = cast(ubyte)(salt[i] ^ 0xA5);
    visitor(key[]);
    return CredentialStatus.ok;
}

void main(string[] args)
{
    enforce(args.length == 3, "usage: fixture-tool generate|verify directory");
    const dir = args[2];
    const path = dir ~ "/legacy.vault";
    auto ns = CredentialNamespace("org.example.legacyfixture");
    auto password = SecretBuffer(cast(const(ubyte)[]) "public-fixture-password");
    immutable ubyte[] expected = [0x41, 0x00, 0xff, 0x42];
    EncryptedCredentialVault vault;
    CredentialHandle handle;
    VaultUnlockMethod method;
    const ubyte[] binding = [1, 2, 3];
    VaultWrappingKeySource keySource = (scope const ubyte[32] salt, scope SecretCallback visitor) @safe {
        return syntheticKey(salt, visitor);
    };
    if (args[1] == "generate")
    {
        enforce(EncryptedCredentialVault.createNew(path, ns, password, vault) == CredentialStatus.ok);
        auto secret = SecretBuffer(expected);
        enforce(vault.save(secret, handle) == CredentialStatus.ok);
        enforce(createVaultUnlockMethodForStore(vault, "synthetic", binding, keySource, method) == CredentialStatus.ok);
        write(dir ~ "/legacy.envelope", method.serialize());
        write(dir ~ "/legacy.handle", handle.serialize());
        vault.lock();
        return;
    }
    enforce(args[1] == "verify");
    enforce(CredentialHandle.tryParse(cast(string)read(dir ~ "/legacy.handle"), handle));
    auto envelopeBytes = cast(ubyte[])read(dir ~ "/legacy.envelope");
    enforce(VaultUnlockMethod.tryParse(envelopeBytes, method));
    enforce(equal(method.serialize(), envelopeBytes));
    enforce(EncryptedCredentialVault.openExisting(path, ns, vault) == CredentialStatus.ok);
    enforce(vault.unlock(password) == CredentialStatus.ok);
    bool called;
    enforce(vault.withSecret(handle, (scope const(ubyte)[] bytes) @safe {
        enforce(bytes == expected);
        called = true;
    }) == CredentialStatus.ok);
    enforce(called);
    vault.lock();
    enforce(unlockVaultWithEnvelope(vault, method, keySource) == CredentialStatus.ok);
    called = false;
    enforce(vault.withSecret(handle, (scope const(ubyte)[] bytes) @safe {
        enforce(bytes == expected);
        called = true;
    }) == CredentialStatus.ok);
    enforce(called);
    vault.lock();
    // Exercise the fixed wire bytes directly, without modifying the source fixture.
    auto image = cast(ubyte[])read(path);
    auto handleText = handle.serialize();
    auto locator = handleText[$ - 32 .. $];
    auto wrong = SecretBuffer(cast(const(ubyte)[]) "incorrect-fixture-password");
    called = false;
    enforce(vaultAcquire(image, ns, wrong, locator,
        (scope const(ubyte)[] bytes) @safe { called = true; }) ==
        VaultCoreStatus.permissionDenied);
    enforce(!called);
    foreach (offset; [8, 12, 14])
    {
        auto changed = image.dup;
        changed[offset] = 0xff;
        called = false;
        enforce(vaultAcquire(changed, ns, password, locator,
            (scope const(ubyte)[] bytes) @safe { called = true; }) ==
            VaultCoreStatus.corruptData);
        enforce(!called);
    }
    foreach (cut; [cast(size_t)0, 8, 28, image.length - 1])
    {
        called = false;
        enforce(vaultAcquire(image[0 .. cut], ns, password, locator,
            (scope const(ubyte)[] bytes) @safe { called = true; }) ==
            VaultCoreStatus.corruptData);
        enforce(!called);
    }
    auto changedEnvelope = envelopeBytes.dup;
    changedEnvelope[8] = 0xff;
    VaultUnlockMethod rejected;
    enforce(!VaultUnlockMethod.tryParse(changedEnvelope, rejected));
    enforce(!VaultUnlockMethod.tryParse(envelopeBytes[0 .. $ - 1], rejected));
    changedEnvelope = envelopeBytes.dup;
    // v1 wrapped key starts after magic, lengths, vault ID, salt and nonce.
    changedEnvelope[88] ^= 1;
    enforce(VaultUnlockMethod.tryParse(changedEnvelope, rejected));
    enforce(unlockVaultWithEnvelope(vault, rejected, keySource) ==
        CredentialStatus.permissionDenied);
    VaultWrappingKeySource wrongSource =
        (scope const ubyte[32] salt, scope SecretCallback visitor) @safe {
            ubyte[32] key;
            visitor(key[]);
            return CredentialStatus.ok;
        };
    enforce(unlockVaultWithEnvelope(vault, method, wrongSource) ==
        CredentialStatus.permissionDenied);
    // Positive control: failed attempts must leave the valid method usable.
    enforce(unlockVaultWithEnvelope(vault, method, keySource) == CredentialStatus.ok);
    vault.lock();
    writeln("legacy fixture verified (positive and negative cases)");
}
