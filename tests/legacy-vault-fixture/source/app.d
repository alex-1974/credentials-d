module app;

import credentials : CredentialHandle, CredentialNamespace, CredentialStatus, SecretBuffer;
import credentials.vault : EncryptedCredentialVault, VaultUnlockMethod;
import credentials.backend.vault.posix_protector : createVaultUnlockMethodForStore, unlockVaultWithEnvelope;
import credentials.store : SecretCallback;
import credentials.backend.vault.protector : VaultWrappingKeySource;
import std.file : read, write;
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
    assert(args.length == 3, "usage: fixture-tool generate|verify directory");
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
        assert(EncryptedCredentialVault.createNew(path, ns, password, vault) == CredentialStatus.ok);
        auto secret = SecretBuffer(expected);
        assert(vault.save(secret, handle) == CredentialStatus.ok);
        assert(createVaultUnlockMethodForStore(vault, "synthetic", binding, keySource, method) == CredentialStatus.ok);
        write(dir ~ "/legacy.envelope", method.serialize());
        write(dir ~ "/legacy.handle", handle.serialize());
        vault.lock();
        return;
    }
    assert(args[1] == "verify");
    assert(CredentialHandle.tryParse(cast(string)read(dir ~ "/legacy.handle"), handle));
    auto envelopeBytes = cast(ubyte[])read(dir ~ "/legacy.envelope");
    assert(VaultUnlockMethod.tryParse(envelopeBytes, method));
    assert(equal(method.serialize(), envelopeBytes));
    assert(EncryptedCredentialVault.openExisting(path, ns, vault) == CredentialStatus.ok);
    assert(vault.unlock(password) == CredentialStatus.ok);
    bool called;
    assert(vault.withSecret(handle, (scope const(ubyte)[] bytes) @safe {
        assert(bytes == expected);
        called = true;
    }) == CredentialStatus.ok);
    assert(called);
    vault.lock();
    assert(unlockVaultWithEnvelope(vault, method, keySource) == CredentialStatus.ok);
    called = false;
    assert(vault.withSecret(handle, (scope const(ubyte)[] bytes) @safe {
        assert(bytes == expected);
        called = true;
    }) == CredentialStatus.ok);
    assert(called);
    vault.lock();
    writeln("legacy fixture verified");
}
