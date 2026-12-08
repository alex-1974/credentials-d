module app;

import credentials : CredentialNamespace, CredentialStatus, SecretBuffer;
import credentials.vault : EncryptedCredentialVault;
import std.datetime.stopwatch : StopWatch;
import std.stdio : writeln, writefln;
import std.conv : to;
import std.file : exists;
import core.stdc.string : strlen;

// Private benchmark-only native declarations, not consumer API.
extern(C) nothrow @nogc
{
    int sodium_init();
    const(char)* sodium_version_string();
    int crypto_pwhash_alg_argon2id13();
    int crypto_pwhash(ubyte*, ulong, const(char)*, ulong,
        const(ubyte)*, ulong, size_t, int);
    void sodium_memzero(void*, size_t);
}

void main(string[] args)
{
    if (args.length != 3 && args.length != 4)
        throw new Exception("usage: vault-kdf-benchmark fresh-vault-path samples [all|unlock|64:3|128:3|256:3|512:3|64:5|128:5]");
    const mode = args.length == 4 ? args[3] : "all";
    if (mode != "all" && mode != "unlock" && mode != "64:3" &&
        mode != "128:3" && mode != "256:3" && mode != "512:3" &&
        mode != "64:5" && mode != "128:5")
        throw new Exception("invalid benchmark mode");
    const path = args[1];
    const samples = to!uint(args[2]);
    if (samples == 0 || samples > 100 || exists(path))
        throw new Exception("invalid sample count or existing vault");
    if (sodium_init() < 0)
        throw new Exception("sodium initialization failed");
    auto versionPtr = sodium_version_string();
    writeln("libsodium=", versionPtr[0 .. strlen(versionPtr)]);
    writeln("metric,memory_mib,ops,sample,microseconds");

    enum string password = "public-benchmark-password";
    ubyte[16] salt;
    ubyte[32] key;
    const uint[2][] profiles = [[64,3],[128,3],[256,3],[512,3],[64,5],[128,5]];
    foreach (profile; profiles)
    {
        if (mode != "all" && mode != to!string(profile[0]) ~ ":" ~ to!string(profile[1]))
            continue;
        foreach (sample; 0 .. samples + 1)
        {
            StopWatch sw;
            sw.start();
            const rc = crypto_pwhash(key.ptr, key.length, password.ptr,
                password.length, salt.ptr, profile[1],
                cast(size_t)profile[0] * 1024 * 1024,
                crypto_pwhash_alg_argon2id13());
            sw.stop();
            sodium_memzero(key.ptr, key.length);
            if (rc != 0)
                throw new Exception("native KDF failed; no fallback");
            if (sample != 0)
                writefln("native,%s,%s,%s,%s", profile[0], profile[1],
                    sample, sw.peek.total!"usecs");
        }
    }

    if (mode != "all" && mode != "unlock")
        return;

    auto secret = SecretBuffer(cast(const(ubyte)[])password);
    auto ns = CredentialNamespace("org.example.kdfbenchmark");
    EncryptedCredentialVault vault;
    if (EncryptedCredentialVault.createNew(path, ns, secret, vault) != CredentialStatus.ok)
        throw new Exception("vault creation failed");
    scope(exit) vault.lock();
    foreach (sample; 0 .. samples + 1)
    {
        vault.lock();
        StopWatch sw;
        sw.start();
        const status = vault.unlock(secret);
        sw.stop();
        if (status != CredentialStatus.ok)
            throw new Exception("vault unlock failed");
        if (sample != 0)
            writefln("vault_unlock,64,3,%s,%s", sample, sw.peek.total!"usecs");
    }
}
