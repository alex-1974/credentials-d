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

// Separate vaults avoid serializing on one store or sidecar lock. All
// workers exercise the real process-wide KDF admission via unlock().
private void concurrentUnlock(string path, uint samples, uint count)
{
    import core.thread : Thread;
    import core.sync.barrier : Barrier;
    import std.exception : enforce;

    enum string password = "public-concurrent-benchmark-password";
    auto ns = CredentialNamespace("org.example.kdfconcurrent");
    EncryptedCredentialVault[] stores;
    foreach (i; 0 .. count)
    {
        auto secret = SecretBuffer(cast(const(ubyte)[])password);
        EncryptedCredentialVault store;
        enforce(EncryptedCredentialVault.createNew(path ~ "." ~ to!string(i),
            ns, secret, store) == CredentialStatus.ok);
        store.lock();
        stores ~= store;
    }
    scope(exit) foreach (store; stores) store.lock();

    struct Sample
    {
        CredentialStatus status;
        long microseconds;
        bool locked;
    }
    auto results = new Sample[count * (samples + 1)];
    auto barrier = new Barrier(count);
    Thread[] workers;
    Thread makeWorker(uint worker)
    {
        return new Thread({
            auto secret = SecretBuffer(cast(const(ubyte)[])password);
            auto store = stores[worker];
            foreach (round; 0 .. samples + 1)
            {
                store.lock();
                barrier.wait();
                StopWatch sw;
                sw.start();
                auto status = store.unlock(secret);
                sw.stop();
                results[round * count + worker] =
                    Sample(status, sw.peek.total!"usecs", store.isLocked);
                barrier.wait();
            }
            store.lock();
        });
    }
    foreach (i; 0 .. count) workers ~= makeWorker(i);
    foreach (worker; workers) worker.start();
    foreach (worker; workers) worker.join();

    writeln("round,worker,status,microseconds");
    size_t accepted, rejected;
    foreach (round; 0 .. samples + 1)
    {
        size_t successes;
        foreach (worker; 0 .. count)
        {
            const result = results[round * count + worker];
            enforce(result.status == CredentialStatus.ok ||
                result.status == CredentialStatus.storageFailure,
                "unexpected unlock status");
            enforce(result.locked == (result.status != CredentialStatus.ok),
                "unlock state mismatch");
            if (result.status == CredentialStatus.ok) ++successes;
            if (round == 0) continue;
            if (result.status == CredentialStatus.ok) ++accepted;
            else ++rejected;
            writefln("%s,%s,%s,%s", round, worker,
                result.status, result.microseconds);
        }
        enforce(successes > 0, "no successful unlock in round");
    }
    // Scheduling can serialize even a simultaneous start; report observed
    // rejection rather than requiring contention by chance.
    writeln("accepted=", accepted, " rejected=", rejected);
    // Sequential recovery checks that no permits leaked during the workload.
    auto secret = SecretBuffer(cast(const(ubyte)[])password);
    foreach (store; stores)
    {
        enforce(store.unlock(secret) == CredentialStatus.ok,
            "sequential recovery failed");
        store.lock();
    }
    writeln("concurrent unlock qualification PASS");
}

void main(string[] args)
{
    if (args.length != 3 && args.length != 4)
        throw new Exception("usage: vault-kdf-benchmark fresh-vault-path samples [all|unlock|concurrent2|concurrent8|64:3|128:3|256:3|512:3|64:5|128:5]");
    const mode = args.length == 4 ? args[3] : "all";
    if (mode == "concurrent2" || mode == "concurrent8")
    {
        const samples = to!uint(args[2]);
        if (samples == 0 || samples > 100 || exists(args[1]))
            throw new Exception("invalid sample count or existing vault");
        concurrentUnlock(args[1], samples, mode == "concurrent2" ? 2 : 8);
        return;
    }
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
