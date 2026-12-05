module credentials.backend.vault.transactions;

import credentials.backend.vault.core;
import credentials.backend.vault.posix_file;
import credentials.backend.vault.session : VaultSession;
import credentials.backend.vault.v2_framing : V2Layout, inspectV2Framing;
import credentials : CredentialNamespace, SecretBuffer;
import std.exception : enforce;
import std.stdio : writeln;
import std.path : buildPath;

void main(string[] args)
{
    version (VaultTransactionQualification)
    {
        if (args.length == 3 && (args[1] == "crash-before" || args[1] == "crash-after"))
        {
            crashChild(args[2], args[1] == "crash-before");
            return;
        }
    }
    if (args.length == 3 && args[1] == "writer")
    {
        independentWriter(args[2]);
        return;
    }
    enforce(args.length == 2, "usage: vault-v2-transactions private-directory");
    auto ns = CredentialNamespace("org.example.transactions");
    auto oldPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-old-password");
    auto newPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-new-password");
    auto rotatedPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-rotated-password");
    immutable ubyte[] expected = x"4100ff42";
    auto secret = SecretBuffer(expected);
    auto session = new VaultSession;
    auto stale = new VaultSession;
    scope(exit) { session.clear(); stale.clear(); }

    foreach (fault; [MigrationFault.beforeRename, MigrationFault.afterRename, MigrationFault.none])
    {
        import std.conv : to;
        string path = buildPath(args[1], "migration-" ~ to!string(fault) ~ ".vault");
        ubyte[] source;
        enforce(createEmptyVaultImage(ns, oldPassword, source) == VaultCoreStatus.ok);
        enforce(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
        string locator;
        enforce(vaultPutUnlocked(source, ns, session, secret, locator) == VaultCoreStatus.ok);
        {
            VaultFileLock lock;
            enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
            enforce(createVaultImage(path, source) == VaultFileStatus.ok);
        }
        V1PasswordMigrationPlan plan;
        enforce(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.noKnownExternalMethods(), plan) == VaultCoreStatus.ok);
        // Unsupported retained methods must reject planning without changing
        // the file or invalidating the authenticated source session.
        V1PasswordMigrationPlan rejected;
        auto retain = LegacyRecoveryPlan(LegacyInventoryState.reviewed,
            [LegacyRecoveryMethod("synthetic-external-key", LegacyRecoveryDisposition.retain)]);
        enforce(planV1PasswordMigration(source, ns, session, newPassword, retain, rejected)
            == VaultCoreStatus.invalidInput);
        enforce(rejected is null && session.unlocked);
        auto retire = LegacyRecoveryPlan(LegacyInventoryState.reviewed,
            [LegacyRecoveryMethod("synthetic-external-key", LegacyRecoveryDisposition.retire)]);
        enforce(planV1PasswordMigration(source, ns, session, newPassword, retire, plan)
            == VaultCoreStatus.ok);
        auto receipt = plan.receipt();
        enforce(receipt !is null);
        VaultFileStatus fs;
        auto outcome = commitPreparedMigration(path, ns, plan, session, fs, fault);
        enforce(!session.unlocked);
        ubyte[] observed;
        {
            VaultFileLock lock;
            enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
            enforce(readCandidateVaultImage(path, observed) == VaultFileStatus.ok);
        }
        VaultCoreStatus cs;
        auto reconciled = reconcileMigration(path, ns, receipt, oldPassword, newPassword, fs, cs);
        enforce(reconciled == (fault == MigrationFault.beforeRename ?
            MigrationReconcileStatus.originalConfirmed : MigrationReconcileStatus.destinationConfirmed));
        auto wrong = SecretBuffer(cast(const(ubyte)[]) "incorrect synthetic password");
        enforce(reconcileMigration(path, ns, receipt, wrong, wrong, fs, cs)
            == MigrationReconcileStatus.authenticationFailed);
        enforce(plan.receipt() is null);
        writeln("migration receipt reconciliation PASS: ", fault);
        if (fault == MigrationFault.beforeRename)
        {
            enforce(outcome == MigrationCommitStatus.fileFailure);
            enforce(observed == source);
            enforce(unlockVaultSession(observed, ns, oldPassword, session) == VaultCoreStatus.ok);
            bool called;
            enforce(vaultAcquireUnlocked(observed, ns, session, locator,
                (scope const(ubyte)[] bytes) @safe { called = bytes == expected; }) == VaultCoreStatus.ok);
            enforce(called);
            session.clear();
            writeln("migration pre-rename original preservation PASS");
            continue;
        }
        enforce(outcome == (fault == MigrationFault.afterRename ?
            MigrationCommitStatus.outcomeUnknown : MigrationCommitStatus.ok));
        enforce(observed != source);
        enforce(reopenV2PasswordFile(path, ns, oldPassword, session, fs) == VaultCoreStatus.permissionDenied);
        enforce(!session.unlocked);
        enforce(reopenV2PasswordFile(path, ns, newPassword, session, fs) == VaultCoreStatus.ok);
        // Verify locator and binary content in the authenticated PLD1 payload.
        ubyte[] payload;
        enforce(verifyV2SessionPayload(observed, ns, session,
            (scope const(ubyte)[] bytes) @safe { payload = bytes.dup; }) == VaultCoreStatus.ok);
        enforce(payload.length == 32 && payload[28 .. 32] == expected);
        enum digits = "0123456789abcdef";
        char[32] encoded;
        foreach (i, value; payload[8 .. 24])
        {
            encoded[2*i] = digits[value >> 4];
            encoded[2*i+1] = digits[value & 15];
        }
        enforce(encoded[] == locator);
        enforce(reopenV2PasswordFile(path, ns, newPassword, stale, fs) == VaultCoreStatus.ok);
        enforce(planV2PasswordRotation(observed, ns, session, rotatedPassword, plan) == VaultCoreStatus.ok);
        auto rotationReceipt = plan.receipt();
        enforce(commitPreparedMigration(path, ns, plan, session, fs) == MigrationCommitStatus.ok);
        enforce(!session.unlocked);
        ubyte[] rotated;
        {
            VaultFileLock lock;
            enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
            enforce(readCandidateVaultImage(path, rotated) == VaultFileStatus.ok);
        }
        enforce(reconcileMigration(path, ns, rotationReceipt, newPassword, rotatedPassword, fs, cs)
            == MigrationReconcileStatus.destinationConfirmed);
        enforce(reconcileMigration(path, ns, receipt, oldPassword, newPassword, fs, cs)
            == MigrationReconcileStatus.differentImage);
        enforce(rotated[32 .. 48] == observed[32 .. 48]);
        enforce(rotated[48 .. 64] != observed[48 .. 64]);
        bool called;
        enforce(verifyV2SessionPayload(rotated, ns, stale,
            (scope const(ubyte)[]) @safe { called = true; }) == VaultCoreStatus.locked);
        enforce(!called && !stale.unlocked);
        enforce(reopenV2PasswordFile(path, ns, rotatedPassword, session, fs) == VaultCoreStatus.ok);
        enforce(verifyV2SessionPayload(rotated, ns, session,
            (scope const(ubyte)[] bytes) @safe { called = bytes == payload; }) == VaultCoreStatus.ok);
        enforce(called);
        session.clear();
        writeln("migration and rotation reopen PASS: ", fault);
    }

    // A cooperative writer changes the source between plan and commit.
    string path = buildPath(args[1], "conflict.vault");
    ubyte[] source;
    enforce(createEmptyVaultImage(ns, oldPassword, source) == VaultCoreStatus.ok);
    enforce(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
    {
        VaultFileLock lock;
        enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
        enforce(createVaultImage(path, source) == VaultFileStatus.ok);
    }
    V1PasswordMigrationPlan plan;
    enforce(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.noKnownExternalMethods(), plan) == VaultCoreStatus.ok);
    {
        VaultFileLock lock;
        enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
        string locator;
        enforce(vaultPutUnlocked(source, ns, session, secret, locator) == VaultCoreStatus.ok);
        enforce(replaceVaultImage(path, source) == VaultFileStatus.ok);
    }
    VaultFileStatus fs;
    enforce(commitPreparedMigration(path, ns, plan, session, fs) == MigrationCommitStatus.conflict);
    enforce(!session.unlocked);
    {
        VaultFileLock lock;
        ubyte[] observed;
        enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
        enforce(readVaultImage(path, observed) == VaultFileStatus.ok);
        enforce(observed == source);
    }
    writeln("migration cooperative writer conflict PASS");

    // Prepare from the current authenticated source, then launch an
    // independent process that must acquire the same stable sidecar lock.
    // No inherited session or raw keys are passed across the process boundary.
    import std.process : spawnProcess, wait;
    import std.file : thisExePath;
    enforce(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
    enforce(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.noKnownExternalMethods(), plan) == VaultCoreStatus.ok);
    auto receipt = plan.receipt();
    auto child = spawnProcess([thisExePath(), "writer", path]);
    enforce(wait(child) == 0, "independent writer failed");
    ubyte[] updated;
    {
        VaultFileLock lock;
        enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
        enforce(readVaultImage(path, updated) == VaultFileStatus.ok);
    }
    enforce(updated != source);
    enforce(commitPreparedMigration(path, ns, plan, session, fs) == MigrationCommitStatus.conflict);
    enforce(!session.unlocked);
    {
        VaultFileLock lock;
        ubyte[] observed;
        enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
        enforce(readVaultImage(path, observed) == VaultFileStatus.ok);
        enforce(observed == updated);
    }
    VaultCoreStatus cs;
    enforce(reconcileMigration(path, ns, receipt, oldPassword, newPassword, fs, cs)
        == MigrationReconcileStatus.differentImage);
    enforce(unlockVaultSession(updated, ns, oldPassword, session) == VaultCoreStatus.ok);
    writeln("migration independent process writer conflict PASS");
    version (VaultTransactionQualification) qualifyCrashes(args[1]);
}

version (VaultTransactionQualification)
{
    private void crashChild(string path, bool before)
    {
        auto ns = CredentialNamespace("org.example.transactions");
        auto oldPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-old-password");
        auto newPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-new-password");
        auto session = new VaultSession;
        ubyte[] source;
        {
            VaultFileLock lock;
            enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
            enforce(readVaultImage(path, source) == VaultFileStatus.ok);
        }
        enforce(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
        V1PasswordMigrationPlan plan;
        enforce(planV1PasswordMigration(source, ns, session, newPassword, LegacyRecoveryPlan.noKnownExternalMethods(), plan) == VaultCoreStatus.ok);
        VaultFileStatus fs;
        commitPreparedMigration(path, ns, plan, session, fs,
            before ? MigrationFault.crashBeforeRename : MigrationFault.crashAfterRename);
        enforce(false, "expected abrupt process exit");
    }

    private void qualifyCrashes(string directory)
    {
        import std.process : spawnProcess, wait;
        import std.file : thisExePath, dirEntries, SpanMode;
        import std.path : baseName;
        import std.algorithm.searching : startsWith;
        auto ns = CredentialNamespace("org.example.transactions");
        auto oldPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-old-password");
        auto newPassword = SecretBuffer(cast(const(ubyte)[]) "synthetic-new-password");
        auto secret = SecretBuffer(cast(const(ubyte)[]) "synthetic crash record");
        auto session = new VaultSession;
        scope(exit) session.clear();
        foreach (before; [true, false])
        {
            string path = buildPath(directory, before ? "crash-before.vault" : "crash-after.vault");
            ubyte[] source;
            enforce(createEmptyVaultImage(ns, oldPassword, source) == VaultCoreStatus.ok);
            enforce(unlockVaultSession(source, ns, oldPassword, session) == VaultCoreStatus.ok);
            string locator;
            enforce(vaultPutUnlocked(source, ns, session, secret, locator) == VaultCoreStatus.ok);
            session.clear();
            {
                VaultFileLock lock;
                enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
                enforce(createVaultImage(path, source) == VaultFileStatus.ok);
            }
            auto child = spawnProcess([thisExePath(), before ? "crash-before" : "crash-after", path]);
            enforce(wait(child) == (before ? 91 : 92), "unexpected crash exit status");
            ubyte[] observed;
            {
                VaultFileLock lock;
                enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
                enforce(readCandidateVaultImage(path, observed) == VaultFileStatus.ok);
            }
            size_t leftovers;
            foreach (entry; dirEntries(directory, SpanMode.shallow))
            {
                if (!baseName(entry.name).startsWith(baseName(path) ~ ".tmp-")) continue;
                ++leftovers;
                // The interrupted writer only leaves a complete encrypted
                // candidate; validate the file, never promote it.
                ubyte[] abandoned;
                enforce(readCandidateVaultImage(entry.name, abandoned) == VaultFileStatus.ok);
                V2Layout layout;
                enforce(inspectV2Framing(abandoned, layout));
                ubyte[16] method;
                method[] = abandoned[layout.manifestOffset+4 .. layout.manifestOffset+20];
                enforce(verifyV2Password(abandoned, ns, method, newPassword,
                    (scope const(ubyte)[]) @safe {}) == VaultCoreStatus.ok);
            }
            enforce(leftovers == (before ? 1 : 0));
            bool called;
            if (before)
            {
                enforce(observed == source);
                enforce(unlockVaultSession(observed, ns, oldPassword, session) == VaultCoreStatus.ok);
                enforce(vaultAcquireUnlocked(observed, ns, session, locator,
                    (scope const(ubyte)[] bytes) @safe {
                        called = bytes == cast(const(ubyte)[]) "synthetic crash record";
                    }) == VaultCoreStatus.ok);
            }
            else
            {
                enforce(observed != source);
                VaultFileStatus fs;
                enforce(reopenV2PasswordFile(path, ns, newPassword, session, fs) == VaultCoreStatus.ok);
                enforce(verifyV2SessionPayload(observed, ns, session,
                    (scope const(ubyte)[] bytes) @safe {
                        called = bytes.length == 28 + "synthetic crash record".length &&
                            bytes[28 .. $] == cast(const(ubyte)[]) "synthetic crash record";
                    }) == VaultCoreStatus.ok);
            }
            enforce(called);
            session.clear();
            writeln("migration abrupt exit recovery PASS: ", before ? "beforeRename" : "afterRename");
        }
    }
}

private void independentWriter(string path)
{
    auto ns = CredentialNamespace("org.example.transactions");
    auto password = SecretBuffer(cast(const(ubyte)[]) "synthetic-old-password");
    auto secret = SecretBuffer(cast(const(ubyte)[]) "independent synthetic writer");
    auto session = new VaultSession;
    scope(exit) session.clear();
    VaultFileLock lock;
    enforce(acquireVaultFileLock(path, lock) == VaultFileStatus.ok);
    ubyte[] image;
    enforce(readVaultImage(path, image) == VaultFileStatus.ok);
    enforce(unlockVaultSession(image, ns, password, session) == VaultCoreStatus.ok);
    string locator;
    enforce(vaultPutUnlocked(image, ns, session, secret, locator) == VaultCoreStatus.ok);
    enforce(replaceVaultImage(path, image) == VaultFileStatus.ok);
}

