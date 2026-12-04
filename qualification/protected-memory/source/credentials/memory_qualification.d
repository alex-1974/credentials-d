module credentials.memory_qualification;

import credentials.backend.memory.protected_pages : ProtectedPages, PageProtection, wipeProtectedBytes;
import std.stdio : writeln;
import std.exception : enforce;

void main(string[] args)
{
    version (ProtectedMemoryQualification)
    {
        if (args.length == 2 && args[1] == "--release-failure")
        {
            import credentials.backend.memory.protected_pages : qualifyReleaseFailure;
            qualifyReleaseFailure();
            enforce(false, "injected release failure returned");
        }
    }
    if (args.length == 2 && args[1] == "--no-lock")
    {
        ProtectedPages limited;
        enforce(limited.allocate(32, PageProtection.bestEffort), "best effort mapping failed");
        enforce(!limited.evidence.locked, "positive control failed: lock unexpectedly succeeded under zero quota");
        limited.clear();
        enforce(!limited.allocate(32, PageProtection.requireLock), "strict lock accepted under zero quota");
        enforce(limited.empty, "failed strict lock retained mapping");
        enforce(!limited.allocate(32, PageProtection.requireLockAndDumpExclusion), "combined policy accepted under zero quota");
        enforce(limited.empty, "failed combined policy retained mapping");
        enforce(limited.allocate(32, PageProtection.bestEffort), "mapping not reusable after rejection");
        enforce(!limited.evidence.locked, "incorrect lock evidence");
        limited.clear();
        writeln("real zero memory-lock quota qualification PASS");
        return;
    }
    enforce(args.length == 1, "unexpected argument");
    ProtectedPages pages;
    enforce(pages.allocate(4097, PageProtection.bestEffort), "mapping failed");
    pages.withBytes((scope ubyte[] bytes) @safe {
        bytes[] = 0xA5;
        wipeProtectedBytes(bytes);
        foreach (value; bytes)
            enforce(value == 0, "optimized wipe failed");
    });
    writeln("locked=", pages.evidence.locked,
        " dumpExcluded=", pages.evidence.dumpExcluded);
    pages.clear();
    enforce(pages.empty, "release failed");
    writeln("protected memory release qualification PASS");
}
