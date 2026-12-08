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
    // Independently check the mapping's actual kernel flags on Linux.
    version (linux)
    {
        import std.file : readText;
        import std.string : splitLines, split, startsWith;
        import std.conv : to;
        import std.algorithm.searching : canFind;
        size_t address;
        pages.withBytes((scope ubyte[] bytes) @trusted {
            address = cast(size_t)bytes.ptr;
        });
        bool found, checked;
        foreach (line; readText("/proc/self/smaps").splitLines)
        {
            auto words = line.split;
            if (words.length == 0) continue;
            auto range = words[0].split("-");
            if (range.length == 2 && words.length >= 5)
            {
                auto low = to!size_t(range[0], 16);
                auto high = to!size_t(range[1], 16);
                found = address >= low && address < high;
                if (found)
                    enforce(high - address >= 4097, "mapping does not cover test bytes");
            }
            else if (found && line.startsWith("VmFlags:"))
            {
                enforce(words.canFind("lo") == pages.evidence.locked, "kernel lock flag mismatch");
                enforce(words.canFind("dd") == pages.evidence.dumpExcluded, "kernel dump flag mismatch");
                checked = true;
                break;
            }
        }
        enforce(checked, "mapping flags not found in smaps");
        writeln("kernel mapping flags qualification PASS");
    }
    writeln("locked=", pages.evidence.locked,
        " dumpExcluded=", pages.evidence.dumpExcluded);
    pages.clear();
    enforce(pages.empty, "release failed");
    writeln("protected memory release qualification PASS");
}
