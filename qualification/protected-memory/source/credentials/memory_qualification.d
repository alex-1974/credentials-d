module credentials.memory_qualification;

import credentials.backend.memory.protected_pages : ProtectedPages, PageProtection, wipeProtectedBytes;
import std.stdio : writeln;
import std.exception : enforce;

void main()
{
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
