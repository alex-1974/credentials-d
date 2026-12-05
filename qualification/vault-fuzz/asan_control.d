// Intentional invalid access in an isolated qualification executable only.
module asan_control;
import core.stdc.stdlib : malloc, free;
import core.volatile : volatileStore;
import std.stdio : stderr;
void main()
{
    auto p = cast(ubyte*)malloc(16);
    if (p is null) throw new Exception("allocation failed");
    stderr.writeln("ASAN_CONTROL_ARMED");
    stderr.flush();
    // Raw pointer access bypasses D array bounds checks; ASan must detect it.
    p[16] = 42;
    volatileStore(p, p[16]);
    free(p);
}
