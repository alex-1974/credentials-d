module app;

import credentials : SecretBuffer;
import std.exception : enforce;
import std.stdio : writeln;

// Use a separate owner alias to test reentrant mutation rather than scope escape.
// No access to the borrowed bytes after clear, and no real credentials.
private final class Owner
{
    SecretBuffer secret;
    this() @safe
    {
        const ubyte[3] synthetic = [1, 2, 3];
        secret = SecretBuffer(synthetic[]);
    }
}

void main() @safe
{
    auto owner = new Owner;
    auto aliasOwner = owner;
    bool cleared;
    owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
        enforce(bytes.length == 3, "invalid initial borrow");
        aliasOwner.secret.clear();
        cleared = aliasOwner.secret.empty;
        // Never dereference bytes after the attempted clear.
    });
    enforce(cleared, "baseline reentrant clear did not occur");
    writeln("BASELINE: reentrant clear returned during active SecretBuffer borrow");
}
