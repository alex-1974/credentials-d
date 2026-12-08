module app;

import credentials : SecretBuffer;
import std.exception : enforce;
import std.stdio : writeln, stdout;

private void armed() @trusted
{
    writeln("reentrant clear armed");
    stdout.flush();
}

private final class Owner
{
    SecretBuffer secret;
    this() @safe
    {
        const ubyte[3] synthetic = [1, 2, 3];
        secret = SecretBuffer(synthetic[]);
    }
}

void main(string[] args)
{
    auto owner = new Owner;
    auto aliasOwner = owner;
    if (args.length == 2 && args[1] == "--reentrant-clear")
    {
        owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
            enforce(bytes.length == 3, "invalid initial borrow");
            armed();
            aliasOwner.secret.clear();
            writeln("UNEXPECTED RETURN");
        });
        return;
    }
    enforce(args.length == 1, "unexpected arguments");
    owner.secret.withBytes((scope const(ubyte)[] outer) @safe {
        aliasOwner.secret.withBytes((scope const(ubyte)[] inner) @safe {
            enforce(inner == outer, "nested borrow mismatch");
        });
        enforce(outer.length == 3, "outer borrow invalid");
    });
    bool caught;
    try
        owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
            throw new Exception("synthetic callback exception");
        });
    catch (Exception e)
        caught = true;
    enforce(caught, "callback did not throw");
    owner.secret.clear();
    enforce(owner.secret.empty, "clear after unwind failed");
    writeln("nested borrow and exception unwind PASS");
}
