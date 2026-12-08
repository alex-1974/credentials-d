module credentials.qualification.secret_reentrancy;

import credentials.backend.memory.protected_pages : ProtectedPages, PageProtection;

import credentials : SecretBuffer;
import std.exception : enforce;
import std.algorithm.mutation : move;
import std.stdio : writeln, stdout;

private void armed(string mode) @trusted
{
    writeln("reentrant armed: ", mode);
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

private final class PageOwner
{
    ProtectedPages value;
    this() @safe
    {
        enforce(value.allocate(3, PageProtection.bestEffort), "page allocation failed");
    }
}

// Explicit lifetime operations are confined to this synthetic test harness.
private void destroySecret(ref SecretBuffer value) @trusted
{
    destroy(value);
}

private void destroyPages(ref ProtectedPages value) @trusted
{
    destroy(value);
}

private void moveAndClear(ref SecretBuffer value) @trusted
{
    auto moved = move(value);
    moved.clear();
}

private void moveAndClearPages(ref ProtectedPages value) @trusted
{
    auto moved = move(value);
    moved.clear();
}

// Synthetic microbenchmark, not a consumer workload or a performance gate.
private void benchmark()
{
    import std.datetime.stopwatch : StopWatch, AutoStart;
    import core.volatile : volatileStore;
    import credentials.backend.memory.active_borrow :
        ActiveBorrow, enterBorrow, leaveBorrow, requireUnborrowed;

    enum iterations = 1_000_000;
    ubyte[64] synthetic;
    ubyte sink;
    auto secret = SecretBuffer(synthetic[]);
    scope(exit) secret.clear();

    // Same callback for the direct and guarded paths; volatile output prevents
    // the compiler from eliminating the work in optimized builds.
    scope void delegate(scope const(ubyte)[]) @safe visitor =
        (scope const(ubyte)[] bytes) @trusted {
            volatileStore(&sink, bytes[0]);
        };

    void sample(string name, int depth, int mode)
    {
        ActiveBorrow[64] frames;
        foreach (i; 0 .. depth)
            enterBorrow(frames[i], &synthetic[i]);
        scope(exit)
            foreach_reverse (i; 0 .. depth)
                leaveBorrow(frames[i]);

        auto watch = StopWatch(AutoStart.yes);
        foreach (i; 0 .. iterations)
        {
            final switch (mode)
            {
                case 0: visitor(synthetic[]); break;
                case 1: secret.withBytes(visitor); break;
                case 2: requireUnborrowed(&sink); break;
            }
        }
        watch.stop();
        writeln(name, ",", depth, ",", iterations, ",", watch.peek.total!"nsecs");
    }

    writeln("case,depth,iterations,elapsed_ns");
    foreach (round; 0 .. 8)
    {
        // First round retained as warm-up evidence; alternate direct/guarded.
        if (round % 2 == 0)
        {
            sample("direct", 0, 0);
            sample("withBytes", 0, 1);
        }
        else
        {
            sample("withBytes", 0, 1);
            sample("direct", 0, 0);
        }
        foreach (depth; [0, 1, 4, 16, 64])
            sample("requireUnborrowed", depth, 2);
    }
}

void main(string[] args)
{
    if (args.length == 2 && args[1] == "--benchmark")
    {
        benchmark();
        return;
    }
    auto owner = new Owner;
    auto aliasOwner = owner;
    if (args.length == 2 && args[1] == "--reentrant-clear")
    {
        owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
            enforce(bytes.length == 3, "invalid initial borrow");
            armed(args[1]);
            aliasOwner.secret.clear();
            writeln("UNEXPECTED RETURN");
        });
        return;
    }
    if (args.length == 2 && (args[1] == "--secret-destroy" ||
        args[1] == "--secret-move-clear"))
    {
        owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
            enforce(bytes.length == 3, "invalid initial borrow");
            armed(args[1]);
            if (args[1] == "--secret-destroy")
                destroySecret(aliasOwner.secret);
            else
                moveAndClear(aliasOwner.secret);
            writeln("UNEXPECTED RETURN");
        });
        return;
    }
    if (args.length == 2 && args[1] == "--reentrant-reset")
    {
        owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
            enforce(bytes.length == 3, "invalid initial borrow");
            armed(args[1]);
            const ubyte[2] replacement = [4, 5];
            aliasOwner.secret.reset(replacement[]);
            writeln("UNEXPECTED RETURN");
        });
        return;
    }
    if (args.length == 2 && (args[1] == "--pages-clear" ||
        args[1] == "--pages-replace" || args[1] == "--pages-write-clear" ||
        args[1] == "--pages-destroy" ||
        args[1] == "--pages-move-clear"))
    {
        auto pages = new PageOwner;
        auto aliasPages = pages;
        if (args[1] == "--pages-write-clear")
            pages.value.withBytes((scope ubyte[] bytes) @safe {
                enforce(bytes.length == 3, "invalid initial borrow");
                armed(args[1]);
                aliasPages.value.clear();
                writeln("UNEXPECTED RETURN");
            });
        else
            pages.value.withReadBytes((scope const(ubyte)[] bytes) @safe {
                enforce(bytes.length == 3, "invalid initial borrow");
                armed(args[1]);
                if (args[1] == "--pages-clear")
                    aliasPages.value.clear();
                else if (args[1] == "--pages-destroy")
                    destroyPages(aliasPages.value);
                else if (args[1] == "--pages-move-clear")
                    moveAndClearPages(aliasPages.value);
                else
                {
                    const ubyte[2] replacement = [4, 5];
                    aliasPages.value.replace(replacement[], PageProtection.bestEffort);
                }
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
    // A different allocation may be released during an active borrow.
    auto independent = new Owner;
    owner.secret.withBytes((scope const(ubyte)[] bytes) @safe {
        independent.secret.clear();
        enforce(independent.secret.empty && bytes.length == 3,
            "independent release must not invalidate the borrow");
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
