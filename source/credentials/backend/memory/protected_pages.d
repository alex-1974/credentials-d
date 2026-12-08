/** Internal page-isolated allocation for secret material.
 * No global dump policy, no external crypto dependency.
 */
module credentials.backend.memory.protected_pages;

import core.volatile : volatileStore;
import core.stdc.stdlib : abort;
import credentials.backend.memory.active_borrow : ActiveBorrow, enterBorrow, leaveBorrow, requireUnborrowed;

version (Windows)
{
    import core.sys.windows.windows : VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock,
        MEM_COMMIT, MEM_RESERVE, MEM_RELEASE, PAGE_READWRITE;
}
else version (Posix)
{
    import core.sys.posix.sys.mman : mmap, munmap, mlock, munlock, MAP_ANON,
        MAP_PRIVATE, MAP_FAILED, PROT_READ, PROT_WRITE;
    version (linux)
    {
        // Linux UAPI asm-generic/mman-common.h; not exposed by the
        // baseline druntime. Restrict this binding to qualified architectures.
        version (X86_64) version = LinuxDumpAdvice;
        else version (X86) version = LinuxDumpAdvice;
        else version (AArch64) version = LinuxDumpAdvice;
        version (LinuxDumpAdvice)
        {
            private extern(C) int madvise(void*, size_t, int) nothrow @nogc;
            private enum int MADV_DONTDUMP = 16;
        }
    }
}

package(credentials):

enum PageProtection
{
    bestEffort,
    requireLock,
    requireLockAndDumpExclusion
}

struct ProtectionEvidence
{
    bool locked;
    bool dumpExcluded;
}

private bool meetsPolicy(PageProtection policy, ProtectionEvidence evidence)
    @safe pure nothrow @nogc
{
    final switch (policy)
    {
        case PageProtection.bestEffort: return true;
        case PageProtection.requireLock: return evidence.locked;
        case PageProtection.requireLockAndDumpExclusion:
            return evidence.locked && evidence.dumpExcluded;
    }
}

// Shared by the actual release path and the optimized qualification harness.
// Keep the stores volatile even when the caller immediately unmaps memory.
pragma(inline, false)
void wipeProtectedBytes(scope ubyte[] bytes) @trusted nothrow @nogc
{
    foreach (i; 0 .. bytes.length)
        volatileStore(bytes.ptr + i, cast(ubyte)0);
}

struct ProtectedPages
{
    private ubyte* data_;
    private size_t length_;
    private ProtectionEvidence evidence_;

    @disable this(this);

    @property bool empty() const @safe nothrow @nogc
    {
        return data_ is null;
    }

    @property ProtectionEvidence evidence() const @safe nothrow @nogc
    {
        return evidence_;
    }

    // No implicit fallback. A strict requirement is checked before any
    // caller plaintext is copied. On failure the original value remains.
    bool allocate(size_t length, PageProtection policy) @trusted nothrow @nogc
    {
        return allocateImpl(length, policy, false, false, false);
    }

    private bool allocateImpl(size_t length, PageProtection policy,
        bool failMap, bool failLock, bool failDump) @trusted nothrow @nogc
    {
        if (!empty || length == 0 || failMap)
            return false;
        if (policy != PageProtection.bestEffort &&
            policy != PageProtection.requireLock &&
            policy != PageProtection.requireLockAndDumpExclusion)
            return false;

        version (Windows)
        {
            data_ = cast(ubyte*) VirtualAlloc(null, length,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (data_ is null)
                return false;
            length_ = length;
            evidence_.locked = !failLock && VirtualLock(data_, length) != 0;
        }
        else version (Posix)
        {
            auto p = mmap(null, length, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED)
                return false;
            // Null is reserved as the empty-owner sentinel.
            if (p is null)
            {
                if (munmap(p, length) != 0)
                    abort();
                return false;
            }
            data_ = cast(ubyte*) p;
            length_ = length;
            evidence_.locked = !failLock && mlock(data_, length) == 0;
            version (LinuxDumpAdvice)
                evidence_.dumpExcluded = !failDump && madvise(data_, length, MADV_DONTDUMP) == 0;
        }
        else
            return false;

        if (!meetsPolicy(policy, evidence_))
        {
            clear();
            return false;
        }
        return true;
    }

    // Internal scoped use only. Never return the backing pointer.
    void withBytes(scope void delegate(scope ubyte[]) @safe visitor)
        scope @trusted
    {
        assert(visitor !is null);
        ActiveBorrow borrow;
        enterBorrow(borrow, data_);
        scope(exit) leaveBorrow(borrow);
        visitor(data_ is null ? null : data_[0 .. length_]);
    }

    // Read-only scoped access for retained keys.
    void withReadBytes(scope void delegate(scope const(ubyte)[]) @safe visitor)
        const scope @trusted
    {
        assert(visitor !is null);
        ActiveBorrow borrow;
        enterBorrow(borrow, data_);
        scope(exit) leaveBorrow(borrow);
        visitor(data_ is null ? null : data_[0 .. length_]);
    }

    // Allocate and protect before replacing the old value.
    bool replace(scope const(ubyte)[] source, PageProtection policy)
        scope @trusted nothrow @nogc
    {
        requireUnborrowed(data_);
        ProtectedPages next;
        if (!next.allocate(source.length, policy))
            return false;
        next.data_[0 .. source.length] = source[];
        clear();
        data_ = next.data_;
        length_ = next.length_;
        evidence_ = next.evidence_;
        next.data_ = null;
        next.length_ = 0;
        next.evidence_ = ProtectionEvidence.init;
        return true;
    }

    void clear() scope @trusted nothrow @nogc
    {
        clearImpl(false);
    }

    private void clearImpl(bool failRelease) scope @trusted nothrow @nogc
    {
        if (data_ is null)
            return;
        requireUnborrowed(data_);
        wipeProtectedBytes(data_[0 .. length_]);

        // Wipe before releasing the lock and mapping.
        version (Windows)
        {
            if (evidence_.locked)
                VirtualUnlock(data_, length_);
            if (failRelease || VirtualFree(data_, 0, MEM_RELEASE) == 0)
                abort();
        }
        else version (Posix)
        {
            if (evidence_.locked)
                munlock(data_, length_);
            if (failRelease || munmap(data_, length_) != 0)
                abort();
        }
        data_ = null;
        length_ = 0;
        evidence_ = ProtectionEvidence.init;
    }

    ~this() @trusted nothrow @nogc
    {
        clear();
    }
}

// Qualification-only entry point: use synthetic bytes in an isolated child.
// A successful return is a test failure. Never accept consumer secrets.
version (ProtectedMemoryQualification)
void qualifyReleaseFailure() @trusted
{
    import std.stdio : writeln, stdout;
    ProtectedPages pages;
    if (!pages.allocate(32, PageProtection.bestEffort))
        return;
    pages.withBytes((scope ubyte[] bytes) @safe {
        bytes[] = 0xA5;
    });
    writeln("release failure injection armed");
    stdout.flush();
    pages.clearImpl(true);
}

@("isolated pages report actual protection and release ownership")
unittest
{
    version (Windows) enum supported = true;
    else version (Posix) enum supported = true;
    else enum supported = false;
    static if (supported)
    {
        ProtectedPages pages;
        assert(!pages.allocate(0, PageProtection.bestEffort));
        assert(pages.allocate(32, PageProtection.bestEffort));
        assert(!pages.allocate(32, PageProtection.bestEffort));
        pages.withBytes((scope ubyte[] bytes) @safe {
            assert(bytes.length == 32);
            assert(bytes[0] == 0);
            bytes[] = 0xA5;
        });
        pages.clear();
        assert(pages.empty);
        assert(!pages.evidence.locked && !pages.evidence.dumpExcluded);
        pages.clear();

        const admitted = pages.allocate(32, PageProtection.requireLock);
        assert(admitted ? pages.evidence.locked : pages.empty);
        pages.clear();
        const strict = pages.allocate(32, PageProtection.requireLockAndDumpExclusion);
        assert(strict ? (pages.evidence.locked && pages.evidence.dumpExcluded) : pages.empty);
        pages.clear();
    }
}

@("forced protection failures preserve the fail-closed contract")
unittest
{
    version (Windows) enum supported = true;
    else version (Posix) enum supported = true;
    else enum supported = false;
    static if (supported)
    {
        ProtectedPages pages;
        assert(!pages.allocateImpl(32, PageProtection.bestEffort, true, false, false));
        assert(pages.empty);
        assert(!pages.allocateImpl(32, PageProtection.requireLock, false, true, false));
        assert(pages.empty);
        assert(!pages.evidence.locked && !pages.evidence.dumpExcluded);
        assert(!pages.allocateImpl(32, PageProtection.requireLockAndDumpExclusion,
            false, false, true));
        assert(pages.empty);
        assert(pages.allocateImpl(32, PageProtection.bestEffort, false, true, true));
        assert(!pages.evidence.locked && !pages.evidence.dumpExcluded);
        pages.clear();
        assert(pages.allocate(32, PageProtection.bestEffort));
        pages.clear();
    }
}

@("policy truth table does not conflate lock and dump protection")
unittest
{
    foreach (locked; [false, true])
        foreach (dumpExcluded; [false, true])
        {
            auto evidence = ProtectionEvidence(locked, dumpExcluded);
            assert(meetsPolicy(PageProtection.bestEffort, evidence));
            assert(meetsPolicy(PageProtection.requireLock, evidence) == locked);
            assert(meetsPolicy(PageProtection.requireLockAndDumpExclusion, evidence)
                == (locked && dumpExcluded));
        }
}

@("protected replacement is transactional and read access is scoped")
unittest
{
    version (Windows) enum supported = true;
    else version (Posix) enum supported = true;
    else enum supported = false;
    static if (supported)
    {
        ProtectedPages pages;
        const ubyte[3] first = [1, 0, 255];
        const ubyte[4] second = [4, 3, 2, 1];
        assert(pages.replace(first[], PageProtection.bestEffort));
        const oldEvidence = pages.evidence;
        assert(!pages.replace(null, PageProtection.bestEffort));
        assert(pages.evidence == oldEvidence);
        pages.withReadBytes((scope const(ubyte)[] bytes) @safe {
            assert(bytes == first[]);
        });
        assert(pages.replace(second[], PageProtection.bestEffort));
        pages.withReadBytes((scope const(ubyte)[] bytes) @safe {
            assert(bytes == second[]);
        });
        pages.clear();
        assert(pages.empty);
        pages.withReadBytes((scope const(ubyte)[] bytes) @safe {
            assert(bytes.length == 0);
        });
    }
}
