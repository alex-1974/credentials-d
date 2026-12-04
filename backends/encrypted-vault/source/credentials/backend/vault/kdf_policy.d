/** Internal KDF policy and process-local admission.
 *
 * The budget limits concurrent requested Argon2 memory, not total RSS.
 * Admission is nonblocking and never changes the requested KDF parameters.
 */
module credentials.backend.vault.kdf_policy;

import core.atomic : atomicLoad, cas;

package(credentials.backend.vault):

enum ulong MiB = 1024UL * 1024;
enum uint legacyMinOps = 1;
enum uint legacyMaxOps = 10;
enum ulong legacyMinMemory = 8 * MiB;
enum ulong legacyMaxMemory = 512 * MiB;

struct KdfProfile
{
    uint ops;
    ulong memory;
}

enum KdfProfile legacyWriteProfile = KdfProfile(3, 64 * MiB);

bool structurallyValid(KdfProfile p) @safe pure nothrow @nogc
{
    return p.ops >= legacyMinOps && p.ops <= legacyMaxOps &&
        p.memory >= legacyMinMemory && p.memory <= legacyMaxMemory &&
        p.memory <= size_t.max;
}

// Deliberately preserve the released reader's accepted cost range.
bool acceptsLegacyRead(KdfProfile p) @safe pure nothrow @nogc
{
    return structurallyValid(p);
}

bool acceptsLegacyWrite(KdfProfile p) @safe pure nothrow @nogc
{
    return p == legacyWriteProfile;
}

// Fixed initial conservative process-local budget. Includes a separate
// concurrent-call limit, since low-memory requests can still consume CPU.
// Not a claim about OS-wide memory availability or complete native RSS.
enum size_t processKdfBudget = 512 * 1024 * 1024;
enum size_t processKdfSlots = 2;

struct KdfAdmission
{
    // One atomic word: low two bits count calls (0..2); remaining bits
    // represent requested memory in bytes multiplied by four.
    // Use ulong to represent the maximum even on 32-bit targets.
    private shared ulong state;

    bool tryAcquire(KdfProfile p) @trusted nothrow @nogc
    {
        if (!structurallyValid(p))
            return false;
        const ulong increment = p.memory * 4 + 1;
        while (true)
        {
            const previous = atomicLoad(state);
            if ((previous & 3) >= processKdfSlots ||
                p.memory > processKdfBudget - (previous >> 2))
                return false;
            if (cas(&state, previous, previous + increment))
                return true;
        }
    }

    // Only the acquiring call may release, exactly once, with the same
    // immutable profile. Kept internal; callers use scope(exit).
    void release(KdfProfile p) @trusted nothrow @nogc
    {
        const ulong decrement = p.memory * 4 + 1;
        while (true)
        {
            const previous = atomicLoad(state);
            assert((previous & 3) != 0 && (previous >> 2) >= p.memory);
            if (cas(&state, previous, previous - decrement))
                return;
        }
    }
}

private __gshared KdfAdmission processAdmission;

bool tryAdmitKdf(KdfProfile p) @trusted nothrow @nogc
{
    return processAdmission.tryAcquire(p);
}

void releaseKdf(KdfProfile p) @trusted nothrow @nogc
{
    processAdmission.release(p);
}

@("legacy read bounds and qualified write default remain distinct")
unittest
{
    assert(acceptsLegacyRead(KdfProfile(1, 8 * MiB)));
    assert(acceptsLegacyRead(KdfProfile(10, 512 * MiB)));
    assert(!acceptsLegacyRead(KdfProfile(0, 64 * MiB)));
    assert(!acceptsLegacyRead(KdfProfile(3, 513 * MiB)));
    assert(acceptsLegacyWrite(legacyWriteProfile));
    assert(!acceptsLegacyWrite(KdfProfile(3, 256 * MiB)));
}

@("admission enforces aggregate requested memory and slot budgets")
unittest
{
    KdfAdmission gate;
    const full = KdfProfile(3, 512 * MiB);
    const half = KdfProfile(3, 256 * MiB);
    const small = legacyWriteProfile;
    assert(gate.tryAcquire(full));
    assert(!gate.tryAcquire(small));
    gate.release(full);
    assert(gate.tryAcquire(half));
    assert(gate.tryAcquire(half));
    assert(!gate.tryAcquire(small));
    gate.release(half);
    gate.release(half);
    assert(gate.tryAcquire(small));
    assert(gate.tryAcquire(small));
    assert(!gate.tryAcquire(small));
    gate.release(small);
    gate.release(small);
    assert(gate.tryAcquire(full));
    gate.release(full);
}

@("concurrent admission never exceeds memory or slot limits")
unittest
{
    import core.thread : Thread;
    import core.sync.mutex : Mutex;
    import core.atomic : atomicOp, atomicStore;
    import core.time : dur;

    KdfAdmission gate;
    auto monitor = new Mutex;
    size_t active;
    ulong requested;
    size_t accepted;
    size_t rejected;
    shared uint ready;
    shared bool start;
    Thread[] workers;

    void exercise(KdfProfile p)
    {
        atomicOp!"+="(ready, 1);
        while (!atomicLoad(start))
            Thread.yield();

        foreach (iteration; 0 .. 256)
        {
            if (!gate.tryAcquire(p))
            {
                synchronized (monitor) { ++rejected; }
                Thread.yield();
                continue;
            }

            scope(exit) gate.release(p);
            synchronized (monitor)
            {
                ++active;
                requested += p.memory;
                ++accepted;
                assert(active <= processKdfSlots);
                assert(requested <= processKdfBudget);
            }

            Thread.yield();

            synchronized (monitor)
            {
                --active;
                requested -= p.memory;
            }
        }
    }

    foreach (i; 0 .. 8)
    {
        auto profile = KdfProfile(3, (i % 3 == 0 ? 512 :
            i % 3 == 1 ? 256 : 64) * MiB);
        // Bind a distinct immutable value to each worker.
        Thread makeWorker(KdfProfile p)
        {
            return new Thread(() { exercise(p); });
        }
        workers ~= makeWorker(profile);
    }
    foreach (worker; workers)
        worker.start();
    while (atomicLoad(ready) != workers.length)
        Thread.yield();
    atomicStore(start, true);
    foreach (worker; workers)
        worker.join();

    assert(active == 0 && requested == 0);
    assert(accepted > 0);
    assert(accepted + rejected == workers.length * 256);
    // Verify that all permits have been returned.
    assert(gate.tryAcquire(KdfProfile(3, 512 * MiB)));
    gate.release(KdfProfile(3, 512 * MiB));
}
