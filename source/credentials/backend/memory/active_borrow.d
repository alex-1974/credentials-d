/** Internal same-thread lifetime guard for scoped native allocations.
 * Does not make owners thread-safe. Key by allocation, not owner address,
 * so moving an owner cannot bypass the guard.
 */
module credentials.backend.memory.active_borrow;

import core.stdc.stdlib : abort;

package(credentials):

struct ActiveBorrow
{
    const(void)* allocation;
    ActiveBorrow* previous;
}

private ActiveBorrow* active;

void enterBorrow(ref ActiveBorrow frame, const(void)* allocation) @system nothrow @nogc
{
    frame.allocation = allocation;
    frame.previous = active;
    active = &frame;
}

void leaveBorrow(ref ActiveBorrow frame) @system nothrow @nogc
{
    if (active !is &frame)
        abort();
    active = frame.previous;
}

void requireUnborrowed(const(void)* allocation) @trusted nothrow @nogc
{
    if (allocation is null)
        return;
    for (auto frame = active; frame !is null; frame = frame.previous)
        if (frame.allocation is allocation)
            abort();
}
