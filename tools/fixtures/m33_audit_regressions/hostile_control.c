/* Deliberately unprotected: prove that every hostile flag is actually live. */
volatile unsigned audit_guard_sink;
int audit_unprotected(int *pointer, int value)
{
    volatile char buffer[32];
    buffer[value & 31] = (char)value;
    audit_guard_sink = (unsigned)buffer[value & 31];
    return pointer[value & 3] + value;
}
