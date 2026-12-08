/* Include the real translation unit to reach its private validator. No MMIO,
 * range arithmetic, vector reads or validation body is replaced. */
#include AUDIT_SCALAR_SOURCE
#include "context/context_api_decl.h"
#include "report.h"

#ifdef AUDIT_LEGACY_CONTROL
/* Only the old vector negative controls receive these adapters. Canonical
 * direct/archive link checks never compile or link this translation unit. */
FiberContext *fiber_current(void) { return ctxrt_v1_current(); }
void fiber_schedule(void) { ctxrt_v1_yield(); }
#endif

void audit_attach(void) {}
__attribute__((noreturn)) void audit_fault(void)
{
    audit_exit(2u, "FAULT:VECTOR\n");
}
FIBER_API_NORETURN FIBER_GENERAL_REGS_ONLY
void fiber_panic(char code)
{
    char message[] = "PANIC:?\n";
    message[6] = code;
    audit_text(message);
    audit_exit(0u, "RESULT:REJECT\n");
}
void audit_main(void)
{
    FiberPortMpuMemoryLayout layout;
    fiber_port_mpu_load_linker_layout(&layout);
    extern const uint32_t audit_vectors[512];
    extern const uint32_t audit_truncated_vectors[16];
    uintptr_t base = (uintptr_t)audit_vectors;
#if AUDIT_CASE == 1
    volatile uint32_t *const writable = (volatile uint32_t *)0x30007000u;
    for (uint32_t i = 0; i < 512u; ++i) { writable[i] = audit_vectors[i]; }
    base = (uintptr_t)writable;
#elif AUDIT_CASE == 2
    base = (uintptr_t)audit_truncated_vectors;
#elif AUDIT_CASE == 3
    base = 0xfffff800u;
#endif
    fiber_portSCB_VTOR_REG = (uint32_t)base;
    __asm__ volatile("dsb\nisb" ::: "memory");
    fiber_port_validate_runtime_vector_source(&layout);
    audit_exit(0u, "RESULT:ACCEPT\n");
}
