#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>

static jmp_buf panic_jump;
static volatile int panic_code;
static volatile uint32_t modeled_primask;
static volatile uint32_t modeled_control;
static volatile uint32_t modeled_basepri;
static volatile uint32_t modeled_faultmask;
static volatile uint32_t modeled_psplim;
static volatile uint32_t modeled_cpacr;
static volatile uint32_t modeled_fpccr;
static unsigned cases;
static unsigned failures;
static unsigned positive_checks;
static unsigned rejection_checks;
static unsigned role;

static _Noreturn void modeled_panic(int code)
{
    panic_code = code;
    longjmp(panic_jump, 1);
}

#define FIBER_REQUIRE(condition, code) \
    do { if (!(condition)) modeled_panic(code); } while (0)
#define fiber_portCOMPILER_BARRIER() __asm__ volatile("" ::: "memory")
#define fiber_port_cpu_read_primask() modeled_primask
#define fiber_port_cpu_read_control() modeled_control
#define fiber_port_basepri_read() modeled_basepri
#define fiber_port_cpu_read_faultmask() modeled_faultmask
#define fiber_port_cpu_read_psplim() modeled_psplim
#define fiber_portCPACR_REG modeled_cpacr
#define fiber_portFPCCR_REG modeled_fpccr

/* Production constants, types and function bodies, extracted by the runner. */
#include "extracted.h"

static union {
    FiberPortSchedulerCpuState scheduler;
    FiberPortValidationCpuState validation;
} saved;

static void reset_registers(void)
{
    modeled_primask = 0u;
    modeled_control = 0u;
    modeled_basepri = 32u;
    modeled_faultmask = 0u;
    modeled_psplim = 0x20000000u;
    modeled_cpacr = fiber_portCPACR_CP10_CP11_FULL;
    modeled_fpccr = fiber_portFPCCR_ASPEN_BIT |
        (FIBER_FPU_LAZY ? fiber_portFPCCR_LSPEN_BIT : 0u);
}

static void capture(void)
{
    if (role == 0u) {
        fiber_port_capture_scheduler_cpu_state(&saved.scheduler);
    } else {
        fiber_port_capture_validation_cpu_state(&saved.validation);
    }
}

static void validate(void)
{
    if (role == 0u) {
        fiber_port_validate_scheduler_cpu_state(&saved.scheduler);
    } else {
        fiber_port_validate_validation_cpu_state(&saved.validation);
    }
}

static int invoke(void (*action)(void))
{
    panic_code = 0;
    if (setjmp(panic_jump) == 0) {
        action();
    }
    return panic_code;
}

static void expect(const char *name, void (*action)(void), int expected)
{
    const int observed = invoke(action);
    ++cases;
    if (expected == 0) {
        ++positive_checks;
    } else {
        ++rejection_checks;
    }
    if (observed != expected) {
        ++failures;
        printf("FAIL role=%s case=%s observed=%d expected=%d\n",
            role == 0u ? "scheduler" : "map", name, observed, expected);
    }
}

static void check_snapshot_transitions(void)
{
    reset_registers();
    capture();
    expect("unchanged", validate, 0);

    if (role == 1u && FIBER_FPU_LAZY) {
        reset_registers();
        modeled_fpccr |= fiber_portFPCCR_LSPACT_BIT;
        capture();
        expect("pre-save-lazy-pending-unchanged", validate, 0);
        modeled_fpccr &= ~fiber_portFPCCR_LSPACT_BIT;
        expect("pre-save-lazy-completes-same-snapshot", validate, 0);
    }

    reset_registers();
    modeled_fpccr |= 1u << 3u;
    capture();
    modeled_fpccr &= ~(1u << 3u);
    expect("THREAD-updates-same-snapshot", validate, 0);

    reset_registers();
    modeled_fpccr |= 0x00000770u;
    capture();
    modeled_fpccr ^= 0x00000770u;
    expect("readiness-updates-same-snapshot", validate, 0);

    /* Bit 0 is phase-specific, not generic history. No eager pending-save positive. */
    for (unsigned bit = 1u; bit < 30u; ++bit) {
        char name[64];
        const uint32_t mask = (uint32_t)1u << bit;
        reset_registers();
        capture();
        modeled_fpccr |= mask;
        (void)snprintf(name, sizeof(name), "unowned-bit-%u-sets-same-snapshot", bit);
        expect(name, validate, 0);

        reset_registers();
        modeled_fpccr |= mask;
        capture();
        modeled_fpccr &= ~mask;
        (void)snprintf(name, sizeof(name), "unowned-bit-%u-clears-same-snapshot", bit);
        expect(name, validate, 0);
    }

    const uint32_t policy_changes[] = {
        fiber_portFPCCR_ASPEN_BIT,
        fiber_portFPCCR_LSPEN_BIT,
        fiber_portFPCCR_ASPEN_BIT | fiber_portFPCCR_LSPEN_BIT
    };
    for (unsigned i = 0u; i < sizeof(policy_changes) / sizeof(policy_changes[0]); ++i) {
        reset_registers();
        capture();
        modeled_fpccr ^= policy_changes[i];
        expect("owned-policy-flip-rejected", validate, 'E');
    }

    /* A current-state policy check alone must not replace the snapshot guard. */
    reset_registers();
    modeled_fpccr &= ~fiber_portFPCCR_ASPEN_BIT;
    capture();
    modeled_fpccr |= fiber_portFPCCR_ASPEN_BIT;
    expect("captured-policy-changed-to-valid-still-rejected", validate, 'E');

    reset_registers(); capture(); modeled_primask ^= 1u;
    expect("primask-preserved", validate, 'r');
    reset_registers(); capture(); modeled_control ^= 1u;
    expect("control-preserved", validate, 'l');
    reset_registers(); capture(); modeled_basepri ^= 32u;
    expect("basepri-preserved", validate, 'B');
    reset_registers(); capture(); modeled_faultmask ^= 1u;
    expect("faultmask-preserved", validate, 't');
    if (role == 0u || VALIDATION_HAS_PSPLIM) {
        reset_registers(); capture(); modeled_psplim ^= 32u;
        expect("psplim-preserved", validate, 'L');
    }
    reset_registers(); capture(); modeled_cpacr = 0u;
    expect("cpacr-preserved", validate, 'e');
}

static void check_scheduler_lspact(void)
{
    reset_registers();
    modeled_fpccr |= fiber_portFPCCR_LSPACT_BIT;
    expect("scheduler-entry-LSPACT-active", capture, 'E');

    reset_registers();
    capture();
    modeled_fpccr |= fiber_portFPCCR_LSPACT_BIT;
    expect("scheduler-exit-LSPACT-0-to-1", validate, 'E');

    reset_registers();
    capture();
    saved.scheduler.fpccr |= fiber_portFPCCR_LSPACT_BIT;
    expect("scheduler-captured-LSPACT-1-live-0", validate, 'E');

    reset_registers();
    capture();
    saved.scheduler.fpccr |= fiber_portFPCCR_LSPACT_BIT;
    modeled_fpccr |= fiber_portFPCCR_LSPACT_BIT;
    expect("scheduler-captured-and-live-LSPACT-active", validate, 'E');

    reset_registers();
    capture();
    modeled_fpccr |= fiber_portFPCCR_LSPACT_BIT | (1u << 3u);
    expect("scheduler-history-does-not-excuse-LSPACT", validate, 'E');
}

static void check_phase_policy(void)
{
    reset_registers();
    modeled_fpccr |= fiber_portFPCCR_LSPACT_BIT;
    if (FIBER_FPU_LAZY) {
        expect("configured-allows-lazy-pending-save", fiber_port_fpu_require_configured, 0);
    }
    expect("first-start-rejects-pending-save", fiber_port_fpu_require_ready, 'E');
    modeled_fpccr &= ~fiber_portFPCCR_LSPACT_BIT;
    expect("first-start-accepts-completed-save", fiber_port_fpu_require_ready, 0);

    reset_registers(); modeled_fpccr ^= fiber_portFPCCR_ASPEN_BIT;
    expect("configured-rejects-ASPEN", fiber_port_fpu_require_configured, 'E');
    reset_registers(); modeled_fpccr ^= fiber_portFPCCR_LSPEN_BIT;
    expect("configured-rejects-LSPEN", fiber_port_fpu_require_configured, 'E');
    reset_registers(); modeled_cpacr = 0u;
    expect("configured-rejects-cpacr", fiber_port_fpu_require_configured, 'e');
    expect("first-start-rejects-cpacr", fiber_port_fpu_require_ready, 'e');
}

int main(void)
{
    for (role = 0u; role < 2u; ++role) {
        check_snapshot_transitions();
        if (role == 0u) {
            check_scheduler_lspact();
        }
    }
    check_phase_policy();
    printf("RESULT cases=%u failures=%u lazy=%d positives=%u rejections=%u\n",
        cases, failures, FIBER_FPU_LAZY, positive_checks, rejection_checks);
    return failures == 0u ? 0 : 1;
}
