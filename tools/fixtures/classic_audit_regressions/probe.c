/* Include the actual implementation to expose static guards without port hooks. */
#if AUDIT_CORE == 1
#ifdef AUDIT_PORT_SOURCE
#include AUDIT_PORT_SOURCE
#else
#include "fiber/port/ARM_CM0_MPU/fiber_port.c"
#endif

FIBER_API_ATTR_SENSITIVE FIBER_GENERAL_REGS_ONLY
void audit_priority_probe(void)
{
    fiber_port_validate_priority_contract();
}
#else
#ifdef AUDIT_PORT_SOURCE
#include AUDIT_PORT_SOURCE
#else
#include "fiber/port/ARM_CM4_MPU/fiber_port.c"
#endif

static FiberPortMpuSchedulerCpuState audit_snapshot;

FIBER_API_ATTR_SENSITIVE FIBER_GENERAL_REGS_ONLY
void audit_capture(void)
{
    fiber_port_capture_scheduler_cpu_state(&audit_snapshot);
}

FIBER_API_ATTR_SENSITIVE FIBER_GENERAL_REGS_ONLY
void audit_validate(void)
{
    fiber_port_validate_scheduler_cpu_state(&audit_snapshot);
}
#endif
