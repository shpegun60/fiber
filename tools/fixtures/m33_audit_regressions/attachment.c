#include "fiber_port_private.h"
#include "fiber_port_secure_context_abi.h"
#include "fiber_port_secure_gateway_abi.h"
#include "fiber_port_secure_context_gateway_abi.h"
#include "context/context_api_decl.h"
#include "report.h"

static FiberContext context;
static unsigned char stack[512] __attribute__((aligned(8)));
static volatile uint32_t queries;
static void entry(void *arg) { (void)arg; }
extern void audit_call_on_psp(void);
int fiber_addr_plausible_ram(uintptr_t begin, uintptr_t end)
{
    return begin >= 0x30000000u && end > begin && end <= 0x30008000u;
}
int fiber_addr_plausible_code(uintptr_t address)
{
    return address >= 0x10000000u && address < 0x10021000u;
}
__attribute__((used, externally_visible, noinline, noipa))
void *memcpy(void *destination, const void *source, size_t count)
{
    unsigned char *out = destination;
    const unsigned char *in = source;
    for (size_t i = 0; i < count; ++i) { out[i] = in[i]; }
    return destination;
}
__attribute__((used, externally_visible, noinline, noipa))
void *memset(void *destination, int value, size_t count)
{
    unsigned char *out = destination;
    for (size_t i = 0; i < count; ++i) { out[i] = (unsigned char)value; }
    return destination;
}
FIBER_API_NORETURN FIBER_GENERAL_REGS_ONLY
void fiber_panic(char code)
{
    char message[] = "PANIC:?\n";
    message[6] = code;
    audit_text(message);
    char count[] = "QUERIES:0\n";
    count[8] = (char)('0' + queries);
    audit_text(count);
    audit_exit(0u, "RESULT:REJECT\n");
}
void audit_fault(void) { audit_exit(2u, "FAULT:ATTACHMENT\n"); }

/* Ordinary local calls intentionally isolate C stack-boundary checks from
 * SAU/CMSE transport. These are not a Secure companion qualification. */
__attribute__((noinline, noipa))
uint32_t fiber_secure_gateway_v1_abi_version(void)
{
    ++queries;
#if AUDIT_CASE == 2
    __set_PRIMASK(1u);
#elif AUDIT_CASE == 3
    __set_PSPLIM(8u);
#elif AUDIT_CASE == 4
    /* MSP caller: mutate the dormant PSP without disrupting the C frame. */
    __set_PSP(0x30005ff8u);
#endif
    return FIBER_ARM_CM33_SECURE_GATEWAY_ABI_VERSION;
}
uint32_t fiber_secure_gateway_v1_context_port_id(void)
{ ++queries; return FIBER_PORT_CONTEXT_ABI_PORT_ID; }
uint32_t fiber_secure_gateway_v1_context_layout_version(void)
{ ++queries; return FIBER_PORT_CONTEXT_ABI_LAYOUT_VERSION; }
uint32_t fiber_secure_gateway_v1_context_feature_mask(void)
{ ++queries; return FIBER_PORT_CONTEXT_ABI_FEATURE_MASK; }
uint32_t fiber_secure_context_gateway_v1_abi_version(void)
{ ++queries; return FIBER_ARM_CM33_SECURE_CONTEXT_GATEWAY_ABI_VERSION; }
uint32_t fiber_secure_context_gateway_v1_stack_alignment(void)
{ ++queries; return FIBER_ARM_CM33_SECURE_CONTEXT_GATEWAY_STACK_ALIGNMENT; }
uint32_t fiber_secure_context_gateway_v1_max_contexts(void)
{ ++queries; return 3u; }
uint32_t fiber_secure_context_gateway_v1_max_stack_bytes(void)
{ ++queries; return 1024u; }
uint32_t fiber_secure_context_gateway_v1_initialize(void) { return 1u; }
uint32_t fiber_secure_context_gateway_v1_allocate(uint32_t bytes, uintptr_t owner)
{ (void)bytes; (void)owner; return 1u; }
uint32_t fiber_secure_context_gateway_v1_load(uint32_t handle, uintptr_t owner)
{ (void)handle; (void)owner; return 1u; }
uint32_t fiber_secure_context_gateway_v1_save(uint32_t handle, uintptr_t owner)
{ (void)handle; (void)owner; return 1u; }

__attribute__((noinline, noipa)) void audit_attach(void)
{
    fiber_port_secure_context_attach(&context, 64u);
}
void audit_main(void)
{
    ctxrt_v1_init(&context, stack, stack + sizeof(stack), entry, 0);
#if AUDIT_CASE == 1 || AUDIT_CASE == 2 || AUDIT_CASE == 3
    audit_call_on_psp();
#else
    audit_attach();
#endif
    fiber_port_boot_check(&context.boot);
    fiber_port_context_initial_frame_check(&context);
    if (queries != 8u || context.boot.secure_stack_bytes != 64u) {
        audit_exit(1u, "FAIL:ATTACHMENT-POSTCONDITION\n");
    }
    audit_exit(0u, "RESULT:ATTACHED\n");
}
