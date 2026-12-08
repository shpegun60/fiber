#include "context/context.h"
#include "report.h"
static CtxrtContextV1 context;
static unsigned char stack[1024]
        __attribute__((aligned(32), section(".audit_user_stack")));
static void entry(void *arg) { (void)arg; ctxrt_v1_yield(); }
static CtxrtContextV1 *dispatch(CtxrtContextV1 *current, void *user)
{
    (void)current; (void)user; return &context;
}
void audit_attach(void) {}
void audit_fault(void) { audit_exit(2u, "FAULT:LINK-ONLY\n"); }
void audit_main(void)
{
    ctxrt_v1_init(&context, stack, stack + sizeof(stack), entry, 0);
    ctxrt_v1_set_dispatcher(dispatch, 0);
    if (ctxrt_v1_current() != 0) { audit_exit(1u, "FAIL:CURRENT\n"); }
    ctxrt_v1_start();
}
