#include "fiber/lifecycle/fiber_v1.h"

static FiberV1 first = FIBER_V1_INITIALIZER;
static FiberV1 second = FIBER_V1_INITIALIZER;
static FiberRuntimeV1 runtime = FIBER_RUNTIME_V1_INITIALIZER;
static uint32_t first_stack[256] __attribute__((aligned(32)));
static uint32_t second_stack[256] __attribute__((aligned(32)));

static FIBER_V1_SELECT_ATTR
FiberV1 *select_next(FiberV1 *current, void *user)
{
    (void)user;
    return current == &first ? &second : &first;
}

static void worker(void *arg)
{
    (void)arg;
    for (;;) {
        /* Do one bounded unit of application work, then cooperate. */
        fiber_v1_yield();
    }
}

CTXRT_API_NORETURN void app_start_fibers(void)
{
    fiber_v1_init(&first, first_stack, first_stack + 256, worker, NULL);
    fiber_v1_init(&second, second_stack, second_stack + 256, worker, NULL);
    fiber_v1_set_scheduler(&runtime, select_next, NULL);
    fiber_v1_start();
}
