#include "fixture.h"
#include "FreeRTOS.h"
#include "task.h"
#include "portasm.h"
#include "secure_context.h"
#include "secure_init.h"
extern uint32_t fixture_secure_work(uint32_t owner);
typedef struct FixtureTCB { uint32_t *top; uint32_t owner; } FixtureTCB;
FixtureTCB fixture_tcbs[2];
FixtureTCB * volatile pxCurrentTCB;
static uint32_t stacks[2][768] __attribute__((aligned(8)));
static volatile uint32_t completed[2];
volatile uint32_t fixture_switches;
volatile uint32_t fixture_ns_return_fp[32];
volatile uint32_t fixture_ns_return_fpscr;
__attribute__((used)) INTEGER void fixture_ns_capture_done(void)
{
    __asm volatile("nop" ::: "memory");
}
INTEGER void fixture_assert_failed(unsigned int line)
{
    emit("ASSERT:C3FS-TRANSFER:NS:"); hex(line); finish(92,"\n");
}
/* The only scheduler substitute is explicit deterministic TCB selection.
 * Save/load, heap allocation, both context branches and first restore are the
 * actual pinned reference. This is not a full FreeRTOS scheduler claim. */
INTEGER void vTaskSwitchContext(void)
{
    uint32_t fpscr;
    __asm volatile("vstmia %1,{s0-s31}\n\tvmrs %0,fpscr" :
        "=r"(fpscr):"r"(fixture_ns_return_fp):"memory");
    fixture_ns_return_fpscr=fpscr;
    fixture_ns_capture_done();
    ++fixture_switches;
    pxCurrentTCB=&fixture_tcbs[pxCurrentTCB->owner^1u];
}
static INTEGER void task(void *arg)
{
    const uint32_t owner=(uint32_t)(uintptr_t)arg;
    if (owner==0 && !FIXTURE_LAZY) {
        require((REG(0xE000EF34)&1u)==0u,5);
        REG(0xE000EF34)&=~(1u<<30);
        __asm volatile("dsb 0xf\nisb 0xf" ::: "memory");
    }
    vPortAllocateSecureContext(2048);
    /* Exercise a loaded but not yet FP-active context before FP work. */
    REG(0xE000ED04)=1u<<28;
    __asm volatile("dsb 0xf\nisb 0xf" ::: "memory");
    require(fixture_secure_work(owner)==ROUNDS,3);
    for (uint32_t round=0;round<ROUNDS;++round) { fp_round(owner+2u,round,0xE000ED04u); }
    completed[owner]=1;
    for (;;) {
        if (completed[0] && completed[1]) {
            require(fixture_switches>=14u,4);
            emit("PASS:C3FS-TRANSFER:reference-two-owner switches="); hex(fixture_switches);
            finish(0,"\n");
        }
        REG(0xE000ED04)=1u<<28;
        __asm volatile("dsb 0xf\nisb 0xf" ::: "memory");
    }
}
__attribute__((noreturn)) INTEGER
void fixture_fault_report(const uint32_t *frame,uint32_t exc_return)
{
    uint32_t ipsr;
    __asm volatile("mrs %0,ipsr":"=r"(ipsr));
    emit("FAULT:C3FS-TRANSFER:NS PC="); hex(frame[6]); emit(" CFSR="); hex(REG(0xE000ED28));
    emit(" HFSR="); hex(REG(0xE000ED2C)); emit(" IPSR="); hex(ipsr);
    emit(" EXC_RETURN="); hex(exc_return); emit(" FRAME="); hex((uint32_t)(uintptr_t)frame);
    emit(" XPSR="); hex(frame[7]); finish(42,"\nFAULT-EXIT:C3FS-TRANSFER:NS\n");
}
__attribute__((noreturn)) INTEGER void fixture_ns_main(void)
{
    REG(0xE000ED24)|=1u<<18;
    REG(0xE000ED20)=0xFFFF0000u;
    for (uint32_t owner=0;owner<2;++owner) {
        fixture_tcbs[owner].owner=owner;
        fixture_tcbs[owner].top=pxPortInitialiseStack(&stacks[owner][767],&stacks[owner][0],task,(void *)(uintptr_t)owner);
    }
    pxCurrentTCB=&fixture_tcbs[0];
    vStartFirstTask();
    finish(93,"FAIL:C3FS-TRANSFER:returned-first-start\n");
}
