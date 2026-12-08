#include "fixture.h"

static INTEGER void mark_nonsecure(uint32_t mpc,uint32_t first,uint32_t end)
{
    const uint32_t shift=REG(mpc+0x14)+5;
    require(shift>=5 && shift<=12,1);
    REG(mpc)=0x10;
    for (uint32_t block=first>>shift;block<(end>>shift);++block) {
        REG(mpc+0x18)=block/32;
        REG(mpc+0x1c)=REG(mpc+0x1c)|(1u<<(block%32));
    }
}
INTEGER void fixture_assert_failed(unsigned int line)
{
    emit("ASSERT:C3FS-TRANSFER:S:"); hex(line); finish(92,"\n");
}
__attribute__((cmse_nonsecure_entry)) FP_WORK
uint32_t fixture_secure_work(uint32_t owner)
{
    require(owner<2,2);
    for (uint32_t round=0;round<ROUNDS;++round) { fp_round(owner,round,0xE002ED04u); }
    return ROUNDS;
}
__attribute__((noreturn)) INTEGER
void fixture_fault_report(const uint32_t *frame,uint32_t exc_return)
{
    uint32_t ipsr;
    __asm volatile("mrs %0,ipsr":"=r"(ipsr));
    emit("FAULT:C3FS-TRANSFER:S PC="); hex(frame[6]); emit(" CFSR="); hex(REG(0xE000ED28));
    emit(" HFSR="); hex(REG(0xE000ED2C)); emit(" IPSR="); hex(ipsr);
    emit(" EXC_RETURN="); hex(exc_return); emit(" FRAME="); hex((uint32_t)(uintptr_t)frame);
    emit(" XPSR="); hex(frame[7]); finish(42,"\nFAULT-EXIT:C3FS-TRANSFER:S\n");
}
__attribute__((noreturn)) INTEGER void fixture_secure_main(void)
{
    /* Actual reference assumes this boot permission before its first NSC. */
    REG(0xE000ED88)=0xF00000;
    REG(0xE000EF34)=0xE0000000u; /* ASPEN/LSPEN and Secure ownership of LSPEN. */
    REG(0xE000ED24)|=1u<<18;
    __asm volatile("dsb 0xf\nisb 0xf" ::: "memory");
    REG(0xE000EDD8)=0; REG(0xE000EDDC)=0x10000; REG(0xE000EDE0)=0x1FFE1;
    REG(0xE000EDD8)=1; REG(0xE000EDDC)=0x20004000; REG(0xE000EDE0)=0x20007FE1;
    REG(0xE000EDD8)=2; REG(0xE000EDDC)=0x10008000; REG(0xE000EDE0)=0x100080E3;
    REG(0x50080014)=1; REG(0xE000EDD0)=1;
    mark_nonsecure(0x58007000,0x10000,0x20000);
    mark_nonsecure(0x50083000,0x4000,0x8000);
    REG(0xE002ED08)=0x10000;
    __asm volatile("msr msp_ns,%0\nmsr control_ns,%1\ndsb 0xf\nisb 0xf" ::
        "r"(0x20008000u),"r"(0u):"memory");
    const uint32_t entry=*(const uint32_t *)0x10004;
    __asm volatile("bxns %0" ::"r"(entry&~1u):"memory");
    for (;;) {}
}
