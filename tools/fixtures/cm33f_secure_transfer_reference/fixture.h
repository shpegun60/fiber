#ifndef C3FS_TRANSFER_REFERENCE_FIXTURE_H_
#define C3FS_TRANSFER_REFERENCE_FIXTURE_H_
#include <stdint.h>
#include "fiber_api_attributes.h"
#define REG(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define INTEGER FIBER_API_ATTR_SENSITIVE FIBER_GENERAL_REGS_ONLY
#define FP_WORK FIBER_API_ATTR_SENSITIVE
#define ROUNDS 3u
#ifndef FIXTURE_LAZY
#define FIXTURE_LAZY 1
#endif
static INTEGER void emit(const char *text)
{
    register uint32_t op __asm("r0")=4;
    register const char *arg __asm("r1")=text;
    __asm volatile("bkpt 0xab" : "+r"(op) : "r"(arg) : "memory");
}
static INTEGER void hex(uint32_t value)
{
    char text[11]="0x00000000";
    const char digits[]="0123456789abcdef";
    for (uint32_t i=0;i<8;++i) { text[9-i]=digits[value&15u]; value>>=4; }
    emit(text);
}
static __attribute__((noreturn)) INTEGER void finish(uint32_t status,const char *text)
{
    const uint32_t args[2]={0x20026,status};
    emit(text);
    register uint32_t op __asm("r0")=0x20;
    register const uint32_t *arg __asm("r1")=args;
    __asm volatile("bkpt 0xab" : "+r"(op) : "r"(arg) : "memory");
    for (;;) { __asm volatile("wfe"); }
}
static INTEGER void require(uint32_t condition,uint32_t code)
{
    if (!condition) { emit("FAIL:C3FS-TRANSFER:"); hex(code); finish(91,"\n"); }
}
/* Deliberately FP-capable fixture code: real instructions and complete clobbers.
 * Production C3FS integer gateways are not changed by this reference probe. */
static FP_WORK void fp_round(uint32_t owner,uint32_t round,uint32_t address)
{
    uint32_t input[32],output[32],actual;
    const uint32_t fpscr=0x01000000u|(((owner+round)&15u)<<28);
    for (uint32_t i=0;i<32;++i) { input[i]=0x3F100000u+(owner<<20)+(round<<8)+i; }
    __asm volatile(
        "vldmia %1,{s0-s31}\n\tvmsr fpscr,%2\n\t"
        "str %3,[%4]\n\tdsb 0xf\n\tisb 0xf\n\t"
        "vstmia %5,{s0-s31}\n\tvmrs %0,fpscr"
        : "=&r"(actual)
        : "r"(input),"r"(fpscr),"r"(1u<<28),"r"(address),"r"(output)
        : "memory","s0","s1","s2","s3","s4","s5","s6","s7",
          "s8","s9","s10","s11","s12","s13","s14","s15",
          "s16","s17","s18","s19","s20","s21","s22","s23",
          "s24","s25","s26","s27","s28","s29","s30","s31");
    for (uint32_t i=0;i<32;++i) {
        require(output[i]==input[i],0x10000000u|(owner<<16)|(round<<8)|i);
    }
    require(actual==fpscr,0x20000000u|(owner<<16)|round);
}
#endif
