#ifndef M33_AUDIT_REPORT_H
#define M33_AUDIT_REPORT_H
#include <stdint.h>
static inline void audit_text(const char *text)
{
    register uint32_t operation __asm__("r0") = 4u;
    register const char *argument __asm__("r1") = text;
    __asm__ volatile("bkpt 0xab" : "+r"(operation) : "r"(argument) : "memory");
}
__attribute__((noreturn)) static inline void audit_exit(uint32_t code,
        const char *text)
{
    uint32_t args[2] = {0x20026u, code};
    audit_text(text);
    register uint32_t operation __asm__("r0") = 0x20u;
    register const uint32_t *argument __asm__("r1") = args;
    __asm__ volatile("bkpt 0xab" : "+r"(operation) : "r"(argument) : "memory");
    for (;;) { __asm__ volatile("wfi"); }
}
#endif
