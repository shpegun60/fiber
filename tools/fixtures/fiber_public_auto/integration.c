/* Link harness only. No startup initialization or CPU execution is claimed. */
#include <stddef.h>
#include <stdint.h>
#include "context/context_api_attributes.h"

CTXRT_API_NORETURN void app_start_fibers(void);

#ifdef __cplusplus
extern "C" {
#endif
void Reset_Handler(void) { app_start_fibers(); }
void Default_Handler(void) { for (;;) __asm volatile("wfe"); }
void SVC_Handler(void) __attribute__((weak, alias("Default_Handler")));
void PendSV_Handler(void) __attribute__((weak, alias("Default_Handler")));

__attribute__((used, section(".isr_vector"), aligned(256)))
const uintptr_t vectors[16] = {
    0x20010000u, (uintptr_t)Reset_Handler, 0, 0, 0, 0, 0, 0,
    0, 0, 0, (uintptr_t)SVC_Handler, 0, 0, (uintptr_t)PendSV_Handler, 0
};

CTXRT_DISPATCH_ATTR
int fiber_addr_plausible_ram(uintptr_t begin, uintptr_t end)
{ return begin >= 0x20000000u && end <= 0x20010000u && begin < end; }
CTXRT_DISPATCH_ATTR
int fiber_addr_plausible_code(uintptr_t address)
{ return address >= 0x08000000u && address < 0x08100000u; }

CTXRT_DISPATCH_ATTR __attribute__((externally_visible))
void *memcpy(void *out, const void *in, size_t size)
{
    unsigned char *d = (unsigned char *)out;
    const unsigned char *s = (const unsigned char *)in;
    while (size--) {
        *d++ = *s++;
    }
    return out;
}
CTXRT_DISPATCH_ATTR __attribute__((externally_visible))
void *memset(void *out, int value, size_t size)
{
    unsigned char *d = (unsigned char *)out;
    while (size--) {
        *d++ = (unsigned char)value;
    }
    return out;
}
#ifdef __cplusplus
}
#endif
