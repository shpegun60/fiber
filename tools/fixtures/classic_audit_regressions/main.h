#ifndef FIBER_CLASSIC_FIX_REGRESSION_MAIN_H
#define FIBER_CLASSIC_FIX_REGRESSION_MAIN_H

#define __MPU_PRESENT 1U
#define __VTOR_PRESENT AUDIT_VTOR
#define __NVIC_PRIO_BITS 2U
#define __Vendor_SysTickConfig 0U
#define __FPU_PRESENT AUDIT_FP
#if AUDIT_FP
#define __FPU_USED 1U
#else
#define __FPU_USED 0U
#endif
#define __DSP_PRESENT AUDIT_FP
#define __ICACHE_PRESENT 0U
#define __DCACHE_PRESENT 0U

typedef enum IRQn {
    NonMaskableInt_IRQn = -14, HardFault_IRQn = -13,
    MemoryManagement_IRQn = -12, BusFault_IRQn = -11,
    UsageFault_IRQn = -10, SVCall_IRQn = -5,
    DebugMonitor_IRQn = -4, PendSV_IRQn = -2, SysTick_IRQn = -1,
    Device_IRQn = 0
} IRQn_Type;

#if AUDIT_CORE == 1
#include "core_cm0plus.h"
#elif AUDIT_CORE == 4
#include "core_cm4.h"
#elif AUDIT_CORE == 7
#include "core_cm7.h"
#else
#error "unsupported classic regression core"
#endif
#endif
