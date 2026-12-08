#ifndef FIBER_PUBLIC_AUTO_MCU_CORE_H_
#define FIBER_PUBLIC_AUTO_MCU_CORE_H_

#define __NVIC_PRIO_BITS PUBLIC_AUTO_PRIORITY_BITS
#define __Vendor_SysTickConfig 0U
#define __MPU_PRESENT 0U
#define __FPU_PRESENT PUBLIC_AUTO_FPU
#define __DSP_PRESENT PUBLIC_AUTO_FPU
#define __ICACHE_PRESENT 0U
#define __DCACHE_PRESENT 0U
#define __VTOR_PRESENT PUBLIC_AUTO_VTOR
typedef enum IRQn {
    NonMaskableInt_IRQn = -14, HardFault_IRQn = -13,
    MemoryManagement_IRQn = -12, BusFault_IRQn = -11, UsageFault_IRQn = -10,
    SVCall_IRQn = -5, DebugMonitor_IRQn = -4, PendSV_IRQn = -2,
    SysTick_IRQn = -1, DummyDevice_IRQn = 0
} IRQn_Type;

#if PUBLIC_AUTO_CORE == 0
#include "core_cm0.h"
#elif PUBLIC_AUTO_CORE == 1
#include "core_cm0plus.h"
#elif PUBLIC_AUTO_CORE == 4
#include "core_cm4.h"
#elif PUBLIC_AUTO_CORE == 7
#include "core_cm7.h"
#else
#error "Unsupported automatic-selection fixture core"
#endif
#endif
