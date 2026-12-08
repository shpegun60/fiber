/*
 * app_core.cpp
 *
 * STM32H7 runtime validation app for the local fiber library copy.
 */

#include "app_core.h"
#include "main.h"

#include "fiber/fiber_core.h"
/* The board validation harness intentionally inspects CM7 frame geometry and
 * corrupts saved frames. Normal applications need only fiber_core.h. */
#include "fiber/port/ARM_CM7/r0p1/fiber_portmacro.h"

#define FIBER_VAL_NORMAL_RUN       0
#define FIBER_VAL_TRAP_NO_HOOK     1
#define FIBER_VAL_TRAP_NULL_HOOK   2
#define FIBER_VAL_TRAP_HOT_SWAP    3
#define FIBER_VAL_TRAP_PRIMASK     4
#define FIBER_VAL_TRAP_BASEPRI     5
#define FIBER_VAL_TRAP_NULL_FIRST  6
#define FIBER_VAL_TRAP_BAD_FIRST   7
#define FIBER_VAL_TRAP_NULL_NEXT   8
#define FIBER_VAL_TRAP_BAD_NEXT    9
#define FIBER_VAL_TRAP_FAULTMASK   10
#define FIBER_VAL_TRAP_CANARY      11
#define FIBER_VAL_TRAP_BAD_EXC_RETURN 12
#define FIBER_VAL_TRAP_SHORT_FRAME 13
#define FIBER_VAL_TRAP_BAD_BOOT    14
#define FIBER_VAL_TRAP_BAD_XPSR_T  15
#define FIBER_VAL_TRAP_BAD_XPSR_IPSR 16
#define FIBER_VAL_TRAP_BAD_STACKED_PC 17
#define FIBER_VAL_TRAP_SHORT_ALIGN_FRAME 18
#define FIBER_VAL_TRAP_HOOK_PRIMASK_FIRST 19
#define FIBER_VAL_TRAP_HOOK_FAULTMASK_FIRST 20
#define FIBER_VAL_TRAP_HOOK_BASEPRI_FIRST 21
#define FIBER_VAL_TRAP_HOOK_PRIMASK_NEXT 22
#define FIBER_VAL_TRAP_HOOK_FAULTMASK_NEXT 23
#define FIBER_VAL_TRAP_HOOK_BASEPRI_NEXT 24
#define FIBER_VAL_TRAP_HOOK_CONTROL_FIRST 25
#define FIBER_VAL_TRAP_HOOK_CONTROL_NEXT 26
#define FIBER_VAL_TRAP_BAD_STACKED_PC_ADDRESS 27
#define FIBER_VAL_TRAP_BAD_CURRENT_BOOT 28
#define FIBER_VAL_TRAP_DIRECT_PENDSV_BAD_CURRENT_BOOT 29

#ifndef FIBER_VALIDATION_MODE
#define FIBER_VALIDATION_MODE FIBER_VAL_NORMAL_RUN
#endif

#if (FIBER_VALIDATION_MODE < FIBER_VAL_NORMAL_RUN) || \
		(FIBER_VALIDATION_MODE > FIBER_VAL_TRAP_DIRECT_PENDSV_BAD_CURRENT_BOOT)
#error "Invalid FIBER_VALIDATION_MODE"
#endif

#if ((FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BASEPRI) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_NEXT)) && \
		!FIBER_PORT_HAS_BASEPRI
#error "FIBER_VAL_TRAP_BASEPRI requires a BASEPRI-capable target"
#endif

#if ((FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_FAULTMASK) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_NEXT)) && \
		!FIBER_PORT_HAS_FAULTMASK
#error "FIBER_VAL_TRAP_FAULTMASK requires a FAULTMASK-capable target"
#endif

#if (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_CANARY) && !FIBER_STACK_CANARY
#error "FIBER_VAL_TRAP_CANARY requires the software stack canary path"
#endif

enum { STACK_SZ = 2048 };

struct FiberValidationLive {
	alignas(8) uint8_t stack1[STACK_SZ];
	alignas(8) uint8_t stack2[STACK_SZ];
	alignas(8) uint8_t stack3[STACK_SZ];

	FiberContext f1;
	FiberContext f2;
	FiberContext f3;

	volatile uint32_t validation_flags;
	volatile uint32_t validation_failures;
	volatile char last_panic_code;
	volatile uint32_t validation_mode_seen;
	volatile uint32_t expected_panic_code;
	volatile uint32_t trigger_count;
	volatile double fpu_sink;

	volatile uint32_t counter1;
	volatile uint32_t counter2;
	volatile uint32_t counter3;

	volatile double fpu_acc1;
	volatile double fpu_acc2;
	volatile double fpu_acc3;
};

FiberValidationLive fiber_live = {};

/* The board linker script exports absolute address ranges. These strong hooks
 * make selected-port context and saved-PC validation fail closed on H7. */
extern "C" uint8_t __FLASH_BEGIN;
extern "C" uint8_t __FLASH_SIZE;
extern "C" uint8_t __RAM_BEGIN;
extern "C" uint8_t __RAM_SIZE;
extern "C" uint8_t __RAM_NONCACHEABLEBUFFER_BEGIN;
extern "C" uint8_t __RAM_NONCACHEABLEBUFFER_SIZE;
extern "C" uint8_t __DTCM_BEGIN;
extern "C" uint8_t __DTCM_SIZE;
extern "C" uint8_t __SRAMAHB_BEGIN;
extern "C" uint8_t __SRAMAHB_SIZE;
extern "C" uint8_t __BKPSRAM_BEGIN;
extern "C" uint8_t __BKPSRAM_SIZE;

static FIBER_GENERAL_REGS_ONLY int validation_range_contains(
		uintptr_t range_begin,
		uintptr_t range_size,
		uintptr_t begin,
		uintptr_t end)
{
	if ((range_size == 0u) || (end <= begin) || (begin < range_begin)) {
		return 0;
	}

	const uintptr_t begin_offset = begin - range_begin;
	if (begin_offset >= range_size) {
		return 0;
	}

	return ((end - begin) <= (range_size - begin_offset)) ? 1 : 0;
}

extern "C" FIBER_GENERAL_REGS_ONLY
int fiber_addr_plausible_ram(uintptr_t begin, uintptr_t end)
{
	return validation_range_contains(
				reinterpret_cast<uintptr_t>(&__RAM_BEGIN),
				reinterpret_cast<uintptr_t>(&__RAM_SIZE), begin, end) ||
			validation_range_contains(
				reinterpret_cast<uintptr_t>(&__RAM_NONCACHEABLEBUFFER_BEGIN),
				reinterpret_cast<uintptr_t>(&__RAM_NONCACHEABLEBUFFER_SIZE), begin, end) ||
			validation_range_contains(
				reinterpret_cast<uintptr_t>(&__DTCM_BEGIN),
				reinterpret_cast<uintptr_t>(&__DTCM_SIZE), begin, end) ||
			validation_range_contains(
				reinterpret_cast<uintptr_t>(&__SRAMAHB_BEGIN),
				reinterpret_cast<uintptr_t>(&__SRAMAHB_SIZE), begin, end) ||
			validation_range_contains(
				reinterpret_cast<uintptr_t>(&__BKPSRAM_BEGIN),
				reinterpret_cast<uintptr_t>(&__BKPSRAM_SIZE), begin, end);
}

extern "C" FIBER_GENERAL_REGS_ONLY
int fiber_addr_plausible_code(uintptr_t addr)
{
	const uintptr_t begin = reinterpret_cast<uintptr_t>(&__FLASH_BEGIN);
	const uintptr_t size = reinterpret_cast<uintptr_t>(&__FLASH_SIZE);

	return (size != 0u) && (addr >= begin) && ((addr - begin) < size);
}

struct ValidationScheduler {
	FiberContext* order[3];
	uint32_t count;

	FiberContext* pick_next(FiberContext* current)
	{
		for (uint32_t i = 0; i < count; ++i) {
			if (order[i] == current) {
				return order[(i + 1u) % count];
			}
		}

		return (count != 0u) ? order[0] : nullptr;
	}
};

static ValidationScheduler validation_scheduler = {};
#if (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_NEXT)
static FiberContext validation_bad_context = {};
#endif

enum ValidationFlag : uint32_t {
	VALID_PREBOOT_FPU_DONE      = 1u << 0,
	VALID_FIRST_CURRENT_OK      = 1u << 1,
	VALID_FPCA_CLEAR_OK         = 1u << 2,
	VALID_PRIMASK_LOCAL_OK      = 1u << 3,
	VALID_BASEPRI_LOCAL_OK      = 1u << 4,
	VALID_RUNTIME_CHECKS_DONE   = 1u << 5,
	VALID_FIBER1_CURRENT_OK     = 1u << 6,
	VALID_FIBER2_CURRENT_OK     = 1u << 7,
	VALID_FIBER3_CURRENT_OK     = 1u << 8,
	VALID_CURRENT_FAIL          = 1u << 16,
	VALID_FPCA_CLEAR_FAIL       = 1u << 17,
	VALID_PRIMASK_TRAP_MISSED   = 1u << 18,
	VALID_BASEPRI_TRAP_MISSED   = 1u << 19,
	VALID_FAULTMASK_TRAP_MISSED = 1u << 20
};

static constexpr uint32_t validation_expected_panic_code(void)
{
#if FIBER_VALIDATION_MODE == FIBER_VAL_NORMAL_RUN
	return 0u;
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NO_HOOK
	return 'K';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NULL_HOOK
	return 'K';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOT_SWAP
	return 'k';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_PRIMASK
	return 'p';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BASEPRI
	return 'b';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_FAULTMASK
	return 'f';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NULL_FIRST
	return 'N';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_FIRST
	return 'P';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NULL_NEXT
	return 'N';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_NEXT
	return 'P';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_CANARY
	return 'c';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_EXC_RETURN
	return 'x';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_FRAME
	return 'X';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_BOOT
	return 'a';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_T
	return 'x';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_IPSR
	return 'x';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC
	return 'x';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC_ADDRESS
	return 'c';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_CURRENT_BOOT
	return 'a';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_DIRECT_PENDSV_BAD_CURRENT_BOOT
	return 'a';
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_ALIGN_FRAME
	return 'X';
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_PRIMASK_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_PRIMASK_NEXT)
	return 'r';
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_NEXT)
	return 't';
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_NEXT)
	return 'B';
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_CONTROL_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_CONTROL_NEXT)
	return 'l';
#else
	return '?';
#endif
}

extern "C" FIBER_NORETURN FIBER_GENERAL_REGS_ONLY void fiber_panic(char code)
{
	fiber_live.last_panic_code = code;
	Error_Handler();

	for (;;) {
		__WFE();
	}
}

static void validation_mark(uint32_t flag)
{
	fiber_live.validation_flags |= flag;
}

static void validation_fail(uint32_t flag)
{
	fiber_live.validation_failures |= flag;
	Error_Handler();

	for (;;) {
		__WFE();
	}
}

static void validation_require(bool condition, uint32_t fail_flag)
{
	if (!condition) {
		validation_fail(fail_flag);
	}
}

static void run_preboot_fpu_probe(void)
{
	volatile double x = 1.0;

	for (uint32_t i = 0; i < 32u; ++i) {
		x = (x * 1.0009765625) + 0.25;
	}

	fiber_live.fpu_sink = x;
	validation_mark(VALID_PREBOOT_FPU_DONE);
}

static void validate_current(FiberContext* expected, uint32_t ok_flag)
{
	validation_require(fiber_current() == expected, VALID_CURRENT_FAIL);
	validation_mark(ok_flag);
}

[[maybe_unused]] static FIBER_SCHEDULER_HOOK_ATTR
FiberContext* validation_pick_next(FiberContext* current, void* user)
{
#if FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NULL_FIRST
	if (current == nullptr) {
		return nullptr;
	}
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_FIRST
	if (current == nullptr) {
		validation_bad_context.sp = nullptr;
		return &validation_bad_context;
	}
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NULL_NEXT
	if (current != nullptr) {
		return nullptr;
	}
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_NEXT
	if (current != nullptr) {
		validation_bad_context.sp = nullptr;
		return &validation_bad_context;
	}
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_PRIMASK_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_PRIMASK_NEXT)
	if ((current == nullptr) ==
			(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_PRIMASK_FIRST)) {
		fiber_live.trigger_count = fiber_live.trigger_count + 1u;
		__disable_irq();
	}
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_NEXT)
	if ((current == nullptr) ==
			(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_FAULTMASK_FIRST)) {
		fiber_live.trigger_count = fiber_live.trigger_count + 1u;
		__set_FAULTMASK(1u);
		__DSB();
		__ISB();
	}
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_NEXT)
	if ((current == nullptr) ==
			(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_BASEPRI_FIRST)) {
		fiber_live.trigger_count = fiber_live.trigger_count + 1u;
		__set_BASEPRI(0u);
		__DSB();
		__ISB();
	}
#elif (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_CONTROL_FIRST) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_CONTROL_NEXT)
	if ((current == nullptr) ==
			(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOOK_CONTROL_FIRST)) {
		fiber_live.trigger_count = fiber_live.trigger_count + 1u;
		__set_CONTROL(__get_CONTROL() | 1u);
		__ISB();
	}
#endif

	auto* const scheduler = static_cast<ValidationScheduler*>(user);
	return scheduler->pick_next(current);
}

static void validation_install_scheduler_hook(void)
{
#if FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NO_HOOK
	/* Intentionally leave the hook unconfigured. fiber_start() must panic with 'K'. */
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_NULL_HOOK
	fiber_scheduler_set_pick_next(nullptr, &validation_scheduler);
#else
	fiber_scheduler_set_pick_next(validation_pick_next, &validation_scheduler);
#endif
}

#if (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_T) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_IPSR) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC_ADDRESS) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_ALIGN_FRAME) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_CURRENT_BOOT)
static uint32_t* validation_stacked_pc(FiberContext* context)
{
	const uint32_t exc_return =
			context->sp[FIBER_PORT_EXC_RETURN_WORD_INDEX];
	uintptr_t core_frame_offset = FIBER_PORT_SOFTWARE_FRAME_BYTES;

	if ((exc_return & 0x10u) == 0u) {
		core_frame_offset += FIBER_HIGH_FP_SOFTWARE_BYTES;
	}

	return reinterpret_cast<uint32_t*>(
			reinterpret_cast<uintptr_t>(context->sp) + core_frame_offset + 24u);
}

static uint32_t* validation_stacked_xpsr(FiberContext* context)
{
	return validation_stacked_pc(context) + 1;
}
#endif

#if (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOT_SWAP) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_PRIMASK) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BASEPRI) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_FAULTMASK) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_CANARY) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_EXC_RETURN) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_FRAME) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_BOOT) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_T) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_IPSR) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC_ADDRESS) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_ALIGN_FRAME) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_DIRECT_PENDSV_BAD_CURRENT_BOOT)
static void validation_trigger_mode_from_task(void)
{
#if FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOT_SWAP
	fiber_scheduler_set_pick_next(validation_pick_next, &validation_scheduler);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_PRIMASK
	__disable_irq();
	fiber_schedule();
	__enable_irq();
	validation_fail(VALID_PRIMASK_TRAP_MISSED);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BASEPRI
	__set_BASEPRI(FIBER_PORT_SCHEDULER_BASEPRI);
	__DSB();
	__ISB();
	fiber_schedule();
	__set_BASEPRI(0u);
	__DSB();
	__ISB();
	validation_fail(VALID_BASEPRI_TRAP_MISSED);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_FAULTMASK
	__set_FAULTMASK(1u);
	__DSB();
	__ISB();
	fiber_schedule();
	__set_FAULTMASK(0u);
	__DSB();
	__ISB();
	validation_fail(VALID_FAULTMASK_TRAP_MISSED);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_CANARY
	*static_cast<volatile uint32_t*>(fiber_live.f2.boot.begin) = 0u;
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_EXC_RETURN
	fiber_live.f1.sp[FIBER_PORT_EXC_RETURN_WORD_INDEX] = 0xFFFFFFFFu;
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_FRAME
	fiber_live.f1.sp = reinterpret_cast<uint32_t*>(fiber_live.f1.boot.stack_top - 4u);
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_BOOT
	fiber_live.f1.boot.avail = fiber_live.f1.boot.avail + 8u;
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_CURRENT_BOOT
	{
		FiberContext* const current = fiber_current();
		validation_require(current != nullptr, VALID_CURRENT_FAIL);
		current->boot.avail = current->boot.avail + 8u;
		fiber_schedule();
		validation_fail(VALID_CURRENT_FAIL);
	}
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_DIRECT_PENDSV_BAD_CURRENT_BOOT
	{
		FiberContext* const current = fiber_current();
		validation_require(current != nullptr, VALID_CURRENT_FAIL);
		current->boot.avail = current->boot.avail + 8u;

		/* Bypass fiber_schedule() so PendSV must validate before it reads
		 * current-context metadata for the save path. */
		SCB->ICSR = SCB_ICSR_PENDSVSET_Msk;
		__DSB();
		__ISB();
		for (;;) {
			__WFE();
		}
	}
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_T
	*validation_stacked_xpsr(&fiber_live.f1) &= ~(1u << 24u);
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_IPSR
	*validation_stacked_xpsr(&fiber_live.f1) |= 1u;
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC
	*validation_stacked_pc(&fiber_live.f1) |= 1u;
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC_ADDRESS
	*validation_stacked_pc(&fiber_live.f1) = 0u;
	fiber_schedule();
	validation_fail(VALID_CURRENT_FAIL);
#elif FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_ALIGN_FRAME
	{
		constexpr uintptr_t frame_bytes =
				FIBER_PORT_SOFTWARE_FRAME_BYTES + FIBER_EXC_BASE_BYTES;
		auto* const compact = reinterpret_cast<uint32_t*>(
				fiber_live.f1.boot.stack_top - frame_bytes);
		const auto* const source = fiber_live.f1.sp;

		for (uintptr_t i = 0u; i < (frame_bytes / sizeof(uint32_t)); ++i) {
			compact[i] = source[i];
		}

		fiber_live.f1.sp = compact;
		*validation_stacked_xpsr(&fiber_live.f1) |= (1u << 9u);
		fiber_schedule();
		validation_fail(VALID_CURRENT_FAIL);
	}
#endif
}
#endif

static void validation_trigger_mode_once(void)
{
#if (FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_HOT_SWAP) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_PRIMASK) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BASEPRI) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_FAULTMASK) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_CANARY) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_EXC_RETURN) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_FRAME) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_BOOT) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_T) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_XPSR_IPSR) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_STACKED_PC_ADDRESS) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_SHORT_ALIGN_FRAME) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_BAD_CURRENT_BOOT) || \
		(FIBER_VALIDATION_MODE == FIBER_VAL_TRAP_DIRECT_PENDSV_BAD_CURRENT_BOOT)
	static volatile uint32_t done = 0;

	if (done != 0u) {
		return;
	}

	done = 1u;
	fiber_live.trigger_count = fiber_live.trigger_count + 1u;
	validation_trigger_mode_from_task();
#endif
}

static void validate_first_entry_state(FiberContext* self)
{
	if ((fiber_live.validation_flags & VALID_RUNTIME_CHECKS_DONE) != 0u) {
		return;
	}

	validate_current(self, VALID_FIRST_CURRENT_OK);

#if FIBER_PORT_BOOT_CLEARS_FPCA
	validation_require((__get_CONTROL() & (1u << 2)) == 0u, VALID_FPCA_CLEAR_FAIL);
#endif
	validation_mark(VALID_FPCA_CLEAR_OK);

	__disable_irq();
	__enable_irq();
	validation_mark(VALID_PRIMASK_LOCAL_OK);

#if FIBER_PORT_HAS_BASEPRI
	__set_BASEPRI(0x80u);
	__DSB();
	__ISB();
	__set_BASEPRI(0u);
	__DSB();
	__ISB();
	validation_mark(VALID_BASEPRI_LOCAL_OK);
#endif

	validation_trigger_mode_once();

	validation_mark(VALID_RUNTIME_CHECKS_DONE);
}

static void fiber1_entry(void*)
{
	uint32_t last_toggle = 0;

	for (;;) {
		validate_current(&fiber_live.f1, VALID_FIBER1_CURRENT_OK);
		fiber_live.counter1 = fiber_live.counter1 + 1u;

		if ((HAL_GetTick() - last_toggle) > 1000u) {
			HAL_GPIO_TogglePin(LED_GPIO_Port, LED_Pin);
			last_toggle = HAL_GetTick();
		}

		fiber_live.fpu_acc1 += 1.0;
		fiber_live.fpu_sink = fiber_live.fpu_acc1;
		fiber_schedule();
	}
}

static void fiber2_entry(void*)
{
	uint32_t last_toggle = 0;

	validate_first_entry_state(&fiber_live.f2);

	for (;;) {
		validate_current(&fiber_live.f2, VALID_FIBER2_CURRENT_OK);
		fiber_live.counter2 = fiber_live.counter2 + 1u;

		if ((HAL_GetTick() - last_toggle) > 100u) {
			HAL_GPIO_TogglePin(LED1_GPIO_Port, LED1_Pin);
			last_toggle = HAL_GetTick();
		}

		fiber_live.fpu_acc2 += 2.0;
		fiber_live.fpu_sink = fiber_live.fpu_acc2;
		fiber_schedule();
	}
}

static void fiber3_entry(void*)
{
	uint32_t last_toggle = 0;

	for (;;) {
		validate_current(&fiber_live.f3, VALID_FIBER3_CURRENT_OK);
		fiber_live.counter3 = fiber_live.counter3 + 1u;

		if ((HAL_GetTick() - last_toggle) > 200u) {
			HAL_GPIO_TogglePin(LED2_GPIO_Port, LED2_Pin);
			last_toggle = HAL_GetTick();
		}

		fiber_live.fpu_acc3 += 3.0;
		fiber_live.fpu_sink = fiber_live.fpu_acc3;
		fiber_schedule();
	}
}

void app_main(void)
{
	fiber_live.validation_mode_seen = FIBER_VALIDATION_MODE;
	fiber_live.expected_panic_code = validation_expected_panic_code();

	run_preboot_fpu_probe();

	fiber_init(&fiber_live.f1, fiber_live.stack1, fiber_live.stack1 + sizeof(fiber_live.stack1), fiber1_entry, (void*)1);
	fiber_init(&fiber_live.f2, fiber_live.stack2, fiber_live.stack2 + sizeof(fiber_live.stack2), fiber2_entry, (void*)2);
	fiber_init(&fiber_live.f3, fiber_live.stack3, fiber_live.stack3 + sizeof(fiber_live.stack3), fiber3_entry, (void*)3);

	validation_scheduler.order[0] = &fiber_live.f2;
	validation_scheduler.order[1] = &fiber_live.f1;
	validation_scheduler.order[2] = &fiber_live.f3;
	validation_scheduler.count = 3u;

	validation_install_scheduler_hook();

	fiber_start();

	for (;;) {
	}
}
