ENTRY(Reset_Handler)
__fiber_mpu_privileged_flash_start__ = 0x10000000;
__fiber_mpu_privileged_flash_end__ = 0x10010000;
__fiber_mpu_unprivileged_flash_start__ = 0x10010000;
__fiber_mpu_unprivileged_flash_end__ = 0x10020000;
__fiber_mpu_unprivileged_syscalls_start__ = 0x10020000;
__fiber_mpu_unprivileged_syscalls_end__ = 0x10021000;
__fiber_mpu_current_context_slot_start__ = 0x30000000;
__fiber_mpu_current_context_slot_end__ = 0x30000020;
__fiber_mpu_privileged_sram_start__ = 0x30000020;
__fiber_mpu_privileged_sram_end__ = 0x30004000;
__fiber_mpu_unprivileged_ram_start__ = 0x30006000;
__fiber_mpu_unprivileged_ram_end__ = 0x30007000;
SECTIONS
{
    .vectors 0x10000000 : { KEEP(*(.vectors)) }
    .fiber_port_unprivileged_code 0x10010000 :
    { KEEP(*(.fiber_port_unprivileged_functions)) KEEP(*(.text.fiber_runtime_thread_functions)) }
    .fiber_port_privileged_code 0x10000800 :
    {
        *(.fiber_port_privileged_functions)
        KEEP(*(.fiber_port_context_cohort_expectation))
        *(.text*) *(.rodata*)
    }
    .truncated_vectors 0x1000ff80 : { KEEP(*(.truncated_vectors)) }
    .fiber_port_syscalls 0x10020000 : { KEEP(*(.fiber_port_syscalls)) }
    .fiber_current_context_slot 0x30000000 (NOLOAD) :
    {
        __slot_start = .;
        KEEP(*(.bss.fiber_runtime_current_context_slot))
        . = 32;
        __slot_end = .;
    }
    .fiber_port_privileged_data 0x30000020 (NOLOAD) :
    {
        __bss_start = .;
        *(.fiber_port_privileged_data) *(.bss*) *(COMMON)
        __bss_end = .;
    }
    .fiber_port_unprivileged_ram 0x30006000 (NOLOAD) :
    { KEEP(*(.audit_user_stack)) }
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.extab*) *(.ARM.exidx*) }
}
ASSERT(SIZEOF(.vectors) == 2048, "Complete positive vector extent")
ASSERT(SIZEOF(.truncated_vectors) == 64, "Deliberately truncated negative table")
ASSERT(__bss_end < 0x30003000, "Data must not overlap MSP reserve")
ASSERT(ADDR(.fiber_port_privileged_code) + SIZEOF(.fiber_port_privileged_code) < 0x1000ff80,
       "Code must not overlap truncated table")
