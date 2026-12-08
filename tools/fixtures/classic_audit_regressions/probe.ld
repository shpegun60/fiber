SECTIONS
{
    . = 0x08000000;
    .text : { *(.text*) *(.fiber_port_privileged_functions*) *(.fiber_port_unprivileged_functions*) }
    .rodata : { *(.rodata*) }
    . = 0x20000000;
    .data : { *(.data*) *(.fiber_port_privileged_data*) }
    .bss (NOLOAD) : { *(.bss*) *(COMMON) }
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.extab*) }
}
