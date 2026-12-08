ENTRY(NS_Reset_Handler)
MEMORY { FLASH (rx) : ORIGIN = 0x10000, LENGTH = 64K
         RAM (rw) : ORIGIN = 0x20004000, LENGTH = 14K }
SECTIONS {
 .vectors : { KEEP(*(.vectors)) } > FLASH
 .text : { *(.text*) *(.rodata*) } > FLASH
 .data : { *(.data*) } > RAM
 .bss (NOLOAD) : { . = ALIGN(8); __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(8); __bss_end = .; } > RAM
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
 ASSERT(SIZEOF(.data) == 0, "fixture does not initialize data")
 ASSERT(__bss_end <= 0x20007800, "fixture NS MSP reservation overlaps BSS")
}
