ENTRY(Reset_Handler)
MEMORY { FLASH (rx) : ORIGIN = 0x10000000, LENGTH = 32K
         RAM (rw) : ORIGIN = 0x30000000, LENGTH = 12K }
SECTIONS {
 .vectors : { KEEP(*(.vectors)) } > FLASH
 .text : { *(.text*) *(.rodata*) } > FLASH
 .gnu.sgstubs 0x10008000 : { *(.gnu.sgstubs*) }
 .data : { *(.data*) } > RAM
 .bss (NOLOAD) : { . = ALIGN(8); __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(8); __bss_end = .; } > RAM
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) }
 ASSERT(SIZEOF(.data) == 0, "fixture does not initialize data")
 ASSERT(__bss_end <= 0x30003000, "fixture Secure MSP reservation overlaps BSS")
}
