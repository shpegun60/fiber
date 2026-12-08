.syntax unified
.thumb
.section .vectors,"a",%progbits
.balign 2048
.global audit_vectors
audit_vectors:
    .word 0x30004000
    .word Reset_Handler
    .rept 9
    .word audit_fault
    .endr
    .word SVC_Handler
    .rept 2
    .word audit_fault
    .endr
    .word PendSV_Handler
    .rept 497
    .word audit_fault
    .endr

/* Slots read by the old validator fit, but the architectural extent does not. */
.section .truncated_vectors,"a",%progbits
.global audit_truncated_vectors
audit_truncated_vectors:
    .word 0x30004000
    .rept 10
    .word audit_fault
    .endr
    .word SVC_Handler
    .rept 2
    .word audit_fault
    .endr
    .word PendSV_Handler
    .word audit_fault

.section .text.startup,"ax",%progbits
.global Reset_Handler
.type Reset_Handler,%function
.thumb_func
Reset_Handler:
    ldr r0, =__bss_start
    ldr r1, =__bss_end
    movs r2, #0
1:  cmp r0, r1
    bhs 2f
    str r2, [r0], #4
    b 1b
2:  ldr r0, =__slot_start
    ldr r1, =__slot_end
3:  cmp r0, r1
    bhs 4f
    str r2, [r0], #4
    b 3b
4:  bl audit_main
    b .
.size Reset_Handler, .-Reset_Handler

.global audit_call_on_psp
.type audit_call_on_psp,%function
.thumb_func
audit_call_on_psp:
    /* The outer assembly shim switches back before using its MSP frame. */
    push {r4, lr}
    ldr r0, =0x30006000
    msr psp, r0
    movs r0, #2
    msr control, r0
    isb
    bl audit_attach
    mrs r0, control
    bic r0, r0, #2
    msr control, r0
    isb
    pop {r4, pc}
.size audit_call_on_psp, .-audit_call_on_psp
