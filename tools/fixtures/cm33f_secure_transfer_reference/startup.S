.syntax unified
.thumb
.section .vectors,"a",%progbits
.balign 128
#ifdef FIXTURE_SECURE
.word 0x30004000
.word Reset_Handler
.rept 14
.word fixture_fault
.endr
#else
.word 0x20008000
.word NS_Reset_Handler
.rept 9
.word fixture_fault
.endr
.word SVC_Handler
.word fixture_fault
.word fixture_fault
.word PendSV_Handler
.word fixture_fault
#endif
.section .text.startup,"ax",%progbits
#ifdef FIXTURE_SECURE
.global Reset_Handler
.type Reset_Handler,%function
.thumb_func
Reset_Handler:
#else
.global NS_Reset_Handler
.type NS_Reset_Handler,%function
.thumb_func
NS_Reset_Handler:
#endif
    ldr r0,=__bss_start
    ldr r1,=__bss_end
    movs r2,#0
1:  cmp r0,r1
    bhs 2f
    str r2,[r0],#4
    b 1b
2:
#ifdef FIXTURE_SECURE
    bl fixture_secure_main
#else
    bl fixture_ns_main
#endif
    b .
.section .text.fixture_fault,"ax",%progbits
.global fixture_fault
.type fixture_fault,%function
.thumb_func
fixture_fault:
    tst lr,#8
    beq 3f
    tst lr,#4
    ite eq
    mrseq r0,msp
    mrsne r0,psp
    b 4f
3:  mrs r0,msp
4:  mov r1,lr
    b fixture_fault_report
.size fixture_fault,.-fixture_fault
#ifdef FIXTURE_SECURE
.section .text.fixture_policy,"ax",%progbits
.global fixture_word_store
.type fixture_word_store,%function
.thumb_func
fixture_word_store:
    str r0,[r1]
    dsb 0xf
    isb 0xf
    bx lr
.size fixture_word_store,.-fixture_word_store
.global fixture_word_load
.type fixture_word_load,%function
.thumb_func
fixture_word_load:
    ldr r0,[r1]
    bx lr
.size fixture_word_load,.-fixture_word_load
.global fixture_control_load
.type fixture_control_load,%function
.thumb_func
fixture_control_load:
    mrs r0,control
    bx lr
.size fixture_control_load,.-fixture_control_load
.global fixture_control_ns_load
.type fixture_control_ns_load,%function
.thumb_func
fixture_control_ns_load:
    mrs r0,control_ns
    bx lr
.size fixture_control_ns_load,.-fixture_control_ns_load
#endif
