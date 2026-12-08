/* Link boundaries only. The runner rejects every unexpected stub entry. */
.syntax unified
.thumb
.text
.macro boundary name
    .global \name
    .type \name, %function
    .thumb_func
\name:
    bx lr
    .size \name, .-\name
.endm
boundary fiber_internal_runtime_publish_current_context
boundary fiber_internal_runtime_require_current_context
boundary fiber_internal_runtime_select_scheduler_candidate
boundary fiber_internal_task_return
boundary fiber_panic
boundary fiber_port_context_validate_initial_restore
boundary fiber_port_context_validate_restore
boundary fiber_port_context_validate_running_svc
boundary fiber_port_context_validate_save_current
boundary fiber_port_mpu_build_global_regions
boundary fiber_port_mpu_linker_layout_check
boundary fiber_port_mpu_load_linker_layout

.data
.balign 4
.global fiber_internal_runtime_current_context_slot
fiber_internal_runtime_current_context_slot:
    .word 0
.global fiber_internal_runtime_port_abi_v1_anchor
fiber_internal_runtime_port_abi_v1_anchor:
    .word 0
