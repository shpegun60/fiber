"""Reviewed C55S definition sites, not a promise about compiler emission."""
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('REJECT:PYTHON:optimization is unsupported')


def prefixed(prefix, words):
    return {prefix + name for name in words.split()}


NS = {
    'fiber_port.c': prefixed('fiber_port_', '''cpu_ipsr start_masks_check basepri_write
        exception_configuration_check prepare_exception_configuration runtime_memory_barrier
        panic_wait require_scheduler_configuration_environment runtime_prepare_start
        runtime_select_first runtime_start_first runtime_schedule'''),
    'fiber_port_boot.c': prefixed('fiber_port_', '''hash32_accum boot_record_compute_hash
        boot_record_fast_check boot_record_check boot_create boot_check boot_attach_secure_stack
        context_frame_check context_initial_frame_check context_first_start_frame_check
        running_context_check running_exc_return_check running_hardware_frame_check
        context_live_frame_check context_saved_frame_check init_context_frame context_init'''),
    'fiber_port_runtime.c': prefixed('fiber_port_', '''first_start_cpu_capture first_start_cpu_check
        first_start_contains first_start_maps_check first_start_vectors_check first_start_context_check
        first_start_environment_check prepare_start_environment validate_first_candidate
        prepare_first_start first_start svc_dispatch'''),
    'fiber_port_svc.c': prefixed('fiber_port_', '''arm_cm55_secure_context_first_start_component_v1_anchor
        start_first_context restore_first_context_from_svc''') | {'SVC_Handler'},
    'fiber_port_pendsv.c': prefixed('fiber_port_', '''arm_cm55_secure_context_pendsv_component_v1_anchor
        running_cpu_capture running_cpu_check pendsv_cpu_capture pendsv_environment_check
        pendsv_current_image_check pendsv_contexts_disjoint_check pendsv_prepare_save
        scheduler_pick_next_from_pendsv pendsv_prepare_next pendsv_load_next''') | {'PendSV_Handler'},
    'fiber_port_secure_context.c': prefixed('fiber_port_', '''capture_attachment_cpu_state
        validate_attachment_cpu_state validate_secure_gateway secure_context_attach first_start_snapshot_check
        secure_context_prepare_first_start secure_context_running_cpu_capture
        secure_context_saved_snapshot_check secure_context_save_current_from_pendsv
        secure_context_prepare_next_from_pendsv secure_context_load_next_from_pendsv'''),
}
IDENTITY = prefixed('fiber_secure_gateway_c55s_v1_', '''abi_version context_port_id
    context_layout_version context_feature_mask''')
CONTEXT = prefixed('fiber_secure_context_gateway_c55s_v1_', '''abi_version stack_alignment
    max_stack_bytes max_contexts initialize allocate load save''')
SECURE = {
    'fiber_secure_gateway.c': IDENTITY,
    'fiber_secure_context_gateway.c': CONTEXT | {'fiber_secure_context_gateway_fail_closed'},
    'fiber_secure_context_pool.c': prefixed('fiber_secure_context_pool_', '''c55s_v1_cohort_provider
        fail_closed require_ready record_is_free write_stack_seal stack_seal_is_valid record_is_valid
        boot_initialize allocate lookup_owned'''),
}
FORWARD = prefixed('fiber_port_', '''context_init runtime_memory_barrier panic_wait
    require_scheduler_configuration_environment runtime_prepare_start runtime_select_first
    runtime_start_first runtime_schedule''')
REFERENCE_ASM = {'vRestoreContextOfFirstTask', 'xIsPrivileged', 'vRaisePrivilege', 'vResetPrivilege',
    'vStartFirstTask', 'ulSetInterruptMask', 'vClearInterruptMask', 'PendSV_Handler', 'SVC_Handler',
    'vPortAllocateSecureContext', 'vPortFreeSecureContext'}
REFERENCE_C = {'pxPortInitialiseStack', 'vPortSVCHandler_C', 'xPortStartScheduler',
    'vPortConfigureInterruptPriorities', 'vPortYield', 'xPortIsInsideInterrupt', 'prvTaskExitError'}
