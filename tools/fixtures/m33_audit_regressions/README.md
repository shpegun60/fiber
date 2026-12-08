# Bounded M33 Audit Regressions

This additive gate uses the local STM32CubeIDE GCC 14.3.1 toolchain, local
CMSIS, and the unmodified FreeRTOS reference at
`a50edad08b29052631aa469d4df6e6ec7ff68878`. It never provisions QEMU, accesses
the network, programs a board, changes selection policy, or calls shared gates.

Run from the library root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/test_m33_audit_regressions.ps1
```

All paths are overridable. `-Phase` selects `links`, `vectors`, `attachment`,
`codegen`, or `guards`. Each invocation creates a fresh timestamped directory beneath
workspace `_artifacts/fiber/m33-audit-e1`; compiler scratch is redirected there.
Commands, status, stdout/stderr, maps, object files, symbols, disassemblies,
source snapshots/hashes and the JSON report are retained, including failures.

## Exact Scope

- Scalar and FP MPU, eight regions, O2/Os ordinary and LTO: 16 canonical-only
  direct/archive links. Three mandatory Context owners, no `fiber_core.c`,
  legacy adapters, whole-archive, forced undefined symbols or rescan groups.
  Selected linker assertions remain enabled. Both canonical Thread entries
  must reside in application-executable flash; final undefined surface is
  empty and legacy callable symbols are absent. Ordinary/LTO port-object
  imports are checked independently.
- Scalar O2/Os vector checks execute the actual private validator by including
  its production translation unit. Real VTOR and table reads are used. A full
  2048-byte flash table is accepted; writable SRAM, a table whose readable
  initial slots fit but whose architectural extent escapes privileged flash,
  and `VTOR=0xfffff800` all reject with `V`. No validator body or MMIO access
  is substituted.
- Scalar TrustZone-profile attachment uses real boot construction, Context
  lifecycle owner, initial-frame checks, sealing and attachment code. MSP and
  Thread/PSP succeed at O2/Os ordinary/LTO. Query-induced PRIMASK/PSPLIM changes
  and a dormant-PSP change from MSP reject with `p`/`L`/`P` respectively.
- Read-only old-source controls come from `310d2bac5b39fc3fecc738ff650cc502df70a2fc`
  or explicit `-BaselineRoot`. They reproduce four legacy-import link failures,
  writable/truncated acceptance, and the false Thread/PSP rejection after the
  first query at O2/Os. Only old vector controls receive two fixture-owned
  legacy adapters, so this independent linkage defect cannot mask that test.
- O2/Os assembly is retained before/after and for pinned FreeRTOS
  `ARM_CM33_NTZ` MPU scalar/FP and `ARM_CM33` non-MPU, no-FPU TrustZone
  `port.c`/`portasm.c`. The gate checks that the affected SVC bodies and scalar
  PendSV body are unchanged, canonical imports replace legacy imports, and
  the three attachment helpers have no out-of-line frames. It also records
  the pinned VTOR-to-MSP start and SVC allocation sequences.
- O0/Og/O2/Os/O3 hostile-flags assembly controls enable function instrumentation,
  all-function stack protection, undefined-behavior sanitization, trace-PC
  coverage, and gcov profiling. Each unprotected control must emit every hook
  class; the protected attachment source must emit none. All three helpers
  must disappear into the five outer sensitive functions, each retaining PSP
  capture/check reads. Real Thread/PSP attachment also executes successfully
  at all five optimization levels with ordinary flags. The existing
  `fiber_portFORCE_INLINE` macro already supplies `INLINE_SENSITIVE` and
  `GENERAL_REGS_ONLY`; no duplicate attributes are added.

## Intentional Reference Deltas

Pinned `vStartFirstTask` loads VTOR, reads slot zero, and installs MSP, trusting
the integration's vector-storage policy. Fiber adds a preflight for the whole
architectural vector extent, rejects arithmetic overflow, requires immutable
privileged flash, and rereads VTOR/MSP for stability. These checks do not change
the protected transfer assembly, MPU/MAIR sequencing, saved storage or ABI.

Canonical `ctxrt_v1_current`/`ctxrt_v1_yield` are the Context-owned targets of
the existing application-flash placement checks. FreeRTOS has no corresponding
Fiber/Context adapter boundary; removing legacy imports is internal linkage
repair, not a change to upstream register-transfer order.

Pinned SecureContext allocation goes through an SVC veneer. Fiber additionally
has a pre-start query-and-seal API with no exact upstream equivalent. Its old
capture/validation helpers each pushed eight bytes, but nested query validation
also pushed a 16-byte query-helper frame at O2/Os with this toolchain. On PSP,
the comparison was therefore between different active stack depths. Forced
inline helpers now sample and compare in each sensitive outer function's
fixed frame, retaining all register guards and Thread/PSP admission.

## Boundaries

Execution uses AN505's Secure bank as an isolated Cortex-M33 instruction/stack
harness. Ordinary local gateway stand-ins deliberately exclude SAU/CMSE
transport and real Secure companion ownership. This is not full scheduler,
MPU permission enforcement, FP execution, 16-region, Secure-transfer, hardware
or runtime-activation qualification. No other ports or frozen helpers are
modified. A passing link is not an activation/support claim for staged ports.

## Fixture Manifest

The additive files are `audit.py`, `audit.ld`, `attachment.c`, `context_only.c`,
`vectors.c`, `hostile_control.c`, `startup.S`, `main.h`, `report.h`,
`FreeRTOSConfig.h`, and this `README.md`. The entry point is
`tools/test_m33_audit_regressions.ps1`.
