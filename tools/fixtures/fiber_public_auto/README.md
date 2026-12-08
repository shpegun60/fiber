# Public Fiber Automatic Selection

Standalone compile/link gate for the exact `Static Round Robin` example in
`fiber/lifecycle/README.md`, as C11 and C++17 at O2/Os. The example directly
includes only `fiber/lifecycle/fiber_v1.h`; it never includes a privileged
accessor or optional extension. All runtime providers are actual production
sources selected through `tools/runtime_sources.py`, plus production Fiber v1
and one actual classic backend. No legacy shim or replacement CPU provider is
linked. The existing lifecycle runner is imported only for its command,
compilation, input-hashing and structured source-selection helpers; its tests
are not invoked or changed.

Rows are F0 (M0/VTOR0), G0 (M0+/VTOR0 and VTOR1), G4 (M4F), H7 and H7S
(separately labelled M7). G4/H7/H7S use four NVIC priority bits and hard-FP
compiler ABIs; F0/G0 use two priority bits and soft ABI. These synthetic CPU
facts are not complete STM32 device headers, board integration, cache/TCM or
affected-r0p1 erratum qualification. G0 VTOR variants are explicit capability
cases, not a claim that every G0 device has both capabilities.

No build-selected/profile/result override is supplied. Compiler architecture
macros drive automatic selection, and an explicit per-TU forced include brings
in the fixture device facts and real CMSIS core header. Macro receipts and
compiler dependencies check that identity, including every production TU on
M4/M7. Removing the forced include from the public example (C/C++) and the
production Fiber TU (C) must fail with the exact first diagnostic
`[fiber]: ARMv7E-M selection requires CMSIS __CORTEX_M`. `-fmax-errors=1`
isolates that diagnostic; a different failure does not pass. Positive cells
compile the same sources with the identity supplied.

There are 24 final ELF links and nine expected missing-identity rejections.
Final images are checked for one Context engine, no legacy five-call exports,
strong SVC/PendSV vector ownership, retained exact backend/storage cohort
pointers and no unresolved symbols. Commands, diagnostics, object/source maps,
macro facts, source copies, input/tool hashes, ELF/maps/disassembly and results
are retained. Inputs are rehashed on completion. No image is executed; there
is no QEMU, debugger, package installation, board or hosted CI claim.

Supply existing absolute paths and an absent durable output outside TEMP:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/test_fiber_public_auto.ps1 `
  -ArmGcc C:/explicit/bin/arm-none-eabi-gcc.exe `
  -CmsisCore C:/explicit/CMSIS/Include -Python C:/explicit/python.exe `
  -BuildRoot C:/validation/fiber-public-auto-new
```

The output is never deleted or reused, including on failure. This gate is
opt-in and is not dispatched by or a replacement for the qualified matrix.
