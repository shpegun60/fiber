# NTZ FPCCR Snapshot Regressions

Scope: CM33F_NTZ, CM55F_NTZ, and CM55_MVEF_NTZ scheduler and switch-time
address-map state checks. No shared tooling or frozen fixtures are imported.

The NTZ ports configure ASPEN/LSPEN, not all FPCCR status fields. Compare these
owned policy bits across callbacks. Keep `fiber_port_fpu_require_ready()` and its
LSPACT rejection for first start; the save preflight's configured-state check
must permit lazy preservation to complete before VSTM. The scheduler boundary
is later: both captured and live post-save LSPACT must be zero. Capture rejects
an active pending save before the callback; validation rejects a callback that
sets LSPACT or a captured pending-save state even if the live bit is now clear.

## Local Reference Rationale

Reference: local `_reference/FreeRTOS-Kernel`, commit
`a50edad08b29052631aa469d4df6e6ec7ff68878`.

- `portable/GCC/ARM_CM33_NTZ/non_secure/port.c:1015-1035` configures CPACR and
  ASPEN/LSPEN. The corresponding CM55_NTZ file has the same setup.
- Both corresponding `portasm.c:418-503` non-MPU PendSV paths save high FP
  registers conditionally before calling the scheduler, and restore inversely.
  They do not enforce whole-FPCCR equality across scheduler selection.
  This absence does not waive the post-save invariant: VSTM is before the
  scheduler, and a basic frame has no outstanding extended preservation.
- The two pinned portasm files are byte-identical. The runner verifies the pin,
  selected reference cleanliness, relevant constructs and this equivalence,
  and preserves hashes and a local rationale receipt.

The reference is the save/restore and owned-policy baseline, not an executed
interrupt oracle. This fixture models register transitions; it does not execute
exception entry, nested interrupts, lazy stacking, MVE/VPR or a board.

## Tests And Evidence

The runner extracts the actual production constants, both snapshot types, both
capture/validation pairs, and configured/ready functions. Only register access,
compiler barrier and panic transport are modeled. Extracted bodies are retained
verbatim in each cell's `extracted.h`.

Transition cases use the same snapshot, without recapture. In lazy map preflight,
pending state can remain pending or complete (LSPACT 1 -> 0). Scheduler entry
and exit require LSPACT=0 in eager and lazy modes: five targeted rejection cases
cover entry, exit 0 -> 1, a damaged captured 1/live 0, captured/live 1, and a
pending save combined with a history change. No eager pending-save state is
classified as a valid positive. Generic mask tests now cover bits 1-29 only;
LSPACT is never generic history. THREAD/readiness changes still pass, while
ASPEN/LSPEN flips and an invalid captured policy changed to a valid current
policy reject. Existing CPU-state and first-start guards remain covered. Testing
reserved/unimplemented bits asserts the comparison mask contract only, not that
such bits can be written on hardware.

Native tests run at O2/Os with eager/lazy FP, separately for all three profiles.
ARM probes compile the unmodified current runtime and boot TUs at O2/Os in both
modes, with switch-time map validation enabled. Generated assembly is checked
for the XOR plus upper-two-bit mask/range comparison, policy rejection/configured-state
paths, scheduler capture/validation LSPACT tests, retained startup LSPACT tests,
and preflight/VSTM/scheduler/VLDM/PSP phase order. All three actual source
handlers are checked for the same phase order before code generation.
The GNU assembly checks fail closed on unfamiliar code generation; they are
not a general disassembler or a final-link/LTO qualification.

Use a fresh durable output directory:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/test_ntz_fpccr_regressions.ps1 -BuildRoot C:/Users/admin/Documents/my_workspace/stm32/experiments/_artifacts/fiber/ntz-fpccr-e1/after-e4 -GuardGapBaseline C:/Users/admin/Documents/my_workspace/stm32/experiments/_artifacts/fiber/ntz-fpccr-e1/after-e3
```

Compiler paths can be supplied with `-HostGcc`, `-ArmGcc`, and `-CmsisCore`.
`-ReferenceRoot` selects the local pinned checkout. `-HostOnly` runs only the
native transition regressions. Existing BuildRoot directories are rejected;
no evidence or previous attempts are deleted. `summary.json` reports actual
counts, failures and selected-input drift; exact commands, logs, extracted
bodies, ARM preprocessed sources/assembly/objects, and artifact hashes remain.
Input hashes cover selected production files, reference files, fixtures and
compiler executables, not every transitive CMSIS/system header. Retained `.i`
files preserve actual preprocessed inputs for the ARM probes.

`-GuardGapBaseline` optionally compiles the new assertions against retained,
hash-bound E3 extracted functions at O2/lazy for each profile. Exactly the five
scheduler LSPACT cases must fail in each historical control, with no other
failure, or the suite fails. These three controls are separate from passing
current-source programs and are not regenerated historical receipts.

E3 is historical evidence of the status false-positive repair **with a guard
gap**, not phase-complete acceptance. Its old bit-0 positives and receipt must
not be used to claim post-save LSPACT protection. E4 adds phase-aware tests and
does not edit the three pre-save map boot TUs. The common map helper remains
permissive for pre-save lazy completion; no blanket LSPACT check is added there.
