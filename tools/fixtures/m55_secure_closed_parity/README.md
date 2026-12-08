# C55S Whole-Provider Closed Parity

This bounded work is not yet a closed-parity qualification. The ordinary runner
fails until independent behavioral oracles, compiled negative controls and
reviewed exact per-policy baselines are complete. The explicit development
inventory mode records PARTIAL, never PASS or WholeProviderClosed.

```powershell
./tools/test_m55_secure_closed_parity.ps1 -ArmGcc $ArmGcc -CmsisCore $CmsisCore `
  -FreeRtosRoot $FreeRtosRoot -BuildRoot $EvidenceRoot -DevelopmentInventoryOnly
```

The capture selects only the six actual ARM_CM55 Non-secure and three actual
Secure C translation units at O2/Os and four hash/map policy tuples. It uses the
actual pinned GCC/ARM_CM55 reference, not ARM_CM55_NTZ. Consumed reference files
must match the pinned Git blobs. It records compiler, assembler, linker and LTO
plugin identities, captured inputs, commands, before/after drift and artifacts.
No LTO or CPU execution claim follows from capturing those tool identities.

The strict existing cm55_tfm_parity ELF decoder is a read-only dependency. Its
TF-M policy and expected bodies are not reused. All emitted functions and CMSE
entry aliases must be inventoried; zero-length fingerprints are forbidden.

## Intentional Divergences

* Fiber restores initial R4-R11; the pinned first restore skips those words.
  Shared PSP/PSPLIM/EXC_RETURN geometry must agree without erasing that difference.
* Scheduler selection and publication use the frozen common reverse interfaces;
  application scheduler policy is not the FreeRTOS task scheduler algorithm.
* Fiber uses a bounded static Secure pool with additional integrity metadata,
  byte-safe seals and explicit failure results, not FreeRTOS heap allocation.
* Immediate Non-secure caller, exact exception, owner, CPU readback and sticky
  initialization checks are deliberate Fiber admission rules, not pin behavior.
* There is no tick, release/free or general FreeRTOS heap equivalence claim.
* CMSE-generated FPCXTNS/FP/VPR return hygiene is not FP context-switch support.

No board, arbitrary corrupted-MSP fault-containment, complete CPU emulation or
runtime activation is claimed. The stopped CM33F Secure work is not selected.
