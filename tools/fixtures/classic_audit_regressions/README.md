# Focused Classic Port Fix Regressions

This suite covers only the CM0 MPU IPR0 probe and CM4/M7 MPU FPCCR contracts.
It does not run or claim historical qualification, full context switching,
MPU enforcement, nested exception execution, or board evidence.

## Run

Supply an existing ARM GCC toolchain, CMSIS includes, and the pinned offline
packages in `requirements.txt`. The driver never downloads dependencies.
`-PythonModules` can point at an existing package directory; omit it when the
packages are already installed in the selected Python. Use a fresh build root.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/test_classic_audit_regressions.ps1 `
  -ArmGcc $gcc -CmsisCore $cmsis -PythonModules $modules `
  -BuildRoot _artifacts/fiber/classic-fixes-e1/verification
```

## Coverage

- CM0+: O2/Os, VTOR absent/present. All 256 implemented IRQ0-3 priority
  combinations must survive the actual compiled probe. IPR0 reads/writes must
  be word-sized and occur under PRIMASK. The probe write must preserve IRQ1-3;
  the final whole word and PRIMASK must be restored. Disassembly must contain
  no subword access in the probe. Wrong priority masks, peer-field corruption,
  and failed restoration must panic.
- CM4/M7: O2/Os, 8/16 MPU regions, lazy/eager FP. Execute the actual compiled
  snapshot/validation helpers with all 64 allocation-bookkeeping combinations.
  ASPEN/LSPEN changes, CPACR changes, and LSPACT transitions must still fail.
  Exercise first-selection and PendSV scheduler bridges across controlled
  callback changes; callbacks must remain PRIMASK-unmasked under BASEPRI.
- Phase checks: lazy extended-frame preflight alone admits LSPACT=1; basic
  and eager preflight reject it. Scheduler entry rejects LSPACT=1. Execute
  the actual post-copy PendSV LSPACT branch directly with 0/1 and verify the
  scheduler is reached only with 0. This branch probe begins after FP copying;
  it does not execute the FP transfer or a hardware exception.
- Two generated mutations in the evidence directory reintroduce byte IPR0
  accesses and full-FPCCR equality. Both must be detected.

`probe.c` includes the actual port implementation to reach static helpers;
there are no production test hooks. Explicit assembly stubs are link boundaries,
not replacement implementations. Unexpected stub execution fails the test.
Expected context-validation endpoints stop execution before untested code.
Synthetic FPCCR history changes model a permitted interrupt side effect; they
are not nested-IRQ execution evidence.

`commands.json` retains exact compiler/linker/disassembler arguments and output.
Each variant retains preprocessed source, assembly, objects, dependency file,
ELF, disassembly, and case results. `results.json` binds input and artifact
hashes, the exact 20-variant grid, mutation results, and explicit hardware gaps.
