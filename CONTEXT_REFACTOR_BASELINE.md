# Context Refactor Baseline

## Scope Decision

On 2026-11-02 the implementation priority changes from completing every
candidate feature combination before extraction to a bounded usable baseline.
The immediate target is a clean Context engine consumed by Fiber for:

| STM32 target | Existing backend | Required mechanics |
| --- | --- | --- |
| F0 | ARM_CM0 | M0 Thumb-1, PRIMASK, device vector-source policy |
| G0 | ARM_CM0 | M0+ Thumb-1, PRIMASK, device VTOR capability |
| G4 | ARM_CM4 | M4F basic/extended FP state and BASEPRI |
| H7 | ARM_CM7/r0p1 | M7 FP state, BASEPRI and applicable errata policy |
| H7S | ARM_CM7/r0p1 | Same CPU engine with separate board/startup/linker integration |

These are CPU-profile mappings, not blanket hardware validation of every device
or an SMP claim for dual-core parts. F0, not H0, is the confirmed target.

This decision supersedes the universal pre-extraction prerequisite in the older
port-freeze roadmap. It does not declare the full STM32 catalog complete, erase
remaining proofs, or redefine a failed qualification as PASS. All existing
concrete profiles remain in the repository and their applicable regression
gates remain enabled. Additional feature combinations stay visible in
`STM32_PROFILE_BACKLOG.md`; they no longer block this bounded extraction.

## Architecture That Must Scale

The dependency direction remains normative:

```text
selected CPU backend
    -> portable Context runtime
    -> Fiber lifecycle
    -> C++ Task/Kernel and scheduler policies
```

The backend owns complete opaque context storage, stack/frame construction,
SVC/PendSV, masks, special registers, exception configuration and feature state.
Context owns one current slot, one dispatcher/user pair, first-selection and
configuration lifecycle, publication and CPU-transfer orchestration. It never
knows a Fiber or Task representation. Fiber contains a context and adapts its
lifecycle to the dispatcher; scheduler policy stays above Fiber.

MPU, TrustZone/SecureContext, TF-M, FPU/MVE and future applicable PAC/BTI state
remain selected-profile responsibilities. Keep the frozen eight-operation
forward ABI, reverse-v1 ownership, optional extension ABIs and exact cohort
guards while extracting. An unsupported extension has no public stub. A new
profile must not require a processor-family conditional in Context or Fiber.
Static-lifetime/single-core limits remain explicit; dynamic reclamation or SMP
requires a separately reviewed contract, not an implicit extension.

## Mechanical Order

1. Retire `transitional_v8m`: reject ambiguous v8-M runtime selection and obsolete
   opt-ins, migrate applicable tests to concrete profiles, retain stale-object
   negatives, and delete the fallback source group. No concrete assembly changes.
2. Record a hash-backed baseline with exact successful and unavailable evidence.
   Complete the current combined replay; preserve earlier FAIL receipts. Board
   unavailability is recorded, not reported as hardware PASS.
3. Introduce an internal versioned Context facade over the existing engine.
   A facade alone is not completed separation and adds no second runtime state.
4. Move actual current/dispatcher/start/panic ownership into Context and invert
   the compatibility bridge. Preserve reverse symbols, context identity and
   selected-port mechanics until their own explicit migration checkpoint.
5. Implement a genuine Fiber consumer with context containment and lifecycle.
   The existing five-call API remains a compatibility surface until replacement
   consumers and migration tests are complete.
6. Add C++ kernel policy separately. No tick, queue, priority or ISR preemption
   implementation is smuggled into this mechanical refactor.

## Current Implementation

The concrete-selection retirement and additive facade checkpoints are complete.
`53b69aa2c4c63eb72230d35b94fa7c6af8ebbee9` makes `context/` the sole portable
engine/state/panic owner. The old five calls in `fiber/fiber_core.c` delegate
one-way into it; removed providers and the additive bridge are not alternative
build inputs. The frozen CPU forward/reverse symbols and storage identity remain
compatible, and backend native-object comparisons are recorded separately.

`fiber/lifecycle` is the distinct Fiber v1 consumer, with five operations and
contained Context storage. Its initialization requires Context's optional
configuration service, not another lifecycle latch or a ninth CPU operation.
Pure Context users do not select that service merely by using the five Context
operations. Consumer qualification and migration evidence are independent of
the earlier additive-facade receipts; see `PORT_ARCHITECTURE_AUDIT.md`.

The backend directories and shared compiler-policy header temporarily retain
their old physical paths. That does not introduce a dependency on Fiber
lifecycle logic; physical relocation can be a later mechanical checkpoint.
C++ Task/Kernel, timer/ISR dispatch, reclamation and richer scheduler policies
are not implemented by this ownership extraction.

Pre-extraction and post-inversion aggregate failures remain separate captured
receipts in `PORT_ARCHITECTURE_AUDIT.md`. Focused mechanical and repair receipts
qualify their exact inputs, not the entire later tree. They cannot replace a
fresh combined replay or be relabeled as a software freeze.

The latest retained combined compile/link/codegen replay passes for immutable
`624a4353983e03e766533df3abaa396593c750be`: 1,086 source files, 916 external
inputs, zero drift, all final settings and source-inventory checks complete.
Earlier `847953d` and `ad29f15` receipts remain historical. The post-repair
receipt, hashes and exact scope are recorded in
`PORT_ARCHITECTURE_AUDIT.md#post-repair-combined-matrix` and summarized in
`STM32_PROFILE_BACKLOG.md`. This accepts the bounded Context/Fiber implementation
and its selected software gates, not the entire port roadmap. The later
`e971263` standalone CONTROL guard receipt is not another combined matrix run.

| Bounded milestone | Status |
| --- | --- |
| Concrete-only selection; transitional fallback removed | Implemented |
| Context engine/state/panic ownership; one-way legacy adapter | Implemented |
| Distinct static-storage Fiber lifecycle consumer | Implemented and separately qualified |
| Documented public-only Fiber automatic selection | Separate C11/C++17 O2/Os compile/link gate: F0, two G0 VTOR capability cases, G4, H7 and H7S; 24 final ELFs and nine exact missing-CMSIS diagnostic negatives PASS. No execution, LTO, reference parity or board evidence |
| Combined compile/link/codegen matrix for the captured source | PASS at `624a435` |
| Post-inversion CM0 public Context/Fiber SVC/PendSV execution | Captured QEMU O2/Os normal/final-LTO direct/archive suite: 298 cases PASS; not M0+ or board evidence |
| Post-inversion CM4F Context/Fiber FP-state execution | Captured AN386 O2/Os normal/final-LTO direct/archive eager/lazy suite: 288 cases PASS; bounded paired upstream final ELFs, not G4 board or full panic-suite evidence |
| Post-inversion CM7 Context/Fiber FP-state execution | Separate captured AN500 r1p2 suite: 288 cases PASS and eight paired upstream final ELFs; fresh CM4 replay and 296 executable-image comparisons pass. Not H7/H7S hardware or affected-r0p1 erratum evidence |
| Complete post-inversion classic exception/FP runtime and board suites | Pending; not established by that aggregate |
| Global O0/Og/O2/Os/O3 and final-linked-LTO FreeRTOS parity | Pending |
| Exact-cohort global coverage inventory | Initial 27-group/141-row declaration and 2,755-cell plan; no new compiler/ELF/CPU proof, exhaustive reconciliation and execution pending |
| Exact-cohort native compile preflight | Separate 725-cell O0/Og/O2/Os/O3 run passes for 141 declared cohorts/145 artifacts: 2,085 source objects and 725 native groups. Not FreeRTOS parity, final-ELF/LTO, CPU, CI or profile activation |
| Bounded CM0/CM0+ non-MPU seven-mode parity | Separate captured five-option/final-LTO gate: 28 final pairs, 56 positive ELFs and 84 compiled controls PASS; not global parity or G0 execution |
| Bounded CM4F/CM7 hard-FP seven-mode runtime/parity | Separate opt-in full grids: 504 executions, fourteen link-only reference final ELFs and 112 associations per profile PASS; old 296-image executable subsets unchanged. Not softfp, MPU, global parity or board evidence |
| Current CM3 O2-LTO archive roots/protocols | Separate current-E9 paired replay: six roots, three mechanisms and fresh 32+2 controls PASS; 5,870 input bindings closed. Zero whole-cell credit; runtime-binding/ABI/isolation/attribute components and boards remain separate |
| Current CM3 O2-LTO archive runtime bindings | Separate native own-machine twin replay PASS: 30 definitions, eight forward/four reverse providers, selected references/anchors/vectors/pointer tables; 5,706 input bindings closed. Reference is provenance only, zero whole-cell credit; complete ABI/isolation/attributes and boards remain separate |
| Current CM3 O2-LTO archive declarations | Separate native five-probe run PASS: two accepted slim objects, three exact undeclared-slot rejects, twelve managed commands and 5,717 input bindings closed; 22 separate host methods PASS. Positive archive reproduction and five negative-link controls remain pending; no whole-cell, attribute-effect, reference-parity, CI or board credit |
| Current CM3 O2-LTO archive link controls | Separate six-link run PASS: positive ELF reproduction, five causal rejects, thirty managed commands and 5,949 input bindings closed; thirty separate host methods PASS. Reverse control replaces state member1 inside a fresh raw-index-validated archive; duplicate provenance joins basename diagnostics with raw archive/plugin/input facts. No whole-cell, reference-parity, CPU, CI or board credit |
| Current CM3 O2-LTO archive isolation | Separate thirteen-command run PASS: three CPU-free common slim objects, fresh six-member archive, two own-machine links/slot inspections, three load-image comparisons and 5,753 input bindings closed. Thirty-four final host methods PASS; state displacements bind named ELF/map objects rather than direct-link BSS offsets. No whole-cell, reference-parity, CPU, CI or board credit |
| Current CM3 O2-LTO archive common attributes | Separate 45-command run PASS: eight hostile slim-IR compilations, six actual lowerings, fourteen protected roots, three annotation controls and paired five-family dispatcher stress; 5,856 input bindings and 617 source copies closed. Fourteen synthetic driver methods PASS. No fresh final link, selected-port policy, complete-cell, reference-parity, CPU, CI or board credit |
| Current CM3 O2-LTO archive selected-port policy | Separate E2 run: 37 commands, five slim-IR compilations, three lowerings, one new six-member archive and one own final ELF PASS. Eleven driver host methods PASS; 5,797 input bindings/622 source copies independently closed. Zero whole-cell or reference-parity credit. Initial E1 remains FAIL with OSError22; the separate live-tree audit/repair status is recorded below, not inferred from this bounded component |
| Current CM3 selected-policy final positive replay | Separate provenance-hardened E3 exits0: own twelve final/reference roles, six canonical roots, 5,941 input bindings/626 source copies/57 reader records closed. Eleven synthetic admission/seal methods PASS. Positive-only component; later fresh controls are recorded separately below, not inherited. Whole-cell composition remains pending |
| Current CM3 selected-policy final fresh controls | Separate final-source E3 exits0: same own-final six-root join, 32 transport/two canonical controls, 172 private copies, eighty reference reader identities, 5,943 input bindings/628 source copies/61 reader records closed. 41 synthetic helper methods PASS. Initial FAIL and pre-hardening E2 remain historical. No compiler rerun or whole-cell credit; same-final runtime/ABI/isolation/attribute composition remains pending |
| Current CM3 selected-policy final runtime bindings | Separate E1 exits0: own-final 30-definition/provider/reference/vector/pointer-table inspection, exact raw ARM-attribute transfer and five shared origin joins; 5,944 input bindings/629 source copies/61 reader records closed. 32 separate synthetic methods PASS. No ordinary twin, reference-binding, full ABI, compiler rerun or whole-cell credit; isolation/attribute/component composition remains pending |
| Current CM3 selected-policy final slot isolation | Separate E1 exits0: same actual root/binding/slot image, six complete common bodies, two handler load-pairs, eight original/applied slot references and five shared isolation origins; 5,950 input bindings/635 source copies/64 reader records closed. 18 separate synthetic methods PASS; independent byte accounting passes. CPU-free/source/hostile-attribute composition and whole-cell acceptance remain separate |
| Current CM3 source-predicate adapter | Pure eight-file ownership/annotation adapter implemented with unchanged frozen predicates. Separate synthetic E1 passes fifteen methods/245 cases (236 rejects); all 2,425 manifest entries/five source copies independently accounted. No actual source admission, compiler experiment, selected-final composition or cell credit |
| Current CM3 authenticated source predicates | Separate actual E1 exits0: eight Seed-derived input roles joined to native providers0/1/2, fifteen ownership facts and 28 annotation anchors freshly recomputed; 5,949 input bindings/634 source buffers/eight input copies closed. Eleven separate synthetic methods PASS. Prior experiment metadata equality is only an observed match; compiler-experiment/selected-final composition and cell credit remain pending |
| Current CM3 retained compiler experiment admission | Hardened E3 exits0: both historical bundles, 58 complete managed-command records and eleven compile source/argv/dependency/object bindings authenticated and joined to fresh source facts. Independent accounting closes 652 manifest entries, 7,598 input bindings, 637 source buffers and eight source copies. Separate twelve-method/413-rejection synthetic suite PASS. Historical admission only: no fresh effects, selected-final placement or whole-cell credit |
| Current CM3 selected-final Thread placement | Actual E1 exits0: fresh eight-source predicates joined to three actual Thread origins through same-scope binding/slot inspections. Independent raw ELF/map and byte accounting closes 677 manifest entries, 5,957 input bindings, 642 source buffers, eight source/eighteen binary copies. Separate twelve-method/418-rejection leaf and five-method/75-rejection caller suites PASS. Bounded placement only: no fresh attribute effects, full compiler-experiment composition or whole-cell credit |
| Current CM3 selected-final common-body effects | Hardened actual E2 exits0: unchanged whole-image scans cover 71 machine/72 final functions; all fourteen common bodies (426 bytes) and 53 original/applied references are freshly inspected and joined to binding10/slot6/Thread3 origins. Independent raw ELF/hash/physical accounting closes 687 manifest entries and 5,961 input bindings. Separate sixteen-method/277-rejection leaf and nine-method/353-rejection caller suites PASS. No hostile-experiment transfer, attribute-only causality, complete-cell, CI or hardware credit |
| Current CM3 retained common lowering effects | Actual E1 exits0: fresh unchanged effect predicates inspect twelve aggregate/worker ET_REL images and reject all eight intended retained-mutant clean probes. Independent raw ELF accounting checks 116 root bodies, 504 references, 668 manifest entries and 7,602 input bindings. Separate fifteen-method/183-rejection leaf and six-method/115-rejection caller suites PASS. No new compiler execution, worker/options/dependency replay, selected-final transfer, full compiler/cell composition, CI or hardware credit |
| Current CM3 retained compiler worker chains | Actual E1 exits0: fresh unchanged parsers reconstruct six hostile WPA/LTRANS chains, twelve compiler-reported worker invocations and six assembler invocations, exact IR replacement cohorts and specs adaptation. Independent raw accounting closes 737 manifest entries, 7,606 input bindings and 77 worker input copies. Separate eighteen-method/348-rejection leaf and five-method/110-rejection caller suites PASS. No OS process trace, fresh compilation, dependency/slim-IR completeness, full compiler/cell composition, CI or hardware credit |
| Current CM3 retained compile facts | Actual replay exits zero: eleven compile records, twenty-two dependency files and eleven raw slim-IR inspections. Independent audit closes 837 manifest entries/838 files, 7,604 inputs, 327 raw section records and 190 dependency tokens. Separate synthetic suites pass nineteen methods/642 rejection events, sixteen methods/163 rejection events and five methods/112 rejection events. No complete-cell, CI or hardware credit |
| Current CM3 same-scope compiler facts | Actual one-reader replay exits zero: eleven compile records, twenty-two dependency files, six worker chains and twelve effect images. Parent raw audit closes 912 manifest entries/913 files, 7,610 inputs, 116 machine bodies and 327 slim-IR section records. Host E1 passes thirteen methods/424 rejection events. No required-cell, CI or hardware credit |
| Current CM3 declaration replay | Actual fresh replay exits zero: five retained probes, twelve commands, ten dependency inventories, two raw slim containers and twelve CPP declarations. Parent audit closes 779 manifest entries/780 files, 6,621 inputs, 638 source buffers, 140 evidence copies and 59 raw sections. Separate caller host suite passes thirteen methods/316 rejection events; scoped slim suite passes eleven methods/110 rejection events. No new compilation, selected-provider ABI or cell credit |
| Current CM3 selected provider provenance | Fresh guarded `cmproviders2` replay exits zero: three strict slim objects, six complete dependency inventories, fifteen provider journals, 29 function/two cohort definitions and selected archive/final-input joins. Independent raw audit closes 867 manifest entries/868 files, 6,624 inputs, 641 source buffers, 225 copies and 65 reader bindings. Separate current host suite passes 22 methods/474 rejection events. Historical pre-hardening capture remains unchanged; no selected-provider C type/implementation semantics, new compilation or whole-cell credit |
| Current CM3 original zero-inclusive dump inputs | Separate reviewed E2 collector exits zero: two captured-tool objdump inspections with `-z`, seven watched inputs and six copies. Host E2 passes eleven methods/42 expected rejections. No compiler/link rerun, executable census, selected-policy twin, required-cell, CI or hardware credit |
| Current CM3 original whole-image census | Actual `cmcensus1` exits zero: unchanged predicates inspect 71 machine/72 final functions, 272/530 reference rows and exact selected/original emitted-file equality. Fresh own Native/Reference ordinary/emitted load comparisons pass separately. Independent raw audit closes 751 manifest entries/752 files, 5,961 inputs, six original archive payloads and vector/PT_LOAD bytes. Host suite passes 24 methods. No source-IR semantics, selected ordinary twin, final reference parity, whole-cell, CI or hardware credit |
| Current CM3 selected negative links | Fresh guarded `cmslc3` exits zero: six links, five fresh control compilations, one selected-parent reverse archive and thirty commands, including five intended rejected images absent. Independent audit closes 1,033 manifest entries/1,034 files, 6,805 inputs and 629 source buffers; raw archive audit checks only member1 changes and all 48 index rows. Separate current host suite passes 24 methods/202 rejection events. Historical pre-hardening run remains unchanged; no whole-cell credit |
| Current CM3 pure selected compiler experiments | New input/inspection leaf uses the unchanged original worker, specs, definition and success predicates. Two separate retained host runs each pass 21 methods/288 rejection events; independent source-copy/hash/membership audit passes. Real-capture metadata projection covers five compiles, three lowerings and 33 journals only. Actual six-machine inspection and same-reader common/selected composition are not established by these host runs; no required-cell, CI or hardware credit |
| Current CM3 common/selected compiler-fact integration host | Existing caller now uses one admission/immutable reader for nine chains and eighteen machines, with seven tool exclusions, exact selected joins and reviewed OwnedOutput. Two retained host runs pass 21 methods/503 rejection events; real scratch guard checks retain intentional hardlinks. Actual replay passes separately below, not established by the host |
| Current CM3 common/selected compiler-fact actual replay | Fresh `cmcompose2` exits0: same admission/reader freshly inspects nine worker chains/eighteen machines and joins sixteen compile records (eleven fresh common dependency/slim facts plus five selected records). Independent raw audit closes 1,078 manifest entries/1,079 files, 7,613 inputs, 652 source buffers, 411 union copies, 218 function-body records and 1,052 function reference rows. Selected dependency/slim recomputation stays false; pure stress compile-fact leaf remains a later integration. No whole-cell, new reference-parity, CI or hardware credit |
| Current CM3 pure stress compile facts | Separate leaf recomputes two stress dependency/slim facts and all five import lists, using original parser code and strict synthetic ELF containers. Final-contract host passes fifteen methods/149 rejection events with thirteen unchanged source copies. Mixed-slash/dot-dot/repeated prerequisites normalize only into the admitted catalog. Not integrated into the common/selected replay; no actual dependency/slim, cell, CI or hardware credit |
| Current CM3 all-five compile-fact integration host | Existing leaf/caller now cover all five selected/stress compile roles, ten dependency files, 135 memberships, five strict slim inspections and five import lists inside the same reader. Parent host repetitions pass 20 methods/381 rejections and 26 methods/665 rejections respectively; source/manifest checks close. Actual ALL5 result is recorded separately below; no required-cell, CI or hardware credit |
| Current CM3 all-five compile-fact actual replay | Fresh `cmcompose3` exits0: sixteen complete compile facts, thirty-two dependency files, sixteen strict slim containers, nine worker chains/eighteen effect images and five selected import lists in one admission/reader. Independent raw audit closes 1,107 manifest entries/1,108 files, 7,615 input bindings, 498 section records, 218 function bodies and all 1,052 function-owned reference rows; eleven audit controls reject. Whole-cell composition remains pending; no new reference-parity, required-cell, CI or hardware credit |
| Current CM3 same-reader declaration/provider provenance | Fresh `cmcompose4` exits0 with source closure: the existing caller additionally inspects five declaration probes/two accepted containers and three selected provider objects/29 functions/two cohorts. Raw E2 accounting closes 1,237 manifest entries/1,238 files, 8,288 inputs, eighteen unique slim containers, forty-two unique dependency files, six archive payloads/48 index rows and eight exact final WPA inputs. Stable host repetitions pass 32 methods/1,302 diagnostics; source-drift E7 remains FAIL. No final-worker, whole-cell, CI or hardware credit |
| Current CM3 same-reader final-worker source integration | Existing caller adds the final-worker plan/parser/join in the SAME corpus/reader. Stdout-only diagnostics pass 32 caller methods/1,340 rejection events and 16 leaf methods/225 events; three filesystem tests are omitted. Retained-component diagnostic recomputes41 bound inputs and joins its fresh final WPA chain to prior provider facts. No new build/evidence output; fresh sealed actual composition, required-cell, CI and hardware evidence remain pending |
| November 13 live-tree focused audit repairs | M33 65-cell/611-command link/stack harness, classic 20-variant/2,540-case guard/MMIO model and NTZ 1,850-check/24-object phase-invariant follow-up pass separately. Tool-oracle repair has separate 200-case/455-command evidence. Not new global qualification, final-LTO or board validation |
| Classic MPU CONTROL repair and basic CM4 pilot | Separate seven-image AN386 pilot PASS for Context/Fiber return and two fault cases; not FP-active/lazy, final-LTO, other MPU CPUs or board evidence |
| Classic MPU CONTROL software regression guards | Standalone clean-commit `e971263` PASS: 63 ARM codegen cells, scalar guards, cohort negatives, byte-coverage and strict closing controls; not new CPU execution or reference equivalence |
| CM4 MPU bounded basic grid | Separate `b2a7d17` AN386 run: 49 observations across Context/Fiber, O2/Os, ordinary/final LTO and direct/archive; eight link-only reference ELFs and 144 mechanism checks. MPU8 eager/FP-inactive only, not MPU FP-active, global parity or boards |
| CM4 MPU FP-active pilot | Separate selected-byte O2/direct/non-LTO run: four Context/Fiber eager/lazy positives, ten causal FP mismatches and one model; one pinned link-only reference and four bounded FP associations. Not pre-save LSPACT, full FP grid, global parity or boards |
| CM4 MPU bounded FP grid | Separate selected-byte 53-observation run: 32 Context/Fiber eager/lazy O2/Os ordinary/final-LTO direct/archive positives, 20 causal negatives and model; eight link-only references, 32 associations and 61 byte-identical compile/execution ELFs. Not strict low-FP self-selection, pre-save LSPACT, all optimizations or boards |
| CM4 MPU read-only lazy-state observer | Separate four-image O2/native/direct AN386 run: 88 pre/post pairs and 176 snapshots with exact terminal completion; lazy extended LSPACT 1 -> 0, eager/basic 0 -> 0. Uses immutable FP-pilot ELFs, not full-grid lazy observation, new reference execution or boards |
| Isolated H7S managed Debug/Release integration | Fresh headless-generated 35-object builds and final-ELF audits PASS for the captured application and pinned production export; not CubeMX regeneration or board execution |
| Exact-commit release-blocking CI | Not established |
| C++ Task/Kernel, timer/ISR preemption, reclamation and SMP | Separate future contracts and implementation |

The F0/G0/G4/H7/H7S mappings remain CPU-profile claims. The local H7S managed
source-admission repair and later isolated Debug/Release build receipt are
separately recorded in `H7_RUNTIME_VALIDATION.md`. The latter regenerates build
recipes from the captured project, not CubeMX application sources. It does not
migrate the board application to Fiber v1 or establish board execution.

## Evidence Boundary

Every extraction checkpoint must retain the applicable constructor, consumer,
frame, dispatcher-order, attribute, ABI, exact-cohort, archive/GC/LTO and vector
positive/negative tests. Compare generated backend instructions and frame bytes
against the captured pre-extraction source, independently of the pinned FreeRTOS
comparison. Preserve FP eager/lazy, reserved-r9 and M7 errata variants.

The required O0/Og/O2/Os/O3 and final-linked-LTO coverage remains visible work;
O2/Os parity or raw-compiler inventories must not be relabeled as that global
gate. Extend the focused classic-baseline checks before accepting affected
generated-code transformations. Hardware results remain separate. A bounded
extraction checkpoint is not an all-profile software freeze or a CI claim.

## Remaining Catalog

The broader through-M55 feature backlog, conditional M85 work and global
optimization/CI qualification are retained, not removed. Staged artifacts remain
staged until independently admitted. Existing NS/Secure pairs are not promoted
by this scope decision. New backends and optional features must later pass the
same Context conformance boundary without changing portable Fiber ownership.

The next CM3 archive integration is fixed in
`tools/fixtures/cm3_current_lto_archive_port_policy/WHOLE_CELL_INTEGRATION_PLAN.md`.
Extend the existing admission/reader caller with existing declaration/provider,
original/selected final, archive worker and control predicates; do not add
another replay wrapper or redesign public5/port8. The fixed private controls
need a guarded write adapter before reuse with OwnedOutput. Full C/IR semantics
remain explicit nonclaims, not newly invented blockers for the bounded cell.
