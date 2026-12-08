# Selected Final Thread Placement Join

`final_thread_placement.inspect(source_facts, binding_proof, slot_proof)` is a
pure metadata composition. `THREAD` is the fixed ordered tuple
`ctxrt_v1_current`, `ctxrt_v1_yield`,
`fiber_internal_runtime_load_current_context`. `NONCLAIMS` exposes the false
proof flags returned by every successful call.

## Caller Authority

The caller authenticates this leaf, its inputs, helpers and source bytes. It
must freshly produce and validate the unchanged source, binding and slot proofs
within the intended same-capture envelope. The binding and slot predicates must
use one immutable actual machine/final/map scope. This leaf neither admits
files nor opens paths, loads an ELF, executes a reader/compiler/process, or
calls those validators. A historical receipt or a matching digest alone is not
authority to assert freshness or source consumption.

`source_facts` is the unchanged `final_sources.inspect()` result for the literal
eight `SOURCE_PATHS`. Its historical CM0-named ownership scope is not CPU
qualification. `binding_proof` is the raw archive binding proof, not the outer
`final_bindings` result. `slot_proof` is the raw slot proof, not the outer
`final_isolation` result. Their existing validators remain caller obligations;
the guards here only check the metadata needed for this join.

## Checked Join

The source catalog must contain all fourteen fixed protected function names,
fourteen declarations and fourteen definitions in the unchanged 28-record
order. Every record must have its exact canonical name/site/path and source
hash. All eight source hashes and all annotation anchor hashes are uppercase
SHA256. The three Thread names must match exactly; six anchors are retained in
Thread order, declaration then definition.

The first two origins come from `binding_proof.MandatoryDefinitions` and must
be type-exact copies of their `LinkContract.Symbols` entries. Their generated
machine flags must be true and startup flags false. The third comes from
`slot_proof.CommonBodies[0].Origin`, whose name is the loader and whose
`CompleteBodyValidated` flag is literal true.

All three must have the same generated-machine provider, full input-section
placement address/extent/index, output-section index and derived output-section
base. The input name is `.text.fiber_runtime_thread_functions`; the binding
origins identify its output as `.text`. The slot origin has no output-name
field: equality of its output index/base with those binding origins establishes
that output name. No separate final Thread output section is required.

Raw symbols must have exactly the existing eight fields: name, value, size,
kind, binding, section, visibility and index. They must be distinct positive
symbol identities, global default-visible Thumb functions with literal integer
fields, equal positive even sizes, exact section indices and exact odd Thumb
values. Boolean integers are rejected. The join checks symbol-offset/entry
arithmetic, even placement, 32-bit bounds, containment in the full input
section, and pairwise nonoverlap in input offsets, final entries and output
offsets. No addresses or function sizes are fixed, including any observed
24-byte example. Actual section headers, executable flags, map placement
completeness and output-section extent were checked by the caller's unchanged
ELF predicates; this metadata leaf does not re-read them.

Binding and slot machine/final/map hashes must match exactly. The nested link
contract must also bind that map hash. Both proofs must be emitted-relocation
CM3 / O2-lto / archive proofs; all three inputs retain literal zero cell credit.

## Result And Limits

The result has
`Scope=CURRENT_CM3_O2_LTO_SELECTED_FINAL_THREE_THREAD_FUNCTION_PLACEMENT_JOIN_ONLY`,
`ThreadPlacementJoined=True`, the three detached raw `Origins` in `THREAD`
order, six detached `SourceAnnotationAnchors`, and `MachineSha256`,
`FinalSha256`, `LinkMapSha256`. `RequiredCellsSatisfied` is integer zero.
The loader's raw origin schema is retained without adding an output-name or
generated-provider flag that its producer did not emit.

`InputAuthenticationProof`, `ElfReaderExecuted`,
`SourceToMachineSemanticProof`, `AttributeEffectsProven`, `WholeCellSatisfied`,
`RequiredCellSatisfied`, `GlobalFreezeQualified`, `BoardExecution` and
`CpuExecution` are all false. This is a bounded annotation/placement join, not
source-IR identity, original translation-unit ownership, proof that an
annotation caused placement, function attribute-effect suppression, whole-cell
qualification, ordinary-twin equivalence or evidence about any other function.
Rejections raise `ValueError`; inputs are not mutated. No admission, replay or
test harness is implemented in these two files.
