# Fresh Lowering Effects

`inputs(bundle, binding)` and `inspect(plans, images, core, attributes, utils)`
are pure metadata/machine adapters. They perform no file reads, admission,
compilation, parser construction, process execution or receipt publication.
The caller authenticates the archive Attributes bundle, readers, immutable
buffers and unchanged helpers. Physical identities and filesystem aliases
remain caller obligations, not capabilities of this leaf.

## Owned Inputs

The admitted result is CM3 / O2-lto / archive with literal `LTO=True`.
`GROUPS` is exactly `positive`, `mutant-engine`, `mutant-state`, `mutant-panic`,
`stress-protected`, `stress-unprotected`, in that order. Mutations are respectively
`None`, `ctxrt_v1_current`, `fiber_internal_runtime_load_current_context`,
`fiber_panic`, `None`, `ctxrt_attribute_stress`. Only the two stress groups have
literal `Stress=True`.

Six returned plans have exactly `Group`, `Mutation`, `Stress`, `Object`, `Worker`.
Each binding has exactly `Path` and uppercase `Sha256`. Paths are the canonical
drive-absolute Windows spellings below the one admitted root:

```text
lowered/<group>/aggregate.o
lowered/<group>/aggregate.o.ltrans0.ltrans.o
```

Recorded `Object`/`ObjectSha256`, `ActualWorker.Machine`/`MachineSha256` and the
raw artifact catalog must agree. All twelve roles are lexically distinct,
including case-insensitive comparison. Traversal, alternate separators,
trailing dots/spaces, device components and substituted callback bindings fail.
Old `Effects`, `WorkerEffects`, worker evidence and PASS fields are not verdict
inputs. No source/role override is accepted.

`inspect` revalidates this closed plan. `images` has exactly the twelve path
strings as keys and actual objects of the supplied `core._ELF` type as values.
Each is an immutable, nonempty, non-final machine buffer with its exact role
hash. All twelve images are checked before the first predicate call.

## Fresh Checks

For each group, Object and Worker receive direct unchanged
`attributes.inspect_lowered(image, core, mutation=..., stress=...)` calls.
`utils.effects_pass(proof, group, sha)` must return literal `True` on each fresh
proof. This is the frozen `cm3_lto_attributes/runner.py` shape checker, not
`inspect_lowerings`, `worker_evidence_pass` or any terminal experiment verdict.
The caller pins the helper source; the leaf does not authenticate helper code.

Proof statuses are exactly `CONTEXT-LTO-DIRECT-ATTRIBUTE-CHECKS-PASS` for the
two protected groups and `CONTEXT-LTO-ANNOTATION-MUTANT-DETECTED` for the four
mutant groups. Each proof binds its actual machine hash, has an empty literal
`UnresolvedAttribution` list and a literal unique string-list `Undefined`.
Aggregate and worker undefined lists must agree without normalization.

Each of the four mutant groups additionally receives the unchanged clean
predicate on both actual images, with only `stress=...` supplied. All eight
calls must raise the exact `attributes.Rejected` class. A returned value or
subclass rejection cannot earn credit. Other exceptions propagate unchanged;
primary predicate/checker exceptions also propagate unchanged.

## Result And Limits

The detached result has `Scope=SCOPE`, `FreshEffectsRecomputed=True`, integer
`MachineCount=12`, `CleanPredicateRejects=8`, `UnresolvedAttribution=[]`,
`RequiredCellsSatisfied=0` and `Results` in `GROUPS` order. Each of the six rows
has `Group`, `Mutation`, `Stress`, `Object`, `Worker`, `Effects`, `WorkerEffects`,
`OriginalCleanPredicateRejected`, `WorkerCleanPredicateRejected`. The last two
flags are true only for the four mutant groups. Thus twelve fresh effect proofs
are retained, not copied old receipts. Inputs are not mutated.

Every `NONCLAIMS` field is false. In particular this leaf does not recompute
worker execution, saved worker options, compiler dependencies or hostile flags;
inspect a selected final; prove annotation causality, full attribute equivalence
or complete compiler-experiment composition; grant whole-cell credit; or run a
compiler, CPU, board or hosted CI. Synthetic host tests validate adapter control
flow and proof-shape closure, not actual lowering semantics or experiment data.
