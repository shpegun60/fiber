# Retained CM3 Worker Chains

`worker_chains.py` is a bounded, pure replay adapter. It reads no files and
starts no process. Its caller supplies authenticated bundle metadata, an owned
binding callback, enrolled bytes, immutable helper modules, and path/header
admission callbacks. It does not accept an old worker PASS as fresh evidence.

## Inputs

`inputs(bundle, native, binding)` returns the fixed six plans in this order:
`positive`, `mutant-engine`, `mutant-state`, `mutant-panic`,
`stress-protected`, `stress-unprotected`. The original lowering command starts
are 13, 19, 25, 31, 37, and 43. The three common IR inputs are ordered
`context_core`, `context_runtime_state`, `context_panic`; mutants replace only
their corresponding input, and each stress group uses its own `stress.o`.

The compiler authority is `native.CapturedCompiler`, joined through
`native.InputHashes` and the attribute report's `InputHashes`. The resolved
`lto1` and `as` identities likewise join both input hash catalogs. There is no
`native.Tools` dependency. Each owned file is below `bundle.Root`, is enrolled
in `bundle.Artifacts`, and is passed to `binding(str(path), digest)`. The
callback must return exactly the same `Path`/`Sha256` binding; it cannot
substitute an already watched foreign file. Filesystem identity and canonical
path admission remain caller responsibilities, not claims of this pure leaf.

Each plan binds the complete recorded lowering argv, label, cwd, command
indices, ordered IR cohort, aggregate hash, and fixed stdout/stderr paths and
hashes. It enrolls these nine files under its own `aggregate.o` prefix:

1. `aggregate.o`
2. `aggregate.o.ltrans_args`
3. `aggregate.o.ltrans0.ltrans_args`
4. `aggregate.o.wpa.args.0`
5. `aggregate.o.ltrans0.ltrans.args.0`
6. `aggregate.o.ltrans.out`
7. `aggregate.o.ltrans0.o`
8. `aggregate.o.ltrans0.ltrans.o`
9. `aggregate.o.ltrans0.ltrans.s`

Driver inputs are `driver/original.specs`, `driver/no-auto-gcov.specs`, and
the recorded `gcc -dumpspecs` stdout at `commands/000.stdout`.

## Fresh Parsing

`inspect(plan, read, utils, attributes, *, checked_path, stable_path,
require_elf32le)` preflights every enrolled IR, driver file, retained lowering
file, transcript, and resolved worker executable. `read(Path, digest)` must
return immutable bytes with that exact SHA256 before any helper parses them.
All later helper reads use the closed in-memory snapshot.

The saved original specs must equal actual dumpspecs stdout. The unchanged
`attributes.adapt_specs` must reproduce the complete adapted specs, removing
only the exact auto-libgcov insertion. The unchanged `utils.worker_chain`
and its `worker_diagnostics` parse both saved argument streams and actual
compiler-reported verbose invocations. They bind ordered WPA inputs and
responses, the single intermediate partition, LTRANS output, machine hash,
owned specs, resolved executable hashes, and the assembler machine chain.
The unchanged `utils.worker_evidence_pass` must return literal `True`.

The additional execution policy requires each of the six hostile flags
exactly once on each reported worker invocation, one own stage and no opposite
stage, no hostile counterflags or contradictory hostile options, and no
contradictory target/O2/FPU/ARM-mode options. The assembler must report
ARMv7-M and soft ABI without contradictory target options. These checks do
not execute any reported argv.

Frozen helper source identities are:

- `cm3_lto_attributes/attributes.py`:
  `93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0`
- `cm3_lto_attributes/runner.py`:
  `9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A`

## Result And Limits

The scope is `CURRENT_CM3_O2_LTO_RETAINED_SIX_WORKER_CHAINS_ONLY`.
`FreshWorkerOptionsRecomputed`, `CompilerReportedExecutionRecomputed`, and
`SpecsAdaptationRecomputed` are true only after all six chains finish. Counts
are six chains, twelve worker invocations, and six assembler invocations.
`Results` preserves the fixed group order with each command index and fresh
worker proof. `DriverAdapter` excludes the adapted raw specs bytes.
`UnresolvedAttribution` is empty and `RequiredCellsSatisfied` is zero.

Every `NONCLAIMS` member is false: qualification, whole-cell satisfaction,
fresh compiler execution, OS process tracing, dependency or slim-IR
recomputation, machine-effect recomputation, resolution-file semantics,
wrapper execution, source-to-machine semantics, full attribute equivalence,
transitive protection, CI/global qualification, CPU execution, and board
execution. In particular, this subset does not inspect `.res` files or
wrapper semantics and does not establish selected-final attribute effects.

## Synthetic Host Evidence

`test_worker_chains.py` runs standalone in a fresh unoptimized `-I -S -B`
interpreter with `--output-dir`. It captures and executes exact source bytes,
pins both unchanged helpers, closes source buffers, retains unittest output
and rejection diagnostics, and seals an exact-membership SHA256 manifest.
Its synthetic byte map exercises the real saved-option/specs/transcript
parsers. Owned-path admission and ELF-header checking are explicit stubs;
there is no real ELF parser, native compilation, actual-capture inspection,
or qualification credit. Failed output directories are retained unchanged.
