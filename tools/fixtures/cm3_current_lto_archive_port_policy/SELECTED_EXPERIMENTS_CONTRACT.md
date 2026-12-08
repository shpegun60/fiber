# Pure Selected Compiler Experiments

## Boundary

`selected_experiments.py` supplies only `inputs(bundle, native, bind)` and
`inspect(plan, read, images, core, utils, policy, attributes, attribute_runner,
checked_path=..., stable_path=..., require_elf32le=...)`. It has no admission,
CLI, output, execution or replay wrapper. All paths are lexical Windows paths;
neither entry point opens them. Callbacks are caller-owned trusted boundaries.
The caller independently admits the selected-policy bundle and original native
capture, authenticates the exact executed helper buffers, enrolls all bindings,
constructs six images in its one immutable reader, and owns physical closure and
publication. This leaf does not grant admission or substitute for closure.

The existing local `CONTRACT.md` and upstream `cm3_lto_port_policy/CONTRACT.md`
remain normative. This is the remaining bounded selected compiler-experiment
inspection, not a provider C-type checker or an IR/instruction semantic decoder.
Final archive linking, final effects, extraction, reference parity and transfer
roots are separate and are not inspected here. No runtime C/ASM, frozen source,
source pin, historical capture or existing helper is changed.

## Input Plan

The detached plan projects the admitted metadata, with ordered groups
`selected`, `stress-supported`, `stress-raw` and lowering starts 16, 23, 30.
The source templates are native3/4/5; the two ordinary stress compiles use
template3. Their compile starts/counts are 1/5, 6/5, 11/5, 19/4, 26/4.
Exactly five compilation records and three lowering records are accepted.
The plan retains the full 37-command aggregate, but binds and checks only
journals/streams 0..32. Commands33..36 belong to separate archive/final leaves.

Bindings include the independently admitted compiler, objdump, readelf, plugin
NM, plugin and both lto1/assembler workers; the three unchanged selected source
buffers; all five actual IR objects and discovery/compile dependency files; both
ordinary stress sources; original/adapted specs; each owned aggregate, LTRANS
machine, intermediate, assembly, resolution, saved argument/response/partition
file, the single local-or-external wrapper, optional bounded coverage notes and
both complete disassemblies. Exact manifest membership rejects contamination
inside each lowering namespace, including foreign dump files. Native startup8
is only the original worker API's exclusion sentinel, never a final-image claim.

Source roles, original flags and resolved tool hashes join independent native
authority. Compiler arguments join the corresponding IR/source records, not
another group's input list. Owned object/dump paths and hashes join the manifest
and recorded roles. Binding callbacks cannot substitute paths or digests. Plans
are rederived before reads, so altered derived roles fail closed; admission of
the underlying authority remains the caller's responsibility.

## Fresh Inspection

Read and hash the entire bound catalog before any helper predicate. Require
exactly six supplied `core._ELF` instances, nonfinal and byte-identical to their
own bound snapshots. Bind aggregate JSON and all 33 journals to their records,
including duplicate-key rejection and literal integer exit0. Join original specs
to command0 stdout and recompute `attributes.adapt_specs` byte-for-byte.

Use the ORIGINAL `cm3_lto_port_policy/runner.py`, SHA256
`E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB`,
not the common-attribute runner as `utils`. Reuse its `flags_for`,
`parse_ir_definitions`, `worker_chain`, `worker_pass`, `machine_pass`,
`stress_pass` and `require_raw_stress_rejected` unchanged. `worker_chain`
returns a proof (not a machine/proof tuple) and receives the closed read-only
facade, output, ordered objects, diagnostics, supported selection and optional
specs. The facade exposes only snapshot reads, original sources, worker
identities and caller-supplied lexical/header callbacks; it cannot run commands.

Reconstruct exact discovery, compile and lower argv using the original flag
recipe. Parse actual selected definition-query stdout with the original parser
and recompute `policy.inspect_ir_definitions`; no semantic IR decoding is added.
Check the ordinary stress bytes against unchanged `policy.stress_source`.
Recompute saved WPA/LTRANS options and compiler-reported worker invocations
through the original worker chain. Only raw stress gets the exact adapted specs.
Verbose compiler reports are not OS process traces. Resolution and wrapper bytes
are bound but their semantics/execution are not claimed. Dependency files and
slim-query records are bound, not freshly dependency-parsed or slim-IR-decoded.

Inspect aggregate AND actual LTRANS with `policy.inspect_lowered` for selected,
and `policy.inspect_stress` for each stress disposition. Require literal True
from the original complete success predicates. Each `-drwC -z` dump command,
stdout, saved dump and object is joined to its own role/hash, including raw
stress: `utils.stress_pass(raw=True)` does not check the dump digest itself.
Both raw images must freshly fail the unchanged clean stress predicate through
`utils.require_raw_stress_rejected`. In addition, call unchanged
`attributes.inspect_lowered(image, core, stress=True)` directly for each raw
image. Require the EXACT `attributes.Rejected` class and the EXACT reason
`REJECT:CM3-LTO-ATTRIBUTES:protected stress has no compiler dependencies/constructors`.
Retain that class/reason independently for aggregate and worker. Other typed
rejections, unrelated ValueError/RuntimeError, compile failure or a clean pass
are not a negative-control success. The raw predicate still requires all five families.

Retained ActualWorker/Effects/WorkerEffects and adapter/surface records are
comparison targets only AFTER fresh inspection. No receipt PASS boolean or
expected proof is supplied to a success predicate. Any failure raises without
returning partial evidence. The successful result reports six machines, three
worker chains, two clean rejections, zero native commands and literal integer
zero required cells, with explicit nonclaims. No whole-cell, full composition,
ABI/semantic, final/root, hardware, CI or global-freeze credit is implied.

## Host Evidence

Run only `test_selected_experiments.py` with an unoptimized `-I -S -B`
interpreter and a fresh external `--output-dir`. The test harness retains its
exact executed sources, frozen helper source copies/pins, synthetic baseline,
diagnostic events, unittest log, receipt and an exact hash manifest.
Tests use synthetic admitted metadata and in-memory bytes, lexical path
callbacks, a header stub and synthetic reader images. Machine inspectors are
explicit stubs returning predicate-shaped evidence; original worker/option,
specs, definition and success predicates execute unchanged. These tests do NOT
parse real ELF, admit a capture, run a compiler/native command, inspect cmp2,
qualify a board or establish actual selected compiler-experiment success.
