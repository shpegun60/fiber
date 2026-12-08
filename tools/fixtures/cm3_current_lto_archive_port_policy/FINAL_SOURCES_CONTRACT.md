# Final Source Predicate Adapter

`final_sources.inspect(buffers, helpers)` is a pure source-predicate wrapper,
not an admission or selected-final enclosure. It opens no paths, loads no
helpers, executes no processes and compiles nothing. The caller must authenticate
the helper bytes below and the canonical source/header bytes before calling it.
Catalog checks in the leaf are not helper authentication.

## Frozen Helpers

| Helper key | Repository path | SHA256 |
| --- | --- | --- |
| `ownership` | `tools/fixtures/cm0_final_cell/ownership.py` | `F9971A707BC30FFA7AF0B816570ED476B2965F24369BC7A747C18784E5B0A552` |
| `attributes` | `tools/fixtures/cm3_lto_attributes/attributes.py` | `93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0` |

The helper dictionary must have exactly these two keys. The helpers are injected
objects exposing their existing catalogs and predicate APIs; the leaf neither
imports them nor accepts filesystem paths in place of buffers. Predicate
rejections propagate; adapter boundary rejections are `final_sources.Rejected`.

## Literal Inputs

`buffers` is an exact `dict[str, bytes]`, with precisely these `SOURCE_PATHS`
in catalog order (input insertion order is irrelevant):

1. `context/context_core.c`
2. `context/context_runtime_state.c`
3. `context/context_panic.c`
4. `context/context_api_decl.h`
5. `context/context_runtime_port_abi.h`
6. `context/context_runtime_state.h`
7. `context/context_panic.h`
8. `tools/runtime_sources.json`

Values must be nonempty ASCII bytes without NUL. Extra/missing roles, aliases,
alternate spellings, subclasses and mutable byte buffers are rejected. These
are literal names, not paths that the leaf resolves. No canonical byte digest
is asserted by the leaf: authenticated provenance is the caller's responsibility.

The adapter calls exactly:

- `ownership.validate_common_sources` with only entries 1, 2, 3, 8, in that
  order, equal to the frozen helper's exact `REQUIRED_SOURCES`.
- `attributes.inspect_sources` with only entries 1 through 7, in that order.

Both receive fresh dictionaries containing the original immutable byte values.
Neither helper is replaced, adapted, relaxed or reimplemented. Ownership checks
the manifest, authored includes, private storage and fixed textual body predicates.
Annotation checks retain all 14 protected function names, each declaration and
definition (28 anchors), source hashes and anchor hashes, plus the three literal
thread-annotated function names. The cold scheduler-store helper is the additional
ownership function (fifteen total), not a fifteenth protected annotation carrier.

## Result And Boundaries

The result has `Status=PASS`,
`Scope=CM3_CURRENT_LTO_ARCHIVE_PORT_POLICY_SOURCE_PREDICATES_ONLY`,
`SourceFactsOnly=True`, `TextualCommonSourcePredicatesValidated=True` and
`SourceAnnotationsValidated=True`. It contains the literal catalogs, uppercase
SHA256 of every supplied buffer, and detached, unchanged predicate results as
`Ownership` and `SourceAnnotations`. Record identities, counts, input hashes and
nonclaims are checked; the wrapper does not introduce another source parser.

`Ownership.Scope=CM0_COMMON_SOURCE_BOUNDARY_PREDICATES_ONLY` is retained verbatim.
It is a historical textual-helper scope, not a CM0 or CM3 CPU qualification.
`SourceAnnotations.GeneratedEffectsValidated=False` and
`SourceAnnotations.RequiredCellCount=0` are retained verbatim. `NONCLAIMS` lists
the top-level false proof flags; `RequiredCellsSatisfied` is the literal integer
zero. Each invocation returns fresh catalogs and evidence containers.

This is metadata-only source evidence. No input/helper authentication, consumed
dependency ownership, macro expansion, C semantic equivalence, compile proof,
CPU-free generated common code, hostile-attribute suppression, thread section
placement, actual provider proof, source-to-machine attribution, original LTO
translation-unit ownership, selected-final binding/isolation, ABI, whole-cell,
board, CI or global-freeze credit is granted. The three thread tokens are not
placement evidence; 14 annotations are not generated-effect evidence. Transferred
`.ARM.attributes` text is not hostile-attribute suppression evidence. Existing
selected-final clean code compiled with global counterflags cannot establish
annotation-caused suppression.

A future caller must independently admit inputs and join consumed-source,
dependency, producer and generated/final evidence in the appropriate same-capture
envelope. No such join, replay, binary reader, bundle admission or qualification
is implemented by these files.

## Synthetic Host Check

Run from the repository root with a fresh output directory:

```powershell
python -I -S -B tools/fixtures/cm3_current_lto_archive_port_policy/test_final_sources.py --output-dir C:/Users/admin/Documents/my_workspace/stm32/experiments/_artifacts/fiber/cmfs-host-e1
```

The runner executes the real pinned predicate bytes against synthetic fixtures,
never runtime source files, native tools or actual capture inputs. It retains
the exact executed runner/leaf/helper bytes, contract, synthetic buffers, test
log, diagnostics, result and a hashed artifact manifest. Existing attempts are
never overwritten and failed attempts are retained. A PASS means only these
synthetic host tests passed, not that any admitted real source or selected final
was inspected or qualified.
