# Current CM3 O2-LTO Archive Capture

## Scope

This frontend captures actual current-source indexed archives, native or pinned
reference, for the fixed CM3 soft-float/no-FPU/MPU0 p4/b16 cohort. It is not a
whole-cell, final-root, protocol, ABI, parity, runtime, CI or board qualifier.
Source review and tests are not evidence of a successful production capture.
No historical receipt is rewritten. Runtime, public5, port8, reference sources
and the four protected WIP paths remain outside this implementation.

The public Python surface is `select(side)`, `prepare(args)`, `probe_type(env)`,
`run(env)`, `require_capture(report, model, *, sealed)`, `succeeded(report, side)`
and `main(argv=None)`. `select` is pure and accepts only native or reference.
Its mode is always O2-lto, linkage archive and route
`CM3/O2-lto/archive/<side>`.

## CLI And Admission

Use a fresh unoptimized `python -I -S -B capture.py` process. Required options:

```text
--side native|reference
--seed-build PATH
--seed-receipt-sha256 SHA256
--seed-artifacts-sha256 SHA256
--inventory PATH
--inventory-receipt-sha256 SHA256
--inventory-artifacts-sha256 SHA256
--archiver-sha256 SHA256
--output-dir FRESH_PATH
```

There is no mode, executable, recipe, provider or flag override. Hash arguments
are exact uppercase raw-byte SHA-256 values, not canonical fingerprints.
The unchanged current-direct `prepare(args)` is called with mode O2-lto. Its
independent E9 inventory admission, exact ordinary scalar CM3/O2 seed admission,
native/reference descriptors, captured source graph and `CombinedClosure`
remain authoritative. Source inventory fingerprint:

```text
69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313
```

Original bytes, captured bytes, generated inputs, full inventory membership,
reference pin/blob identity and physical closing must agree. No virtual source
overlay, historical seed rescue or direct-provider substitution is permitted.
Output is created only after admission and real combined physical closing; it
must be fresh and disjoint in both directions from all admitted input roots.

The compiler-sibling `arm-none-eabi-ar.exe` is independently caller-admitted
before output exists, even when missing from the seed input catalog. Its full
bytes and physical identity enter the same combined closure. The reference
additionally requires its unchanged frozen `ARCHIVER_SHA`:

```text
F90685490B207A237A5BD0D32CDC35A8653E682D9313BBE12907712D128299A5
```

## Frozen Mechanics

Raw source buffers are checked before execution and enrolled in input closing:

| Helper | SHA-256 |
| --- | --- |
| Current-direct `capture.py` | `1191CDCDA9FC9312B09858D6439674DBCA19ABFCE5B0108F3575AEF3C65C0852` |
| Native archive `probe.py` | `E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7` |
| Reference archive `probe.py` | `966501D5AB3F8D5EC33375514FC9CA5E43833564DBFA6684D0C1A4E61702BB3B` |

Current-direct's contract is bound to raw hash
`103BA538B11930BDD736CFF4756A8E9C7EAE4E07FF26726892CBAA7433B59D80`.
Its own fixed helper and bootstrap-buffer pins and caller-authenticated seed
source graph remain in force. This frontend and contract are captured inputs.
The pinned replay watcher binds the direct helper before execution; its closing
physical identities must match the unchanged direct admission watch at handoff.
No qualified module globals or helper implementations are patched.

The local probe derives from unchanged native `probe_type(api)` or reference
`probe_type(api, reference_api, archive_api)`. Reference constructor arguments
are passed through unchanged; its own translation remains responsible for the
shared native-named receipt fields. Archive/link/parsing mechanics are reused,
not reimplemented as a second parser or substituted by a qualifier.

| Fact | Native | Reference |
| --- | --- | --- |
| Translation units | 9 | 4 |
| Genuine slim C IR objects | 8 | 3 |
| Native startup objects | 1 | 1 |
| Archived source indices, in order | 0,1,2,3,4,5 | 0 |
| Explicit providers before archive | 8,7,6 | 3,2,1 |
| Terminal successful commands | 66 | 41 |
| Actual saved machine objects | 2 | 2 |
| Final executable links | 2 | 2 |

The reference remains pinned to `a50edad08b29052631aa469d4df6e6ec7ff68878`;
its typed fail-stop fixture is not a real kernel. Every archived member is the
fresh compiled object: full raw archive payload, actual binary `ar x` extraction
and object bytes must agree. Retain deterministic GNU32 index/header records,
actual plugin-aware member/index inspections and ordinary/emit-relocs maps with
exact actual extraction rows. No forced extraction or direct rescue providers.
Deterministic archive metadata does not prove repeat-build byte determinism.

Both final links retain complete temporary trees, actual single-partition ARM
ET_REL executable LTRANS bytes, final ARM executables, maps, dependencies,
resolutions and actual verbose worker/plugin identities. WPA IR and fat-object
machine fallback are not authority. Captured workers and plugin must resolve to
the cloned, hash/physical-identity-bound toolchain, including the archiver.
Structural twin comparison uses the unchanged captured parser and reader.

## Closing And Failure

The local command wrapper is current-direct's pinned primary-preserving journal
implementation. No process is retried. Combined closing watches original and
captured tools as well as admitted source/input bytes and physical identities.
Only the exact identical prebound twin-helper catalog duplicate may coalesce
once; both raw rows, positions and the single retained binding are recorded.
Any other duplicate or conflict rejects before successful sealing.

The local sealer validates this archive route, not the direct-only validator.
It serializes intended LF ASCII receipt and manifest bytes before writes,
derives receipt hash from intended bytes and verifies exact output membership,
written bytes and manifest. The inherited finish and late closing checks remain
unchanged. Failure invokes current-direct's generic bounded FAIL revocation;
all FAIL seals and fallback diagnostics keep both verification flags false. Receipt/manifest
retries never retry compilation, linking or any capture stage. A sealed FAIL
does not count as capture success.

`ArchiveCaptureComplete` can describe the bounded capture. Actual extraction
rows do not promote `ArchiveExtraction` or `ArchiveExtractionQualified`: both
remain false, as do every stronger nonclaim in `NONCLAIMS`, including ordinary
ownership, original-TU machine ownership, weak-alias precedence, source/IR
semantics, full ABI, canonical protocol, root relocation, reference parity,
policy equivalence, hosted CI, global freeze and CPU/board execution.
`RequiredCellSatisfied` is false, `RequiredCellsSatisfied` is literal integer
zero and `RequiredCellCount` remains 2774. Independent qualification is separate.
