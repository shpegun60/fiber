# Fixed Private Control Writes

## Scope

[private_writes.py](private_writes.py) is a caller-owned adapter for Slice 3 of
[the whole-cell plan](WHOLE_CELL_INTEGRATION_PLAN.md). It routes the existing
32 transport and two canonical controls through the unchanged
`providers_replay.OwnedOutput`. It is not another admission chain, a general
filesystem abstraction, a new mutation catalog or a qualification receipt.

The catalog authority remains the frozen `final_controls.private_paths()` and
the two frozen `run_cases()` catalogs: 16 transport cases per side, five roles
per transport case, and one six-role canonical case per side. That is exactly
34 case directories and 172 files. The adapter validates this structural shape;
it does not independently prove the catalog's literal case names or reasons.

## Ownership And Writes

Construct `GuardedPrivateWrites(output, declared)` before any private output is
created. Attach the existing `PrivateArtifacts(output, declared,
writer.read_mutable)` once, then enter exactly one `writer.redirect()` scope.
The output object is the SAME outer caller's reviewed `OwnedOutput`.

Only declared case-directory `mkdir(parents=True)` calls, declared
`write_bytes(bytes)` calls and the Reference copier's exact `open('xb')` write
context are supported. Other writable modes, undeclared paths, foreign files,
aliases and changes after admission reject. The writer's whitelist does not
permit arbitrary paths merely because they are below the output root.

Directory creation delegates to `OwnedOutput._parents()` using an actual
declared immediate child filename, not a sentinel or an adopted directory.
Creation and replacement delegate to the unchanged `OwnedOutput._write()`.
Its original handle checks occur before writes. Only while executing these
trusted owner operations are saved `Path.mkdir/open` primitives restored to
avoid redirecting the owner back into the adapter.

The exact Reference exclusive-copy context reserves its empty file through the
owner on open, buffers only literal bytes, and commits through the same owned
replacement path on context exit. An exception, unclosed context or repeated
exclusive creation fails the attempt; no failed output is repaired in place.
Transport entry validates the attached active scope before invoking any frozen
code. Failures are sticky across caught per-case errors and clean scope exit;
the original failure is retained and re-raised. Exceptional buffer exit does
not replace the body exception or commit buffered bytes. Cancellation and other
`BaseException` exits also poison the attempt, even after all files were admitted.

Mutable reads verify all owned parent directory identities, the original
single-link file and open handle, and the owner's current expected hash.
Pre-admission replacement first reads and verifies that exact preimage. The
adapter never registers an already-created file merely by recording its hash.

## Admission Before Consumers

Transport enrollment must occur immediately after the unchanged `mutate()`
returns and BEFORE `run_cases()` captures its immutable snapshots. The Reference
coherent controls invoke `_coherence()` before constructing the image, so an
image-factory-only hook is insufficient. `writer.transport()` temporarily wraps
only the catalog's `mutate` function and retains its arguments and result.

Canonical controls have no equivalent mutator function. Their forwarding image
adapter checks the six-file group and factory arguments, compares the active
immutable snapshot bytes with the original owned bytes, admits the entire case,
and only then invokes the unchanged factory. Other adapter attributes and all
factory arguments are forwarded without replacing the original provider keys.

`admit_case()` closes the case to further writes BEFORE reading its members.
It uses the existing `PrivateArtifacts.read()` for enrollment and retains an
independent digest per admitted file. A later rewrite of `output.expected`
cannot authorize different bytes. Partial admission failure is permanent, not
an invitation to retry the remaining files. Expected downstream predicate
rejections remain control verdicts; ownership/admission failures are ordinary
errors and must not count as the expected negative verdict.

## Closing And Composition

`execute_controls()` composes the existing catalogs, canonical controls and
`bind_controls()` against the caller-supplied core, helper graph, input reader,
selected Native roles and original Reference roles. It rechecks the positive
transport roots, binds actual edits/reasons and returns the detailed controls
and writer. It does not open an admission enclosure or call sibling `run()`
functions or native tools.

The returned writer's `verify()` requires all 172 owned files, all 34 admitted
case directories, no pending writer, complete existing private enrollment,
unchanged frozen hashes and the outer owner's exact output membership.
The outer caller must reverify it at physical closing, sealing and
post-seal completion boundaries. Any late failure must revoke the outer
receipt's phases, obligations and cell credit through existing revocation.

The existing compiler caller now source-integrates this helper in its one
reader and one output object. It pins/enrolls both helper modules, this contract
and all six frozen control sources. Four direct helpers load in the existing
graph; canonical envelope loads are forwarded through that same graph after
exact source-byte/hash comparison. The original snapshot read function is
captured before private I/O patching; a dynamic call through the patched
`Path.read_bytes` would recurse and is forbidden.

The caller records `PrivateControls`, `PrivateControlFiles` and
`PrivateControlJoin`, never the mutable writer object. Its terminal join
rederives the predetermined path list, verifies original positive basis,
owned/frozen file hashes and identities, reads the twelve original bound roles,
and reruns the existing edit/reason/control binding. This is substantive
revalidation, not a second execution of all negative predicates.

Private closure runs before sealing, after sealing and after the callback;
terminal rebinding runs before seal and after final closure. Failure revokes
all caller phases and zeroes its three private counters before the guarded
owner persists FAIL. Private files are owned outputs, not additions to the
original input watch or retained input union.

This source integration alone does not grant a required cell. The compiler
caller's eight runtime obligations and three common
prerequisites must still be composed and independently closed. The full
2774-key plan and through-M55 backlog remain unchanged.

## Evidence Limits

The adapter is single-threaded, like the frozen controls' scoped global Path
patches. It reuses the reviewed owner's path/handle guards; it is not a proof
against arbitrary hostile Python code, concurrent external filesystem mutation,
crashes or operating-system persistence failure.

In-memory filesystem tests can exercise the actual unchanged owner and private
reader logic without creating files. Such tests are not physical Windows
hardlink/reparse-point tests, a sealed actual composition, native qualification,
CI, CPU execution or board validation. Those statuses must remain separate.

The maintained [host suite](test_private_writes.py) supplies the in-memory model
and uses the actual owner/private reader. Its orchestration controls are
explicitly synthetic. Parent-observed retained-byte diagnostics separately run
the unchanged32+2 ELF controls, first with an ephemeral model and then with this
maintained model; neither run replaces outer admission/physical/seal evidence.
Exact observations and source identities are recorded in
[the audit log](../../../PORT_ARCHITECTURE_AUDIT.md#guarded-private-control-writer).
