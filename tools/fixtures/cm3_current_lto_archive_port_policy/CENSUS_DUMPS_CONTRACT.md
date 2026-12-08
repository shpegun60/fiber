# Original Zero-Inclusive Dump Collection

This standalone collector runs exactly two inspection commands against the
original Native CM3/O2-LTO/archive emitted pair. It does not compile, link,
rewrite ELF files or rerun historical qualification. The old dumps remain
unchanged. The new argv is exactly:

```text
<captured-objdump> -drwC -z -Mreg-names-std <original-emitted-machine-or-final>
```

The explicit Native receipt and manifest SHA256 descriptors are checked.
The receipt route and owned emitted ELF paths/hashes must match the manifest.
The captured objdump executable hash must match both manifest and receipt
InputHashes. This is a narrow seven-file enclosure: receipt, manifest, tool,
two ELF files, collector source and this contract. It is not a full historical
Native admission or complete toolchain/process-dependency closure.

All seven inputs have distinct physical identities, unchanged bytes/hashes
and device/inode/link-count/size tuples before and after execution. Symlinks,
junctions, noncanonical or overlapping input/output paths reject. The fresh
output retains six input copies (not the executable), both stdout/stderr pairs,
literal argv/cwd/exit journals, result and exact hash manifest. Empty/failed/
non-ASCII output, stderr, a wrong input header or an elision line rejects.
No output text is filtered or reconstructed. The collector is run from its
exact captured source buffer in a fresh unoptimized `-I -S -B` interpreter.

Output file and directory membership, alias absence, file/root identity/hashes
and input closure are checked independently. The file-format header must be
the sole exact header line, not a substring of a prefixed/suffixed header.
A closing failure first changes a still-owned receipt to FAIL and revokes
closure flags, before checking whether the manifest can safely be rewritten.
Foreign metadata is never repaired or overwritten. If output-root or receipt
ownership is lost, recovery refuses writes there; the CLI still fails. A
receipt from a failed CLI must not be accepted. Failed attempts remain retained.
A subprocess timeout is a failure,
not an accepted inspection. This records compiler-driver-independent objdump
invocations, not an OS process trace or a complete dynamic-library inventory.

The dump does not itself establish executable byte coverage, instruction/REL
semantics, original translation-unit ownership, selected-policy twin equality,
ABI equivalence, final parity, CI or hardware behavior. Those require separate
admission and fresh census predicates over these exact saved bytes. The result
keeps NativeCaptureFullyAdmitted, CompleteExecutableCensus and all stronger
nonclaims false. RequiredCellsSatisfied remains zero.

The host suite uses generated synthetic input trees and a mocked subprocess.
It covers plan/identity joins, output acceptance, actual file/copy/seal checks
and failure revocation. It does not execute the captured objdump or inspect
real ELF. Actual collection must be a separate CLI run.
