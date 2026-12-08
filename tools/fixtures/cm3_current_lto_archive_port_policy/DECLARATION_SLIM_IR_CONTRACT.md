# Declaration Slim-IR Structure

`declaration_slim_ir.inspect(raw: bytes, readelf_stdout: bytes, transport)` is
a separate, pure declaration-container inspection. It performs no file I/O,
source loading or process execution. Its caller authenticates exact input and
helper bytes. It neither calls nor modifies the frozen strict `slim_ir.py`.

## Reviewed Delta

This leaf explicitly copies the raw decoder and checks from strict
`slim_ir.py`, SHA256
`35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3`.
The only acceptance change is for an empty LTO section whose entire name
matches `.gnu.lto_.symtab.[0-9a-fA-F]+`. The suffix is one or more ASCII
hexadecimal digits, not a wildcard pathname. The section must still be
PROGBITS and have none of SHF_WRITE, SHF_ALLOC or SHF_EXECINSTR. All other
section type, flag, bounds, alignment, entry-size, link and info checks remain
in force. This permits the observed zero-sized excluded declaration LTO
symbol table; it does not exempt an ordinary ELF SYMTAB or NOBITS section.

Every other empty `.gnu.lto_` section is rejected. At least one genuinely
stored, nonempty LTO section is required independently of the permitted empty
symbol tables. No nonempty SHF_EXECINSTR section is admitted under any name.
No raw object or readelf byte is edited, filtered or substituted to make the
strict predicate accept. The original predicate still rejects these empty
symbol tables and retains its original scope unchanged.

## Unchanged Structural Guards

The input must be immutable bytes for System-V ELF32 little-endian current
ARM ET_REL, with ordinary bounded section count/index, a 52-byte ELF header,
40-byte section headers, and no entry or program headers. The raw header is
joined type-exactly to unchanged `transport.require_elf32le` evidence.

All raw section headers and names are independently decoded with stdlib
`struct`. Null-section identity, supported types/flags, unique ASCII names,
the selected terminated `.shstrtab`, zero relocatable addresses, bounded
links, alignment, payload bounds, disjoint stored extents, merge/string entry
sizes and string/symbol/relocation table checks are unchanged. NOBITS has no
stored data hash. ELF flags are recorded, not promoted to ABI assertions.

The unchanged `transport.section_records` parses the original complete ASCII
readelf block. Every section must agree type-exactly and in order on all
seven fields: Index, Name, Type, Address, Offset, Size and Flags. The source
pin for both real helper functions is
`tools/fixtures/cm3_lto_transport/probe.py`, SHA256
`F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626`.

## Evidence And Limits

The result has its own scope:
`CURRENT_CM3_DECLARATION_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY`.
It retains all strict-leaf fields and nonclaims, including `ObjectSha256`,
`ReadelfSha256`, unchanged `Header`, `Sections` (exactly seven fields per row),
`RawSections` (raw numeric fields and header/data hashes), and header/table/
name-table hashes. `LTOSectionIndices` includes both empty and nonempty LTO
sections. `NonemptyLTOSections` counts only those with positive size.
`EmptyLTOSymbolTableIndices` lists precisely the permitted zero-sized LTO
symbol tables in raw section order. Their stored `DataSha256` is SHA256 of
empty bytes, not null. Nonempty symbol tables are counted as nonempty LTO
sections and are not added to the empty list.

`SlimIR`, `FreshSlimIRValidated` and `MachineFallbackAbsent` are structural
facts only; the last means absence of nonempty executable sections.
`RequiredCellsSatisfied` remains integer zero. All original `NONCLAIMS` are
false: qualification/full cell, IR semantics, source-to-machine semantics,
compiler execution, command/dependency recomputation, LTO composition, ABI
compatibility, attribute effects, CPU/board execution, CI and global freeze.
No declaration-language, annotation, optimization or link semantics are proved.

## Retained Host Tests

`test_declaration_slim_ir.py` runs standalone with fresh `-I -S -B` and a
fresh `--output-dir`. It captures and executes exact source buffers, pins the
real transport and strict comparison leaf, retains log/diagnostics/results/
manifest, and closes all captured sources. It reuses only the exact pinned
synthetic ELF builder from the old host file; it does not run that file's
suite or admission runner. The same unmodified synthetic object/stdout pair
is accepted here and rejected by the strict old leaf. Normal inspections use
the real unchanged helper functions, not fake raw/text parser results.
Malformed names/types/flags, other empty LTO sections, missing nonempty LTO
metadata, machine fallback, raw-header drift and raw/readelf mismatches reject.
This is synthetic host evidence, not an actual admitted declaration replay.
