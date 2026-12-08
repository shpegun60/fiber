# Raw Slim-IR Section Binding

`slim_ir.inspect(raw: bytes, readelf_stdout: bytes, transport)` is a pure,
bounded structural inspection. It performs no file I/O and launches no
process. Its caller must authenticate the object, stdout and immutable helper
source buffers. Old `SlimIR` values, object paths, or old PASS results are not
inputs to this API.

The transport authority is unchanged
`tools/fixtures/cm3_lto_transport/probe.py`, SHA256
`F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626`.
The leaf executes `require_elf32le(raw)` and `section_records(text)` from that
injected module. It does not implement another readelf text parser.

## Raw Authority

The leaf independently decodes the ELF header and every 40-byte section
header with standard-library `struct`. It admits System-V ELF32,
little-endian, current-version ARM ET_REL objects with a 52-byte header, no
entry point or program headers, an ordinary nonextended section count and
section-name index, and an aligned bounded section-header table. The exact
unchanged header proof must agree, including field types. The raw ELF flags
are retained as evidence, not interpreted as an ABI proof.

Section zero must be entirely zero. Supported section types are NULL,
PROGBITS, SYMTAB, STRTAB, RELA, NOTE, NOBITS, REL, and ARM_ATTRIBUTES
(`0x70000003`). Unsupported types are rejected, not assigned guessed names.
Supported flag spellings are W/A/X/M/S/I/L/O/T/E in readelf order; unknown,
group, compressed and processor-specific flags are outside this bounded
grammar. All nonnull section names are nonempty unique ASCII names without
whitespace. The selected name table must itself be the plain terminated
`.shstrtab` section. Extended section indices are not supported.

Every section has a zero relocatable address, a bounded link, power-of-two
(or zero) alignment, and a correspondingly aligned file offset. Stored
nonempty payloads are wholly in bounds, outside both header regions, and
pairwise disjoint. Empty and NOBITS offsets remain bounded; NOBITS has no
stored payload, so its `DataSha256` is null rather than a fabricated hash of
zero-filled memory. String tables have initial/final NUL bytes. Symbol and
relocation table entry sizes, integral entry counts, symbol/string links,
local-symbol boundary, and relocation target indices are checked. Ordinary
link/info fields must be zero unless their corresponding link/info flags
authorize a bounded reference. Merge/string entry widths are checked.
Neither symbols nor relocations are interpreted semantically.

At least one nonempty stored PROGBITS section with a nonempty
`.gnu.lto_` suffix must exist. Each such section must be nonallocated,
nonwritable and nonexecutable. No section of any name or supported type may
combine nonzero size and SHF_EXECINSTR. Empty `.text` sections are allowed.
`MachineFallbackAbsent` means precisely this structural absence of nonempty
executable sections; it does not certify instruction semantics, data
semantics, successful LTO processing, or IR contents.

## Readelf Join And Result

The supplied stdout must be immutable nonempty ASCII bytes without NUL and
contain a complete section-header block. The unchanged transport parser
must return exactly one record per raw section in raw index order. All
seven record fields are compared type-exactly: `Index`, `Name`, `Type`,
`Address`, `Offset`, `Size`, and `Flags`. Missing/extra/reordered sections,
different spellings, fields or types are rejected. Entry size, alignment,
link and info are independently checked from raw headers; the frozen text
parser does not expose those fields, so this leaf does not claim their
textual equality.

The result exposes `SCOPE` as
`CURRENT_CM3_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY`, `SlimIR`,
`FreshSlimIRValidated`, `MachineFallbackAbsent`, the `ObjectSha256`,
`ReadelfSha256`, unchanged `Header`, raw `ElfFlags`, `HeaderSha256`,
`SectionTableSha256`, `SectionNameTableIndex`, `SectionNameTableSha256`,
`Sections`, `RawSections`, ordered `LTOSectionIndices`, `NonemptyLTOSections`,
and `NonemptyExecutableSections` (zero). `Sections` contains exactly the seven
joined fields per row. Each `RawSections` row additionally contains raw
numeric type/flags/name offset, link/info/alignment/entry size,
its raw header offset/hash, and its stored-data hash. Returned evidence has
no mutable references to helper-owned metadata or input buffers.

`RequiredCellsSatisfied` is zero. Every `NONCLAIMS` field is false:
qualification, whole-cell satisfaction, IR-content semantics,
source-to-machine semantics, recomputed compiler execution/command lines/
dependencies, LTO composition, ABI compatibility, attribute effects, CPU or
board execution, hosted CI and global qualification. This leaf does not
authenticate original compile ownership or compose compiler experiments.

## Retained Host Tests

`test_slim_ir.py` uses synthetic ELF32 byte images with the actual pinned
transport header and text parsers. It runs in a fresh unoptimized `-I -S -B`
interpreter with a fresh `--output-dir`, exact-source-buffer bootstrap,
retained source copies/log/diagnostics/results/manifest, and source-closing
checks. No native tool, third-party ELF parser, real capture admission,
runtime source, protected fixture, or physical board is involved. Helper
return mutations are explicitly labeled boundary tests; normal tests use
the unchanged real helper. Any historical object/stdout viewed during
implementation is diagnostic only, not independently admitted evidence.
