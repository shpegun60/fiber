"""Declaration-only slim ELF32 structure with a narrow empty LTO symtab exception."""
import hashlib
import re
import struct


SCOPE = 'CURRENT_CM3_DECLARATION_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY'
NONCLAIMS = ('Qualification', 'FullCellSatisfied', 'IRContentSemanticsProven',
    'SourceToMachineSemanticProof', 'CompilerExecutionRecomputed', 'CommandLineRecomputed',
    'DependenciesRecomputed', 'LTOCompositionProven', 'ABICompatibilityProven',
    'AttributeEffectsProven', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified')
TYPES = {0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA',
    7: 'NOTE', 8: 'NOBITS', 9: 'REL', 0x70000003: 'ARM_ATTRIBUTES'}
FLAG_BITS = ((0x1, 'W'), (0x2, 'A'), (0x4, 'X'), (0x10, 'M'), (0x20, 'S'),
    (0x40, 'I'), (0x80, 'L'), (0x100, 'O'), (0x400, 'T'), (0x80000000, 'E'))
FIELDS = ('Index', 'Name', 'Type', 'Address', 'Offset', 'Size', 'Flags')


def need(value, message):
    if not value:
        raise ValueError('cm3-declaration-slim-ir: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def exact(actual, expected):
    return type(actual) is type(expected) and actual == expected


def inspect(raw, readelf_stdout, transport):
    """Inspect supplied bytes only; helper pinning and byte admission belong to caller."""
    need(type(raw) is bytes and len(raw) >= 52, 'immutable complete object bytes')
    need(type(readelf_stdout) is bytes and readelf_stdout and readelf_stdout.isascii()
         and b'\0' not in readelf_stdout, 'immutable ASCII readelf stdout')
    header = transport.require_elf32le(raw)
    ident, kind, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstr = \
        struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
    expected = dict(Class='ELF32', Data='little-endian', Type='REL', Machine='ARM', Version=1,
        HeaderSize=52, SectionOffset=shoff, SectionEntrySize=40, SectionCount=shnum)
    need(type(header) is dict and set(header) == set(expected)
         and all(exact(header[key], value) for key, value in expected.items()), 'exact unchanged header proof')
    need(ident == b'\x7fELF\x01\x01\x01' + b'\0' * 9 and (kind, machine, version, ehsize, shentsize) == (1, 40, 1, 52, 40),
         'bounded System-V ARM ELF32 little-endian ET_REL header')
    need(entry == phoff == phentsize == phnum == 0, 'relocatable object without program headers or entry')
    need(0 < shnum < 0xff00 and 0 < shstr < shnum, 'ordinary section count and name-table index')
    table_end = shoff + shnum * 40
    need(shoff >= 52 and shoff % 4 == 0 and table_end <= len(raw), 'aligned bounded section-header table')
    rows = [struct.unpack_from('<10I', raw, shoff + index * 40) for index in range(shnum)]
    need(rows[0] == (0,) * 10, 'canonical null section')
    names = rows[shstr]
    need(names[1] == 3 and names[2] == names[3] == names[6] == names[7] == names[9] == 0
         and names[5] > 0 and 52 <= names[4] <= len(raw) - names[5], 'bounded plain section-name string table')
    strings = raw[names[4]:names[4] + names[5]]
    need(strings[:1] == strings[-1:] == b'\0', 'terminated section-name string table')
    sections, ranges, lto, empty_lto, seen = [], [], [], [], set()
    supported_flags = sum(bit for bit, _ in FLAG_BITS)
    for index, row in enumerate(rows):
        name_offset, stype, sflags, address, offset, size, link, info, alignment, entsize = row
        need(stype in TYPES and not sflags & ~supported_flags, 'supported section type and flag bits')
        need(index == 0 or stype != 0, 'null type belongs only to section zero')
        need(address == 0 and link < shnum, 'relocatable section address and bounded link')
        need(not link or link != index, 'no self-linked section')
        need(alignment == 0 or alignment & (alignment - 1) == 0, 'power-of-two section alignment')
        need(alignment <= 1 or offset % alignment == 0, 'aligned section offset')
        need(name_offset < len(strings), 'bounded section-name offset')
        end = strings.find(b'\0', name_offset)
        need(end >= 0, 'terminated section name')
        try:
            name = strings[name_offset:end].decode('ascii')
        except UnicodeError as error:
            raise ValueError('cm3-declaration-slim-ir: ASCII section names') from error
        need(index == 0 or (name and not any(character.isspace() for character in name)), 'nonempty portable section name')
        need(name not in seen, 'unique section names')
        seen.add(name)
        need(not sflags & 0x20 or sflags & 0x10, 'strings require merge entries')
        if sflags & 0x10:
            need(stype == 1 and entsize > 0 and size % entsize == 0, 'whole merge entries')
        elif stype not in (2, 4, 9):
            need(entsize == 0, 'no unexpected section entry size')
        if sflags & 0x20:
            need(entsize in (1, 2, 4), 'supported string entry width')
        need(offset <= len(raw), 'bounded section offset including empty/NOBITS')
        if stype == 8:
            data = None
        else:
            need(offset <= len(raw) - size, 'bounded complete section payload')
            data = raw[offset:offset + size]
            if size:
                need(offset >= 52 and (offset + size <= shoff or offset >= table_end), 'section payload outside ELF headers')
                ranges.append((offset, offset + size))
        if stype == 2:
            need(link > 0 and rows[link][1] == 3 and entsize == 16 and size >= 16 and size % 16 == 0
                 and 0 < info <= size // 16, 'symbol-table string link, local boundary and entries')
        elif stype in (4, 9):
            need(link > 0 and rows[link][1] == 2 and 0 < info < shnum
                 and entsize == (12 if stype == 4 else 8) and size % entsize == 0,
                 'relocation symbol link, target and entries')
        else:
            need((sflags & 0x80 and link > 0) or link == 0, 'ordinary section link semantics')
            need((sflags & 0x40 and 0 < info < shnum) or info == 0, 'ordinary section info semantics')
        if stype == 3:
            need(size > 0 and data[:1] == data[-1:] == b'\0' and not sflags and not link and not info,
                 'plain terminated string table')
        if name.startswith('.gnu.lto_'):
            need(len(name) > len('.gnu.lto_') and stype == 1 and not sflags & 0x7,
                 'stored nonallocated LTO section')
            if size == 0:
                need(re.fullmatch(r'\.gnu\.lto_\.symtab\.[0-9a-fA-F]+', name) is not None,
                     'only named hexadecimal LTO symbol tables may be empty')
                empty_lto.append(index)
            lto.append(index)
        need(not (sflags & 0x4 and size > 0), 'no nonempty executable machine fallback section')
        record = dict(Index=index, Name=name, Type=TYPES[stype], Address=address,
            Offset=offset, Size=size, Flags=''.join(letter for bit, letter in FLAG_BITS if sflags & bit))
        sections.append(dict(**record, NameOffset=name_offset, TypeValue=stype, FlagsValue=sflags,
            Link=link, Info=info, Alignment=alignment, EntrySize=entsize,
            HeaderOffset=shoff + index * 40, HeaderSha256=sha(raw[shoff + index * 40:shoff + (index + 1) * 40]),
            DataSha256=None if data is None else sha(data)))
    ordered = sorted(ranges)
    need(all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])), 'disjoint stored section payloads')
    need(sections[shstr]['Name'] == '.shstrtab' and len(lto) > len(empty_lto),
         'own section-name table and genuine nonempty LTO inventory')
    text = readelf_stdout.decode('ascii')
    need('Section Headers:' in text.splitlines() and 'Key to Flags:' in text.splitlines(), 'complete readelf section block')
    displayed = transport.section_records(text)
    need(type(displayed) is list and len(displayed) == shnum, 'complete raw/readelf section inventory')
    for section, record in zip(sections, displayed):
        need(type(record) is dict and set(record) == set(FIELDS)
             and all(exact(record[field], section[field]) for field in FIELDS), 'all seven exact raw/readelf section fields')
    return dict(Scope=SCOPE, FreshSlimIRValidated=True, SlimIR=True, MachineFallbackAbsent=True,
        ObjectSha256=sha(raw), ReadelfSha256=sha(readelf_stdout), Header=dict(header), ElfFlags=flags,
        HeaderSha256=sha(raw[:52]), SectionTableSha256=sha(raw[shoff:table_end]),
        SectionNameTableIndex=shstr, SectionNameTableSha256=sha(strings),
        Sections=[{field: section[field] for field in FIELDS} for section in sections], RawSections=sections,
        LTOSectionIndices=lto, NonemptyLTOSections=len(lto) - len(empty_lto),
        EmptyLTOSymbolTableIndices=empty_lto, NonemptyExecutableSections=0,
        RequiredCellsSatisfied=0, **dict.fromkeys(NONCLAIMS, False))
