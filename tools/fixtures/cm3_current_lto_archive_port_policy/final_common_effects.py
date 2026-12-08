"""Pure selected-image common-body preservation and compiler-artifact audit."""
import hashlib
import re
import struct


PROTECTED = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open',
    'fiber_panic')
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_FOURTEEN_COMMON_BODY_EFFECTS_ONLY'
NONCLAIMS = ('InputAuthenticationProof', 'SourceAnnotationsValidated', 'HostileFlagsValidated',
    'CompilerExperimentsComposed', 'FullAttributeEquivalence', 'TransitiveProtection',
    'FullInstructionSemantics', 'FullABIProof', 'WholeCellSatisfied', 'RequiredCellSatisfied',
    'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
ARTIFACT = re.compile(r'^(?:__cyg_profile|__stack_chk|__gcov|__sanitizer|__ubsan|'
    r'__gnu_mcount|mcount(?:$|[.])|_mcount(?:$|[.])|_sub_[ID]_[0-9])')


def need(value, message):
    if not value:
        raise ValueError('cm3-final-common-effects: ' + message)


def sha(raw):
    need(type(raw) is bytes, 'immutable bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def _target(elf, target, slot):
    slot._raw_target(elf, target)
    need(type(target['section']) is int and target['section'] > 0
         and target['section'] < len(elf.sections), 'defined selected-machine relocation target')
    need(target['visibility'] == 'STV_DEFAULT', 'default raw relocation target visibility')
    if target['kind'] in ('STT_FUNC', 'STT_OBJECT'):
        h = elf.sections[target['section']].header
        base = h.sh_addr if elf.final else 0
        start = target['value'] & ~1 if target['kind'] == 'STT_FUNC' else target['value']
        need(type(target['value']) is int and type(target['size']) is int and target['size'] > 0
             and base <= start and start + target['size'] <= base + h.sh_size
             and h.sh_flags & 2, 'complete positive named relocation target extent')
        if target['kind'] == 'STT_FUNC':
            need(target['value'] & 1 and target['size'] % 2 == 0
                 and h.sh_type == 'SHT_PROGBITS' and h.sh_flags & 7 == 6,
                 'complete Thumb named relocation target')
    return target


def _placement(image, provider, target):
    section = image.prelink.sections[target['section']]
    h = section.header
    row = image.placements.get((provider, section.name))
    need(type(row) is tuple and len(row) == 2 and all(type(x) is int for x in row)
         and 0 <= row[0] and row[1] == h.sh_size and h.sh_addr == 0
         and row[0] + row[1] <= 1 << 32, 'target actual full-section placement')
    return row[0]


def _reference(image, core, slot, origin, offset, kind, original_target, final_target):
    before, after = image.prelink, image.final
    original_target = _target(before, original_target, slot)
    final_target = _target(after, final_target, slot)
    at = origin['SymbolOffset'] + offset
    address = origin['Entry'] + offset
    old = slot._bytes(before, origin['InputSectionIndex'], at, 4)
    new = slot._bytes(after, origin['OutputSectionIndex'], origin['OutputSectionOffset'] + offset, 4)
    base = _placement(image, origin['Provider'], original_target)
    if original_target['kind'] == 'STT_SECTION':
        need(kind == 2 and original_target['name'] == '' and original_target['value'] == 0
             and original_target['size'] == 0 and original_target['binding'] == 'STB_LOCAL'
             and final_target['kind'] == 'STT_SECTION' and final_target['name'] == ''
             and final_target['size'] == 0 and final_target['binding'] == 'STB_LOCAL'
             and final_target['value'] == after.sections[final_target['section']].header.sh_addr,
             'raw empty-name section target pair')
        final_header = after.sections[final_target['section']].header
        extent = before.sections[original_target['section']].header.sh_size
        need(final_header.sh_addr <= base and base + extent <= final_header.sh_addr + final_header.sh_size,
             'applied section target contains whole original placement')
    else:
        need(original_target['kind'] in ('STT_FUNC', 'STT_OBJECT') and bool(original_target['name']),
             'bounded named function/object target')
        matches = [row for row in after.symbols if row['name'] == original_target['name']
                   and row['section'] != 'SHN_UNDEF']
        need(len(matches) == 1 and matches[0] == final_target
             and all(type(final_target[k]) is type(original_target[k])
                     and final_target[k] == original_target[k]
                     for k in ('name', 'size', 'kind', 'binding', 'visibility'))
             and final_target['value'] == base + original_target['value'], 'exact named target placement')
        final_header = after.sections[final_target['section']].header
        extent = before.sections[original_target['section']].header.sh_size
        need(final_header.sh_addr <= base and base + extent <= final_header.sh_addr + final_header.sh_size,
             'named target section contains whole original placement')
    if kind == 2:
        slot._mapped(before, origin['InputSectionIndex'], at, 4, 'd')
        slot._mapped(after, origin['OutputSectionIndex'], address, 4, 'd')
        addend = struct.unpack('<I', old)[0]
        need(original_target['kind'] != 'STT_FUNC' or addend == 0,
             'only zero-addend tagged Thumb function pointers supported')
        expected = base + original_target['value'] + addend
        need(expected < 1 << 32 and struct.unpack('<I', new)[0] == expected,
             'exact applied ABS32, without address wrap')
    else:
        need(kind in (10, 30) and original_target['kind'] == 'STT_FUNC', 'named Thumb transfer only')
        slot._mapped(before, origin['InputSectionIndex'], at, 4, 't')
        slot._mapped(after, origin['OutputSectionIndex'], address, 4, 't')
        destination = (base + original_target['value']) & ~1
        need(old == slot._long_branch(at, at, kind == 10)
             and new == slot._long_branch(address, destination, kind == 10),
             'original minus-four branch and independently encoded applied destination')
        entry = image.instructions.get((origin['OutputSectionIndex'], address))
        need(type(entry) is tuple and len(entry) == 3 and entry[0] == ('bl' if kind == 10 else 'b')
             and entry[2] == new, 'actual disassembly transfer bytes/opcode')
        operand = re.fullmatch(r'([0-9a-fA-F]+)(?:\s+<[^>]+>)?', entry[1])
        need(operand is not None and int(operand[1], 16) == destination, 'disassembly transfer destination')
    return dict(FunctionOffset=offset, Kind=kind, OriginalTarget=dict(original_target),
        FinalTarget=dict(final_target), OriginalBytes=old.hex(), FinalBytes=new.hex())


def inspect(image, core, helpers, machine_dump, final_dump, ir_definitions):
    """Audit complete common bodies in the actual selected machine/final pair.

    No function/relocation catalog is filtered and fed to a common-only reader.
    This bounded cohort permits no compiler artifact anywhere in either image;
    the separately compiled hostile experiments are not inherited as evidence.
    """
    need(type(helpers) is dict and set(helpers) == {'attributes', 'slot_core', 'policy'},
         'three authenticated pure helpers')
    attributes, slot = helpers['attributes'], helpers['slot_core']
    need(tuple(attributes.PROTECTED) == PROTECTED, 'unchanged fourteen-function catalog')
    before, after = image.prelink, image.final
    need(type(machine_dump) is bytes and machine_dump and type(final_dump) is bytes and final_dump,
         'actual immutable machine and final disassembly bytes')
    machine_census = helpers['policy'].inspect_lowered(before, core, machine_dump, ir_definitions, whole_image=True)
    final_census = helpers['policy'].inspect_final(after, core, final_dump, ir_definitions)
    for elf, census, final, dump in ((before, machine_census, False, machine_dump),
                                     (after, final_census, True, final_dump)):
        need(census['CompleteExecutableCensus'] is True and census['ForbiddenDependenciesAbsent'] is True
             and census['RecognizedForbiddenFormsAbsent'] is True and census['FinalELF'] is final
             and census['ObjectSha256'] == sha(elf.data) and census['DisassemblySha256'] == sha(dump),
             'fresh unchanged whole-image census owns actual image/dump')
    attributes._header(before, core)
    need(type(after) is core._ELF and after.final is True and type(after.data) is bytes,
         'actual supplied final ELF reader')
    need(len(after.data) >= 52 and after.data[:7] == b'\x7fELF\x01\x01\x01'
         and struct.unpack_from('<HHI', after.data, 16) == (2, 40, 1)
         and not struct.unpack_from('<I', after.data, 36)[0] & 0x400, 'ARM soft final ELF32LE')
    need(len(after.names) == len(set(after.names))
         and not any(name.startswith('.gnu.lto_') for name in after.names), 'unique non-IR final sections')
    catalog = attributes._functions(before)
    for elf in (before, after):
        for symbol in elf.symbols:
            attributes._symbol_fields(symbol)
            name = symbol['name']
            need(not ARTIFACT.match(name), 'compiler hook/counter/constructor anywhere: ' + name)
            need(not any(name.startswith(root + '.') for root in PROTECTED), 'protected clone/split name: ' + name)
        for key, pair in elf.relocations.items():
            need(type(key) is tuple and len(key) == 2 and all(type(x) is int and x >= 0 for x in key)
                 and type(pair) is tuple and len(pair) == 2 and type(pair[0]) is int and pair[0] > 0,
                 'literal relocation schema')
            slot._raw_target(elf, pair[1])
    need(set(PROTECTED) <= set(catalog), 'all fourteen common functions present')
    origins, evidence, consumed = [], [], set()
    for name in PROTECTED:
        origin = slot._origin(image, name)
        need(origin['Original'] == catalog[name], 'complete actual original common definition')
        instructions, data = attributes._walk(before, core, catalog[name])
        original_refs = {at: pair for (section, at), pair in before.relocations.items()
            if section == origin['InputSectionIndex']
            and origin['SymbolOffset'] <= at < origin['SymbolOffset'] + origin['Size']}
        applied_refs = {at: pair for (section, at), pair in after.relocations.items()
            if section == origin['OutputSectionIndex']
            and origin['OutputSectionOffset'] <= at < origin['OutputSectionOffset'] + origin['Size']}
        need(all(type(at) is int and origin['SymbolOffset'] <= at
                 and at + 4 <= origin['SymbolOffset'] + origin['Size'] for at in original_refs),
             'complete original relocation field inside common body')
        need(all(a + 4 <= b for a, b in zip(sorted(original_refs), sorted(original_refs)[1:])),
             'nonoverlapping common relocation fields')
        translated = {origin['OutputSectionOffset'] + at - origin['SymbolOffset'] for at in original_refs}
        need(set(applied_refs) == translated, 'exact original/applied relocation site bijection')
        refs, altered = [], set()
        for at, (kind, target) in sorted(original_refs.items()):
            offset = at - origin['SymbolOffset']
            final_at = origin['OutputSectionOffset'] + offset
            applied_kind, applied_target = applied_refs[final_at]
            need(type(applied_kind) is int and kind == applied_kind and kind in (2, 10, 30),
                 'exact bounded original/applied relocation kind')
            need((kind == 2 and any(row['Offset'] <= at and at + 4 <= row['Offset'] + row['Size'] for row in data))
                 or (kind in (10, 30) and at in instructions and len(instructions[at]) == 4),
                 'relocation covers one whole mapped word/instruction')
            refs.append(_reference(image, core, slot, origin, offset, kind, target, applied_target))
            altered.update(range(offset, offset + 4))
            consumed.add((origin['OutputSectionIndex'], final_at))
        old = slot._bytes(before, origin['InputSectionIndex'], origin['SymbolOffset'], origin['Size'])
        new = slot._bytes(after, origin['OutputSectionIndex'], origin['OutputSectionOffset'], origin['Size'])
        for census, symbol, raw in ((machine_census, origin['Original'], old),
                                    (final_census, origin['Final'], new)):
            rows = [row for row in census['FunctionEvidence'] if row['Name'] == name]
            need(len(rows) == 1 and rows[0]['Symbol'] == symbol and rows[0]['BodySha256'] == sha(raw),
                 'same complete common body in unchanged whole-image census')
        need(all(a == b or offset in altered for offset, (a, b) in enumerate(zip(old, new))),
             'all nonrelocated common body bytes preserved')
        for at, raw in instructions.items():
            offset = at - origin['SymbolOffset']
            address = origin['Entry'] + offset
            slot._mapped(after, origin['OutputSectionIndex'], address, len(raw), 't')
            actual = new[offset:offset + len(raw)]
            entry = image.instructions.get((origin['OutputSectionIndex'], address))
            need(type(entry) is tuple and len(entry) == 3 and entry[2] == actual,
                 'complete actual common instruction/disassembly byte coverage')
            need(not any((origin['OutputSectionIndex'], address + n) in image.instructions
                         for n in range(1, len(raw))), 'no interior disassembly record')
        for row in data:
            offset = row['Offset'] - origin['SymbolOffset']
            slot._mapped(after, origin['OutputSectionIndex'], origin['Entry'] + offset, row['Size'], 'd')
        origins.append(origin)
        evidence.append(dict(Name=name, OriginalBodySha256=sha(old), FinalBodySha256=sha(new),
            Size=origin['Size'], InstructionCount=len(instructions), MappedData=data, References=refs,
            CompleteBodyPreserved=True, NamedCompilerEffects=0))
    return dict(Scope=SCOPE, CommonBodyEffectsInspected=True, ProtectedFunctions=14,
        CompleteCommonBodiesPreserved=True, WholeImageNamedCompilerArtifactsAbsent=True,
        ProtectedCloneNamesAbsent=True, Origins=origins, Bodies=evidence,
        MachineCensus=machine_census, FinalCensus=final_census,
        AppliedCommonReferences=len(consumed), MachineSha256=sha(before.data), FinalSha256=sha(after.data),
        LinkMapSha256=image.link_map_hash, RequiredCellsSatisfied=0, **dict.fromkeys(NONCLAIMS, False))
