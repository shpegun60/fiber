"""Pure archive merged-machine slot leaf over caller-authenticated predicates.

The caller authenticates slot_core, source ownership, compile recipes, parsers,
archive membership and the machine/final/map pair. No helper loading or I/O.
"""
import hashlib
import re


STATUS = 'CM3-LTO-ARCHIVE-SLOT-ISOLATION-PASS-NOT-QUALIFIED'
SCOPE = 'NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_SECTION_MEDIATED_SLOT_ACCESSES_ONLY'
STATE_NAMES = {
    'Closed': 'fiber_internal_runtime_context_configuration_closed',
    'FirstSelection': 'fiber_internal_runtime_scheduler_first_selection_started',
    'User': 'fiber_internal_runtime_scheduler_user',
}


class Rejected(ValueError):
    pass


def need(value, message):
    if not value:
        raise Rejected('REJECT:CM3-LTO-ARCHIVE-SLOT:' + message)


def sha(raw):
    need(type(raw) is bytes, 'literal immutable bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def state_layout(image, slot_core, audit):
    """Bind BSS displacements from named objects, not observed instructions."""
    base = audit.scheduler
    objects, offsets = {}, {}
    for role, name in STATE_NAMES.items():
        origin = slot_core._origin(image, name, 'STT_OBJECT', 'STB_LOCAL')
        offset = origin['SymbolOffset'] - base['SymbolOffset']
        need(origin['Provider'] == base['Provider']
             and origin['InputSectionIndex'] == base['InputSectionIndex']
             and origin['InputSection'] == '.bss' and origin['Size'] == 4
             and offset == origin['Entry'] - base['Entry']
             and offset % 4 == 0 and 0 < offset < 128,
             'map-bound four-byte state object displacement: ' + role)
        for elf, index in ((image.prelink, origin['InputSectionIndex']),
                           (image.final, origin['OutputSectionIndex'])):
            header = elf.sections[index].header
            need(header.sh_type == 'SHT_NOBITS' and header.sh_flags & 7 == 3,
                 'state storage is writable non-executable NOBITS: ' + role)
        loads = [row for row in image.final.loads if row['Vaddr'] <= origin['Entry']
                 and origin['Entry'] + 4 <= row['Vaddr'] + row['MemorySize']]
        need(len(loads) == 1 and loads[0]['Flags'] & 3 == 2
             and origin['Entry'] >= loads[0]['Vaddr'] + loads[0]['FileSize'],
             'state object is mapped zero-fill writable data: ' + role)
        objects[role], offsets[role] = origin, offset
    need(len(set(offsets.values())) == 3, 'distinct common state objects')
    return dict(Base=base, Objects=objects, Offsets=offsets)


def state_programs(slot_core, layout):
    """Parameterize only named state fields in the source-derived protocols."""
    programs = dict(slot_core.PROGRAMS)
    substitutions = (
        ('fiber_internal_runtime_context_configuration_is_open', 'ldr r2,[r3,#4]', 'Closed'),
        ('fiber_internal_runtime_context_configuration_is_open', 'ldr r3,[r3,#8]', 'FirstSelection'),
        ('fiber_internal_runtime_select_scheduler_candidate', 'ldr r1,[r5,#16]', 'User'),
        ('fiber_internal_runtime_select_scheduler_candidate', 'ldr r3,[r5,#8]', 'FirstSelection'),
        ('fiber_internal_runtime_select_scheduler_candidate', 'str r3,[r5,#8]', 'FirstSelection'),
        ('ctxrt_v1_set_dispatcher', 'ldr r3,[r6,#8]', 'FirstSelection'),
        ('ctxrt_v1_set_dispatcher', 'str r5,[r6,#16]', 'User'),
    )
    for name, original, role in substitutions:
        need(programs[name].count(original) == 1, 'one fixed state operand carrier')
        replacement = re.sub(r'#[0-9]+', '#' + str(layout['Offsets'][role]), original)
        programs[name] = programs[name].replace(original, replacement, 1)
    return programs


def assembly_programs(raw, slot_core, protocols):
    """Strict frozen assembly grammar with explicitly supplied state protocols."""
    text = raw.decode('ascii')
    slot, section = slot_core.SLOT, slot_core.SECTION
    definition = re.compile(r'(?m)^\s*\.section\s+' + re.escape(section)
        + r',"aw",%nobits\s*\n\s*\.align\s+2\s*\n\s*\.set\s+(?P<alias>\.LANCHOR[0-9]+),\.\s*\+\s*0\s*\n'
        + r'\s*\.type\s+' + slot + r',\s*%object\s*\n\s*\.size\s+' + slot + r',\s*4\s*\n'
        + slot + r':\s*\n\s*\.space\s+4\s*(?=\n\s*\.section)')
    definitions = list(definition.finditer(text))
    need(len(definitions) == 1, 'one complete dedicated four-byte local slot definition')
    alias = definitions[0]['alias']
    base = re.findall(r'(?m)^\s*\.bss\s*\n\s*\.align\s+[0-9]+\s*\n\s*\.set\s+'
        r'(\.LANCHOR[0-9]+),\.\s*\+\s*0\s*\n\s*\.type\s+' + slot_core.SCHEDULER + r',\s*%object', text)
    need(len(base) == 1 and base[0] != alias, 'distinct scheduler BSS section alias')
    aliases = {alias.lower(): 'slot', base[0].lower(): 'scheduler'}
    functions, handlers, spans = {}, [], [definitions[0].span()]
    for name in (*protocols, *slot_core.HANDLERS):
        starts = list(re.finditer(r'(?m)^' + name + r':\s*$', text))
        ends = list(re.finditer(r'(?m)^\s*\.size\s+' + name + r',\s*\.-' + name + r'\s*$', text))
        need(len(starts) == len(ends) == 1 and starts[0].end() < ends[0].start(),
             'one complete generated body: ' + name)
        body = text[starts[0].end():ends[0].start()]
        if name in protocols:
            actual = slot_core._program(body, aliases)
            expected = slot_core._program(protocols[name])
            need(actual == expected, 'complete metadata-bound generated common body: ' + name)
            functions[name] = expected
            for match in re.finditer(r'(?m)^\s*\.word\s+' + re.escape(alias) + r'\s*$', body):
                spans.append((starts[0].end() + match.start(), starts[0].end() + match.end()))
        else:
            register = 'r' + str(slot_core.HANDLERS[name])
            pairs = list(re.finditer(r'(?m)^[ \t]*ldr[ \t]+' + register + r',[ \t]*=' + slot
                + r'[ \t]*\r?\n[ \t]*ldr[ \t]+' + register + r',[ \t]*\[' + register + r'\][ \t]*\r?$', body))
            need(len(pairs) == 1, 'one immediate generated handler address/load pair: ' + name)
            begin, end = starts[0].end() + pairs[0].start(), starts[0].end() + pairs[0].end()
            spans.append((begin, end))
            handlers.append(dict(Owner=name, Register=register, GeneratedLine=text.count('\n', 0, begin) + 1))
    for token in (slot, alias):
        mentions = list(re.finditer(r'(?<![A-Za-z0-9_.])' + re.escape(token) + r'(?![A-Za-z0-9_])', text))
        need(all(any(start <= row.start() < row.end() <= end for start, end in spans) for row in mentions),
             'unclassified generated slot definition, alias use or address escape')
    need(len(re.findall(r'(?m)^\s*\.set\s+' + re.escape(alias) + r',', text)) == 1,
         'slot alias defined exactly once')
    return functions, handlers, alias


def inspect(port_source, assembly, image, core, *, slot_core, emit_relocs=True):
    """Run unchanged low-level predicates, never the frozen direct inspector.

    The six common bodies are complete fixed protocols; handler evidence is
    limited to the two address/load pairs and both-stream slot-literal census.
    """
    need(type(port_source) is bytes and type(assembly) is bytes and type(emit_relocs) is bool,
         'literal source/assembly buffers and emitted selector')
    audit = slot_core.Audit(image, core, emit_relocs)
    layout = state_layout(image, slot_core, audit)
    protocols = state_programs(slot_core, layout)
    try:
        source_pairs = slot_core._port_source(port_source)
        programs, generated_pairs, alias = assembly_programs(assembly, slot_core, protocols)
    except UnicodeError as error:
        raise Rejected('REJECT:CM3-LTO-ARCHIVE-SLOT:ASCII source and generated assembly') from error
    bodies = [audit.common(name, programs[name]) for name in slot_core.PROGRAMS]
    handlers = audit.handlers()
    audit.all_slot_references()
    return dict(Status=STATUS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        EmitRelocs=emit_relocs, SlotIsolationValidated=True, SlotOrigin=audit.slot, SlotAlias=alias,
        SourceSha256=sha(port_source), AssemblySha256=sha(assembly),
        MachineSha256=sha(image.prelink.data), FinalSha256=sha(image.final.data), LinkMapSha256=image.link_map_hash,
        HandlerLoadPairs=2, HandlerLoads=handlers, SourcePairs=source_pairs, GeneratedPairs=generated_pairs,
        ClosedCommonBodies=6, CommonBodies=bodies, CommonLoads=5, CommonStores=1, Publisher=slot_core.PUBLISHER,
        SlotReferences=8, AppliedSlotReferences=8 if emit_relocs else 0,
        RawSectionSymbolsPreserved=True, AllSectionMediatedSlotReferencesValidated=True,
        StateOffsetsBound=True, StateLayout=layout,
        CommonSourceOwnershipValidated=False, CompleteHandlerBodiesValidated=False,
        ArbitraryPointerAliasProof=False, WholeProgramMemorySafetyProof=False, FullSemanticABIProof=False,
        SourceToMachineSemanticProof=False, OriginalTranslationUnitOwnership=False,
        CanonicalProtocolValidated=False, PolicyEquivalence=False,
        Qualification=False, CellContractSatisfied=False, CpuExecution=False, BoardExecution=False,
        GlobalFreezeQualified=False, RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
