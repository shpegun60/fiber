"""Pure native CM3 archive link-contract and selected runtime bindings.

The caller authenticates the raw FinalImage, frozen helper modules, archive
recipe and input closure. No file access, loading, execution or direct verdict
delegation occurs here. Invoke separately on each own-machine final twin.
"""
import hashlib
import re
import struct


STATUS = 'CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED'
SCOPE = 'NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_RUNTIME_BINDINGS_ONLY'
LINK_STATUS = 'CM3-LTO-ARCHIVE-LINK-CONTRACT-PASS-NOT-QUALIFIED'
LINK_SCOPE = 'NATIVE_CM3_O2_LTO_ARCHIVE_FINAL_LINK_CONTRACT_ONLY'


class Rejected(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Rejected('REJECT:CM3-LTO-ARCHIVE-RUNTIME-BINDINGS:' + message)


def _sha(raw):
    need(type(raw) is bytes, 'immutable ELF bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def _link_contract(image, link_audit, attributes_text, *, emit_relocs, machine_attributes_text):
    """Recompute the frozen audit body using its unchanged low-level predicates."""
    link_audit.need(type(emit_relocs) is bool and getattr(image, 'float_abi', None) == 'soft',
                    'literal twin selector and soft core reader')
    machine, final = image.prelink, image.final
    headers = dict(Machine=link_audit._header(machine, False), Final=link_audit._header(final, True))
    attributes = dict(Machine=link_audit._attributes(machine_attributes_text),
                      Final=link_audit._attributes(attributes_text))
    link_audit.need(type(image.providers) is dict and len(image.providers) == 2 and type(image.placements) is dict,
                    'one generated machine and one startup provider with captured map placements')
    link_audit.need(type(image.link_map_hash) is str and re.fullmatch(r'[A-F0-9]{64}', image.link_map_hash) is not None,
                    'authenticated link-map hash required')
    owners = []
    for identity, provider in image.providers.items():
        link_audit.need(type(identity) is str and identity, 'literal original provider identity')
        link_audit._header(provider, False)
        if provider.data == machine.data:
            owners.append(identity)
    link_audit.need(len(owners) == 1, 'unique actual generated-machine provider')
    machine_owner = owners[0]
    startup_owner = next(identity for identity in image.providers if identity != machine_owner)
    link_audit._surface(machine)
    link_audit._surface(final)
    link_audit.need(emit_relocs or not final.relocations, 'ordinary twin must not retain applied REL metadata')

    class Inputs:
        pass

    model = Inputs()
    model.prelink, model.final, model.providers, model.placements = machine, final, image.providers, image.placements
    model._contract_machine_owner = machine_owner
    definitions = {}
    for name in (*link_audit.PUBLIC, *link_audit.FORWARD, 'SVC_Handler', 'PendSV_Handler', 'pilot_fault'):
        definitions[name] = link_audit._bound(model, name, 'STT_FUNC', ('STB_GLOBAL',), machine_owner)
    definitions['Reset_Handler'] = link_audit._bound(model, 'Reset_Handler', 'STT_FUNC', ('STB_GLOBAL',), startup_owner)
    definitions['fiber_panic'] = link_audit._bound(model, 'fiber_panic', 'STT_FUNC', ('STB_GLOBAL',), machine_owner)
    for name in (link_audit.ANCHOR, link_audit.PRIVATE, link_audit.STORAGE):
        bindings = ('STB_LOCAL',) if name == link_audit.ANCHOR else ('STB_GLOBAL',)
        definitions[name] = link_audit._bound(model, name, 'STT_OBJECT', bindings, machine_owner, 1)
        link_audit.need(link_audit._readonly(model, definitions[name], 1) == (b'\x01', b'\x01'),
                        'one-byte ABI/cohort identity value')
    definitions[link_audit.SLOT] = link_audit._bound(model, link_audit.SLOT, 'STT_OBJECT', ('STB_LOCAL',), machine_owner, 4)
    slot = definitions[link_audit.SLOT]
    link_audit.need(slot['InputSection'] == link_audit.SLOT_SECTION and slot['SectionSize'] == 4 and slot['SymbolOffset'] == 0
                    and slot['OutputSection'] == '.bss' and slot['Entry'] % 4 == 0,
                    'dedicated four-byte input slot and mapped final BSS role')
    for elf, row in ((machine, slot['Original']), (final, slot['Final'])):
        h = elf.sections[row['section']].header
        link_audit.need(h.sh_type == 'SHT_NOBITS' and h.sh_flags & 7 == 3 and row['value'] % 4 == 0, 'zero-fill slot storage')
    for index, name in enumerate(link_audit.EXPECTATIONS):
        definitions[name] = link_audit._bound(model, name, 'STT_OBJECT', ('STB_LOCAL', 'STB_GLOBAL'), machine_owner, 4)
        value = definitions[name]
        link_audit.need(value['InputSection'] == value['OutputSection'] == link_audit.EXPECTATION_SECTION
                        and value['SymbolOffset'] == 4 * index, 'exact original expectation object offset')
        link_audit._readonly(model, value, 4)
    definitions['pilot_context_roots'] = link_audit._bound(model, 'pilot_context_roots', 'STT_OBJECT', ('STB_GLOBAL',), machine_owner, 20)
    link_audit.need(definitions['pilot_context_roots']['InputSection'] == definitions['pilot_context_roots']['OutputSection'] == '.pilot_roots'
                    and definitions['pilot_context_roots']['SymbolOffset'] == 0, 'complete five-function consumer pointer array')
    link_audit._readonly(model, definitions['pilot_context_roots'], 20)
    tables = [link_audit._table(model, link_audit.EXPECTATION_SECTION, (link_audit.STORAGE, link_audit.PRIVATE),
                               definitions, emit_relocs, machine_owner),
              link_audit._table(model, '.pilot_roots', link_audit.PUBLIC, definitions, emit_relocs, machine_owner)]
    definitions['pilot_vectors'] = link_audit._bound(model, 'pilot_vectors', 'STT_OBJECT', ('STB_GLOBAL',), startup_owner, 1024)
    vector = definitions['pilot_vectors']
    link_audit.need(vector['InputSection'] == vector['OutputSection'] == '.isr_vector' and vector['SymbolOffset'] == 0
                    and vector['Entry'] == 0 and vector['SectionSize'] == 1024, 'whole startup vector placement at zero')
    _, vector_bytes = link_audit._readonly(model, vector, 1024)
    vector_index, vector_section = link_audit._section(final, '.isr_vector')
    link_audit.need(vector_section.header.sh_size == 1024 and vector_section.header.sh_addralign == 1024,
                    'fixed 256-word vector extent/alignment')
    expected = [definitions['pilot_fault']['Final']['value']] * 256
    expected[0] = 0x20010000
    for index in (7, 8, 9, 10, 13):
        expected[index] = 0
    for index, name in ((1, 'Reset_Handler'), (11, 'SVC_Handler'), (14, 'PendSV_Handler')):
        expected[index] = definitions[name]['Final']['value']
    link_audit.need(list(struct.unpack('<256I', vector_bytes)) == expected
                    and headers['Final']['Entry'] == definitions['Reset_Handler']['Final']['value'],
                    'exact strong-handler vector template and entry/MSP')
    return dict(Status=LINK_STATUS, Scope=LINK_SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        EmitRelocs=emit_relocs, FinalLinkContractValidated=True, Headers=headers, Attributes=attributes,
        Symbols=definitions, PointerTables=tables, LinkMapSha256=image.link_map_hash,
        Vectors=dict(Name='pilot_vectors', SectionIndex=vector_index, Address=0, Words=256, InitialMsp=expected[0],
                     Entry=headers['Final']['Entry'], Bytes=vector_bytes.hex(), StrongSlots=[1, 11, 14],
                     ZeroSlots=[7, 8, 9, 10, 13], DefaultFaultEntries=247, OriginalVectorRelocationsAudited=False),
        OriginalPointerRelocations=7, AppliedPointerRelocations=7 if emit_relocs else 0,
        Qualification=False, FullABIProof=False, SourceIRProof=False, SourceToMachineSemanticProof=False,
        OriginalTranslationUnitOwnership=False, CanonicalProtocolValidated=False, InstructionEquivalence=False,
        PolicyEquivalence=False, FinalReferenceParity=False, CompleteObjectProof=False, KernelRuntimeProof=False,
        CpuExecution=False, BoardExecution=False, GlobalFreezeQualified=False, RequiredCellSatisfied=False, RequiredCellsSatisfied=0)


def inspect(image, core, link_audit, original_bindings, attributes_text, *, emit_relocs=True, machine_attributes_text=None):
    """Recompute one archive twin's contract and selected raw reference roles."""
    need(type(emit_relocs) is bool, 'literal emitted-relocation selector')
    proof = _link_contract(image, link_audit, attributes_text, emit_relocs=emit_relocs,
                           machine_attributes_text=machine_attributes_text)
    need(type(proof['Symbols']) is dict and len(proof['Symbols']) == 26
         and not set(original_bindings.REVERSE).intersection(proof['Symbols']),
         '26 frozen definitions plus four new reverse providers')
    bindings = original_bindings.Bindings(image, core, link_audit, proof, emit_relocs)
    reverse = bindings.reverse_references()
    cold = [bindings.cold_read(name) for name in original_bindings.COLD]
    vectors = bindings.vectors()
    need(len(reverse) == 5 and len(cold) == 2 and len(vectors) == 3
         and len(bindings.used_applied) == (10 if emit_relocs else 0), 'ten selected original/applied binding roles')
    mandatory = dict(proof['Symbols'], **{name: bindings.definitions[name] for name in original_bindings.REVERSE})
    consumers = [bindings.definitions[name] for name in dict.fromkeys(row[0] for row in original_bindings.REFERENCES)
                 if name not in mandatory]
    need(len(mandatory) == 30 and len(consumers) == 3, 'distinct mandatory surface and additional consumer extents')
    return dict(Status=STATUS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', EmitRelocs=emit_relocs,
        RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True, LinkContract=proof,
        MandatoryDefinitions=mandatory, MandatoryDefinitionCount=30,
        AdditionalConsumerOrigins=consumers, AdditionalConsumerCount=3,
        ForwardProviders=[proof['Symbols'][name] for name in original_bindings.FORWARD], ForwardProviderCount=8,
        ReverseProviders=[bindings.definitions[name] for name in original_bindings.REVERSE], ReverseProviderCount=4,
        ReverseReferences=reverse, ReverseReferenceCount=5, ReverseBLReferences=4, TaskReturnABS32References=1,
        ColdAnchorReads=cold, ColdAnchorReadCount=2, StartupVectors=vectors, StartupVectorReferenceCount=3,
        OriginalBindingRelocations=10, AppliedBindingRelocations=10 if emit_relocs else 0,
        OriginalPointerRelocations=7, AppliedPointerRelocations=7 if emit_relocs else 0,
        AnchorDefinition=proof['Symbols'][original_bindings.ANCHOR], MachineProvider=bindings.machine_owner,
        StartupProvider=bindings.startup_owner, MachineSha256=_sha(image.prelink.data),
        FinalSha256=_sha(image.final.data), StartupSha256=_sha(image.providers[bindings.startup_owner].data),
        LinkMapSha256=image.link_map_hash, OriginalStartupVectorRelocationsAudited=True,
        AllStartupVectorRelocationsAudited=False, OtherReverseConsumersAudited=False, CallerBodySemanticsProven=False,
        CalleeRegisterPreservationProven=False, ControlFlowOrDominanceProven=False,
        Qualification=False, TypedABIProof=False, FullABIProof=False, FullSemanticABIProof=False,
        SourceIRProof=False, SourceToMachineSemanticProof=False, OriginalTranslationUnitOwnership=False,
        CanonicalProtocolValidated=False, InstructionEquivalence=False, PolicyEquivalence=False,
        FinalReferenceParity=False, CompleteObjectProof=False, KernelRuntimeProof=False,
        CpuExecution=False, BoardExecution=False, GlobalFreezeQualified=False,
        ArchiveExtraction=False, ArchiveExtractionQualified=False, WeakAliasPrecedenceProven=False,
        RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
