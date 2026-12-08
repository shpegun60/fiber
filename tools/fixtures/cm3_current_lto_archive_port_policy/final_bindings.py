"""Pure selected-final bindings; old attribute text needs raw-section equality."""
import hashlib
from pathlib import PureWindowsPath


ORIGINAL_ROLES = ('OriginalMachine', 'OriginalFinal', 'MachineAttributes', 'FinalAttributes')
HELPERS = ('archive_bindings', 'link_audit', 'original_bindings', 'binding_validator')
SHARED = ('SVC_Handler', 'PendSV_Handler', 'fiber_internal_runtime_current_context_slot',
          'fiber_panic', 'fiber_port_scheduler_pick_next_from_pendsv')
UNSHARED = ('fiber_port_context_validate_restore', 'fiber_port_context_validate_save_current',
            'fiber_port_start_first_context')
ORIGIN_FIELDS = ('Name', 'Provider', 'InputSection', 'InputSectionIndex', 'SectionAddress',
    'SectionSize', 'SymbolOffset', 'Size', 'Entry', 'OutputSection', 'OutputSectionIndex',
    'OutputSectionOffset', 'GeneratedMachineOriginBound')
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_NATIVE_RUNTIME_BINDINGS_ONLY'
NONCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'FullABIProof', 'TypedABIProof',
    'FullSemanticABIProof', 'OriginalTranslationUnitOwnership', 'SourceToMachineSemanticProof',
    'OrdinaryTwinInspected', 'LoadTwinEqualityProven', 'ReferenceBindingsInspected',
    'NegativeControlsReused', 'ArchiveExtractionQualified', 'FullInstructionSemantics',
    'OtherGeneratedBodiesProven', 'HostedCIQualified', 'GlobalFreezeQualified',
    'CpuExecution', 'BoardExecution')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-final-bindings: ' + message)


def sha(raw):
    need(type(raw) is bytes, 'immutable bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def original_roles(capture, *, binding):
    """Derive only the actual original attribute providers; no old PASS reuse."""
    need(type(capture) is dict and callable(binding), 'admitted native capture descriptor')
    result, root = capture['Result'], PureWindowsPath(capture['Root'])
    need(result.get('Profile') == 'CM3' and result.get('Mode') == 'O2-lto'
         and result.get('Linkage') == 'archive' and result.get('LTO') is True,
         'fixed original native archive profile')
    links = [row for row in result['Links'] if row.get('Kind') == 'emit-relocs']
    need(len(links) == 1 and type(result['Commands']) is list and len(result['Commands']) == 66,
         'one original emitted link and complete reconstructed commands')
    link, directory = links[0], root / 'emit-relocs'
    machine, final = directory / 'image.elf.ltrans0.ltrans.o', directory / 'image.elf'
    need(link['Machine'] == str(machine) and link['Path'] == str(final), 'original owned ELF roles')
    rows = dict(OriginalMachine=binding(str(machine), link['MachineSha256']),
        OriginalFinal=binding(str(final), link['Sha256']))
    for role, path, index in (('MachineAttributes', machine, 60), ('FinalAttributes', final, 63)):
        command = result['Commands'][index]
        need(command['Argv'] == [str(root / 'toolchain/bin/arm-none-eabi-readelf.exe'),
                                '-hSWsrA', '-lW', str(path)]
             and type(command['Exit']) is int and command['Exit'] == 0
             and command.get('State') == 'TERMINAL' and command.get('Status') == 'PASS'
             and command.get('TimedOut') is False and command.get('Error') is None
             and command.get('ClosingErrors') == [] and command.get('FailurePhase') is None
             and command.get('StdoutCaptured') is True and command.get('StderrCaptured') is True
             and command.get('Cwd') == str(root) and command.get('Label') == 'inspect ' + path.name + '.readelf',
             'actual original readelf producer/' + role)
        name = path.name + '.readelf'
        rows[role] = binding(str(directory / name), link['EntireDirectoryArtifacts'][name])
    need(tuple(rows) == ORIGINAL_ROLES and len({row['Path'].casefold() for row in rows.values()}) == 4,
         'four exact distinct original roles')
    return rows


def attribute_section(elf, *, final):
    need(type(final) is bool and getattr(elf, 'final', None) is final
         and type(getattr(elf, 'data', None)) is bytes and type(getattr(elf, 'sections', None)) is list,
         'actual immutable ELF and fixed machine/final role')
    sections = [section for section in elf.sections if section.name == '.ARM.attributes']
    typed = [section for section in elf.sections if section.header['sh_type'] in ('SHT_ARM_ATTRIBUTES', 0x70000003)]
    need(len(sections) == len(typed) == 1 and sections[0] is typed[0],
         'one ARM attribute section by both name and ELF type')
    section = sections[0]
    h = section.header
    fields = ('sh_type', 'sh_flags', 'sh_addr', 'sh_size', 'sh_link', 'sh_info', 'sh_addralign', 'sh_entsize')
    header = {name: h[name] for name in fields}
    need(header['sh_type'] == 'SHT_ARM_ATTRIBUTES' and header['sh_flags'] == 0
         and all(type(header[name]) is int and header[name] >= 0 for name in fields if name != 'sh_type')
         and header['sh_addr'] == header['sh_link'] == header['sh_info'] == header['sh_entsize'] == 0,
         'non-allocated ARM attribute storage header')
    offset, size, alignment = h['sh_offset'], h['sh_size'], h['sh_addralign']
    need(type(offset) is int and offset >= 52 and size > 0
         and offset + size <= len(elf.data) and alignment > 0 and alignment & (alignment - 1) == 0
         and offset % alignment == 0, 'bounded aligned file-backed attribute extent')
    raw = section.data()
    need(type(raw) is bytes and len(raw) == size and raw == elf.data[offset:offset + size],
         'attribute bytes equal actual immutable ELF slice')
    return dict(Header=header, FileOffset=offset, ElfSha256=sha(elf.data), Sha256=sha(raw)), raw


def inspect(image, core, originals, texts, helpers):
    """Recompute bindings only after transferring exactly equal attribute bytes."""
    need(type(originals) is dict and set(originals) == {'Machine', 'Final'}
         and type(texts) is dict and set(texts) == {'Machine', 'Final'}
         and type(helpers) is dict and set(helpers) == set(HELPERS), 'closed actual inspection inputs')
    transfers, decoded = {}, {}
    for role, final in (('Machine', False), ('Final', True)):
        current = image.final if final else image.prelink
        selected, selected_bytes = attribute_section(current, final=final)
        original, original_bytes = attribute_section(originals[role], final=final)
        need(selected['Header'] == original['Header'] and selected_bytes == original_bytes,
             'exact raw attribute/header equality before text transfer/' + role)
        need(type(texts[role]) is bytes and texts[role] and b'\0' not in texts[role], 'actual readelf text bytes')
        decoded[role] = texts[role].decode('ascii')
        transfers[role] = dict(Selected=selected, Original=original,
            OriginalReadelfSha256=sha(texts[role]), AttributeBytesIdentical=True,
            OnlyAttributeTextTransferred=True, OtherReadelfFieldsTrusted=False)
    proof = helpers['archive_bindings'].inspect(image, core, helpers['link_audit'], helpers['original_bindings'],
        decoded['Final'], emit_relocs=True, machine_attributes_text=decoded['Machine'])
    need(helpers['binding_validator'].require_proof(proof, emit_relocs=True) is proof,
         'unchanged binding validator returns the actual recomputed proof')
    owners = [identity for identity, provider in image.providers.items() if provider.data == image.prelink.data]
    need(len(image.providers) == 2 and len(owners) == 1 and proof['MachineProvider'] == owners[0]
         and proof['StartupProvider'] in image.providers and proof['StartupProvider'] != owners[0],
         'binding providers are exactly current machine and distinct startup')
    need(proof['MachineSha256'] == sha(image.prelink.data) and proof['FinalSha256'] == sha(image.final.data)
         and proof['LinkMapSha256'] == image.link_map_hash
         and proof['StartupSha256'] == sha(image.providers[proof['StartupProvider']].data),
         'binding evidence belongs to own current machine/final/map/startup')
    return dict(Scope=SCOPE, RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True,
        ExactAttributeTransferValidated=True, AttributeTransfers=transfers, BindingProof=proof,
        RequiredCellsSatisfied=0, **dict.fromkeys(NONCLAIMS, False))


def join_origins(roots, proof):
    """Join only the prescribed overlap; first-start is not runtime_start_first."""
    need(type(roots) is list and len(roots) == 3
         and {row['Name'] for row in roots} == {'SVC_Handler', 'PendSV_Handler', 'fiber_port_start_first_context'},
         'three actual native root records')
    origins = {}
    def equal(left, right):
        return all(type(left[key]) is type(right[key]) and left[key] == right[key] for key in ORIGIN_FIELDS)
    for root in roots:
        need(root.get('GeneratedMachineBoundRootPreservation') is True, 'complete own-machine root')
        for row in [root['RootOrigin'], *root['DefinitionOrigins']]:
            name = row['Name']
            current = {key: row[key] for key in ORIGIN_FIELDS}
            need(row['GeneratedMachineOriginBound'] is True
                 and (name not in origins or equal(origins[name], current)), 'consistent repeated transport origin')
            need(row['ProviderSha256'] == proof['MachineSha256']
                 and row['LinkMapSha256'] == proof['LinkMapSha256'], 'transport owns exact binding machine/map')
            origins[name] = current
    need(set(origins) == set(SHARED) | set(UNSHARED), 'complete fixed transport origin catalog')
    bindings = dict(proof['MandatoryDefinitions'])
    consumers = {row['Name']: row for row in proof['AdditionalConsumerOrigins']}
    need(len(bindings) == 30 and len(consumers) == 3 and not set(bindings).intersection(consumers),
         'distinct complete binding origin catalog')
    bindings.update(consumers)
    need(set(origins).intersection(bindings) == set(SHARED), 'exact prescribed shared origin set')
    rows = []
    for name in SHARED:
        bound = {key: bindings[name][key] for key in ORIGIN_FIELDS}
        need(equal(bound, origins[name]), 'exact shared selected-final origin/' + name)
        rows.append(bound)
    return dict(SharedBindingOriginsValidated=True, SharedOriginCount=5, Origins=rows,
        UnsharedTransportOrigins=list(UNSHARED), OtherTransportBindingsProven=False,
        CalleePreservationProven=False, FullABIProof=False, RequiredCellsSatisfied=0)
