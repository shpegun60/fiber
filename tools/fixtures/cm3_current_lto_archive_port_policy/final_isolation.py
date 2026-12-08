"""Pure same-selected-final slot proof; no admission, I/O or inherited verdict."""
import hashlib
from pathlib import PureWindowsPath


SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_SECTION_MEDIATED_SLOT_ONLY'
HELPERS = ('archive_slot', 'slot_core', 'slot_validator')
PORT_SOURCE = 'fiber/port/ARM_CM3/fiber_port.c'
SLOT = 'fiber_internal_runtime_current_context_slot'
COMMON = ('fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_context_configuration_is_open',
    'fiber_internal_runtime_select_scheduler_candidate',
    'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'ctxrt_v1_set_dispatcher')
SHARED = (SLOT, 'fiber_internal_runtime_select_scheduler_candidate',
    'fiber_internal_runtime_require_current_context', 'ctxrt_v1_set_dispatcher',
    'fiber_internal_runtime_publish_current_context')
UNSHARED = ('fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_context_configuration_is_open')
ORIGIN_FIELDS = ('Name', 'Provider', 'Original', 'Final', 'Size', 'SymbolOffset',
    'Entry', 'InputSection', 'InputSectionIndex', 'OutputSectionIndex',
    'OutputSectionOffset', 'SectionAddress', 'SectionSize')
NONCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'CommonSourceOwnershipValidated',
    'CpuFreeCommonCompilationReused', 'AttributeEffectsProven', 'CompleteHandlerBodiesValidated',
    'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof', 'FullABIProof',
    'FullSemanticABIProof', 'OriginalTranslationUnitOwnership', 'SourceToMachineSemanticProof',
    'OrdinaryTwinInspected', 'LoadTwinEqualityProven', 'ReferenceSlotIsolationProven',
    'NegativeControlsReused', 'FinalReferenceParity', 'HostedCIQualified',
    'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-final-isolation: ' + message)


def sha(raw):
    need(type(raw) is bytes, 'literal immutable input bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def role_bindings(bundle, captures, *, binding, require_policy):
    """Derive the source and actual machine-producing assembly, not overrides."""
    policy = bundle['Result']
    need(require_policy(policy) is None, 'unchanged policy authority')
    native = captures['Native']['Result']
    need(policy['PositiveSources'] == native['Sources'] and len(native['Sources']) == 9,
         'same nine captured source providers')
    source = native['Sources'][3]
    port = binding(source['Source'], source['SourceSha256'])
    need(PureWindowsPath(port['Path']).as_posix().endswith('/source/' + PORT_SOURCE)
         and policy['SelectedSourceHashes'][PORT_SOURCE] == port['Sha256'],
         'actual selected CM3 runtime source')
    directory = PureWindowsPath(str(bundle['Root'])) / 'final-supported'
    final, worker = policy['FinalLink'], policy['FinalLink']['ActualWorker']
    assembly = directory / 'image.elf.ltrans0.ltrans.s'
    machine = directory / 'image.elf.ltrans0.ltrans.o'
    need(final['Path'] == str(directory / 'image.elf') and worker['Machine'] == str(machine)
         and worker['Execution']['CompilerReportedWorkerExecutionVerified'] is True,
         'actual selected final worker, not old or alternative assembly')
    argv = worker['Execution']['Assembler']['Argv']
    need(type(argv) is list and argv.count('-o') == 1
         and argv[-3:] == ['-o', str(machine), str(assembly)],
         'compiler-reported assembler consumes exact selected assembly')
    row = binding(str(assembly), bundle['Artifacts']['final-supported/' + assembly.name])
    need(port['Path'].casefold() != row['Path'].casefold(), 'distinct source/assembly roles')
    return dict(PortSource=port, GeneratedAssembly=row)


def same(left, right):
    """Preserve raw symbol types too; Python bool/int equality is insufficient."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(same(left[key], right[key]) for key in left)
    if type(left) is list:
        return len(left) == len(right) and all(same(a, b) for a, b in zip(left, right))
    return left == right


def join_origins(proof, bindings):
    need(type(proof) is dict and type(bindings) is dict
         and type(proof.get('CommonBodies')) is list
         and [row['Name'] for row in proof['CommonBodies']] == list(COMMON),
         'six fixed complete common-body origins')
    origins = {SLOT: proof['SlotOrigin']}
    for row in proof['CommonBodies']:
        need(row.get('CompleteBodyValidated') is True and row['Origin']['Name'] == row['Name'],
             'actual complete common-body origin')
        origins[row['Name']] = row['Origin']
    mandatory = bindings['MandatoryDefinitions']
    consumers = bindings['AdditionalConsumerOrigins']
    need(type(mandatory) is dict and len(mandatory) == 30 and type(consumers) is list
         and len(consumers) == 3 and len({row['Name'] for row in consumers}) == 3
         and not set(mandatory).intersection(row['Name'] for row in consumers),
         'complete disjoint same-final binding catalog')
    bound = dict(mandatory, **{row['Name']: row for row in consumers})
    need(set(origins).intersection(bound) == set(SHARED), 'exact five overlapping isolation origins')
    rows = []
    for name in SHARED:
        actual = {key: origins[name][key] for key in ORIGIN_FIELDS}
        expected = {key: bound[name][key] for key in ORIGIN_FIELDS}
        need(bound[name]['GeneratedMachineOriginBound'] is True and same(actual, expected),
             'exact machine/map-bound isolation origin/' + name)
        rows.append(actual)
    need(all(proof[field] == bindings[field] for field in
         ('MachineSha256', 'FinalSha256', 'LinkMapSha256')), 'same actual machine/final/map')
    return dict(SharedIsolationOriginsValidated=True, SharedOriginCount=5, Origins=rows,
        UnsharedCommonOrigins=list(UNSHARED), OtherBindingOriginsProven=False,
        RequiredCellsSatisfied=0)


def inspect(source, assembly, image, core, binding_proof, helpers):
    need(type(helpers) is dict and set(helpers) == set(HELPERS), 'exact authenticated isolation helpers')
    source_sha, assembly_sha = sha(source), sha(assembly)
    proof = helpers['archive_slot'].inspect(source, assembly, image, core,
        slot_core=helpers['slot_core'], emit_relocs=True)
    need(helpers['slot_validator'].require_slot_result(proof) is None,
         'unchanged slot validator must reject by exception')
    need(proof['SourceSha256'] == source_sha and proof['AssemblySha256'] == assembly_sha
         and proof['MachineSha256'] == sha(image.prelink.data)
         and proof['FinalSha256'] == sha(image.final.data)
         and proof['LinkMapSha256'] == image.link_map_hash,
         'slot evidence belongs to actual selected source/assembly/machine/final/map')
    joined = join_origins(proof, binding_proof)
    return dict(Scope=SCOPE, SlotIsolationValidated=True, SameFinalBindingOriginsValidated=True,
        SlotProof=proof, BindingOriginJoin=joined, RequiredCellsSatisfied=0,
        **dict.fromkeys(NONCLAIMS, False))
