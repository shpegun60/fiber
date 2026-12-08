"""Current CM3 archive CPU-free common recompilation and bounded slot isolation."""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-LTO-ARCHIVE-ISOLATION-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_CPU_FREE_COMMON_AND_SLOT_ISOLATION_ONLY'
SLOT_PASS = 'CM3-LTO-ARCHIVE-SLOT-ISOLATION-PASS-NOT-QUALIFIED'
SLOT_SCOPE = 'NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_SECTION_MEDIATED_SLOT_ACCESSES_ONLY'
ARCHIVE_SCOPE = 'NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_COMMON_PAYLOAD_SUBSTITUTION_BYTES_ONLY'
PINS = {
    'links': ('tools/fixtures/cm3_current_lto_archive_links/controls.py',
        '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'isolation': ('tools/fixtures/cm3_lto_isolation/isolation.py',
        '6EC1242D0ABBB120E2D684B30389B81043A67D267DE6F01F63F400FEC3E76524'),
    'slot_core': ('tools/fixtures/cm3_lto_isolation/slot.py',
        '669F294A622B076984E36F6FA9C73235BD0D3F778AA4A36F496051D49DE822B3'),
    'ownership': ('tools/fixtures/cm0_final_cell/ownership.py',
        'F9971A707BC30FFA7AF0B816570ED476B2965F24369BC7A747C18784E5B0A552'),
    'archive_base': ('tools/fixtures/cm3_current_lto_archive_links/archive.py',
        'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'archive_parser': ('tools/fixtures/cm3_lto_archive/probe.py',
        'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'archive': ('tools/fixtures/cm3_current_lto_archive_isolation/archive.py',
        '14AB7DDA25AE2EC896D832E6704EFF2B4CF11F6579767AE0C7ED8440D7E77584'),
    'slot': ('tools/fixtures/cm3_current_lto_archive_isolation/slot.py',
        '22643A59A99E870C9E4133A84A10EC96070CC8D86C0DBCBCDACB5D5C8CD5D7E4'),
}
COMMON = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c')
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
PHASES = ('CpuFreeCommonValidated', 'SourceOwnershipValidated', 'ArchiveReplacementValidated',
    'WholeSlotAccessIsolation', 'PositiveLinkRevalidated', 'InputClosureVerified', 'OutputSealVerified')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'RequiredCellSatisfied', 'FullABIProof',
    'FullSemanticABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'PolicyEquivalence', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified',
    'TypedDeclarationProbesValidated', 'FiveLinkControlsValidated', 'RawIRIdentityClaim',
    'CompleteHandlerBodiesValidated', 'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof')
ARCHIVE_FLAGS = ('OriginalPayloadsBound', 'CommonPayloadsBound', 'RuntimePayloadsPreserved', 'IndexRowsIdentical')
SLOT_NONCLAIMS = ('CommonSourceOwnershipValidated', 'CompleteHandlerBodiesValidated',
    'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof', 'FullSemanticABIProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'Qualification',
    'CellContractSatisfied', 'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'RequiredCellSatisfied',
    'CanonicalProtocolValidated', 'PolicyEquivalence')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-isolation: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def digest(value):
    return type(value) is str and re.fullmatch('[A-F0-9]{64}', value) is not None


@contextlib.contextmanager
def no_process(phase):
    prefix = 'archive isolation ' + phase + ' cannot execute '
    with patch('subprocess.Popen', side_effect=AssertionError(prefix + 'processes')), \
            patch('os.system', side_effect=AssertionError(prefix + 'shell commands')):
        yield


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def command_plan():
    return tuple(label for name in COMMON for label in (
        'discover isolated ' + Path(name).stem, 'compile isolated ' + Path(name).stem,
        'inspect slim ' + Path(name).stem)) + ('create isolated-common archive',
        'link isolated-common', 'link isolated-common-emit', 'disassemble isolated-common-emit')


def commands_pass(commands):
    return (type(commands) is list and len(commands) == 13
        and all(type(row) is dict for row in commands)
        and tuple(row.get('Label') for row in commands) == command_plan()
        and all(row.get('State') == 'TERMINAL' and row.get('Status') == 'PASS'
            and type(row.get('Exit')) is int and row['Exit'] == 0
            and type(row.get('ExpectedExit')) is int and row['ExpectedExit'] == 0
            and row.get('TimedOut') is False and not row.get('JournalErrors') for row in commands))


def require_archive_result(proof):
    need(type(proof) is dict and proof.get('Scope') == ARCHIVE_SCOPE and proof.get('Linkage') == 'archive'
         and proof.get('ExpectedProfile') == 'CM3' and proof.get('ExpectedMode') == 'O2-lto'
         and all(proof.get(name) is True for name in ARCHIVE_FLAGS), 'pure common archive payload/index facts')
    need(type(proof.get('RequiredCellsSatisfied')) is int and proof['RequiredCellsSatisfied'] == 0
         and all(proof.get(name) is False for name in ('Qualification', 'RequiredCellSatisfied',
             'ArchiveExtraction', 'ArchiveExtractionQualified', 'IndexDefinesPayloadSymbolsProven',
             'ProviderObjectIdentityProven', 'SlimIRProven', 'IsolationCompilationProven',
             'FinalLinkRevalidated', 'SourceBodyIsolationProven', 'GeneratedSlotIsolationProven')),
         'archive byte facts cannot qualify or prove code')
    need(type(proof.get('Members')) is list and len(proof['Members']) == 6
         and [row.get('Name') for row in proof['Members']] == list(MEMBERS), 'six ordered replacement members')
    for side in ('OriginalArchive', 'ReplacementArchive'):
        facts = proof.get(side)
        need(type(facts) is dict and facts.get('Format') == 'GNU-ar-regular-32bit-index'
             and facts.get('DeterministicHeaderMetadata') is True and digest(facts.get('Sha256'))
             and type(facts.get('Members')) is list and len(facts['Members']) == 6
             and [row.get('Name') for row in facts['Members']] == list(MEMBERS)
             and type(facts.get('Index')) is list and facts['Index'], 'complete own raw archive facts')
    old, new = proof['OriginalArchive'], proof['ReplacementArchive']
    pairs = lambda facts: [(row['Name'], row['Member']) for row in facts['Index']]
    need(pairs(old) == pairs(new)
         and proof.get('IndexRows') == [dict(Name=name, Member=member) for name, member in pairs(old)],
         'all raw index symbol/member pairs preserved')
    for index, row in enumerate(proof['Members']):
        need(type(row.get('Ordinal')) is int and row['Ordinal'] == index
             and row.get('Role') == ('common' if index < 3 else 'runtime')
             and digest(row.get('OriginalSha256')) and digest(row.get('ReplacementSha256'))
             and row['OriginalSha256'] == old['Members'][index]['Sha256']
             and row['ReplacementSha256'] == new['Members'][index]['Sha256'], 'member/raw payload identities')
        if index >= 3:
            need(row['OriginalSha256'] == row['ReplacementSha256'] and row.get('PayloadChanged') is False,
                 'three unchanged runtime payloads')


def require_slot_result(proof):
    need(type(proof) is dict and proof.get('Status') == SLOT_PASS and proof.get('Scope') == SLOT_SCOPE
         and proof.get('Profile') == 'CM3' and proof.get('Mode') == 'O2-lto'
         and proof.get('Linkage') == 'archive' and proof.get('EmitRelocs') is True, 'archive slot leaf disposition')
    need(all(proof.get(name) is True for name in ('SlotIsolationValidated', 'RawSectionSymbolsPreserved',
         'AllSectionMediatedSlotReferencesValidated', 'StateOffsetsBound')), 'complete section-mediated slot proof')
    layout = proof.get('StateLayout')
    need(type(layout) is dict and type(layout.get('Base')) is dict
         and type(layout.get('Offsets')) is dict and set(layout['Offsets']) == {'Closed', 'FirstSelection', 'User'}
         and type(layout.get('Objects')) is dict and set(layout['Objects']) == set(layout['Offsets']),
         'complete named state layout bindings')
    offsets = layout['Offsets']
    need(all(type(value) is int and 0 < value < 128 and value % 4 == 0 for value in offsets.values())
         and len(set(offsets.values())) == 3, 'distinct bounded state displacements')
    base = layout['Base']
    need(type(base.get('SymbolOffset')) is int and type(base.get('Entry')) is int, 'state base origin')
    for name, offset in offsets.items():
        origin = layout['Objects'][name]
        need(type(origin) is dict and type(origin.get('Size')) is int and origin['Size'] == 4
             and type(origin.get('SymbolOffset')) is int and type(origin.get('Entry')) is int
             and origin['SymbolOffset'] - base['SymbolOffset'] == origin['Entry'] - base['Entry'] == offset,
             'state object machine/final displacement binding')
    for field, count in (('HandlerLoadPairs', 2), ('ClosedCommonBodies', 6), ('CommonLoads', 5),
            ('CommonStores', 1), ('SlotReferences', 8), ('AppliedSlotReferences', 8), ('RequiredCellsSatisfied', 0)):
        need(type(proof.get(field)) is int and proof[field] == count, 'literal slot count: ' + field)
    need(proof.get('Publisher') == 'fiber_internal_runtime_publish_current_context'
         and all(digest(proof.get(name)) for name in ('SourceSha256', 'AssemblySha256', 'MachineSha256',
             'FinalSha256', 'LinkMapSha256')) and all(proof.get(name) is False for name in SLOT_NONCLAIMS),
         'bounded own-machine slot identities/nonclaims')
    need(type(proof.get('HandlerLoads')) is list and len(proof['HandlerLoads']) == 2
         and type(proof.get('CommonBodies')) is list and len(proof['CommonBodies']) == 6
         and all(type(row) is dict and row.get('CompleteBodyValidated') is True
             and digest(row.get('MachineBodySha256')) and digest(row.get('FinalBodySha256'))
             for row in proof['CommonBodies']), 'two handler pairs and six closed common bodies')


def require_report(report):
    need(type(report) is dict, 'literal isolation report')
    exact = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, FreshLinksExecuted=2,
        FreshCommonCompilations=3, FreshArchivesCreated=1, IntendedLinkRejects=0,
        RequiredCellCount=2774, RequiredCellsSatisfied=0, BacklogCount=26)
    for field, value in exact.items():
        need(type(report.get(field)) is type(value) and report[field] == value, 'exact report field: ' + field)
    need(all(report.get(name) is True for name in PHASES)
         and report.get('FrozenEvidenceRecordsValidated') is True, 'complete isolation phases')
    need(all(report.get(name) is False for name in NONCLAIMS), 'no stronger component claims')
    need('Error' in report and report['Error'] is None and 'PrimaryError' in report
         and report['PrimaryError'] is None and report.get('ClosingErrors') == [], 'no primary or closing errors')
    need(report.get('WholeSlotAccessIsolationScope') == 'SECTION_MEDIATED_CURRENT_CM3_O2_LTO_ARCHIVE_ONLY'
         and report.get('EmitLinkDelta') == ['-Wl,--emit-relocs'], 'bounded slot scope and only emit delta')
    need(type(report.get('ScopeBacklog')) is list and len(report['ScopeBacklog']) == 26,
         'complete admitted backlog retained')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities),
         'complete nonempty input hash/physical key coverage')
    for path, value in hashes.items():
        need(type(path) is str and path and digest(value), 'input path/SHA-256 encoding')
        identity = identities[path]
        need(type(identity) is list and len(identity) == 4
             and all(type(value) is int and value >= 0 for value in identity) and identity[2] > 0,
             'literal physical input tuple')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] == len(hashes)
         and digest(report.get('CommandsSha256')) and commands_pass(report.get('Commands')),
         'exact closing count and thirteen terminal commands')
    rows = report.get('IsolatedCommon')
    need(type(rows) is list and len(rows) == 3, 'three fresh common compilations')
    for index, row in enumerate(rows):
        need(type(row) is dict and type(row.get('TemplateIndex')) is int and row['TemplateIndex'] == index
             and type(row.get('Source')) is str and row['Source'].replace('\\', '/').endswith('/' + COMMON[index])
             and digest(row.get('SourceSha256')) and digest(row.get('ObjectSha256'))
             and hashes.get(row['Source']) == row['SourceSha256'] and hashes.get(row.get('Object')) == row['ObjectSha256']
             and all(row.get(name) is True for name in ('CompileDependenciesVerified', 'ForcedMainHeaderRemoved',
                 'CmsisAndSelectedPortIncludesRemoved')) and row.get('RawIRIdentityClaim') is False
             and row.get('SourceToMachineSemanticProof') is False, 'isolated source/object/dependency binding')
        need(row.get('CommandIndices') == list(range(index * 3, index * 3 + 3))
             and all(type(value) is int for value in row['CommandIndices']), 'three own compile roles')
        need(type(row.get('SlimIR')) is dict and row['SlimIR'].get('SlimIR') is True
             and row['SlimIR'].get('Object') == row['Object'] and row['SlimIR'].get('Sha256') == row['ObjectSha256'],
             'actual fresh slim IR')
        for field in ('OriginalCompileFlags', 'CompileFlags'):
            flags = row.get(field)
            need(type(flags) is list and all(type(flag) is str for flag in flags)
                 and flags.count('-O2') == flags.count('-flto') == flags.count('-fno-fat-lto-objects') == 1,
                 'preserved O2 slim LTO flags')
        dependencies = row.get('Dependencies')
        need(type(dependencies) is list and dependencies and row.get('DiscoveryDependencies') == dependencies
             and all(type(item) is dict and hashes.get(item.get('Path')) == item.get('Sha256')
                 and digest(item.get('Sha256')) for item in dependencies), 'same-attempt closed discovery/actual dependencies')
    ownership = report.get('SourceOwnership')
    need(type(ownership) is dict and ownership.get('Status') == 'PASS' and ownership.get('SourceFactsOnly') is True
         and ownership.get('CanonicalPrivateStorageDeclarations') is True
         and ownership.get('RuntimeSourceManifestMatched') is True, 'fixed source ownership predicates')
    archive = report.get('IsolatedArchive')
    need(type(archive) is dict and archive.get('ReplacementValidated') is True
         and hashes.get(archive.get('Path')) == archive.get('Sha256') and digest(archive.get('Sha256')),
         'fresh archived replacement identity')
    require_archive_result(archive['Evidence'])
    need(archive['Evidence']['ReplacementArchive']['Sha256'] == archive['Sha256']
         and hashes.get(archive.get('Original')) == archive['Evidence']['OriginalArchive']['Sha256'],
         'both raw archives enrolled')
    need([row['ReplacementSha256'] for row in archive['Evidence']['Members'][:3]]
         == [row['ObjectSha256'] for row in rows], 'archive binds all three fresh compiled payloads')
    positive = report.get('PositiveSources')
    need(type(positive) is list and len(positive) == 9
         and all(type(row) is dict and type(row.get('Object')) is str and digest(row.get('ObjectSha256'))
             and hashes.get(row['Object']) == row['ObjectSha256'] for row in positive)
         and len({row['Object'] for row in positive}) == 9, 'nine distinct admitted original object bindings')
    expected_inputs = [dict(Path=positive[index]['Object'], Sha256=positive[index]['ObjectSha256'])
        for index in (8, 7, 6)] + [dict(Path=archive['Path'], Sha256=archive['Sha256'])]
    links = report.get('IsolatedLinks')
    need(type(links) is list and [row.get('Kind') for row in links] == ['ordinary', 'emit-relocs'], 'two fresh archive links')
    for row in links:
        consumed = row.get('ConsumedInputs')
        need(type(consumed) is list and consumed == expected_inputs
             and all(type(item) is dict and hashes.get(item.get('Path')) == item.get('Sha256')
                 and digest(item.get('Sha256')) for item in consumed),
             'exact original startup8/application7/expectation6/fresh archive path/hash order')
        need(type(row.get('ExtractionRows')) is list and len(row['ExtractionRows']) == 6
             and all(type(item) is dict for item in row['ExtractionRows']), 'six actual map extraction records per link')
        for path, field in (('Path', 'Sha256'), ('Map', 'MapSha256'), ('Machine', 'MachineSha256')):
            need(hashes.get(row.get(path)) == row.get(field) and digest(row.get(field)), 'own link/map/machine hash')
    need(links[0]['ConsumedInputs'] == links[1]['ConsumedInputs'], 'ordinary/emitted identical archive input surface')
    slots = report.get('SlotProofs')
    need(type(slots) is list and [row.get('Kind') for row in slots] == ['Original', 'Isolated'], 'both emit twins checked independently')
    for row in slots:
        proof = row['Proof']
        require_slot_result(proof)
        for path, field in (('Source', 'SourceSha256'), ('Assembly', 'AssemblySha256'), ('Machine', 'MachineSha256'),
                ('Final', 'FinalSha256'), ('Map', 'LinkMapSha256')):
            need(hashes.get(row.get(path)) == proof[field], 'slot proof binds its actually examined role: ' + path)
        need(row.get('ProviderObjects') == [row['Machine'], row.get('Startup')]
             and row.get('Startup') == positive[8]['Object']
             and row.get('OwnMachineExamined') is True and row.get('RootProofTransferredByEquality') is False,
             'actual machine and startup provider provenance')
    need(slots[1]['Machine'] == links[1]['Machine'] and slots[1]['Final'] == links[1]['Path']
         and slots[1]['Map'] == links[1]['Map'], 'isolated slot proof uses isolated emitted machine')
    comparisons = report.get('LoadImageComparisons')
    need(type(comparisons) is dict and set(comparisons) == {'OriginalToIsolated', 'IsolatedTwins', 'OriginalTwins'}
         and all(type(row) is dict and row.get('Identical') is True and type(row.get('Segments')) is list
             and row['Segments'] for row in comparisons.values()), 'three bounded actual load-image comparisons')


def succeeded(report):
    try:
        require_report(report)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return False
    return True


def force_failure(suite):
    suite.report.update(Status='FAIL', FrozenEvidenceRecordsValidated=False,
        **dict.fromkeys((*PHASES, *NONCLAIMS), False))
    suite._isolation_done = False


def revoke_failure(suite, error):
    with no_process('recovery'):
        force_failure(suite)
        original = suite._failure
        def guarded(failure):
            try:
                original(failure)
            finally:
                force_failure(suite)
        try:
            with patch.object(suite, '_failure', guarded):
                suite.modules['recovery'].revoke_failure(suite, error)
        finally:
            force_failure(suite)


def suite_type(base):
    class Suite(base):
        def __init__(self, args, admitted, modules, buffers):
            super().__init__(args, admitted, modules, buffers)
            manifest = self.watch.structured(ROOT / 'tools/freeze_cohorts.json')
            backlog = manifest['scope_backlog']
            need(type(backlog) is list and len(backlog) == 26, 'admitted complete current backlog')
            self.report.update(Status='FAIL', Scope=SCOPE, IsolatedCommon=[], IsolatedLinks=[], SlotProofs=[],
                FreshCommonCompilations=0, FreshArchivesCreated=0, FreshLinksExecuted=0, IntendedLinkRejects=0,
                BacklogCount=len(backlog), ScopeBacklog=copy.deepcopy(backlog), FrozenEvidenceRecordsValidated=False,
                WholeSlotAccessIsolationScope='SECTION_MEDIATED_CURRENT_CM3_O2_LTO_ARCHIVE_ONLY',
                EmitLinkDelta=['-Wl,--emit-relocs'])
            self.report.update(dict.fromkeys((*NONCLAIMS, *PHASES), False))
            self._isolation_done = False
            self.isolated_archive = self.isolated_archive_hash = None

        def inspect_ir(self, obj):
            return super().inspect_ir(obj, Path(obj).stem)

        def verify_objects(self):
            super().verify_objects()
            if self.isolated_archive_hash is not None:
                self.watch.read(self.isolated_archive, self.isolated_archive_hash)

        def _verify_outputs(self):
            root = self.api.checked_path(self.output, directory=True)
            info = root.stat()
            need(root == self.output and (info.st_dev, info.st_ino) == self.output_identity,
                 'original output directory identity before closing')
            super()._verify_outputs()

        def _link(self, name, *, emit_relocs=False):
            need(type(emit_relocs) is bool and self.isolated_archive_hash is not None,
                 'literal emitted selector and validated fresh archive')
            original = list(self.link_argv)
            need(not any('--emit-relocs' in flag for flag in original), 'only one explicit emit delta')
            try:
                if emit_relocs:
                    self.link_argv = [*original, '-Wl,--emit-relocs']
                return super()._link(name, archive=self.isolated_archive)
            finally:
                self.link_argv = original

        def build_archive(self):
            original = [self.watch.read(path, self.sources[index]['ObjectSha256'])
                for index, path in enumerate(self.objects[:6])]
            common = [self.watch.read(Path(row['Object']), row['ObjectSha256']) for row in self.report['IsolatedCommon']]
            members = [self.write_input('isolated-archive/members/' + name, raw)
                for name, raw in zip(MEMBERS, [*common, *original[3:]])]
            archive = self.output / 'isolated-archive' / 'libcm3_context.a'
            need(not archive.exists(), 'fresh private indexed common archive')
            self.verify_objects()
            result = self.command([str(self.tools['ar']), '--plugin', str(self.plugin), 'rcsD', str(archive),
                *(str(path) for path in members)], 'create isolated-common archive')
            need(result.stdout == b'' and result.stderr == b'', 'clean deterministic indexed archive creation')
            self.record_output(archive)
            raw = self.watch.read(archive)
            evidence = self.modules['archive'].inspect_replacement(
                self.watch.read(self.archive, self.archive_hash), raw, original, common,
                parse_archive=self.modules['archive_parser'].archive_records,
                checked_archive=self.modules['archive_base']._checked_archive)
            require_archive_result(evidence)
            self.isolated_archive, self.isolated_archive_hash = archive, sha(raw)
            self.verify_objects()
            self.report.update(ArchiveReplacementValidated=True, FreshArchivesCreated=1,
                IsolatedArchive=dict(Path=str(archive), Sha256=sha(raw), Original=str(self.archive),
                    ReplacementValidated=True, Evidence=evidence, CommandIndex=9,
                    Members=[dict(Name=name, Path=str(path), Sha256=sha(self.watch.read(path)))
                        for name, path in zip(MEMBERS, members)]))

        def _failure(self, error):
            force_failure(self)
            try:
                super()._failure(error)
            finally:
                force_failure(self)

        def finish(self, error=None):
            with no_process('finalization'):
                return self._finish(error)

        def _finish(self, error=None):
            try:
                need(not self._finished, 'finish exactly once')
                self._finished = True
                if error is not None:
                    raise error
                need(self._started and self._isolation_done and commands_pass(self.commands)
                     and all(self.report.get(name) is True for name in PHASES[:-2]), 'complete own isolation phases')
                self.verify_objects()
                self.admitted.close()
                self._verify_outputs()
                hashes = {str(path): value for path, value in sorted(self.watch.hashes.items())}
                identities = {str(path): list(value) for path, value in sorted(self.admitted.outer_watch.identities.items())}
                self.report.update(Status=PASS, InputClosureVerified=True, OutputSealVerified=True,
                    Commands=self.commands, CommandsSha256=self.expected['commands.json'],
                    InputHashes=hashes, InputPhysicalIdentities=identities, ClosingFilesVerified=len(hashes))
                require_report(self.report)
                self._save('results.json', self.report)
                self._save('artifacts.json', dict(Artifacts={name: value for name, value in self.expected.items()
                    if name != 'artifacts.json'}))
                self.admitted.close()
                self._verify_outputs()
                require_report(self.report)
            except BaseException as failure:
                revoke_failure(self, failure)
            return copy.deepcopy(self.report)

    return Suite


def prepare(args):
    with no_process('admission'):
        buffers = {}
        for relative, expected in PINS.values():
            path = ROOT / relative
            raw = path.read_bytes()
            need(sha(raw) == expected, 'fixed helper hash: ' + relative)
            buffers[path] = raw
        for path in (Path(__file__).resolve(), HERE / 'CONTRACT.md'):
            buffers[path] = path.read_bytes()
        links = load('archive_isolation_links', ROOT / PINS['links'][0], buffers[ROOT / PINS['links'][0]])
        original, inherited = links.prepare(args)
        admitted = original.admitted
        for path, raw in buffers.items():
            need(admitted.watch.read(path, sha(raw)) == raw, 'enrolled helper hash/physical bytes')
            need(path not in admitted.buffers or admitted.buffers[path] == raw, 'executed source conflict')
            admitted.buffers[path] = raw
        modules = dict(inherited)
        modules['links'] = links
        for name, (relative, _) in PINS.items():
            if name != 'links':
                path = ROOT / relative
                modules[name] = load('archive_isolation_' + name, path, buffers[path])
        admitted.close()
        suite = suite_type(type(original))(args, admitted, modules, buffers)
    return suite, modules


def run(suite, modules):
    error = None
    try:
        suite.start()
        root = suite.base / 'source'
        required = modules['ownership'].REQUIRED_SOURCES
        sources = {name: suite.watch.read(root / name, suite.bundle['Artifacts']['source/' + name]) for name in required}
        suite.report['SourceOwnership'] = modules['ownership'].validate_common_sources(sources)
        suite.report['SourceOwnershipValidated'] = True
        for index in range(3):
            suite.report['IsolatedCommon'].append(modules['isolation'].compile_common(suite, index))
        suite.report.update(CpuFreeCommonValidated=True, FreshCommonCompilations=3)
        suite.build_archive()
        for name, emitted in (('isolated-common', False), ('isolated-common-emit', True)):
            result, elf, link_map, consumed = suite._link(name, emit_relocs=emitted)
            need(result.stdout == b'' and result.stderr == b'', 'clean isolated archive LTO link')
            extraction = modules['archive_parser'].extraction_rows(suite.watch.read(link_map).decode('utf-8'),
                suite.isolated_archive, list(MEMBERS))
            need(len(extraction) == 6, 'six actual archive map extraction rows')
            machine = Path(str(elf) + '.ltrans0.ltrans.o')
            suite.transport.require_elf32le(suite.watch.read(machine))
            suite.report['IsolatedLinks'].append(dict(Kind='emit-relocs' if emitted else 'ordinary',
                Path=str(elf), Sha256=sha(suite.watch.read(elf)), Map=str(link_map), MapSha256=sha(suite.watch.read(link_map)),
                Machine=str(machine), MachineSha256=sha(suite.watch.read(machine)), ExtractionRows=extraction,
                ConsumedInputs=[dict(Path=path, Sha256=sha(suite.watch.read(Path(path)))) for path in consumed]))
        ordinary, emitted = suite.report['IsolatedLinks']
        dump = Path(emitted['Path'] + '.dis')
        result = suite.command([str(suite.tools['objdump']), '-d', emitted['Path']], 'disassemble isolated-common-emit')
        need(result.stderr == b'' and result.stdout, 'clean nonempty isolated emitted disassembly')
        suite.write_input(dump.relative_to(suite.output).as_posix(), result.stdout)
        baseline, original_emit = suite.result['Links']
        original_machine = Path(original_emit['Machine'])
        original_dump = Path(original_emit['Path'] + '.dis')
        original_assembly = Path(original_emit['Path'] + '.ltrans0.ltrans.s')
        isolated_assembly = Path(emitted['Path'] + '.ltrans0.ltrans.s')
        port_path = root / 'fiber/port/ARM_CM3/fiber_port.c'
        port_source = suite.watch.read(port_path, suite.bundle['Artifacts']['source/fiber/port/ARM_CM3/fiber_port.c'])
        assemblies = {'Original': suite.watch.read(original_assembly), 'Isolated': suite.watch.read(isolated_assembly)}
        startup = suite.objects[8]
        pairs = [('Original', original_machine, Path(original_emit['Path']), original_dump,
            Path(original_emit['Map']), original_assembly), ('Isolated', Path(emitted['Machine']),
            Path(emitted['Path']), dump, Path(emitted['Map']), isolated_assembly)]
        roles = {Path(baseline['Path']), Path(ordinary['Path']), startup,
            *(path for _, machine, final, dis, link_map, assembly in pairs for path in (machine, final, dis, link_map, assembly))}
        for _, machine, _, _, _, _ in pairs:
            suite.transport.require_elf32le(suite.watch.read(machine))
        with modules['links'].immutable_reader(suite, sorted(roles)) as (core, graph):
            comparisons = dict(OriginalToIsolated=core.compare_load_images(Path(baseline['Path']), Path(ordinary['Path'])),
                IsolatedTwins=core.compare_load_images(Path(ordinary['Path']), Path(emitted['Path'])),
                OriginalTwins=core.compare_load_images(Path(baseline['Path']), Path(original_emit['Path'])))
            for label, machine, final, dis, link_map, assembly in pairs:
                image = core.FinalImage(machine, final, dis,
                    provider_objects={str(machine): machine, str(startup): startup}, link_map=link_map, float_abi='soft')
                proof = modules['slot'].inspect(port_source, assemblies[label], image, core,
                    slot_core=modules['slot_core'], emit_relocs=True)
                require_slot_result(proof)
                need(proof['SourceSha256'] == sha(port_source) and proof['AssemblySha256'] == sha(assemblies[label])
                     and proof['MachineSha256'] == sha(image.prelink.data) and proof['FinalSha256'] == sha(image.final.data)
                     and proof['LinkMapSha256'] == image.link_map_hash, 'slot result binds the actually examined own image')
                suite.report['SlotProofs'].append(dict(Kind=label, Proof=proof, Source=str(port_path),
                    Assembly=str(assembly), Machine=str(machine), Final=str(final), Map=str(link_map), Startup=str(startup),
                    ProviderObjects=[str(machine), str(startup)], OwnMachineExamined=True, RootProofTransferredByEquality=False))
        suite.admitted.close()
        suite.report.update(LoadImageComparisons=comparisons, ExecutedReaderBuffers=graph.executed)
        need(modules['isolation'].evidence_records_pass(suite.report), 'frozen low-level common/slot/equality evidence shape')
        suite.report.update(WholeSlotAccessIsolation=True, PositiveLinkRevalidated=True, FrozenEvidenceRecordsValidated=True)
        suite.write_input('component-facts.json', encoded({name: suite.report[name] for name in
            ('SourceOwnership', 'IsolatedCommon', 'IsolatedArchive', 'IsolatedLinks', 'SlotProofs', 'LoadImageComparisons')}))
        suite._isolation_done = True
    except BaseException as failure:
        error = failure
    return suite.finish(error)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
            'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
            'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    suite = None
    try:
        suite, modules = prepare(args)
        report = run(suite, modules)
        with no_process('completion'):
            require_report(report)
            print(json.dumps({name: report[name] for name in ('Status', 'Scope', 'CpuFreeCommonValidated',
                'SourceOwnershipValidated', 'ArchiveReplacementValidated', 'WholeSlotAccessIsolation',
                'PositiveLinkRevalidated', 'FreshLinksExecuted', 'InputClosureVerified', 'OutputSealVerified',
                'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
    except BaseException as failure:
        if suite is not None:
            try:
                revoke_failure(suite, failure)
            except BaseException as secondary:
                print('Failure diagnostics: ' + type(secondary).__name__ + ': ' + str(secondary), file=sys.stderr)
        print(type(failure).__name__ + ': ' + str(failure), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
