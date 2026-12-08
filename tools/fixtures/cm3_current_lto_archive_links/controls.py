"""Reproduce current CM3 archive LTO and execute five causal link controls."""
import argparse
import contextlib
import copy
import hashlib
import importlib.abc
import importlib.util
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-LTO-ARCHIVE-LINK-CONTROLS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_POSITIVE_AND_FIVE_LINK_CONTROLS_ONLY'
PINS = {
    'declaration': ('tools/fixtures/cm3_current_lto_archive_abi/controls.py',
        '818D758CDD7DABC35BFA62E42EACC24929C8F3E7FC2870238D66B8FD059C2F5D'),
    'plan': ('tools/fixtures/ordinary_final_cell/controls.py',
        '10F8203B7AA24502BDCA2274DA8C5B7A8763EF7630E8FE8350C64AC50699F18A'),
    'archive_parser': ('tools/fixtures/cm3_lto_archive/probe.py',
        'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'diagnostic_core': ('tools/fixtures/cm3_lto_abi_controls/diagnostics.py',
        '0A1CD4EB14172C3E3FF1E5B05A733C7837404E7DD95C8D6953323EB26FEA250C'),
}
CONTROLS = ('stale-nvic-expectation', 'stale-storage-application', 'stale-reverse-anchor',
    'duplicate-svc', 'duplicate-pendsv')
V1 = 'fiber_internal_runtime_port_abi_v1_anchor'
V2 = 'fiber_internal_runtime_port_abi_v2_anchor'
LINK_PREFIX = ('-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto',
    '-flto-partition=one', '-save-temps=obj', '-v', '-nostdlib', '-Wl,-plugin-opt=-save-temps',
    '-Wl,--gc-sections,--no-undefined,--fatal-warnings,--build-id=none,-z,noexecstack', '-T')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'WholeSlotAccessIsolation',
    'PolicyEquivalence', 'ArchiveExtraction', 'ArchiveExtractionQualified', 'TypedDeclarationProbesValidated',
    'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified', 'RequiredCellSatisfied')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-links: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def link_recipe(report, objects):
    need(type(report) is dict and report.get('Profile') == 'CM3' and report.get('Mode') == 'O2-lto'
         and report.get('Linkage') == 'archive' and report.get('LTO') is True, 'actual archive route')
    need(len(objects) == 9 and len(set(objects)) == 9, 'nine distinct admitted source objects')
    rows = [row for row in report['Commands'] if row.get('Label') == 'link ordinary']
    need(len(rows) == 1, 'one ordinary captured link')
    argv = rows[0]['Argv']
    inputs = [*(str(objects[index]) for index in (8, 7, 6)), report['Archive']['Path']]
    need(type(argv) is list and all(type(value) is str for value in argv)
         and [value for value in argv if value.endswith(('.o', '.a'))] == inputs,
         'exact explicit startup8/application7/expectation6/archive ordering')
    script = str(Path(report['SeedBuild']) / 'source/tools/fixtures/classic_final_image/link.ld')
    need(argv == [report['CapturedCompiler'], *LINK_PREFIX, script, *inputs,
        '-Wl,-Map=' + report['Links'][0]['Map'], '-o', report['Links'][0]['Path']],
        'exact twenty-one-token recipe; unknown/forced extraction flags forbidden')
    need(all(argv.count(flag) == 1 for flag in ('-v', '-flto', '-flto-partition=one', '-save-temps=obj', '-o'))
         and sum(value.startswith('-Wl,-Map=') for value in argv) == 1
         and argv[-2:] == ['-o', report['Links'][0]['Path']]
         and not any('whole-archive' in value for value in argv), 'unchanged semantic LTO recipe, no forced archive')
    return [value for value in argv if value != '-v'], inputs


def expected_labels():
    result = ['link positive', 'definitions original-runtime', 'imports unchanged-boot-v1']
    for name in CONTROLS:
        result += ['discover ' + name, 'compile ' + name, 'inspect slim ' + name]
        if name in CONTROLS[:2]:
            result += ['imports ' + name]
        else:
            result += ['definitions ' + name]
            if name == CONTROLS[2]:
                result += ['imports ' + name, 'create reverse-v2 archive']
        result += ['link ' + name]
    return result


def require_report(report):
    need(type(report) is dict, 'literal link report')
    exact = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, FreshLinksExecuted=6,
        IntendedLinkRejects=5, RequiredCellCount=2774, RequiredCellsSatisfied=0)
    for name, expected in exact.items():
        need(type(report.get(name)) is type(expected) and report[name] == expected, 'exact report field: ' + name)
    need(all(report.get(name) is False for name in NONCLAIMS), 'no stronger link-component claim')
    need(all(report.get(name) is True for name in ('PositiveLinkRevalidated', 'FiveLinkControlsValidated',
        'InputClosureVerified', 'OutputSealVerified')), 'complete positive/control/input/output flags')
    need(report.get('Error') is None and 'Error' in report and report.get('PrimaryError') is None
         and 'PrimaryError' in report and report.get('ClosingErrors') == [], 'no primary or closing errors')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities),
         'nonempty exact hash/physical input coverage')
    for path, digest in hashes.items():
        need(type(path) is str and path and type(digest) is str and re.fullmatch('[A-F0-9]{64}', digest),
             'encoded input path/digest')
        identity = identities[path]
        need(type(identity) is list and len(identity) == 4
             and all(type(value) is int and value >= 0 for value in identity)
             and identity[2] > 0, 'physical input tuple')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] == len(hashes),
         'complete exact closing count')
    commands = report.get('Commands')
    need(type(commands) is list and len(commands) == 30
         and [row.get('Label') for row in commands] == expected_labels(), 'exact thirty ordered commands')
    for row in commands:
        rejected = row['Label'] in ['link ' + name for name in CONTROLS]
        need(row.get('State') == 'TERMINAL' and row.get('Status') == ('EXPECTED-NONZERO' if rejected else 'PASS')
             and type(row.get('Exit')) is int and type(row.get('ExpectedExit')) is int
             and row['Exit'] == row['ExpectedExit'] == (1 if rejected else 0)
             and row.get('TimedOut') is False and not row.get('JournalErrors'), 'complete terminal tool result')
    positive = report.get('PositiveAuthority')
    need(type(positive) is dict and type(positive.get('LoadImageComparison')) is dict
         and positive['LoadImageComparison'].get('Identical') is True
         and type(positive.get('ExtractionRows')) is list and len(positive['ExtractionRows']) == 6,
         'fresh positive load image and six archive inclusions')
    authority = report.get('OriginalHandlerAuthority')
    need(type(authority) is dict and authority.get('RawMemberBound') is True
         and authority.get('Qualification') is False and type(authority.get('SourceIndex')) is int
         and authority['SourceIndex'] == 3 and authority.get('Member') == '03-fiber_port.o',
         'raw original handler member authority')
    for field in ('Archive', 'Object'):
        path, digest = authority.get(field), authority.get(field + 'Sha256')
        need(type(path) is str and path and path in hashes and hashes[path] == digest,
             'handler authority binds actual input hash: ' + field)
    need(authority['Archive'] != authority['Object']
         and authority.get('MemberSha256') == authority['ObjectSha256']
         and type(authority.get('MemberHeaderOffset')) is int and authority['MemberHeaderOffset'] >= 8,
         'handler member payload equals original runtime object')
    need(authority.get('StrongDefinitions') == [dict(Name=name, Kind='T') for name in ('SVC_Handler', 'PendSV_Handler')]
         and authority.get('IndexBindings') == [dict(Name=name, Member='03-fiber_port.o',
             HeaderOffset=authority['MemberHeaderOffset']) for name in ('SVC_Handler', 'PendSV_Handler')],
         'two actual strong definitions and unique raw index bindings')
    need(type(positive.get('Inputs')) is list and len(positive['Inputs']) == 4
         and positive['Inputs'][-1] == authority['Archive'], 'positive exact archive input surface')
    controls = report.get('Controls')
    need(type(controls) is list and [row.get('Name') for row in controls] == list(CONTROLS), 'five ordered controls')
    for index, row in enumerate(controls):
        need(row.get('Status') == 'INTENDED-LINK-REJECTION-PASS' and row.get('FinalImageAbsent') is True
             and type(row.get('Classification')) is dict and row['Classification'].get('ClosedGrammarValidated') is True
             and type(row.get('SlimIR')) is dict and row['SlimIR'].get('SlimIR') is True
             and type(row.get('Compilation')) is dict and row['Compilation'].get('CompileDependenciesVerified') is True,
             'actual compiled and classified control')
        if index < 3:
            need(row['Classification'].get('Classification') == 'INTENDED-LTO-UNDEFINED'
                 and row['Classification'].get('MissingSymbols') == [row.get('Expected')]
                 and row['Classification'].get('MachinePathCallerBound') is True
                 and type(row.get('DiagnosticMachine')) is dict, 'bound saved-LTRANS missing symbol')
        else:
            need(row['Classification'].get('Classification') == 'INTENDED-ARCHIVE-LTO-DUPLICATE'
                 and row['Classification'].get('DuplicateSymbols') == [row.get('Expected')], 'bound archive/member duplicate')
            classification = row['Classification']
            need(classification.get('DeclaredArchive') == authority['Archive']
                 and classification.get('OriginalMember') == authority['Member']
                 and classification.get('OriginalMemberBasenameDiagnostic') is True
                 and classification.get('ArchivePathPresent') is False
                 and classification.get('ArchiveOwnershipProven') is False
                 and row.get('ArchiveProviderAuthority') == authority,
                 'basename-only diagnostic plus separate raw archive provider authority')
            need(classification.get('AddedObject') == row['Compilation'].get('Object')
                 and type(row.get('ConsumedInputs')) is list
                 and [value.get('Path') for value in row['ConsumedInputs']]
                    == [*positive['Inputs'], row['Compilation']['Object']], 'duplicate actual ordered inputs')
    need(type(controls[2].get('ReplacementArchive')) is dict
         and controls[2]['ReplacementArchive'].get('ReplacementValidated') is True, 'raw indexed reverse-state replacement')


def succeeded(report):
    try:
        require_report(report)
    except (ValueError, TypeError, KeyError, AttributeError):
        return False
    return True


def revoke_failure(suite, recovery, error):
    def force():
        suite.report.update(Status='FAIL', PositiveLinkRevalidated=False, FiveLinkControlsValidated=False,
            InputClosureVerified=False, OutputSealVerified=False)

    original = suite._failure

    def guarded_failure(failure):
        try:
            original(failure)
        finally:
            force()

    force()
    try:
        with patch.object(suite, '_failure', guarded_failure):
            recovery.revoke_failure(suite, error)
    finally:
        force()


@contextlib.contextmanager
def immutable_reader(suite, binaries):
    admitted = suite.admitted
    loader_path = ROOT / admitted.base.LOADER
    loader = load('archive_links_immutable_loader', loader_path, admitted.buffers[loader_path])
    graph = loader.FrozenSources(admitted.buffers)
    package = suite.group['Seed'].root / 'python/elftools'
    parser = {}
    for path in admitted.buffers:
        if path.is_relative_to(package):
            parts = list(path.relative_to(package.parent).with_suffix('').parts)
            is_package = parts[-1] == '__init__'
            if is_package:
                parts.pop()
            name = '.'.join(parts)
            need(name not in parser, 'unique captured parser source')
            parser[name] = path, is_package
    need('elftools' in parser and not any(name == 'elftools' or name.startswith('elftools.')
         for name in sys.modules), 'unimported closed captured parser')
    snapshots = dict(admitted.buffers)
    for path in binaries:
        path = suite.api.checked_path(path)
        need(path not in snapshots, 'binary cannot alias executed source')
        snapshots[path] = suite.watch.read(path)

    class Finder(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname != 'elftools' and not fullname.startswith('elftools.'):
                return None
            need(fullname in parser and target is None, 'closed captured parser import')
            source, is_package = parser[fullname]
            spec = graph.spec(fullname, source)
            if is_package:
                spec.submodule_search_locations = [str(source.parent)]
            return spec

    def read_bytes(path):
        key = path.resolve()
        need(key in snapshots, 'immutable reader cannot escape enrolled bytes')
        return snapshots[key]

    previous = list(sys.meta_path)
    try:
        sys.meta_path.insert(0, Finder())
        with graph.active(), patch.object(Path, 'read_bytes', read_bytes), \
                patch('subprocess.Popen', side_effect=AssertionError('archive link reader cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('archive link reader cannot execute shell commands')):
            yield graph.load('archive_links_final_reader', ROOT / admitted.base.CORE), graph
    finally:
        sys.meta_path[:] = previous


def suite_type(base):
    class Suite(base):
        def __init__(self, args, admitted, modules, buffers):
            super().__init__(args, admitted, modules, buffers)
            self.link_argv, self.link_inputs = link_recipe(self.result, self.objects)
            self.archive = self.api.checked_path(self.result['Archive']['Path'])
            self.archive_hash = self.result['Archive']['Sha256']
            self.watch.read(self.archive, self.archive_hash)
            self.plugin = self.api.checked_path(self.result['LTOPlugin']['Path'])
            self.tools['ar'] = self.api.checked_path(self.result['Archiver']['Captured'])
            need(all(path in self.watch.hashes for path in (self.plugin, self.tools['ar'])), 'admitted plugin/archiver')
            self.report.update(Status='FAIL', Scope=SCOPE, Compilations=[], Controls=[], FreshLinksExecuted=0,
                IntendedLinkRejects=0, PositiveLinkRevalidated=False, FiveLinkControlsValidated=False,
                PositiveRecipeDelta=[dict(Removed='-v', Count=1, Reason='CLOSED_LINK_DIAGNOSTIC_GRAMMAR')])
            self.report.update(dict.fromkeys(NONCLAIMS, False))

        def verify_objects(self):
            super().verify_objects()
            self.watch.read(self.archive, self.archive_hash)

        def _link(self, name, *, explicit=None, archive=None, added=None, expected_failure=False):
            self._name(name)
            directory = self.output / 'links' / name
            need(not directory.exists(), 'fresh link namespace')
            directory.mkdir(parents=True)
            elf, link_map = directory / 'image.elf', directory / 'image.map'
            explicit = [self.objects[index] for index in (8, 7, 6)] if explicit is None else list(explicit)
            archive = self.archive if archive is None else Path(archive)
            inputs = [*(str(path) for path in explicit), str(archive)]
            if added is not None:
                inputs.append(str(added))
            argv, inserted = [], False
            for value in self.link_argv:
                if value in self.link_inputs:
                    if not inserted:
                        argv.extend(inputs)
                        inserted = True
                elif value.startswith('-Wl,-Map='):
                    argv.append('-Wl,-Map=' + str(link_map))
                elif value == self.result['Links'][0]['Path']:
                    argv.append(str(elf))
                else:
                    argv.append(value)
            need(inserted and [value for value in argv if value.endswith(('.o', '.a'))] == inputs,
                 'exact archive route without direct member fallback')
            result = self.command(argv, 'link ' + name, expected_failure=expected_failure)
            self.report['FreshLinksExecuted'] += 1
            self.record_output(link_map, required=not expected_failure)
            need(not expected_failure or not elf.exists(), 'rejected link leaves no final image')
            if not expected_failure:
                self.record_output(elf)
            wrapper_name = ''.join(elf.parts[1:]) + '.lto_wrapper_args'
            fixed = {'image.elf.ltrans.out', 'image.elf.ltrans0.ltrans.args.0', 'image.elf.ltrans0.ltrans.o',
                'image.elf.ltrans0.ltrans.s', 'image.elf.ltrans0.ltrans_args', 'image.elf.ltrans0.o',
                'image.elf.ltrans_args', 'image.elf.res', 'image.elf.wpa.args.0'}
            actual = self.api.files_under(directory)
            need(set(actual) <= fixed | {wrapper_name, 'image.elf', 'image.map'}, 'bounded saved LTO auxiliaries')
            need(expected_failure or fixed <= set(actual), 'complete saved positive LTO machine and recipe')
            for path in actual.values():
                self.record_output(path)
            wrapper = self.output / wrapper_name
            if wrapper.exists():
                need(wrapper_name not in actual, 'one wrapper-argument owner')
                self.record_output(wrapper)
            self.verify_objects()
            return result, elf, link_map, inputs

        def _undefined(self, obj, name):
            result = self.command([str(self.tools['nm']), '--plugin', str(self.plugin), '-u', str(obj)], 'imports ' + name)
            names = []
            for line in result.stdout.decode('ascii').splitlines():
                match = re.fullmatch(r'\s*U ([A-Za-z_][A-Za-z0-9_]*)', line)
                need(match is not None, 'complete strong plugin undefined row')
                names.append(match[1])
            need(len(names) == len(set(names)), 'unique plugin undefined names')
            return names, dict(Object=str(obj), Imports=names, Plugin=str(self.plugin), RawNmSha256=sha(result.stdout))

        def _imports(self, obj, name, prefix):
            names, evidence = self._undefined(obj, name)
            selected = [symbol for symbol in names if symbol.startswith(prefix)]
            need(len(selected) == 1, 'one expected imported identity')
            return selected[0], dict(evidence, ExpectedImport=selected[0])

        def _definitions(self, obj, name):
            result = self.command([str(self.tools['nm']), '--plugin', str(self.plugin), '-P', '-S', '--defined-only',
                str(obj)], 'definitions ' + name)
            rows = []
            for line in result.stdout.decode('ascii').splitlines():
                match = re.fullmatch(r'(\S+) ([A-Za-z]) 0\s*', line)
                need(match is not None, 'complete slim plugin definition row')
                rows.append(dict(Name=match[1], Kind=match[2]))
            need(len(rows) == len({row['Name'] for row in rows}), 'unique slim definitions')
            return rows

        def inspect_ir(self, obj, name):
            raw = self.watch.read(obj)
            header = self.transport.require_elf32le(raw)
            result = self.command([str(self.tools['readelf']), '-hSW', str(obj)], 'inspect slim ' + name)
            sections = self.transport.section_records(result.stdout.decode('ascii'))
            need(len(sections) == header['SectionCount'] and [row['Index'] for row in sections]
                 == list(range(header['SectionCount'])), 'complete actual slim section inventory')
            need(any(row['Name'].startswith('.gnu.lto_') for row in sections)
                 and not any(row['Size'] and 'X' in row['Flags'] for row in sections), 'genuine slim IR, no fat fallback')
            return dict(Object=str(obj), Sha256=sha(raw), SlimIR=True, Sections=sections)

        def reverse_archive(self, changed):
            raw = self.watch.read(self.archive, self.archive_hash)
            original = [self.watch.read(path, self.sources[index]['ObjectSha256'])
                for index, path in enumerate(self.objects[:6])]
            changed_raw = self.watch.read(changed)
            members = []
            for index, row in enumerate(self.result['Archive']['Members']):
                members.append(self.write_input('reverse-archive/members/' + row['Name'],
                    changed_raw if index == 1 else original[index]))
            archive = self.output / 'reverse-archive' / 'libcm3_context.a'
            need(not archive.exists(), 'fresh private archive')
            self.command([str(self.tools['ar']), '--plugin', str(self.plugin), 'rcsD', str(archive),
                *(str(path) for path in members)], 'create reverse-v2 archive')
            self.record_output(archive)
            evidence = self.modules['archive'].inspect_replacement(raw, self.watch.read(archive), original,
                changed_raw, parse_archive=self.modules['archive_parser'].archive_records)
            need(evidence.get('Status') == 'CM3-LTO-ARCHIVE-REPLACEMENT-BYTE-CONTROL-PASS-NOT-QUALIFIED'
                 and all(evidence.get(name) is True for name in ('OriginalPayloadsBound',
                     'OnlyRuntimeStatePayloadChanged', 'IndexAnchorSubstitutionChecked', 'OtherIndexRowsIdentical')),
                 'raw member/index replacement validated')
            return archive, dict(evidence, ReplacementValidated=True, Path=str(archive), Sha256=sha(self.watch.read(archive)))

        def run_links(self):
            _, positive, link_map, inputs = self._link('positive')
            with immutable_reader(self, (self.result['Links'][0]['Path'], positive)) as (core, graph):
                comparison = core.compare_load_images(Path(self.result['Links'][0]['Path']), positive)
            self.admitted.close()
            extraction = self.modules['archive_parser'].extraction_rows(self.watch.read(link_map).decode('utf-8'),
                self.archive, [row['Name'] for row in self.result['Archive']['Members']])
            self.report.update(PositiveLinkRevalidated=True, ExecutedReaderBuffers=graph.executed,
                PositiveAuthority=dict(Original=self.result['Links'][0]['Path'], Replayed=str(positive),
                    LoadImageComparison=comparison, Map=str(link_map), ExtractionRows=extraction,
                    Inputs=inputs, RawElfByteIdentical=self.watch.read(positive) == self.watch.read(self.result['Links'][0]['Path']),
                    Scope='SAME_SLIM_ARCHIVE_INPUTS_LOAD_IMAGE_REPRODUCTION_ONLY'))
            definitions = self._definitions(self.objects[3], 'original-runtime')
            handler_definitions = []
            raw_archive = self.modules['archive_parser'].archive_records(self.watch.read(self.archive, self.archive_hash))
            handler_member = raw_archive['Members'][3]
            runtime_hash = sha(self.watch.read(self.objects[3], self.sources[3]['ObjectSha256']))
            need(handler_member['Name'] == '03-fiber_port.o' and handler_member['Sha256'] == runtime_hash,
                 'original handler member is the actual plugin-inspected object')
            index_bindings = []
            for name in ('SVC_Handler', 'PendSV_Handler'):
                selected = [row for row in definitions if row['Name'] == name]
                need(selected == [dict(Name=name, Kind='T')], 'one original strong handler definition')
                handler_definitions.extend(selected)
                indexed = [row for row in raw_archive['Index'] if row['Name'] == name]
                need(indexed == [dict(Name=name, Member=handler_member['Name'], HeaderOffset=handler_member['HeaderOffset'])],
                     'unique original raw archive handler index binding')
                index_bindings.extend(indexed)
            self.report['OriginalHandlerAuthority'] = dict(Archive=str(self.archive), ArchiveSha256=self.archive_hash,
                Object=str(self.objects[3]), ObjectSha256=runtime_hash, SourceIndex=3, Member=handler_member['Name'],
                MemberSha256=handler_member['Sha256'], MemberHeaderOffset=handler_member['HeaderOffset'],
                StrongDefinitions=handler_definitions, IndexBindings=index_bindings, RawMemberBound=True, Qualification=False)
            private = [row['Name'] for row in definitions if row['Name'].startswith('fiber_port_context_cohort_')]
            need(len(private) == 1 and private[0].count('_g4_') == 1, 'one original NVIC4 private identity')
            first_anchor, boot_import = self._imports(self.objects[4], 'unchanged-boot-v1', 'fiber_internal_runtime_port_abi_')
            need(first_anchor == V1, 'actual unchanged boot imports v1')
            plan = self.modules['plan'].control_plan(dict(target=dict(nvic_priority_bits=4)), 'ARM_CM3', 'arm_cm3')
            wanted = (private[0].replace('_g4_', '_g5_', 1), 'fiber_port_storage_cohort_arm_cm3_v999_r0',
                V1, 'SVC_Handler', 'PendSV_Handler')
            for spec, expected in zip(plan, wanted):
                name, index, added = spec['Name'], spec['Index'], spec['Added']
                record = dict(Name=name, Expected=expected, Status='FAIL', RequiredCellsSatisfied=0)
                self.report['Controls'].append(record)
                self._save('results.json', self.report)
                compiled = self.compile_tuple(index, name=name, mutations=spec['Mutations'], source_bytes=added)
                obj = Path(compiled['Object'])
                record['SlimIR'] = self.inspect_ir(obj, name)
                explicit = [self.objects[value] for value in (8, 7, 6)]
                archive = self.archive
                if index in (6, 7):
                    explicit[(8, 7, 6).index(index)] = obj
                    prefix = 'fiber_port_context_cohort_' if index == 6 else 'fiber_port_storage_cohort_'
                    imported, evidence = self._imports(obj, name, prefix)
                    need(imported == expected, 'actual alternate explicit-object identity')
                    record['ImportEvidence'] = evidence
                else:
                    changed_definitions = self._definitions(obj, name)
                    target = V2 if added is None else expected
                    need([row for row in changed_definitions if row['Name'] == target]
                         == [dict(Name=target, Kind='D' if added is None else 'T')], 'actual changed anchor/strong handler')
                    record['ChangedDefinitions'] = changed_definitions
                    if added is None:
                        need(V1 not in {row['Name'] for row in changed_definitions}, 'changed state has no v1 definition')
                        imports, evidence = self._undefined(obj, name)
                        need(V1 not in imports, 'changed state has no rescuing v1 reference')
                        record.update(ChangedImports=evidence, ImportEvidence=boot_import)
                        archive, record['ReplacementArchive'] = self.reverse_archive(obj)
                command_index = len(self.commands)
                result, elf, partial, consumed = self._link(name, explicit=explicit, archive=archive,
                    added=obj if added is not None else None, expected_failure=True)
                if added is None:
                    machine = self.api.checked_path(str(elf) + '.ltrans0.ltrans.o')
                    machine_raw = self.watch.read(machine)
                    self.transport.require_elf32le(machine_raw)
                    classification = self.modules['diagnostics'].classify_undefined(result, expected,
                        self.tools['ld'], machine=machine)
                    record['DiagnosticMachine'] = dict(Path=str(machine), Sha256=sha(machine_raw),
                        Kind='ACTUAL_SAVED_ARM_ELF32_REL')
                else:
                    classification = self.modules['diagnostics'].classify_duplicate(result, expected,
                        self.tools['ld'], obj, archive, '03-fiber_port.o', compiled['Source'])
                    record['ArchiveProviderAuthority'] = copy.deepcopy(self.report['OriginalHandlerAuthority'])
                self.verify_objects()
                self.admitted.close()
                record.update(Status='INTENDED-LINK-REJECTION-PASS', Compilation=compiled,
                    Classification=classification, LinkCommandIndex=command_index, FinalImageAbsent=not elf.exists(),
                    PartialMap=str(partial) if partial.exists() else None,
                    ConsumedInputs=[dict(Path=path, Sha256=sha(self.watch.read(Path(path)))) for path in consumed])
                self._save('controls/' + name + '.json', record)
                self._save('results.json', self.report)
            self.report.update(FiveLinkControlsValidated=True, IntendedLinkRejects=5)

        def _failure(self, error):
            try:
                super()._failure(error)
            finally:
                self.report.update(Status='FAIL', PositiveLinkRevalidated=False, FiveLinkControlsValidated=False,
                    InputClosureVerified=False, OutputSealVerified=False)

        def _finish(self, error=None):
            need(not self._finished, 'finish once')
            self._finished = True
            if error is not None:
                self._failure(error)
            if not self._started:
                return copy.deepcopy(self.report)
            try:
                self.verify_objects()
                self.admitted.close()
                self._verify_outputs()
                self.report.update(Status=PASS if error is None else 'FAIL', InputClosureVerified=error is None,
                    OutputSealVerified=error is None, Commands=self.commands, CommandsSha256=self.expected['commands.json'],
                    InputHashes={str(path): digest for path, digest in sorted(self.watch.hashes.items())},
                    InputPhysicalIdentities={str(path): list(value) for path, value in sorted(self.admitted.outer_watch.identities.items())},
                    ClosingFilesVerified=len(self.watch.hashes))
                if error is None:
                    require_report(self.report)
                self._save('results.json', self.report)
                self._save('artifacts.json', dict(Artifacts={name: value for name, value in self.expected.items()
                    if name != 'artifacts.json'}))
                self.admitted.close()
                self._verify_outputs()
            except BaseException as failure:
                revoke_failure(self, self.modules['recovery'], failure)
            return copy.deepcopy(self.report)

    return Suite


def prepare(args):
    buffers = {}
    for relative, expected in PINS.values():
        path = ROOT / relative
        raw = path.read_bytes()
        need(sha(raw) == expected, 'authenticated fixed helper: ' + relative)
        buffers[path] = raw
    for path in (Path(__file__).resolve(), HERE / 'archive.py', HERE / 'diagnostics.py', HERE / 'CONTRACT.md'):
        buffers[path] = path.read_bytes()
    with patch('subprocess.Popen', side_effect=AssertionError('archive link admission cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('archive link admission cannot execute shell commands')):
        declaration = load('archive_link_declaration_admission', ROOT / PINS['declaration'][0], buffers[ROOT / PINS['declaration'][0]])
        original, modules = declaration.prepare(args)
        admitted = original.admitted
        for path, raw in buffers.items():
            need(admitted.watch.read(path, sha(raw)) == raw, 'enrolled link helper hash/physical bytes')
            need(path not in admitted.buffers or admitted.buffers[path] == raw, 'executed helper conflict')
            admitted.buffers[path] = raw
        original_read = Path.read_bytes

        def helper_read(path):
            if path.suffix == '.py':
                need(path in admitted.buffers, 'unknown executed helper import')
                return admitted.buffers[path]
            return original_read(path)

        with patch.object(Path, 'read_bytes', helper_read):
            for name, row in PINS.items():
                if name != 'declaration':
                    modules[name] = load('archive_link_' + name, ROOT / row[0], buffers[ROOT / row[0]])
            for name in ('archive', 'diagnostics'):
                modules[name] = load('archive_link_' + name, HERE / (name + '.py'), buffers[HERE / (name + '.py')])
        admitted.close()
        suite = suite_type(declaration.suite_type(modules['utility']))(args, admitted, modules, buffers)
    return suite, modules


def run(suite, modules):
    error = None
    try:
        suite.start()
        suite.run_links()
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
    suite, modules = None, None
    try:
        suite, modules = prepare(args)
        report = run(suite, modules)
        with patch('subprocess.Popen', side_effect=AssertionError('archive link completion cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('archive link completion cannot execute shell commands')):
            require_report(report)
            print(json.dumps({name: report.get(name) for name in ('Status', 'Scope', 'PositiveLinkRevalidated',
                'FiveLinkControlsValidated', 'FreshLinksExecuted', 'IntendedLinkRejects', 'InputClosureVerified',
                'OutputSealVerified', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
    except BaseException as failure:
        if suite is not None:
            try:
                with patch('subprocess.Popen', side_effect=AssertionError('archive link recovery cannot execute processes')), \
                        patch('os.system', side_effect=AssertionError('archive link recovery cannot execute shell commands')):
                    revoke_failure(suite, modules['recovery'], failure)
            except BaseException as secondary:
                print('Failure diagnostics: ' + type(secondary).__name__ + ': ' + str(secondary), file=sys.stderr)
        print(type(failure).__name__ + ': ' + str(failure), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
