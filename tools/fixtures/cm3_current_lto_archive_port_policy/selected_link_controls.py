"""Fresh selected-policy archive link controls; never transferred Native9 verdicts."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import SimpleNamespace as NS
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-SELECTED-ARCHIVE-LINK-CONTROLS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_SELECTED_POLICY_ARCHIVE_POSITIVE_AND_FIVE_LINK_CONTROLS_ONLY'
PINS = {
    'replay': ('tools/fixtures/cm3_current_lto_archive_port_policy/final_replay.py',
        'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3'),
    'slim': ('tools/fixtures/cm3_current_lto_archive_port_policy/slim_ir.py',
        '35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3')}
CONTROLS = ('stale-nvic-expectation', 'stale-storage-application', 'stale-reverse-anchor',
    'duplicate-svc', 'duplicate-pendsv')
INDICES = (6, 7, 1, 3, 3)
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
V1 = 'fiber_internal_runtime_port_abi_v1_anchor'
V2 = 'fiber_internal_runtime_port_abi_v2_anchor'
PHASES = ('SelectedInputsBound', 'PositiveLinkRevalidated', 'SelectedHandlerAuthorityValidated',
    'FiveLinkControlsValidated', 'InputClosureVerified', 'OutputSealVerified')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'RequiredCellSatisfied',
    'FullABIProof', 'FullSemanticABIProof', 'FullAttributeEquivalence', 'SourceIRProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'FinalReferenceParity',
    'CanonicalProtocolValidated', 'WholeSlotAccessIsolation', 'PolicyEquivalence',
    'ArchiveExtraction', 'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven',
    'TypedDeclarationProbesValidated', 'UnchangedOtherSixGeneratedBodies',
    'CompilerExperimentsComposed', 'NegativeControlsReused', 'CpuExecution', 'BoardExecution',
    'HostedCIQualified', 'GlobalFreezeQualified')
META = ('Invocation', 'NativeAuthority', 'PolicyAuthority', 'Route', 'SelectedArchiveAuthority',
    'SelectedHandlerAuthority', 'SelectedBootAuthority', 'PositiveAuthority', 'Controls',
    'Compilations', 'CapturedSources', 'Commands', 'CommandsSha256', 'InputHashes',
    'InputPhysicalIdentities', 'ClosingFilesVerified')
LITERALS = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
    LTO=True, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', FreshLinksExecuted=6,
    FreshControlCompiles=5, FreshArchivesCreated=1, IntendedLinkRejects=5,
    NativeCommandsExecuted=30, RequiredCellsSatisfied=0, Error=None, PrimaryError=None, ClosingErrors=[])
DELTA = [dict(Removed='-v', Count=1, Reason='CLOSED_LINK_DIAGNOSTIC_GRAMMAR_ONLY')]


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-link-controls: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def exact(actual, expected):
    if type(actual) is not type(expected): return False
    if type(expected) is dict:
        return set(actual) == set(expected) and all(exact(actual[key], value) for key, value in expected.items())
    if type(expected) is list:
        return len(actual) == len(expected) and all(exact(a, b) for a, b in zip(actual, expected))
    return actual == expected


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def labels():
    result = ['link positive', 'definitions selected-runtime', 'imports selected-boot-v1']
    for index, name in enumerate(CONTROLS):
        result += ['discover ' + name, 'compile ' + name, 'inspect slim ' + name]
        if index < 2: result += ['imports ' + name]
        else:
            result += ['definitions ' + name]
            if index == 2: result += ['imports ' + name, 'create selected reverse-v2 archive']
        result += ['link ' + name]
    return result


def binding(path, digest):
    need(type(path) is str and path and type(digest) is str
         and re.fullmatch('[0-9A-F]{64}', digest), 'literal path and SHA256 binding')
    return dict(Path=path, Sha256=digest)


def owned(bundle, relative, path, digest, read):
    expected = str(bundle['Root'] / relative)
    need(path == expected and bundle['Artifacts'].get(relative) == digest, 'exact selected manifest owner: ' + relative)
    raw = read(Path(path), digest)
    need(type(raw) is bytes and sha(raw) == digest, 'complete owned selected bytes')
    return binding(path, digest)


def derive_route(native, bundle, policy, links):
    report, root = bundle['Result'], bundle['Root']
    sources = native['Sources']
    need(type(sources) is list and len(sources) == 9 and type(report['PositiveSources']) is list
         and len(report['PositiveSources']) == 9, 'independent Native9 provider catalog')
    for old, selected in zip(sources, report['PositiveSources']):
        need(all(exact(old[key], selected[key]) for key in ('Source', 'SourceSha256', 'Object', 'ObjectSha256')),
             'same native template identities')
    objects = [Path(row['Object']) for row in sources]
    links.link_recipe(native, objects)
    facade = NS(result=native, objects=objects, archive=Path(native['Archive']['Path']),
        selected_archive=Path(report['SelectedArchive']['Path']), output=root)
    argv, output, link_map, paths, original = policy.final_arguments(facade)
    final = report['FinalLink']
    need(exact(argv, final['Argv']) and final['Path'] == str(output) and final['Map'] == str(link_map)
         and exact(argv, report['Commands'][34]['Argv']), 'independently reconstructed exact selected recipe')
    need(argv.count('-v') == 1 and not any(value.startswith('-specs=') for value in argv), 'unique verbose flag, no specs')
    inputs = [binding(sources[index]['Object'], sources[index]['ObjectSha256']) for index in (8, 7, 6)]
    inputs.append(binding(report['SelectedArchive']['Path'], report['SelectedArchive']['Sha256']))
    need(paths == [row['Path'] for row in inputs] and exact(final['ConsumedInputs'], inputs), 'selected 8/7/6/archive only')
    return dict(OriginalArgv=list(argv), DiagnosticArgv=[value for value in argv if value != '-v'],
        DiagnosticDelta=copy.deepcopy(DELTA), Inputs=inputs, CapturedFinal=binding(str(output), final['Sha256']),
        CapturedMap=binding(str(link_map), final['MapSha256']), NativeOrdinaryArgv=list(original))


def link_arguments(route, inputs, output, link_map):
    need(type(inputs) is list and len(inputs) in (4, 5) and all(type(value) is str for value in inputs)
         and len(set(inputs)) == len(inputs), 'four/five distinct actual link inputs')
    original_inputs = [row['Path'] for row in route['Inputs']]
    template = route['DiagnosticArgv']
    need(template == [value for value in route['OriginalArgv'] if value != '-v']
         and route['OriginalArgv'].count('-v') == 1 and route['DiagnosticDelta'] == DELTA,
         'only documented diagnostic recipe delta')
    result, inserted = [], False
    for value in template:
        if value in original_inputs:
            if not inserted: result.extend(inputs); inserted = True
        elif value.startswith('-Wl,-Map='): result.append('-Wl,-Map=' + str(link_map))
        elif value == route['CapturedFinal']['Path']: result.append(str(output))
        else: result.append(value)
    need(inserted and [value for value in result if value.endswith(('.o', '.a'))] == inputs
         and result[-2:] == ['-o', str(output)]
         and [value for value in result if value.startswith('-Wl,-Map=')] == ['-Wl,-Map=' + str(link_map)],
         'exact own selected link inputs and output names')
    return result


def archive_authority(suite, bundle, modules):
    selected = bundle['Result']['SelectedArchive']
    archive = owned(bundle, 'selected-archive/libcm3_context.a', selected['Path'], selected['Sha256'], suite.watch.read)
    original = [suite.watch.read(path, suite.sources[index]['ObjectSha256']) for index, path in enumerate(suite.objects[:6])]
    copies, payloads = [], []
    for index, name in enumerate(MEMBERS):
        row = selected['Members'][index]
        need(row['Name'] == name, 'six ordered selected member copies')
        expected = suite.sources[index]['ObjectSha256'] if index < 3 else bundle['Result']['Compilations'][index - 3]['ObjectSha256']
        need(row['Sha256'] == expected, 'exact common or selected compiled member hash')
        copies.append(owned(bundle, 'selected-archive/members/' + name, row['Path'], row['Sha256'], suite.watch.read))
        payloads.append(suite.watch.read(Path(row['Path']), row['Sha256']))
        if index >= 3:
            compiled = bundle['Result']['Compilations'][index - 3]
            need(suite.watch.read(Path(compiled['Object']), compiled['ObjectSha256']) == payloads[-1], 'member equals actual selected compiled object')
    facts = modules['payloads'].inspect_replacement(suite.watch.read(Path(suite.result['Archive']['Path']),
        suite.result['Archive']['Sha256']), suite.watch.read(Path(archive['Path']), archive['Sha256']),
        original, payloads[3:], parse_archive=modules['archive_parser'].archive_records,
        checked_archive=modules['archive_base']._checked_archive)
    need(exact(facts, selected['Evidence']), 'fresh complete selected archive evidence')
    members = [dict(Ordinal=index, Name=name, **copies[index],
        HeaderOffset=facts['ReplacementArchive']['Members'][index]['HeaderOffset'],
        DataOffset=facts['ReplacementArchive']['Members'][index]['DataOffset']) for index, name in enumerate(MEMBERS)]
    return dict(Archive=archive, Members=members, Evidence=facts)


def require_report(report, expected):
    keys = set(LITERALS) | set(PHASES) | set(NONCLAIMS) | set(META)
    need(type(report) is dict and set(report) == keys and type(expected) is dict and set(expected) == set(META), 'exact terminal/expected schema')
    for key, value in LITERALS.items(): need(exact(report[key], value), 'literal terminal field: ' + key)
    need(all(report[key] is True for key in PHASES) and all(report[key] is False for key in NONCLAIMS), 'exact phases/nonclaims')
    need(all(exact(report[key], expected[key]) for key in META), 'detached actual metadata and proof binding')
    commands = report['Commands']
    need(type(commands) is list and [row.get('Label') for row in commands] == labels(), 'thirty exact ordered managed commands')
    output = Path(report['Invocation']['OutputDir'])
    for index, row in enumerate(commands):
        rejected = row['Label'] in ['link ' + name for name in CONTROLS]
        need(row.get('State') == 'TERMINAL' and row.get('Status') == ('EXPECTED-NONZERO' if rejected else 'PASS')
             and type(row.get('Exit')) is int and type(row.get('ExpectedExit')) is int
             and row['Exit'] == row['ExpectedExit'] == (1 if rejected else 0)
             and row.get('TimedOut') is False
             and ('JournalErrors' not in row or exact(row['JournalErrors'], [])), 'terminal managed command result')
        need(row.get('Cwd') == str(output) and row.get('Stdout') == 'commands/%03d.stdout' % index
             and row.get('Stderr') == 'commands/%03d.stderr' % index, 'own complete command stream paths')
        binding(row['Stdout'], row['StdoutSha256']); binding(row['Stderr'], row['StderrSha256'])
    need(report['CommandsSha256'] == sha(encoded(commands)), 'actual complete command journal hash')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities)
         and type(report['ClosingFilesVerified']) is int and report['ClosingFilesVerified'] == len(hashes), 'complete input closure catalog')
    for path, digest in hashes.items():
        binding(path, digest)
        identity = identities[path]
        need(type(identity) is list and len(identity) == 4 and all(type(value) is int and value >= 0 for value in identity)
             and identity[2] > 0, 'literal physical identity')
    need(type(report['CapturedSources']) is list and report['CapturedSources'], 'nonempty executing source closure')
    for row in report['CapturedSources']:
        need(all(hashes.get(row[key]) == row['Sha256'] for key in ('Original', 'Captured')), 'executed source/original copy joins closure')
    route, authority = report['Route'], report['SelectedArchiveAuthority']
    need(exact(route['Inputs'][-1], authority['Archive']), 'selected route/archive join')
    positive = report['PositiveAuthority']
    need(positive['LoadImageComparison']['Identical'] is True and len(positive['ExtractionRows']) == 6
         and exact(positive['ConsumedInputs'], route['Inputs'])
         and exact(positive['ComparedWith'], route['CapturedFinal']), 'own positive compared only with selected final')
    need(positive['Path'] == str(output / 'links/positive/image.elf')
         and positive['Map']['Path'] == str(output / 'links/positive/image.map')
         and commands[0]['Argv'] == link_arguments(route, [row['Path'] for row in route['Inputs']],
             positive['Path'], positive['Map']['Path']), 'own positive exact selected recipe')
    handler = report['SelectedHandlerAuthority']
    need(exact(handler['Archive'], authority['Archive']) and exact(handler['Member'], authority['Members'][3])
         and handler['StrongDefinitions'] == [dict(Name=name, Kind='T') for name in ('SVC_Handler', 'PendSV_Handler')], 'actual selected strong handlers')
    boot = report['SelectedBootAuthority']
    need(exact(boot['Member'], authority['Members'][4]) and boot['ExpectedImport'] == V1, 'actual selected boot v1 import')
    controls = report['Controls']
    need(type(controls) is list and [row.get('Name') for row in controls] == list(CONTROLS)
         and len(report['Compilations']) == 5, 'five fresh control records')
    for index, row in enumerate(controls):
        compilation, classification = row['Compilation'], row['Classification']
        need(exact(compilation, report['Compilations'][index]) and type(compilation['TemplateIndex']) is int
             and compilation['TemplateIndex'] == INDICES[index] and compilation['CompileDependenciesVerified'] is True
             and row['SlimIR']['SlimIR'] is True and row['SlimIR']['Object'] == compilation['Object']
             and row['SlimIR']['ObjectSha256'] == compilation['ObjectSha256']
             and row['Status'] == 'INTENDED-LINK-REJECTION-PASS' and row['FinalImageAbsent'] is True
             and classification['ClosedGrammarValidated'] is True, 'fresh compiled/slim/classified control')
        inputs = copy.deepcopy(route['Inputs'])
        if index < 2: inputs[2 if index == 0 else 1] = binding(compilation['Object'], compilation['ObjectSha256'])
        elif index == 2:
            replacement = row['ReplacementArchive']
            need(exact(replacement['ParentArchive'], authority['Archive']) and replacement['ReplacementValidated'] is True
                 and replacement['Evidence']['OnlyRuntimeStatePayloadChanged'] is True
                 and replacement['Evidence']['IndexAnchorSubstitutionChecked'] is True
                 and replacement['Evidence']['OtherIndexRowsIdentical'] is True
                 and replacement['Evidence']['ChangedPayloadSha256'] == compilation['ObjectSha256'], 'selected-parent reverse member1 control')
            inputs[-1] = binding(replacement['Path'], replacement['Sha256'])
        else:
            inputs.append(binding(compilation['Object'], compilation['ObjectSha256']))
            need(exact(row['ArchiveProviderAuthority'], handler)
                 and classification['DeclaredArchive'] == authority['Archive']['Path']
                 and classification['OriginalMember'] == MEMBERS[3]
                 and classification['AddedObject'] == compilation['Object']
                 and classification['OriginalMemberBasenameDiagnostic'] is True
                 and classification['ArchiveOwnershipProven'] is False, 'separate selected handler/archive provenance')
        need(exact(row['ConsumedInputs'], inputs), 'exact own negative inputs, no direct rescue')
        command_index = row['LinkCommandIndex']
        need(type(command_index) is int and 0 <= command_index < len(commands)
             and row['FinalPath'] == str(output / 'links' / row['Name'] / 'image.elf')
             and row['MapPath'] == str(output / 'links' / row['Name'] / 'image.map')
             and commands[command_index]['Label'] == 'link ' + row['Name']
             and commands[command_index]['Argv'] == link_arguments(route, [item['Path'] for item in inputs],
                 row['FinalPath'], row['MapPath']), 'own negative exact selected command and outputs')
        if index < 3:
            need(classification['Classification'] == 'INTENDED-LTO-UNDEFINED'
                 and classification['MissingSymbols'] == [row['Expected']]
                 and classification['MachinePathCallerBound'] is True
                 and row['DiagnosticMachine']['Kind'] == 'ACTUAL_SAVED_ARM_ELF32_REL', 'sole bound missing-symbol cause')
        else:
            need(classification['Classification'] == 'INTENDED-ARCHIVE-LTO-DUPLICATE'
                 and classification['DuplicateSymbols'] == [row['Expected']], 'sole selected handler duplicate cause')


def force_failure(suite):
    suite.report.update(Status='FAIL', **dict.fromkeys(PHASES, False))


def persist_failure(suite):
    """Revoke an owned receipt even when the manifest destination is foreign."""
    force_failure(suite)
    suite._save('results.json', suite.report)
    suite._write_destination('artifacts.json')
    actual = suite.api.files_under(suite.output)
    artifacts = {}
    for name, path in actual.items():
        suite._check_output_root()
        suite._plain_file(path.lstat())
        if name != 'artifacts.json': artifacts[name] = sha(path.read_bytes())
    suite._save('artifacts.json', dict(Artifacts=artifacts))


def revoke_failure(suite, error):
    original = suite._failure
    def guarded(failure):
        try: original(failure)
        finally: force_failure(suite)
    force_failure(suite)
    try:
        recovery = suite.modules['recovery']
        with patch.object(suite, '_failure', guarded), \
                patch.object(recovery, 'persist_failure', persist_failure, create=True):
            recovery.revoke_failure(suite, error)
    finally: force_failure(suite)


def suite_type(base):
    class Suite(base):
        def configure(self, bundle, route, authority, provenance, slim):
            self.route, self.authority, self.provenance, self.slim = route, authority, provenance, slim
            self.archive = Path(authority['Archive']['Path']); self.archive_hash = authority['Archive']['Sha256']
            self.selected_archive, self.selected_archive_hash = self.archive, self.archive_hash
            self._positive = self._handler = self._boot = None
            self._controls, self._compiled, self._captured = [], [], []
            self._done, self._link_count = False, 0
            self.report = copy.deepcopy(LITERALS)
            self.report.update(Status='FAIL', **dict.fromkeys(PHASES, False), **dict.fromkeys(NONCLAIMS, False))
            self.report.update({key: None for key in META})
            self.report.update(Compilations=[], Controls=[], ClosingErrors=[])
            self.report.update(FreshLinksExecuted=0, FreshControlCompiles=0, FreshArchivesCreated=0,
                IntendedLinkRejects=0, NativeCommandsExecuted=0)
            self.report['SelectedInputsBound'] = True

        def start(self):
            need(not self._started, 'selected suite starts once')
            self._selected_output, self._selected_identity = self.output, None
            super().start()
            self._captured = [dict(Original=str(path), Sha256=sha(raw),
                Captured=str(self.output / ('source-buffers/%04d-%s' % (index, path.name))))
                for index, (path, raw) in enumerate(sorted(self.admitted.buffers.items()))]
            need(exact(self._captured, self.report['CapturedSources']), 'independent executing source capture catalog')
            return self

        def _check_output_root(self):
            need(self.output == self._selected_output and self.output.is_absolute(), 'original selected output path')
            for path in (*reversed(self.output.parents), self.output):
                info = path.lstat()
                need(stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400,
                     'plain selected output directory ancestry')
            identity = info.st_dev, info.st_ino
            need(identity == self.output_identity, 'original selected output directory identity')
            if self._selected_identity is None: self._selected_identity = identity
            need(identity == self._selected_identity, 'retained selected output directory identity')

        @staticmethod
        def _plain_file(info):
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and not getattr(info, 'st_file_attributes', 0) & 0x400, 'plain single-linked selected output file')
            return info.st_dev, info.st_ino, info.st_nlink, info.st_size

        def _write_destination(self, name):
            self._check_output_root()
            name = self.api.relative_name(name)
            path = self.output / name
            need(path.is_relative_to(self.output) and path != self.output, 'contained selected write destination')
            parent = self.output
            for part in path.relative_to(self.output).parts[:-1]:
                parent = parent / part
                try: info = parent.lstat()
                except FileNotFoundError:
                    parent.mkdir(exist_ok=False); info = parent.lstat()
                need(stat.S_ISDIR(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400,
                     'plain selected write parent')
            try: info = path.lstat()
            except FileNotFoundError:
                need(name not in self.expected and name not in self.identities, 'missing owned selected destination')
                return name, path, None
            identity = self._plain_file(info)
            need(name in self.expected and identity == self.identities.get(name), 'owned selected write destination')
            return name, path, identity

        def _write(self, name, raw):
            need(type(raw) is bytes, 'literal selected write bytes')
            name, path, identity = self._write_destination(name)
            need(path not in self.watch.hashes or sha(raw) == self.watch.hashes[path], 'cannot rewrite consumed selected input')
            with path.open('xb' if identity is None else 'r+b') as stream:
                opened = self._plain_file(os.fstat(stream.fileno()))
                self._check_output_root()
                if identity is not None:
                    need(opened == identity and sha(stream.read()) == self.expected[name], 'opened owned selected destination before truncate')
                    stream.seek(0); stream.truncate()
                need(stream.write(raw) == len(raw), 'complete selected write')
                stream.flush()
                written = self._plain_file(os.fstat(stream.fileno()))
            self._check_output_root()
            need(self._plain_file(path.lstat()) == written and path.read_bytes() == raw, 'intended owned selected output bytes')
            self.expected[name], self.identities[name] = sha(raw), written
            return path

        def _save(self, name, value):
            return self._write(name, encoded(value))

        def verify_objects(self):
            super().verify_objects()
            if hasattr(self, 'authority'):
                for row in self.authority['Members']:
                    self.watch.read(Path(row['Path']), row['Sha256'])

        def inspect_ir(self, obj, name):
            raw = self.watch.read(obj)
            result = self.command([str(self.tools['readelf']), '-hSW', str(obj)], 'inspect slim ' + name)
            need(result.stderr == b'', 'clean actual control readelf')
            return dict(Object=str(obj), **self.slim.inspect(raw, result.stdout, self.transport))

        def _link(self, name, *, explicit=None, archive=None, added=None, expected_failure=False):
            self._name(name)
            directory = self.output / 'links' / name
            need(not directory.exists(), 'fresh selected link namespace')
            directory.mkdir(parents=True)
            elf, link_map = directory / 'image.elf', directory / 'image.map'
            explicit = [self.objects[index] for index in (8, 7, 6)] if explicit is None else list(explicit)
            inputs = [*(str(path) for path in explicit), str(self.archive if archive is None else archive)]
            if added is not None: inputs.append(str(added))
            argv = link_arguments(self.route, inputs, elf, link_map)
            result = self.command(argv, 'link ' + name, expected_failure=expected_failure)
            self._link_count += 1
            self.record_output(link_map, required=not expected_failure)
            need(not expected_failure or not elf.exists(), 'rejected selected link leaves no image')
            if not expected_failure: self.record_output(elf)
            wrapper_name = ''.join(elf.parts[1:]) + '.lto_wrapper_args'
            fixed = {'image.elf.ltrans.out', 'image.elf.ltrans0.ltrans.args.0', 'image.elf.ltrans0.ltrans.o',
                'image.elf.ltrans0.ltrans.s', 'image.elf.ltrans0.ltrans_args', 'image.elf.ltrans0.o',
                'image.elf.ltrans_args', 'image.elf.res', 'image.elf.wpa.args.0'}
            actual = self.api.files_under(directory)
            need(set(actual) <= fixed | {wrapper_name, 'image.elf', 'image.map'}
                 and (expected_failure or fixed <= set(actual)), 'bounded complete saved selected LTO outputs')
            for path in actual.values(): self.record_output(path)
            wrapper = self.output / wrapper_name
            if wrapper.exists():
                need(wrapper_name not in actual, 'one wrapper owner')
                self.record_output(wrapper)
            self.verify_objects()
            return result, elf, link_map, inputs

        def reverse_archive(self, changed):
            original = [self.watch.read(Path(row['Path']), row['Sha256']) for row in self.authority['Members']]
            changed_raw = self.watch.read(changed)
            paths = [self.write_input('selected-reverse-archive/members/' + name,
                changed_raw if index == 1 else original[index]) for index, name in enumerate(MEMBERS)]
            archive = self.output / 'selected-reverse-archive/libcm3_context.a'
            need(not archive.exists(), 'fresh selected-parent reverse archive')
            result = self.command([str(self.tools['ar']), '--plugin', str(self.plugin), 'rcsD', str(archive),
                *(str(path) for path in paths)], 'create selected reverse-v2 archive')
            need(result.stdout == result.stderr == b'', 'clean selected reverse archive creation')
            self.record_output(archive)
            evidence = self.modules['archive_base'].inspect_replacement(self.watch.read(self.archive, self.archive_hash),
                self.watch.read(archive), original, changed_raw, parse_archive=self.modules['archive_parser'].archive_records)
            need(all(evidence[name] is True for name in ('OriginalPayloadsBound', 'OnlyRuntimeStatePayloadChanged',
                'IndexAnchorSubstitutionChecked', 'OtherIndexRowsIdentical')), 'raw selected-parent reverse payload/index proof')
            return archive, dict(Path=str(archive), Sha256=sha(self.watch.read(archive)), ParentArchive=copy.deepcopy(self.authority['Archive']),
                ReplacementValidated=True, Evidence=evidence)

        def positive(self):
            _, elf, link_map, inputs = self._link('positive')
            comparison_path = Path(self.route['CapturedFinal']['Path'])
            with self.modules['links'].immutable_reader(self, (comparison_path, elf)) as (core, graph):
                comparison = core.compare_load_images(comparison_path, elf)
            need(comparison['Identical'] is True, 'same selected final load image')
            extraction = self.modules['archive_parser'].extraction_rows(self.watch.read(link_map).decode('utf-8'), self.archive, list(MEMBERS))
            utils, policy = self.modules['utils'], self.modules['policy']
            wpa = utils.argument_lines(self.watch.read(Path(str(elf) + '.ltrans_args')))
            ltrans = utils.argument_lines(self.watch.read(Path(str(elf) + '.ltrans0.ltrans_args')))
            response = utils.argument_lines(self.watch.read(Path(str(elf) + '.wpa.args.0')))
            explicit = [binding(self.sources[index]['Object'], self.sources[index]['ObjectSha256']) for index in (7, 6)]
            workers = self.modules['workers'].inspect(wpa, response, str(self.archive), self.watch.read(self.archive, self.archive_hash), explicit,
                parse_archive=self.modules['archive_parser'].archive_records, checked_archive=self.modules['archive_base']._checked_archive)
            need(len(extraction) == 6, 'six own selected positive extractions')
            return dict(Path=str(elf), Sha256=sha(self.watch.read(elf)), Map=binding(str(link_map), sha(self.watch.read(link_map))),
                ComparedWith=copy.deepcopy(self.route['CapturedFinal']), LoadImageComparison=comparison,
                ConsumedInputs=[binding(path, sha(self.watch.read(Path(path)))) for path in inputs], ExtractionRows=extraction,
                ArchiveWorkerInputs=workers, WpaOptions=policy.require_effective_options(wpa, supported=True),
                LtransOptions=policy.require_effective_options(ltrans, supported=True), ExecutedReaderBuffers=copy.deepcopy(graph.executed))

        def handler_authority(self):
            member = self.authority['Members'][3]
            definitions = self._definitions(Path(member['Path']), 'selected-runtime')
            selected, indexes = [], []
            for name in ('SVC_Handler', 'PendSV_Handler'):
                need([row for row in definitions if row['Name'] == name] == [dict(Name=name, Kind='T')], 'one actual selected strong handler')
                selected.append(dict(Name=name, Kind='T'))
                expected = dict(Name=name, Member=MEMBERS[3], HeaderOffset=member['HeaderOffset'])
                need([row for row in self.authority['Evidence']['ReplacementArchive']['Index'] if row['Name'] == name] == [expected],
                     'unique current selected handler index binding')
                indexes.append(expected)
            private = [row['Name'] for row in definitions if row['Name'].startswith('fiber_port_context_cohort_')]
            need(len(private) == 1 and private[0].count('_g4_') == 1, 'actual selected NVIC4 cohort')
            return dict(Archive=copy.deepcopy(self.authority['Archive']), Member=copy.deepcopy(member),
                StrongDefinitions=selected, IndexBindings=indexes, Definitions=definitions, PrivateIdentity=private[0])

        def run_controls(self):
            positive = self.positive()
            handler = self.handler_authority()
            imported, imports = self._imports(Path(self.authority['Members'][4]['Path']), 'selected-boot-v1', 'fiber_internal_runtime_port_abi_')
            need(imported == V1, 'actual selected boot requires v1')
            boot = dict(Member=copy.deepcopy(self.authority['Members'][4]), **imports)
            wanted = (handler['PrivateIdentity'].replace('_g4_', '_g5_', 1),
                'fiber_port_storage_cohort_arm_cm3_v999_r0', V1, 'SVC_Handler', 'PendSV_Handler')
            plan = self.modules['plan'].control_plan(dict(target=dict(nvic_priority_bits=4)), 'ARM_CM3', 'arm_cm3')
            need(tuple(row['Name'] for row in plan) == CONTROLS and tuple(row['Index'] for row in plan) == INDICES, 'fixed original mutation authority')
            controls, compilations = [], []
            for index, (spec, expected) in enumerate(zip(plan, wanted)):
                name = spec['Name']
                compiled = self.compile_tuple(spec['Index'], name=name, mutations=spec['Mutations'], source_bytes=spec['Added'])
                obj = Path(compiled['Object']); slim = self.inspect_ir(obj, name)
                explicit = [self.objects[value] for value in (8, 7, 6)]
                archive = self.archive
                row = dict(Name=name, Expected=expected, Compilation=compiled, SlimIR=slim)
                if index < 2:
                    explicit[2 if index == 0 else 1] = obj
                    actual, evidence = self._imports(obj, name, 'fiber_port_context_cohort_' if index == 0 else 'fiber_port_storage_cohort_')
                    need(actual == expected, 'actual alternate explicit identity')
                    row['ImportEvidence'] = evidence
                else:
                    definitions = self._definitions(obj, name)
                    target = V2 if index == 2 else expected
                    need([entry for entry in definitions if entry['Name'] == target]
                         == [dict(Name=target, Kind='D' if index == 2 else 'T')], 'actual fresh control definition')
                    row['ChangedDefinitions'] = definitions
                    if index == 2:
                        need(V1 not in {entry['Name'] for entry in definitions}, 'changed state has no v1 definition')
                        names, evidence = self._undefined(obj, name)
                        need(V1 not in names, 'no rescuing v1 import in changed state')
                        archive, replacement = self.reverse_archive(obj)
                        row.update(ChangedImports=evidence, ImportEvidence=copy.deepcopy(boot), ReplacementArchive=replacement)
                command_index = len(self.commands)
                result, elf, link_map, consumed = self._link(name, explicit=explicit, archive=archive,
                    added=obj if index >= 3 else None, expected_failure=True)
                if index < 3:
                    machine = self.api.checked_path(str(elf) + '.ltrans0.ltrans.o')
                    raw = self.watch.read(machine); self.transport.require_elf32le(raw)
                    classification = self.modules['diagnostics'].classify_undefined(result, expected, self.tools['ld'], machine=machine)
                    row['DiagnosticMachine'] = dict(Path=str(machine), Sha256=sha(raw), Kind='ACTUAL_SAVED_ARM_ELF32_REL')
                else:
                    classification = self.modules['diagnostics'].classify_duplicate(result, expected, self.tools['ld'], obj, archive, MEMBERS[3], compiled['Source'])
                    row['ArchiveProviderAuthority'] = copy.deepcopy(handler)
                row.update(Status='INTENDED-LINK-REJECTION-PASS', Classification=classification, LinkCommandIndex=command_index,
                    FinalPath=str(elf), MapPath=str(link_map), FinalImageAbsent=not elf.exists(), PartialMap=str(link_map) if link_map.exists() else None,
                    ConsumedInputs=[binding(path, sha(self.watch.read(Path(path)))) for path in consumed])
                controls.append(copy.deepcopy(row)); compilations.append(copy.deepcopy(compiled))
                self.report['Controls'] = copy.deepcopy(controls)
                self._save('controls/' + name + '.json', row); self._save('results.json', self.report)
                self.verify_objects(); self.admitted.close()
            self._positive, self._handler, self._boot = copy.deepcopy(positive), copy.deepcopy(handler), copy.deepcopy(boot)
            self._controls, self._compiled = controls, compilations
            self._done = True

        def actual_expected(self):
            hashes = {str(path): digest for path, digest in sorted(self.watch.hashes.items())}
            return dict(**copy.deepcopy(self.provenance), Route=copy.deepcopy(self.route),
                SelectedArchiveAuthority=copy.deepcopy(self.authority), SelectedHandlerAuthority=copy.deepcopy(self._handler),
                SelectedBootAuthority=copy.deepcopy(self._boot), PositiveAuthority=copy.deepcopy(self._positive),
                Controls=copy.deepcopy(self._controls), Compilations=copy.deepcopy(self._compiled),
                CapturedSources=copy.deepcopy(self._captured), Commands=copy.deepcopy(self.commands),
                CommandsSha256=self.expected['commands.json'], InputHashes=hashes,
                InputPhysicalIdentities={str(path): list(identity) for path, identity in sorted(self.admitted.outer_watch.identities.items())},
                ClosingFilesVerified=len(hashes))

        def _failure(self, error):
            try: super()._failure(error)
            finally: force_failure(self)

        def _finish(self, error=None):
            try:
                need(not self._finished, 'finish exactly once'); self._finished = True
                if error is not None: raise error
                need(self._started and self._done and self._link_count == 6 and len(self._controls) == 5, 'all actual selected link controls complete')
                self.verify_objects(); self.admitted.close(); self._verify_outputs()
                expected = self.actual_expected()
                self.report.update(copy.deepcopy(LITERALS), **dict.fromkeys(PHASES, True), **dict.fromkeys(NONCLAIMS, False))
                self.report.update(copy.deepcopy(expected))
                require_report(self.report, expected)
                self._save('results.json', self.report)
                self._save('artifacts.json', dict(Artifacts={name: digest for name, digest in self.expected.items() if name != 'artifacts.json'}))
                self.admitted.close(); self._verify_outputs()
                require_report(self.report, expected)
                need(exact(self.api.structured((self.output / 'results.json').read_bytes()), self.report), 'written terminal report equality')
                self._expected_terminal = copy.deepcopy(expected)
            except BaseException as failure:
                revoke_failure(self, failure)
            return copy.deepcopy(self.report)
    return Suite


def prepare(args):
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize, 'fresh unoptimized -I -S -B interpreter')
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and own and Path(__file__).read_bytes() == own, 'exact executed runner bytes')
    sources = {Path(__file__).resolve(): own, HERE / 'SELECTED_LINK_CONTROLS_CONTRACT.md': (HERE / 'SELECTED_LINK_CONTROLS_CONTRACT.md').read_bytes()}
    with patch('subprocess.Popen', side_effect=AssertionError('selected link admission cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('selected link admission cannot execute shell commands')):
        for relative, pin in PINS.values():
            path = ROOT / relative; raw = path.read_bytes()
            need(sha(raw) == pin, 'pinned admission/slim source: ' + relative); sources[path] = raw
        replay_path = ROOT / PINS['replay'][0]
        replay = load('selected_link_positive_admission', replay_path, sources[replay_path])
        original, modules, policy, _, bundle, _, _ = replay.prepare(args)
        for path, raw in sources.items():
            need(original.watch.read(path, sha(raw)) == raw, 'enrolled executing source')
            need(path not in original.admitted.buffers or original.admitted.buffers[path] == raw, 'identical existing source buffer')
            original.admitted.buffers[path] = raw
        slim_path = ROOT / PINS['slim'][0]
        slim = load('selected_link_strict_slim', slim_path, sources[slim_path])
        suite = suite_type(type(original))(args, original.admitted, modules, sources)
        route = derive_route(suite.result, bundle, policy, modules['links'])
        owned(bundle, 'final-supported/image.elf', route['CapturedFinal']['Path'], route['CapturedFinal']['Sha256'], suite.watch.read)
        owned(bundle, 'final-supported/image.map', route['CapturedMap']['Path'], route['CapturedMap']['Sha256'], suite.watch.read)
        authority = archive_authority(suite, bundle, modules)
        native = suite.admitted.groups['Native']
        provenance = dict(Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv), OutputDir=str(suite.output)),
            NativeAuthority=dict(Root=str(native['Root']), ReceiptSha256=native['ReceiptSha256'], ArtifactsSha256=native['ManifestSha256']),
            PolicyAuthority=dict(Root=str(bundle['Root']), ReceiptSha256=bundle['Descriptor']['ReceiptSha256'],
                ArtifactsSha256=bundle['Descriptor']['ArtifactsSha256']))
        suite.configure(bundle, route, authority, provenance, slim)
        suite.admitted.close()
    return suite, modules


def run(suite, modules):
    error = None
    try:
        suite.start(); suite.run_controls()
    except BaseException as failure: error = failure
    return suite.finish(error)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
            'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory', 'inventory-receipt-sha256',
            'inventory-artifacts-sha256', 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--execute-reviewed-controls', action='store_true')
    args = parser.parse_args(argv)
    suite = None
    try:
        need(args.execute_reviewed_controls is True, 'explicit parent-reviewed native execution required')
        suite, modules = prepare(args)
        report = run(suite, modules)
        need(report.get('Status') == PASS, 'selected control run failed: ' + str(report.get('Error')))
        require_report(report, suite._expected_terminal)
        print(json.dumps({key: report[key] for key in ('Status', 'Scope', 'FreshLinksExecuted', 'IntendedLinkRejects',
            'FiveLinkControlsValidated', 'InputClosureVerified', 'OutputSealVerified', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
    except BaseException as failure:
        if suite is not None:
            try: revoke_failure(suite, failure)
            except BaseException as secondary: print('Failure diagnostics: ' + str(secondary), file=sys.stderr)
        print(type(failure).__name__ + ': ' + str(failure), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve(); raw = path.read_bytes()
    return load('selected_link_controls_bootstrapped_runtime', path, raw).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
