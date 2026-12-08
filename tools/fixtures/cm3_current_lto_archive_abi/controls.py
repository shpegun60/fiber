"""Fresh typed probes for admitted current CM3 archive LTO, not link controls."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-LTO-ARCHIVE-DECLARATIONS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_DECLARATION_PROBES_ONLY'
PINS = {
    'admission': ('tools/fixtures/cm3_current_lto_archive_bindings/witness.py',
        'AA810863DC668E99023EF9468E9E9B0DA464DB478E27C64E6021746DD84006B1'),
    'utility': ('tools/fixtures/cm0_final_cell/controls.py',
        '9FA3297C5C1D3861F8B422977E876D40B0F6D7275AA4431B0AC579AECB777C9A'),
    'probes': ('tools/fixtures/cm0_final_cell/components.py',
        '16490A20B1A75C5DBD2D21A5FED988C5BD82F4DE919350985B33491CE473A5F7'),
    'native': ('tools/fixtures/classic_final_image/run.py',
        'FBCBA0C4FF480E139ADE401ECFA90822E9EA01A6AB554CEF157036EC9DE7F014'),
    'process': ('tools/fixtures/freeze_cohorts/process_runner.py',
        'D00D16DBFC69C3F49DF24D8F8A7329045DD9545AF50CB37A39ACB38EAC48B104'),
    'recovery': ('tools/fixtures/cm3_lto_abi_controls/controls.py',
        '7984A228966FC17641BD83D23486DB7E50BC2B7E5BC12D70A712F6E83800F14F'),
}
BUFFER_PINS = {
    'tools/fixtures/ordinary_final_cell/abi.py': '43F2E49D638D0E586A24AD2B32D0B8D86C58CC9A63E134EF6AF064437278CAE5',
    'tools/fixtures/cm0_final_cell/abi.py': 'F5AA5CE6BD21130249D571D0AA03BD72C735DA04832C2B6DBF13EFD548CB4F4B',
    'tools/fixtures/cm3_current_lto_archive_bindings/CONTRACT.md': '6254A4EDEAF591159B01932AD77D3EEE181964607ACDF6762603CA045690DA49',
}
PROBES = ('types.c', 'attributes.c', 'slot_read.c', 'slot_write.c', 'slot_address.c')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'FinalReferenceParity',
    'CanonicalProtocolValidated', 'WholeSlotAccessIsolation', 'PolicyEquivalence', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'FiveLinkControlsValidated', 'PositiveLinkRevalidated', 'CpuExecution',
    'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified', 'RequiredCellSatisfied')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-declarations: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    result = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = result
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    return result


def require_report(report):
    need(type(report) is dict, 'literal declaration report')
    exact = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, RequiredCellCount=2774,
        RequiredCellsSatisfied=0, IntendedCompileRejects=3, AcceptedProbeCompiles=2, FreshLinksExecuted=0)
    for field, value in exact.items():
        need(type(report.get(field)) is type(value) and report[field] == value, 'exact report field: ' + field)
    need('Error' in report and report['Error'] is None and 'PrimaryError' in report
         and report['PrimaryError'] is None and report.get('ClosingErrors') == [], 'no primary or closing error')
    need(all(report.get(field) is False for field in NONCLAIMS), 'no stronger declaration-only claims')
    need(all(report.get(field) is True for field in ('InputClosureVerified', 'OutputSealVerified',
        'TypedDeclarationProbesValidated')), 'complete declared probe and closure flags')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities),
         'nonempty exact input hash/physical coverage')
    for path, digest in hashes.items():
        need(type(path) is str and path and type(digest) is str and len(digest) == 64
             and all(char in '0123456789ABCDEF' for char in digest), 'input path and SHA-256 encoding')
        identity = identities[path]
        need(type(identity) is list and len(identity) == 4
             and all(type(value) is int and value >= 0 for value in identity)
             and identity[2] > 0, 'input physical identity')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] == len(hashes),
         'complete exact input closing count')
    commands = report.get('Commands')
    need(type(commands) is list and len(commands) == 12, 'exact twelve probe commands')
    labels = []
    for name in PROBES:
        stem = name.removesuffix('.c').replace('_', '-')
        labels += ['discover probe ' + stem, 'compile probe ' + stem]
        if name in PROBES[:2]:
            labels.append('inspect slim ' + stem)
    need([row.get('Label') for row in commands] == labels, 'exact ordered command roles')
    for row in commands:
        rejected = row['Label'] in ('compile probe slot-read', 'compile probe slot-write', 'compile probe slot-address')
        need(row.get('State') == 'TERMINAL' and row.get('Status') == ('EXPECTED-NONZERO' if rejected else 'PASS')
             and type(row.get('Exit')) is int and type(row.get('ExpectedExit')) is int
             and row['Exit'] == row['ExpectedExit'] == (1 if rejected else 0)
             and row.get('TimedOut') is False and not row.get('JournalErrors'), 'complete terminal probe command')
    probes = report.get('ABIProbes')
    need(type(probes) is dict and set(probes) == set(PROBES), 'five complete probe results')
    for name, row in probes.items():
        accepted = name in PROBES[:2]
        need(type(row) is dict and type(row.get('Classification')) is dict
             and row['Classification'].get('AcceptedCompile') is accepted
             and row.get('CompileDependenciesVerified') is True, 'actual classified probe/dependencies')
        if accepted:
            need(type(row.get('SlimIR')) is dict and row['SlimIR'].get('SlimIR') is True,
                 'accepted genuine slim IR')
        else:
            need(row['Classification'].get('ObjectAbsent') is True, 'rejected probe leaves no object')
    declared = report.get('DeclaredProviders')
    need(type(declared) is dict and declared.get('Linkage') == 'archive'
         and declared.get('DeclaredProviderDependenciesBound') is True
         and type(declared.get('Providers')) is list and len(declared['Providers']) == 9,
         'fresh archive-specific provider declarations')
    need(type(report.get('PreprocessedAttributes')) is dict and report['PreprocessedAttributes'].get('Linkage') == 'archive',
         'same-attempt preprocessed attributes')


def succeeded(report):
    try:
        require_report(report)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return True


def suite_type(utility):
    class Suite(utility.Suite):
        def __init__(self, args, admitted, modules, buffers):
            self.admitted, self.modules = admitted, modules
            self.api, self.watch = admitted.replay_api, admitted.watch
            self.output = self.api.checked_path(args.output_dir, fresh=True)
            self.group = admitted.groups['Native']
            self.result = self.group['Result']
            self.capture_root = self.group['Root']
            self.base = self.api.checked_path(self.result['SeedBuild'], directory=True)
            self.bundle = self.watch.structured(self.base / 'artifacts.json')
            self.sources = copy.deepcopy(self.result['Sources'])
            self.objects = tuple(self.api.checked_path(row['Object']) for row in self.sources)
            need(len(self.sources) == 9 and all(row.get('SlimIR') is (index != 8)
                for index, row in enumerate(self.sources)), 'eight slim C providers plus native startup')
            self.native, self.process = modules['native'], modules['process']
            self.transport = admitted.api
            gcc = self.api.checked_path(self.result['CapturedCompiler'])
            self.tools = {name: gcc.with_name('arm-none-eabi-' + name + '.exe') for name in ('gcc', 'nm', 'objdump', 'readelf')}
            self.tools['ld'] = self.api.checked_path(self.result['ResolvedWorkers']['ld']['Path'])
            need(all(path in self.watch.hashes for path in self.tools.values()), 'already admitted compiler tools only')
            self.environment = self.watch.structured(self.capture_root / 'environment.json')
            self.environment.update(TEMP=str(self.output / 'tmp'), TMP=str(self.output / 'tmp'))
            denied = {ROOT, *(path.parent for path in self.watch.hashes)}
            need(not self.output.exists() and all(not self.output.is_relative_to(path)
                 and not path.is_relative_to(self.output) for path in denied), 'fresh disjoint command output')
            for path, raw in buffers.items():
                need(self.watch.read(path, sha(raw)) == raw, 'same authenticated executable helper bytes')
            self.admitted.close()
            self.commands, self.expected, self.identities = [], {}, {}
            self._started = self._finished = False
            self.report = dict(Status='FAIL', Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
                Error=None, PrimaryError=None, ClosingErrors=[], InputClosureVerified=False, OutputSealVerified=False,
                TypedDeclarationProbesValidated=False, NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41,
                FreshLinksExecuted=0, RequiredCellCount=2774, RequiredCellsSatisfied=0, IntendedCompileRejects=0,
                AcceptedProbeCompiles=0, CurrentInventory=copy.deepcopy(admitted.report['CurrentInventory']),
                CurrentCaptureProducer=copy.deepcopy(admitted.report['CurrentCaptureProducer']),
                SourceInventorySha256=admitted.report['SourceInventorySha256'],
                CaptureGroups=copy.deepcopy(admitted.report['CaptureGroups']),
                PositiveSources=copy.deepcopy(self.sources), Interpreter=copy.deepcopy(admitted.report['Interpreter']),
                BootstrapSources=[dict(Path=str(path), Sha256=sha(raw)) for path, raw in sorted(buffers.items())])
            self.report.update(dict.fromkeys(NONCLAIMS, False))

        def start(self):
            need(not self._started, 'suite starts once')
            self.admitted.close()
            self.api.checked_path(self.output, fresh=True)
            self.output.mkdir(parents=True, exist_ok=False)
            self._started = True
            info = self.output.stat()
            self.output_identity = info.st_dev, info.st_ino
            self._save('environment.json', self.environment)
            self._save('commands.json', self.commands)
            self._save('results.json', self.report)
            (self.output / 'tmp').mkdir()
            self.report['CapturedSources'] = [dict(Original=str(path), Sha256=sha(raw),
                Captured=str(self.write_input('source-buffers/%04d-%s' % (index, path.name), raw)))
                for index, (path, raw) in enumerate(sorted(self.admitted.buffers.items()))]
            return self

        def inspect_ir(self, obj):
            raw = self.watch.read(obj)
            header = self.transport.require_elf32le(raw)
            result = self.command([str(self.tools['readelf']), '-hSW', str(obj)], 'inspect slim ' + obj.stem)
            sections = self.transport.section_records(result.stdout.decode('ascii'))
            need(len(sections) == header['SectionCount'] and [row['Index'] for row in sections]
                 == list(range(header['SectionCount'])), 'actual complete slim section inventory')
            need(any(row['Name'].startswith('.gnu.lto_') for row in sections)
                 and not any(row['Size'] and 'X' in row['Flags'] for row in sections), 'genuine slim IR, no fat fallback')
            return dict(Object=str(obj), Sha256=sha(raw), SlimIR=True, Sections=sections)

        def _failure(self, error):
            try:
                super()._failure(error)
            finally:
                self.report.update(Status='FAIL', TypedDeclarationProbesValidated=False,
                    InputClosureVerified=False, OutputSealVerified=False)

        def finish(self, error=None):
            with patch('subprocess.Popen', side_effect=AssertionError('archive declaration finalization cannot execute processes')), \
                    patch('os.system', side_effect=AssertionError('archive declaration finalization cannot execute shell commands')):
                return self._finish(error)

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
                    InputHashes={str(path): value for path, value in sorted(self.watch.hashes.items())},
                    InputPhysicalIdentities={str(path): list(value) for path, value in sorted(self.admitted.outer_watch.identities.items())},
                    ClosingFilesVerified=len(self.watch.hashes))
                if error is None:
                    require_report(self.report)
                self._save('results.json', self.report)
                manifest = {name: value for name, value in self.expected.items() if name != 'artifacts.json'}
                self._save('artifacts.json', dict(Artifacts=manifest))
                self.admitted.close()
                self._verify_outputs()
            except BaseException as failure:
                self.modules['recovery'].revoke_failure(self, failure)
            return copy.deepcopy(self.report)

    return Suite


def prepare(args):
    need(not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         'fresh isolated unoptimized -I -S -B interpreter')
    need(not any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules), 'no inherited parser state')
    buffers = {}
    for relative, expected in (*PINS.values(), *BUFFER_PINS.items()):
        path = ROOT / relative
        raw = path.read_bytes()
        need(sha(raw) == expected, 'fixed authenticated helper: ' + relative)
        buffers[path] = raw
    for path in (Path(__file__).resolve(), HERE / 'abi.py', HERE / 'CONTRACT.md'):
        buffers[path] = path.read_bytes()
    with patch('subprocess.Popen', side_effect=AssertionError('archive declaration admission cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('archive declaration admission cannot execute shell commands')):
        admission = load('current_archive_declaration_admission', ROOT / PINS['admission'][0], buffers[ROOT / PINS['admission'][0]])
        admitted, _ = admission.prepare(args)
        for path, raw in buffers.items():
            need(admitted.watch.read(path, sha(raw)) == raw, 'enrolled helper hash/physical buffer')
            need(path not in admitted.buffers or admitted.buffers[path] == raw, 'helper source conflict')
            admitted.buffers[path] = raw
        original_read = Path.read_bytes

        def helper_read(path):
            if path.suffix == '.py':
                need(path in admitted.buffers, 'unknown helper import source')
                return admitted.buffers[path]
            return original_read(path)

        with patch.object(Path, 'read_bytes', helper_read):
            modules = {name: load('current_archive_declarations_' + name, ROOT / row[0], buffers[ROOT / row[0]])
                for name, row in PINS.items() if name != 'admission'}
            modules['abi'] = load('current_archive_declarations_pure_abi', HERE / 'abi.py', buffers[HERE / 'abi.py'])
        admitted.close()
        suite = suite_type(modules['utility'])(args, admitted, modules, buffers)
    return suite, modules


def run(suite, modules):
    error = None
    try:
        suite.start()
        root = suite.base / 'source'
        sources = {name[len('source/'):]: suite.watch.read(suite.base / name, digest)
            for name, digest in suite.bundle['Artifacts'].items() if name.startswith('source/')}
        suite.report['DeclaredProviders'] = modules['abi'].inspect_provider_dependencies(sources,
            suite.watch.read(suite.capture_root / 'results.json'), source_root=str(root), capture_root=str(suite.capture_root))
        probes = modules['abi'].emit_probes()
        need(tuple(probes) == PROBES, 'five independent exact ABI probes')
        suite.report['ABIProbes'] = {}
        for name, probe in probes.items():
            record = modules['probes'].compile_probe(suite, name, probe)
            suite.report['ABIProbes'][name] = record
            if name in PROBES[:2]:
                record['SlimIR'] = suite.inspect_ir(Path(record['Object']))
            if name == 'attributes.c':
                facts = modules['abi'].inspect_preprocessed_attributes(suite.watch.read(record['Preprocessed']))
                for direction, path in facts['CanonicalHeaders'].items():
                    expected = root / ('context/context_port_abi.h' if direction == 'forward' else 'context/context_runtime_port_abi.h')
                    need(suite.api.checked_path(path) == expected, 'same accepted-attempt canonical declaration origin')
                suite.report['PreprocessedAttributes'] = facts
        suite.report.update(TypedDeclarationProbesValidated=True, AcceptedProbeCompiles=2, IntendedCompileRejects=3)
        suite.write_input('component-facts.json', encoded({name: suite.report[name]
            for name in ('DeclaredProviders', 'ABIProbes', 'PreprocessedAttributes')}))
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
        with patch('subprocess.Popen', side_effect=AssertionError('archive declaration completion cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('archive declaration completion cannot execute shell commands')):
            require_report(report)
            print(json.dumps({key: report.get(key) for key in ('Status', 'Scope', 'AcceptedProbeCompiles',
                'IntendedCompileRejects', 'TypedDeclarationProbesValidated', 'InputClosureVerified',
                'OutputSealVerified', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
    except BaseException as failure:
        if suite is not None:
            try:
                with patch('subprocess.Popen', side_effect=AssertionError('archive declaration recovery cannot execute processes')), \
                        patch('os.system', side_effect=AssertionError('archive declaration recovery cannot execute shell commands')):
                    modules['recovery'].revoke_failure(suite, failure)
            except BaseException as secondary:
                print('Failure diagnostics: ' + type(secondary).__name__ + ': ' + str(secondary), file=sys.stderr)
        print(type(failure).__name__ + ': ' + str(failure), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
