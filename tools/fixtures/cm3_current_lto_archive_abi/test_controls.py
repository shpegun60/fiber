"""Retained synthetic declaration-driver tests; no real admission or compiler."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import os
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'controls.py'
CASE_ROOT = None
BUFFERS = {}
subject = None
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'FinalReferenceParity',
    'CanonicalProtocolValidated', 'WholeSlotAccessIsolation', 'PolicyEquivalence', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'FiveLinkControlsValidated', 'PositiveLinkRevalidated', 'CpuExecution',
    'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified', 'RequiredCellSatisfied')
PROBES = ('types.c', 'attributes.c', 'slot_read.c', 'slot_write.c', 'slot_address.c')
CLI_NAMES = ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
    'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory', 'inventory-receipt-sha256',
    'inventory-artifacts-sha256', 'output-dir')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def report_fixture():
    closure_paths = (SUBJECT, HERE / 'CONTRACT.md')
    hashes = {str(path): sha(BUFFERS[path]) for path in closure_paths}
    identities = {}
    for path in closure_paths:
        info = path.stat()
        identities[str(path)] = [info.st_dev, info.st_ino, info.st_nlink, info.st_size]
    report = dict(Status='CURRENT-CM3-LTO-ARCHIVE-DECLARATIONS-PASS-NOT-QUALIFIED',
        Scope='CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_DECLARATION_PROBES_ONLY', Profile='CM3',
        Mode='O2-lto', Linkage='archive', LTO=True, NativeCommandsReconstructed=66,
        ReferenceCommandsReconstructed=41, RequiredCellCount=2774, RequiredCellsSatisfied=0,
        IntendedCompileRejects=3, AcceptedProbeCompiles=2, FreshLinksExecuted=0,
        Error=None, PrimaryError=None, ClosingErrors=[], InputClosureVerified=True,
        OutputSealVerified=True, TypedDeclarationProbesValidated=True, Commands=[], ABIProbes={},
        InputHashes=hashes, InputPhysicalIdentities=identities, ClosingFilesVerified=len(hashes),
        DeclaredProviders=dict(Linkage='archive', DeclaredProviderDependenciesBound=True,
                               Providers=[{} for _ in range(9)]),
        PreprocessedAttributes=dict(Linkage='archive'))
    report.update(dict.fromkeys(NONCLAIMS, False))
    for name in PROBES:
        accepted = name in PROBES[:2]
        stem = name[:-2].replace('_', '-')
        labels = ['discover probe ' + stem, 'compile probe ' + stem]
        if accepted:
            labels.append('inspect slim ' + stem)
        for label in labels:
            rejected = not accepted and label.startswith('compile ')
            report['Commands'].append(dict(Label=label, State='TERMINAL',
                Status='EXPECTED-NONZERO' if rejected else 'PASS', Exit=1 if rejected else 0,
                ExpectedExit=1 if rejected else 0, TimedOut=False, JournalErrors=[]))
        row = dict(Classification=dict(AcceptedCompile=accepted), CompileDependenciesVerified=True)
        if accepted:
            row['SlimIR'] = dict(SlimIR=True)
        else:
            row['Classification']['ObjectAbsent'] = True
        report['ABIProbes'][name] = row
    return report


class ControlsTests(unittest.TestCase):
    def setUp(self):
        self.directory = CASE_ROOT / self._testMethodName
        self.directory.mkdir()
        (self.directory / 'positive-report.json').write_bytes(encoded(report_fixture()))

    def guards(self, phase):
        # Assert the production guard, not the outer host safety net, stopped each call.
        prefix = 'archive declaration ' + phase + ' cannot execute '
        with self.assertRaisesRegex(AssertionError, '^' + re.escape(prefix + 'processes') + '$'):
            subprocess.Popen([sys.executable, '-c', 'raise SystemExit(99)'])
        with self.assertRaisesRegex(AssertionError, '^' + re.escape(prefix + 'shell commands') + '$'):
            os.system('exit 99')

    def test_valid_report_is_nonmutating_and_never_promotes(self):
        report = report_fixture()
        before = encoded(report)
        subject.require_report(report)
        self.assertIs(subject.succeeded(report), True)
        self.assertEqual(encoded(report), before)
        for field in NONCLAIMS:
            for bad in (True, 0, None, 'false'):
                with self.subTest(field=field, bad=bad):
                    self.assertFalse(subject.succeeded(dict(report, **{field: bad})))
            missing = copy.deepcopy(report)
            del missing[field]
            self.assertFalse(subject.succeeded(missing))

    def test_exact_routes_counters_flags_and_errors(self):
        report = report_fixture()
        counts = ('NativeCommandsReconstructed', 'ReferenceCommandsReconstructed', 'RequiredCellCount',
            'RequiredCellsSatisfied', 'IntendedCompileRejects', 'AcceptedProbeCompiles', 'FreshLinksExecuted',
            'ClosingFilesVerified')
        for field in counts:
            for bad in (True, False, float(report[field]), str(report[field]), None, report[field] + 1):
                with self.subTest(field=field, bad=bad):
                    self.assertFalse(subject.succeeded(dict(report, **{field: bad})))
        for field, bad in (('Status', 'PASS'), ('Scope', 'direct'), ('Profile', 'CM4'),
                ('Mode', 'Os-lto'), ('Linkage', 'direct'), ('LTO', 1), ('LTO', False),
                ('NativeCommandsReconstructed', 57), ('Error', 'early'), ('PrimaryError', 'early'),
                ('ClosingErrors', ['late'])):
            self.assertFalse(subject.succeeded(dict(report, **{field: bad})))
        for field in ('InputClosureVerified', 'OutputSealVerified', 'TypedDeclarationProbesValidated'):
            for bad in (1, False, None):
                self.assertFalse(subject.succeeded(dict(report, **{field: bad})))
        for bad in (None, [], 'PASS', {}):
            self.assertFalse(subject.succeeded(bad))
        self.check_closure_regressions(report)

    def check_closure_regressions(self, good):
        class DictSubclass(dict):
            pass
        class ListSubclass(list):
            pass
        class StringSubclass(str):
            pass
        class IntSubclass(int):
            pass
        hashes, identities = good['InputHashes'], good['InputPhysicalIdentities']
        first, second = hashes
        for field in ('InputHashes', 'InputPhysicalIdentities', 'ClosingFilesVerified'):
            report = copy.deepcopy(good)
            del report[field]
            with self.subTest(missing=field):
                self.assertFalse(subject.succeeded(report))
        for field in ('InputHashes', 'InputPhysicalIdentities'):
            for bad in ({}, None, [], (), 'map', True, DictSubclass(good[field])):
                with self.subTest(field=field, malformed=bad):
                    self.assertFalse(subject.succeeded(dict(good, **{field: bad})))
        self.assertFalse(subject.succeeded(dict(good, InputHashes={}, InputPhysicalIdentities={}, ClosingFilesVerified=0)))
        for field in ('InputHashes', 'InputPhysicalIdentities'):
            partial = dict(good[field])
            del partial[second]
            extra = dict(good[field], **{str(self.directory / 'unclosed-input'): good[field][first]})
            for bad in (partial, extra):
                with self.subTest(field=field, coverage=list(bad)):
                    self.assertFalse(subject.succeeded(dict(good, **{field: bad})))
        for bad in ('', 1, None, StringSubclass(first)):
            report = copy.deepcopy(good)
            for field in ('InputHashes', 'InputPhysicalIdentities'):
                value = report[field].pop(first)
                report[field][bad] = value
            with self.subTest(path=bad):
                self.assertFalse(subject.succeeded(report))
        for bad in (None, True, 64, b'A' * 64, '', 'A' * 63, 'A' * 65, 'G' * 64,
                    'a' * 64, 'A' * 63 + '\n', StringSubclass(hashes[first])):
            report = copy.deepcopy(good)
            report['InputHashes'][first] = bad
            with self.subTest(digest=bad):
                self.assertFalse(subject.succeeded(report))
        for bad in (None, True, {}, (), [], [0, 1, 1], [0, 1, 1, 2, 3],
                    tuple(identities[first]), ListSubclass(identities[first])):
            report = copy.deepcopy(good)
            report['InputPhysicalIdentities'][first] = bad
            with self.subTest(identity=bad):
                self.assertFalse(subject.succeeded(report))
        for index in range(4):
            for bad in (-1, True, False, 1.0, '1', None, IntSubclass(1)):
                report = copy.deepcopy(good)
                report['InputPhysicalIdentities'][first][index] = bad
                with self.subTest(identity_index=index, value=bad):
                    self.assertFalse(subject.succeeded(report))
        report = copy.deepcopy(good)
        report['InputPhysicalIdentities'][first][2] = 0
        self.assertFalse(subject.succeeded(report))
        for bad in (0, 1, 3, -1, IntSubclass(2)):
            self.assertFalse(subject.succeeded(dict(good, ClosingFilesVerified=bad)))
        # A single closed entry is valid, but True must not pass as its count of one.
        one = dict(good, InputHashes={first: hashes[first]},
                   InputPhysicalIdentities={first: identities[first]}, ClosingFilesVerified=1)
        self.assertTrue(subject.succeeded(one))
        self.assertFalse(subject.succeeded(dict(one, ClosingFilesVerified=True)))
        (self.directory / 'positive-single-input-report.json').write_bytes(encoded(one))

    def test_exact_twelve_roles_and_terminal_rejects(self):
        good = report_fixture()
        for commands in ([], tuple(good['Commands']), good['Commands'][:-1],
                         list(reversed(good['Commands'])), good['Commands'] + [good['Commands'][0]]):
            self.assertFalse(subject.succeeded(dict(good, Commands=commands)))
        for index, row in enumerate(good['Commands']):
            for field, bad in (('Label', 'link positive'), ('State', 'ATTEMPT'), ('Exit', True),
                    ('Exit', float(row['Exit'])), ('ExpectedExit', False), ('TimedOut', 0),
                    ('TimedOut', True), ('JournalErrors', ['late']), ('Status', 'PASS' if row['Exit'] else 'EXPECTED-NONZERO')):
                with self.subTest(index=index, field=field):
                    report = copy.deepcopy(good)
                    report['Commands'][index][field] = bad
                    self.assertFalse(subject.succeeded(report))

    def test_probe_shape_and_exact_undeclared_cause(self):
        good = report_fixture()
        for name in PROBES:
            for bad in (1, not (name in PROBES[:2]), None):
                report = copy.deepcopy(good)
                report['ABIProbes'][name]['Classification']['AcceptedCompile'] = bad
                self.assertFalse(subject.succeeded(report))
            for bad in (1, False, None):
                report = copy.deepcopy(good)
                report['ABIProbes'][name]['CompileDependenciesVerified'] = bad
                self.assertFalse(subject.succeeded(report))
            report = copy.deepcopy(good)
            del report['ABIProbes'][name]
            self.assertFalse(subject.succeeded(report))
            report = copy.deepcopy(good)
            row = report['ABIProbes'][name]
            if name in PROBES[:2]:
                row['SlimIR']['SlimIR'] = 1
            else:
                row['Classification']['ObjectAbsent'] = 1
            self.assertFalse(subject.succeeded(report))
        for field, bad in (('DeclaredProviders', dict(Linkage='direct', Providers=[{}] * 9,
                DeclaredProviderDependenciesBound=True)), ('DeclaredProviders', dict(Linkage='archive',
                Providers=[{}] * 8, DeclaredProviderDependenciesBound=True)),
                ('PreprocessedAttributes', dict(Linkage='direct'))):
            self.assertFalse(subject.succeeded(dict(good, **{field: bad})))
        path = ROOT / subject.PINS['probes'][0]
        probes = load('_declaration_test_probe_classifier', path, BUFFERS[path])
        for name, (parameters, statement) in probes.SLOT_PROBES.items():
            source = self.directory / name
            lines = ['#include "context/context_port_abi.h"', '#include "context/context_runtime_port_abi.h"',
                'void cm0_abi_' + source.stem + '(' + parameters + ')', '{', '    ' + statement, '}']
            raw = ('\n'.join(lines) + '\n').encode('ascii')
            source.write_bytes(raw)
            column = lines[4].index(probes.SLOT) + 1
            location = str(source) + ':5:' + str(column)
            suggestion = 'fiber_internal_runtime_require_current_context'
            marker = '      | ' + ' ' * (column - 1)
            diagnostic = ('\n'.join([str(source) + ": In function 'cm0_abi_" + source.stem + "':",
                location + ": error: '" + probes.SLOT + "' undeclared (first use in this function); did you mean '" + suggestion + "'?",
                '    5 | ' + lines[4], marker + '^' + '~' * (len(probes.SLOT) - 1), marker + suggestion,
                location + ': note: each undeclared identifier is reported only once for each function it appears in']) + '\n').encode('ascii')
            (self.directory / (name + '.stderr')).write_bytes(diagnostic)
            result = SimpleNamespace(returncode=1, timed_out=False, stdout=b'', stderr=diagnostic)
            def classify(value=result, exists=False, source_raw=raw):
                return probes.classify_undeclared(value, probes.SLOT, object_exists=exists,
                    source_path=source, source_bytes=source_raw)
            self.assertIs(classify()['ObjectAbsent'], True)
            for field, bad in (('returncode', True), ('timed_out', True), ('stdout', b'noise'),
                    ('stderr', diagnostic + b'extra error\n'), ('stderr', b'other failure\n')):
                with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                    classify(SimpleNamespace(**dict(vars(result), **{field: bad})))
            with self.assertRaises(ValueError):
                classify(exists=True)
            with self.assertRaises(ValueError):
                classify(source_raw=raw + b'\n')

    def test_prepare_enrolls_buffers_under_production_guards(self):
        self.assertEqual(subject.PINS['recovery'][1],
            '7984A228966FC17641BD83D23486DB7E50BC2B7E5BC12D70A712F6E83800F14F')
        enrolled, loaded, constructors = {}, [], []
        def read(path, digest):
            self.assertEqual(digest, sha(BUFFERS[path]))
            enrolled[path] = BUFFERS[path]
            return BUFFERS[path]
        admitted = SimpleNamespace(watch=SimpleNamespace(read=read), buffers={}, close=lambda: self.guards('admission'))
        def admission_prepare(args):
            self.guards('admission')
            return admitted, None
        def fake_load(name, path, raw):
            self.guards('admission')
            self.assertEqual(raw, BUFFERS[path])
            loaded.append(path)
            if name == 'current_archive_declaration_admission':
                return SimpleNamespace(prepare=admission_prepare)
            self.assertEqual(path.read_bytes(), raw)
            with self.assertRaisesRegex(ValueError, 'unknown helper import source'):
                (self.directory / 'unknown.py').read_bytes()
            return SimpleNamespace()
        def constructor(args, candidate, modules, buffers):
            self.assertIs(candidate, admitted)
            self.assertEqual(buffers, enrolled)
            self.assertEqual(admitted.buffers, enrolled)
            constructors.append(True)
            return 'synthetic-suite'
        with patch.object(subject, 'load', side_effect=fake_load), \
                patch.object(subject, 'suite_type', return_value=constructor):
            suite, _ = subject.prepare(SimpleNamespace())
        self.assertEqual(suite, 'synthetic-suite')
        self.assertEqual(constructors, [True])
        self.assertEqual(len(loaded), len(subject.PINS) + 1)
        self.assertIn(SUBJECT, enrolled)
        self.assertIn(HERE / 'abi.py', enrolled)
        self.assertIn(HERE / 'CONTRACT.md', enrolled)
        (self.directory / 'enrollment.json').write_bytes(encoded({str(p): sha(raw) for p, raw in sorted(enrolled.items())}))

    def test_early_save_error_retains_identity_and_finish_guards(self):
        events = []
        owner = self
        class Base:
            def _failure(self, error):
                owner.guards('finalization')
                events.append('failure-hook')
        suite = object.__new__(subject.suite_type(SimpleNamespace(Suite=Base)))
        suite.output = self.directory / 'owned-output'
        suite._started = suite._finished = False
        suite.admitted = SimpleNamespace(close=lambda: None)
        suite.api = SimpleNamespace(checked_path=lambda path, **kw: path)
        suite.environment, suite.commands, suite.report = {}, [], report_fixture()
        def save(name, value):
            self.assertTrue(suite._started)
            info = suite.output.stat()
            self.assertEqual(suite.output_identity, (info.st_dev, info.st_ino))
            raise OSError('synthetic first journal failure')
        suite._save = save
        with self.assertRaisesRegex(OSError, 'first journal failure'):
            suite.start()
        self.assertTrue(suite._started)
        self.assertEqual(list(suite.output.iterdir()), [])
        def verify():
            self.guards('finalization')
            raise OSError('synthetic closing failure')
        def recover(candidate, error):
            self.guards('finalization')
            self.assertIs(candidate, suite)
            events.append('internal-recovery')
            candidate.report.update(Status='FAIL', TypedDeclarationProbesValidated=False,
                InputClosureVerified=False, OutputSealVerified=False)
        suite.verify_objects = verify
        suite.modules = dict(recovery=SimpleNamespace(revoke_failure=recover))
        report = suite.finish(OSError('synthetic first journal failure'))
        self.assertEqual(events, ['failure-hook', 'internal-recovery'])
        self.assertEqual(report['Status'], 'FAIL')
        self.assertFalse(subject.succeeded(report))
        info = suite.output.stat()
        self.assertEqual(suite.output_identity, (info.st_dev, info.st_ino))
        (self.directory / 'failure-report.json').write_bytes(encoded(report))

    def test_cli_exact_arguments_and_completion_guard(self):
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'synthetic-' + name)]
        for bad in ([], argv[:-2], argv + ['--mode', 'O2'], argv + ['--linkage', 'direct'],
                    argv + ['--recipe', 'anything'], ['--native', 'abbreviated'] + argv[2:]):
            with self.subTest(argv=bad), patch.object(subject, 'prepare') as prepare:
                with self.assertRaises(SystemExit) as caught:
                    subject.main(bad)
                self.assertEqual(caught.exception.code, 2)
                prepare.assert_not_called()
        checked = []
        original = subject.require_report
        def require(report):
            self.guards('completion')
            checked.append(True)
            original(report)
        with patch.object(subject, 'prepare', return_value=(object(), {})), \
                patch.object(subject, 'run', return_value=report_fixture()), \
                patch.object(subject, 'require_report', side_effect=require), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(subject.main(argv), 0)
        self.assertEqual(checked, [True])
        self.assertEqual(json.loads(output.getvalue())['RequiredCellsSatisfied'], 0)

    def test_cli_broken_summary_revokes_under_recovery_guard(self):
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'synthetic-' + name)]
        path = ROOT / subject.PINS['recovery'][0]
        recovery = load('_declaration_test_recovery', path, BUFFERS[path])
        report, events = report_fixture(), []
        suite = SimpleNamespace(report=report, _started=False)
        def failure(error):
            self.guards('recovery')
            events.append('failure-hook')
            report['TypedDeclarationProbesValidated'] = True
            raise OSError('synthetic failure hook failure')
        suite._failure = failure
        def revoke(candidate, error):
            self.guards('recovery')
            self.assertIsInstance(error, BrokenPipeError)
            events.append('recovery')
            recovery.revoke_failure(candidate, error)
        def printing(*args, **kwargs):
            if kwargs.get('file') is sys.stderr:
                return None
            self.guards('completion')
            self.assertIs(kwargs.get('flush'), True)
            raise BrokenPipeError('synthetic summary failure')
        with patch.object(subject, 'prepare', return_value=(suite, dict(recovery=SimpleNamespace(revoke_failure=revoke)))), \
                patch.object(subject, 'run', return_value=report), patch.object(subject, 'print', side_effect=printing, create=True):
            self.assertEqual(subject.main(argv), 1)
        self.assertEqual(events, ['recovery', 'failure-hook'])
        self.assertEqual(report['Status'], 'FAIL')
        for field in ('TypedDeclarationProbesValidated', 'FiveLinkControlsValidated', 'InputClosureVerified', 'OutputSealVerified'):
            self.assertIs(report[field], False)
        self.assertIn('BrokenPipeError', report['PrimaryError'])
        self.assertTrue(any('failure hook' in error for error in report['ClosingErrors']))
        (self.directory / 'revoked-report.json').write_bytes(encoded(report))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    if output.exists() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external retained output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized -I -S -B interpreter required')
    output.mkdir(parents=True, exist_ok=False)
    global CASE_ROOT, BUFFERS, subject
    CASE_ROOT = output / 'cases'
    CASE_ROOT.mkdir()
    log = io.StringIO()
    with patch('subprocess.Popen', side_effect=AssertionError('host safety net: processes forbidden')), \
            patch('os.system', side_effect=AssertionError('host safety net: shell forbidden')), \
            redirect_stdout(log), redirect_stderr(log):
        raw = SUBJECT.read_bytes()
        subject = load('_synthetic_current_archive_declaration_controls', SUBJECT, raw)
        paths = {path for path in HERE.iterdir() if path.is_file() and path.suffix in ('.py', '.md')}
        paths.update(ROOT / row[0] for row in subject.PINS.values())
        paths.update(ROOT / relative for relative in subject.BUFFER_PINS)
        BUFFERS = {path: path.read_bytes() for path in sorted(paths)}
        if BUFFERS[SUBJECT] != raw:
            raise ValueError('driver changed during source capture')
        for relative, expected in (*subject.PINS.values(), *subject.BUFFER_PINS.items()):
            if sha(BUFFERS[ROOT / relative]) != expected:
                raise ValueError('pinned helper changed: ' + relative)
        sources = []
        for path, source in BUFFERS.items():
            target = output / 'source-buffers' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source)
            sources.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(),
                                Sha256=sha(source), Size=len(source)))
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ControlsTests)
        if suite.countTestCases() != 8:
            raise ValueError('exact eight-method bounded controls suite required')
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    (output / 'tests.log').write_text(log.getvalue(), encoding='utf-8', newline='\n')
    def inventory():
        files = {}
        for path in sorted(output.rglob('*')):
            if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('retained reparse/symlink forbidden')
            if path.is_file() and path.name not in ('results.json', 'fixture-manifest.json'):
                data = path.read_bytes()
                files[path.relative_to(output).as_posix()] = dict(Size=len(data), Sha256=sha(data))
        return files
    initial = inventory()
    closing_sources = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    copied = all((output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])] for row in sources)
    closed = all(closing_sources[str(path)] == sha(source) for path, source in BUFFERS.items())
    fixture_closed = initial == inventory()
    complete = (result.wasSuccessful() and result.testsRun == 8 and not result.skipped and
        not result.expectedFailures and not result.unexpectedSuccesses and copied and closed and fixture_closed)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun, Failures=len(result.failures),
        Errors=len(result.errors), Skipped=len(result.skipped), Scope='SYNTHETIC_ARCHIVE_DECLARATION_CONTROLS_ONLY',
        SourceBuffers=sources, ClosingSourceHashes=closing_sources, SourceCopiesVerified=copied,
        SourceClosureVerified=closed, FixtureClosureVerified=fixture_closed, AccountingVerified=complete,
        FixtureInventorySha256=sha(encoded(initial)), FixturesRetained=True, Admission=False,
        AdmissionMocked=True, ActualCaptureRead=False, CompilerInvocations=0, CpuExecution=False,
        BoardExecution=False, Qualification=False, RequiredCellsSatisfied=0,
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    receipt = encoded(report)
    (output / 'results.json').write_bytes(receipt)
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', SourceBuffers=sources,
        Artifacts=dict(initial, **{'results.json': dict(Size=len(receipt), Sha256=sha(receipt))})))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (initial != inventory() or (output / 'results.json').read_bytes() != receipt
            or (output / 'fixture-manifest.json').read_bytes() != manifest
            or any(path.read_bytes() != source for path, source in BUFFERS.items())):
        raise ValueError('post-accounting retained artifact/source closing failed')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(output / 'results.json'),
        Sha256=sha(receipt), ManifestSha256=sha(manifest)), sort_keys=True), flush=True)
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
