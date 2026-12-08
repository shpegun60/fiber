"""Retained synthetic archive diagnostic tests; no compiler or admission."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'diagnostics.py'
HELPER = ROOT / 'tools/fixtures/cm3_lto_abi_controls/diagnostics.py'
HELPER_SHA256 = '0A1CD4EB14172C3E3FF1E5B05A733C7837404E7DD95C8D6953323EB26FEA250C'
MEMBER = '03-fiber_port.o'
TRAILER = 'collect2.exe: error: ld returned 1 exit status'
CASE_ROOT = None
BUFFERS = {}
subject = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load_subject(name='_synthetic_archive_link_diagnostics'):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, SUBJECT))
    sys.modules[name] = module
    exec(compile(BUFFERS[SUBJECT], str(SUBJECT), 'exec'), module.__dict__)
    return module


def inputs(symbol='SVC_Handler'):
    return dict(symbol=symbol, ld='C:/tool chain/bin/ld.exe', added='C:/attempt/added-handler.o',
        archive='C:/admitted/native/libfiber.a', member=MEMBER, source='C:/attempt/added-handler.c')


def diagnostic(args):
    return (args['ld'] + ': ' + args['added'] + " (symbol from plugin): in function `" + args['symbol'] + "':\n"
        + "(.text+0x0): multiple definition of `" + args['symbol'] + "'; " + args['member']
        + ' (symbol from plugin):(.text+0x0): first defined here\n' + TRAILER + '\n').encode('ascii')


def terminal(raw):
    return SimpleNamespace(returncode=1, stdout=b'', stderr=raw, timed_out=False,
                           State='TERMINAL', Status='FAIL', Error=None)


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.directory = CASE_ROOT / self._testMethodName
        self.directory.mkdir()
        self.serial = 0
        self.args = inputs()
        self.raw = diagnostic(self.args)
        (self.directory / 'positive.stderr').write_bytes(self.raw)
        (self.directory / 'inputs.json').write_bytes(encoded(self.args))

    def reject(self, result=None, args=None):
        result = terminal(self.raw) if result is None else result
        args = self.args if args is None else args
        stem = 'reject-%03d' % self.serial
        self.serial += 1
        record = dict(Inputs={key: dict(Type=type(value).__name__, Repr=repr(value)) for key, value in args.items()},
            Result={key: dict(Type=type(value).__name__, Repr=repr(value)) for key, value in vars(result).items()})
        (self.directory / (stem + '.json')).write_bytes(encoded(record))
        if type(result.stderr) is bytes:
            (self.directory / (stem + '.stderr')).write_bytes(result.stderr)
        with self.assertRaises((ValueError, TypeError, AttributeError)):
            subject.classify_duplicate(result, **args)

    def test_both_handlers_closed_evidence_and_nonclaims(self):
        for symbol in ('SVC_Handler', 'PendSV_Handler'):
            args = inputs(symbol)
            raw = diagnostic(args)
            result = terminal(raw)
            before = copy.deepcopy(vars(result))
            proof = subject.classify_duplicate(result, **args)
            self.assertEqual(vars(result), before)
            self.assertEqual(proof['Classification'], 'INTENDED-ARCHIVE-LTO-DUPLICATE')
            self.assertEqual(proof['DuplicateSymbols'], [symbol])
            self.assertEqual(proof['DiagnosticSha256'], sha(raw))
            self.assertEqual(proof['DiagnosticTextSha256'], sha(raw))
            for field, value in (('Linker', args['ld']), ('AddedObject', args['added']),
                    ('DeclaredArchive', args['archive']), ('OriginalMember', MEMBER), ('DeclaredAddedSource', args['source'])):
                self.assertEqual(proof[field], value)
            for field in ('ClosedGrammarValidated', 'PluginObjectDiagnostic', 'OriginalMemberBasenameDiagnostic'):
                self.assertIs(proof[field], True)
            for field in ('CommandProvenanceVerified', 'PhysicalIdentityChecked', 'FullABIProof', 'Qualification',
                    'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'RequiredCellSatisfied',
                    'ArchivePathPresent', 'ArchiveOwnershipProven', 'SourcePathPresent', 'SourceOwnershipProven'):
                self.assertIs(proof[field], False)
            self.assertIs(type(proof['RequiredCellsSatisfied']), int)
            self.assertEqual(proof['RequiredCellsSatisfied'], 0)
            self.assertEqual(proof['LinkerExitRecords'], 1)
            self.assertNotIn('OriginalObject', proof)
            self.assertNotIn('OriginalArchive', proof)
            self.assertNotIn('ArchiveMemberDiagnostic', proof)
            (self.directory / (symbol + '.stderr')).write_bytes(raw)
            (self.directory / (symbol + '.json')).write_bytes(encoded(proof))

    def test_exact_linker_added_member_and_unbound_declared_archive(self):
        for field, wrong in (('ld', 'C:/wrong/ld.exe'), ('added', 'C:/wrong/added-handler.o'),
                             ('member', '04-fiber_port.o')):
            with self.subTest(field=field):
                self.reject(args=dict(self.args, **{field: wrong}))
                observed = dict(self.args, **{field: wrong})
                self.reject(terminal(diagnostic(observed)))
        self.reject(terminal(self.raw.replace(b'03-fiber_port.o', b'fiber_port.o')))
        self.reject(terminal(self.raw.replace(b'03-fiber_port.o', b'../03-fiber_port.o')))
        for original in (b'C:/admitted/native/libfiber.a(03-fiber_port.o)',
                b'C:/wrong/libfiber.a(03-fiber_port.o)', b'C:/original/03-fiber_port.o',
                b'C:\\original\\03-fiber_port.o', b'/original/03-fiber_port.o',
                b'(03-fiber_port.o)', b'"03-fiber_port.o"'):
            self.reject(terminal(self.raw.replace(b"'; 03-fiber_port.o", b"'; " + original)))
        good = subject.classify_duplicate(terminal(self.raw), **self.args)
        wrong_args = dict(self.args, archive='C:/wrong/libfiber.a')
        declared = subject.classify_duplicate(terminal(self.raw), **wrong_args)
        self.assertEqual(declared['DeclaredArchive'], wrong_args['archive'])
        self.assertIs(declared['ArchivePathPresent'], False)
        self.assertIs(declared['ArchiveOwnershipProven'], False)
        self.assertEqual({key: value for key, value in good.items() if key != 'DeclaredArchive'},
                         {key: value for key, value in declared.items() if key != 'DeclaredArchive'})
        (self.directory / 'wrong-declared-archive.json').write_bytes(encoded(declared))

    def test_only_fixed_handlers_and_declared_input_shapes(self):
        for symbol in ('SysTick_Handler', 'svc_handler', 'SVC_Handler|PendSV_Handler', '', None, 1):
            self.reject(args=dict(self.args, symbol=symbol))
        for member in ('03-fiber_port.o/extra', '03-fiber_port.o)', '', None, Path(MEMBER), 3):
            self.reject(args=dict(self.args, member=member))
        for field in ('ld', 'added', 'archive', 'source'):
            for bad in ('relative/file', 'C:relative', '//server/share/file', '', None, 1, 'C:/bad\n/file'):
                with self.subTest(field=field, bad=bad):
                    self.reject(args=dict(self.args, **{field: bad}))
        for field, bad in (('added', 'C:/attempt/added.c'), ('archive', 'C:/native/provider.o'),
                           ('source', 'C:/attempt/added.h')):
            self.reject(args=dict(self.args, **{field: bad}))
        # The source is declared, not present in the plugin message or proven owned.
        args = dict(self.args, source='C:/other-declared/source.c')
        proof = subject.classify_duplicate(terminal(self.raw), **args)
        self.assertEqual(proof['DeclaredAddedSource'], args['source'])
        self.assertIs(proof['SourceOwnershipProven'], False)

    def test_closed_grammar_rejects_extra_or_different_causes(self):
        for old, new in ((b'(.text+0x0)', b'(.text+0x4)'), (b'(.text+0x0)', b'(.data+0x0)'),
                (b' (symbol from plugin)', b''), (b'in function `SVC_Handler', b'in function `PendSV_Handler'),
                (b"multiple definition of `SVC_Handler'", b"multiple definition of `PendSV_Handler'"),
                (b'first defined here', b'previously defined here'), (b'ld returned 1', b'ld returned 2')):
            self.reject(terminal(self.raw.replace(old, new)))
        for raw in (self.raw[:-1], self.raw + b'\n', b'\n' + self.raw, self.raw + self.raw,
                b'extra error\n' + self.raw, self.raw.replace(TRAILER.encode(), b'extra error\n' + TRAILER.encode()),
                self.raw.replace(b'\n', b'\r'), self.raw.replace(b'first defined', b'first\x00defined'),
                self.raw.replace(b'first defined', b'first\xffdefined'), self.raw.replace(b'first defined', b'first\x7fdefined'),
                self.raw.replace(b'\n', b'\n\n', 1), self.raw.replace(b'(.text+0x0)', b'(.text+0x00)', 1)):
            self.reject(terminal(raw))

    def test_terminal_exit_timeout_and_runner_failures(self):
        for field, values in (('returncode', (True, 1.0, '1', 0, 2, -1, None)),
                ('stdout', (b'noise', '', None)), ('stderr', (b'', '', None)),
                ('timed_out', (True, 0, None)), ('State', ('ATTEMPT', None, 1)),
                ('Status', ('PASS', 'EXPECTED-NONZERO', None)), ('Error', ('journal failure', False))):
            for value in values:
                with self.subTest(field=field, value=value):
                    result = terminal(self.raw)
                    setattr(result, field, value)
                    self.reject(result)
        for field, value in (('state', 'ATTEMPT'), ('status', 'PASS'), ('error', 'cleanup failure')):
            result = terminal(self.raw)
            setattr(result, field, value)
            self.reject(result)

    def test_pinned_path_spelling_and_crlf_normalization_only(self):
        args = dict(self.args, ld='c:\\TOOL CHAIN\\bin\\ld.exe', added=Path('C:/attempt/added-handler.o'),
                    archive='c:\\ADMITTED\\native\\libfiber.a')
        proof = subject.classify_duplicate(terminal(self.raw.replace(b'\n', b'\r\n')), **args)
        self.assertEqual(proof['DiagnosticTextSha256'], sha(self.raw))
        self.assertNotEqual(proof['DiagnosticSha256'], proof['DiagnosticTextSha256'])
        self.assertEqual(proof['DiagnosticNormalization'], 'CRLF-TO-LF-ONLY')
        for quote in ('"', "'"):
            observed = {key: quote + value + quote if key in ('ld', 'added') else value
                        for key, value in self.args.items()}
            subject.classify_duplicate(terminal(diagnostic(observed)), **self.args)
        posix = dict(self.args, ld='/tool/bin/ld', added='/attempt/added.o', archive='/native/libfiber.a', source='/attempt/added.c')
        subject.classify_duplicate(terminal(diagnostic(posix)), **posix)
        self.reject(terminal(self.raw.replace(b': first defined here', b':  first defined here')))
        self.reject(terminal(self.raw.replace(b' (symbol from plugin)', b'\t(symbol from plugin)')))

    def test_source_buffer_import_pin_and_no_old_duplicate_or_io(self):
        reads = []
        def buffered(path):
            self.assertEqual(path, HELPER)
            reads.append(path)
            return BUFFERS[path]
        with patch.object(Path, 'read_bytes', buffered):
            module = load_subject('_synthetic_buffered_archive_diagnostics')
        self.assertEqual(reads, [HELPER])
        with patch.object(Path, 'read_bytes', return_value=BUFFERS[HELPER] + b'\n'):
            with self.assertRaisesRegex(ValueError, 'fixed diagnostic helper hash'):
                load_subject('_synthetic_bad_pin_archive_diagnostics')
        with patch.object(module._helper, 'classify_duplicate', side_effect=AssertionError('old duplicate forbidden')) as old, \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('classifier IO forbidden')) as read, \
                patch.object(Path, 'write_bytes', side_effect=AssertionError('classifier IO forbidden')) as write, \
                patch('builtins.open', side_effect=AssertionError('classifier IO forbidden')) as opened, \
                patch('os.stat', side_effect=AssertionError('classifier IO forbidden')) as stat, \
                patch('subprocess.Popen', side_effect=AssertionError('classifier process forbidden')) as process, \
                patch('os.system', side_effect=AssertionError('classifier shell forbidden')) as shell:
            module.classify_duplicate(terminal(self.raw), **self.args)
            for mocked in (old, read, write, opened, stat, process, shell):
                mocked.assert_not_called()

    def test_undefined_is_unmodified_pinned_ltrans_grammar(self):
        self.assertIs(subject.classify_undefined, subject._helper.classify_undefined)
        expected = 'fiber_internal_runtime_port_abi_v1_anchor'
        machine = 'C:/attempt/image.ltrans0.ltrans.o'
        raw = (self.args['ld'] + ': ' + machine + ": in function `fiber_port_context_init':\n"
            + "<artificial>:(.text+0x4): undefined reference to `" + expected + "'\n" + TRAILER + '\n').encode('ascii')
        proof = subject.classify_undefined(terminal(raw), expected, self.args['ld'], machine=machine)
        self.assertEqual(proof['Classification'], 'INTENDED-LTO-UNDEFINED')
        self.assertIs(proof['Qualification'], False)
        self.assertTrue(proof['MachinePathCallerBound'])
        for changed in (raw + b'extra\n', raw.replace(expected.encode(), b'wrong_anchor'),
                        raw.replace(machine.encode(), b'C:/wrong/image.ltrans0.ltrans.o')):
            with self.assertRaises(ValueError):
                subject.classify_undefined(terminal(changed), expected, self.args['ld'], machine=machine)
        (self.directory / 'undefined.stderr').write_bytes(raw)
        (self.directory / 'undefined.json').write_bytes(encoded(proof))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True, type=Path)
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
    BUFFERS = {path: path.read_bytes() for path in (SUBJECT, Path(__file__).resolve(), HELPER)}
    if sha(BUFFERS[HELPER]) != HELPER_SHA256:
        raise ValueError('frozen diagnostic helper hash mismatch')
    sources = []
    for path, raw in sorted(BUFFERS.items()):
        target = output / 'source-buffers' / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        sources.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(), Size=len(raw), Sha256=sha(raw)))
    log = io.StringIO()
    with patch('subprocess.Popen', side_effect=AssertionError('host processes forbidden')), \
            patch('os.system', side_effect=AssertionError('host shell forbidden')), redirect_stdout(log), redirect_stderr(log):
        def buffered(path):
            if path != HELPER:
                raise ValueError('unknown executable source read')
            return BUFFERS[path]
        with patch.object(Path, 'read_bytes', buffered):
            subject = load_subject()
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DiagnosticTests)
        if suite.countTestCases() != 8:
            raise ValueError('exact eight-method bounded diagnostic suite required')
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    (output / 'tests.log').write_text(log.getvalue(), encoding='utf-8', newline='\n')
    def inventory():
        files = {}
        for path in sorted(output.rglob('*')):
            if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('retained reparse/symlink forbidden')
            if path.is_file() and path.name not in ('results.json', 'fixture-manifest.json'):
                raw = path.read_bytes()
                files[path.relative_to(output).as_posix()] = dict(Size=len(raw), Sha256=sha(raw))
        return files
    initial = inventory()
    closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    copied = all((output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])] for row in sources)
    source_closed = all(closing[str(path)] == sha(raw) for path, raw in BUFFERS.items())
    fixture_closed = initial == inventory()
    complete = (result.wasSuccessful() and result.testsRun == 8 and not result.skipped and
        not result.expectedFailures and not result.unexpectedSuccesses and copied and source_closed and fixture_closed)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun, Failures=len(result.failures),
        Errors=len(result.errors), Skipped=len(result.skipped), Scope='SYNTHETIC_ARCHIVE_LTO_DIAGNOSTIC_GRAMMAR_ONLY',
        SourceBuffers=sources, ClosingSourceHashes=closing, SourceCopiesVerified=copied,
        SourceClosureVerified=source_closed, FixtureClosureVerified=fixture_closed, AccountingVerified=complete,
        FixtureInventorySha256=sha(encoded(initial)), FixturesRetained=True, Admission=False,
        ActualDiagnosticCaptured=False, ActualCaptureRead=False, CompilerInvocations=0, CpuExecution=False,
        BoardExecution=False, Qualification=False, RequiredCellsSatisfied=0,
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    receipt = encoded(report)
    (output / 'results.json').write_bytes(receipt)
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', SourceBuffers=sources,
        Artifacts=dict(initial, **{'results.json': dict(Size=len(receipt), Sha256=sha(receipt))})))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (initial != inventory() or (output / 'results.json').read_bytes() != receipt
            or (output / 'fixture-manifest.json').read_bytes() != manifest
            or any(path.read_bytes() != raw for path, raw in BUFFERS.items())):
        raise ValueError('post-accounting retained artifact/source closing failed')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(output / 'results.json'), Sha256=sha(receipt),
                         ManifestSha256=sha(manifest)), sort_keys=True), flush=True)
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
