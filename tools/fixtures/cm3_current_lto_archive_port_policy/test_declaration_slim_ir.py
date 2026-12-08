"""Retained declaration-only slim-IR exception tests with real frozen parsers."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEAF = HERE / 'declaration_slim_ir.py'
CONTRACT = HERE / 'DECLARATION_SLIM_IR_CONTRACT.md'
STRICT = HERE / 'slim_ir.py'
FIXTURE = HERE / 'test_slim_ir.py'
TRANSPORT = ROOT / 'tools/fixtures/cm3_lto_transport/probe.py'
PINS = {STRICT: '35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3',
    FIXTURE: 'E002760DD6CB268F15084122B7F37A0132BB4D9EE706751AE0C3836A12A51965',
    TRANSPORT: 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'}
EMPTY_NAME = '.gnu.lto_.symtab.c6b03c3e'
EMPTY_INDEX = 11
INPUTS, EVENTS, TRACES = {}, [], []
subject = strict = fixture = transport = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def model(name=EMPTY_NAME, kind=1, flags=0x80000000, data=b''):
    rows = fixture.definitions()
    rows.append(fixture.section(name, kind=kind, flags=flags, data=data))
    return fixture.model(rows)


def inspect(item, leaf=None):
    return (leaf or subject).inspect(item.raw, item.stdout, transport)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.'):
        with self.assertRaisesRegex(ValueError, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def test_exact_source_pins_catalogs_and_bootstrap(self):
        for path, pin in PINS.items(): self.assertEqual(sha(INPUTS[path]), pin)
        for module, path in ((subject, LEAF), (strict, STRICT), (fixture, FIXTURE), (transport, TRANSPORT)):
            self.assertEqual(module.__executed_source_bytes__, INPUTS[path])
        for field in ('NONCLAIMS', 'TYPES', 'FLAG_BITS', 'FIELDS'):
            self.assertEqual(getattr(subject, field), getattr(strict, field))
        self.assertNotEqual(subject.SCOPE, strict.SCOPE)
        path = Path(__file__).resolve(); main = Mock(return_value=23)
        loader = Mock(return_value=NS(main=main))
        with patch.object(Path, 'read_bytes', return_value=INPUTS[path]), patch.dict(bootstrap.__globals__, inject=loader):
            self.assertEqual(bootstrap(), 23)
        self.assertEqual(loader.call_args.args[1:], (path, INPUTS[path])); main.assert_called_once_with()

    def test_allowed_empty_symbol_table_same_exact_bytes_strict_leaf_rejects(self):
        item = model(); before = (item.raw, item.stdout)
        result = inspect(item)
        self.reject(lambda: inspect(item, strict), 'strict old leaf/same exact bytes', 'nonempty stored nonallocated LTO section')
        self.assertEqual((item.raw, item.stdout), before)
        self.assertEqual(result['Scope'], 'CURRENT_CM3_DECLARATION_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY')
        self.assertEqual(result['Sections'], transport.section_records(item.stdout.decode('ascii')))
        self.assertEqual(result['Header'], transport.require_elf32le(item.raw))
        self.assertEqual(result['ObjectSha256'], sha(item.raw))
        self.assertEqual(result['ReadelfSha256'], sha(item.stdout))
        self.assertEqual(result['HeaderSha256'], sha(item.raw[:52]))
        self.assertEqual(result['SectionTableSha256'], sha(item.raw[item.table_offset:]))
        self.assertEqual(result['EmptyLTOSymbolTableIndices'], [EMPTY_INDEX])
        self.assertEqual(result['LTOSectionIndices'], [4, 5, EMPTY_INDEX])
        self.assertEqual(result['NonemptyLTOSections'], 2)
        self.assertEqual(result['RawSections'][EMPTY_INDEX]['DataSha256'], sha(b''))
        self.assertEqual(result['RawSections'][EMPTY_INDEX]['Size'], 0)
        self.assertEqual(result['RawSections'][EMPTY_INDEX]['TypeValue'], 1)
        self.assertEqual(result['RawSections'][EMPTY_INDEX]['FlagsValue'], 0x80000000)
        self.assertEqual(result['NonemptyExecutableSections'], 0)
        for field in ('SlimIR', 'FreshSlimIRValidated', 'MachineFallbackAbsent'): self.assertIs(result[field], True)
        self.assertIs(type(result['NonemptyLTOSections']), int)
        self.assertIs(type(result['RequiredCellsSatisfied']), int)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        for field in fixture.NONCLAIMS: self.assertIs(result[field], False)
        TRACES.append(dict(Test=self._testMethodName, Evidence=result))

    def test_nonempty_objects_preserve_every_base_evidence_field(self):
        for item in (fixture.model(), model(data=b'nonempty opaque symbol table')):
            actual = inspect(item); expected = inspect(item, strict)
            self.assertEqual(actual.pop('EmptyLTOSymbolTableIndices'), [])
            self.assertEqual(actual.pop('Scope'), subject.SCOPE)
            self.assertEqual(expected.pop('Scope'), strict.SCOPE)
            self.assertEqual(actual, expected)
        self.assertEqual(inspect(model(data=b'nonempty'))['NonemptyLTOSections'], 3)

    def test_hex_suffix_nonwax_and_accurate_multiple_table_counts(self):
        for suffix in ('c6b03c3e', 'DEADBEEF', '0'):
            for flags in (0, 0x80000000):
                result = inspect(model(name='.gnu.lto_.symtab.' + suffix, flags=flags))
                self.assertEqual(result['EmptyLTOSymbolTableIndices'], [EMPTY_INDEX])
                self.assertEqual(result['NonemptyLTOSections'], 2)
        rows = fixture.definitions() + [fixture.section(EMPTY_NAME, flags=0x80000000),
            fixture.section('.gnu.lto_.symtab.DEADBEEF', flags=0x80000000)]
        result = inspect(fixture.model(rows))
        self.assertEqual(result['EmptyLTOSymbolTableIndices'], [11, 12])
        self.assertEqual(len(result['LTOSectionIndices']), result['NonemptyLTOSections'] + 2)

    def test_other_empty_lto_names_and_nonhex_or_partial_symbol_names_reject(self):
        names = ('.gnu.lto_.opts', '.gnu.lto_.decls.c6b03c3e', '.gnu.lto_.ext_symtab.c6b03c3e',
            '.gnu.lto_worker.0.a', '.gnu.lto_', '.gnu.lto_.symtab', '.gnu.lto_.symtab.',
            '.gnu.lto_.symtab.G', '.gnu.lto_.symtab.0x12', '.gnu.lto_.symtab.123z',
            '.gnu.lto_.symtab.c6b03c3e.extra', '.gnu.lto_.symtab.12_34', '.gnu.lto_.SYMTAB.c6b03c3e')
        for name in names:
            item = model(name=name)
            self.reject(lambda: inspect(item), name)
            self.reject(lambda: inspect(item, strict), 'strict/' + name)

    def test_empty_symbol_table_requires_progbits_no_wax_and_full_original_flags(self):
        for kind in (0, 2, 3, 4, 7, 8, 9, 0x70000003):
            item = model(kind=kind)
            self.reject(lambda: inspect(item), 'type/' + str(kind))
        for flags in (1, 2, 4, 3, 7, 0x80000001, 0x80000002, 0x80000004, 8, 0x200, 0x800, 0x20000000):
            item = model(flags=flags)
            self.reject(lambda: inspect(item), 'flags/' + hex(flags))

    def test_empty_symbol_table_cannot_replace_nonempty_lto_metadata(self):
        rows = fixture.definitions()
        rows[4]['Name'], rows[5]['Name'] = '.opaque.first', '.opaque.second'
        rows.append(fixture.section(EMPTY_NAME, flags=0x80000000))
        item = fixture.model(rows)
        self.reject(lambda: inspect(item), 'only empty LTO table', 'genuine nonempty LTO inventory')
        item = model(); fixture.section_change(item, 4, 5, 0)
        self.reject(lambda: inspect(item), 'other LTO remains nonempty but empty opts still reject', 'only named hexadecimal')

    def test_inherited_raw_header_null_name_bounds_alignment_and_link_guards(self):
        for offset, value, fmt in ((16, 2, '<H'), (18, 3, '<H'), (20, 2, '<I'),
                (24, 1, '<I'), (28, 52, '<I'), (32, 53, '<I'), (40, 64, '<H'),
                (42, 32, '<H'), (44, 1, '<H'), (46, 32, '<H'), (48, 0, '<H'), (50, 0xffff, '<H')):
            item = model(); fixture.header_change(item, offset, value, fmt)
            self.reject(lambda: inspect(item), 'header/%d=%d' % (offset, value))
        for field in range(10):
            item = model(); fixture.section_change(item, 0, field, 1)
            self.reject(lambda: inspect(item), 'null/' + str(field), 'canonical null section')
        for field, value in ((0, 0), (0, 0xffffffff), (3, 1), (4, 0xffffffff),
                (6, 11), (6, 99), (7, 1), (8, 3), (9, 4)):
            item = model(); fixture.section_change(item, EMPTY_INDEX, field, value)
            self.reject(lambda: inspect(item), 'empty table inherited/%d=%d' % (field, value))
        for label in ('header-payload', 'table-payload', 'overlap', 'broken-name-table', 'symbol-link', 'symbol-entry-size'):
            item = model()
            if label == 'header-payload': fixture.section_change(item, 4, 4, 0)
            elif label == 'table-payload': fixture.section_change(item, 4, 4, item.table_offset)
            elif label == 'overlap': fixture.section_change(item, 5, 4, item.headers[4][4])
            elif label == 'broken-name-table': fixture.section_change(item, item.count - 1, 1, 1)
            elif label == 'symbol-link': fixture.section_change(item, 9, 6, 2)
            else: fixture.section_change(item, 9, 9, 8)
            self.reject(lambda: inspect(item), label)
        for raw in (bytearray(model().raw), b'', model().raw[:-1]):
            item = model(); item.raw = raw
            self.reject(lambda: inspect(item), 'object type/truncation/' + type(raw).__name__)

    def test_machine_fallback_rejects_under_any_name_and_even_nobits(self):
        for kind, name in ((1, '.text.fallback'), (1, '.unrelated'), (8, '.nobits.exec')):
            rows = fixture.definitions() + [fixture.section(EMPTY_NAME, flags=0x80000000),
                fixture.section(name, kind=kind, flags=6, data=b'\x70\x47', alignment=2)]
            item = fixture.model(rows)
            self.reject(lambda: inspect(item), name, 'no nonempty executable machine fallback')

    def test_raw_readelf_seven_fields_order_cardinality_and_grammar_still_exact(self):
        for field, value in (('Index', 99), ('Name', '.gnu.lto_.symtab.DEADBEEF'), ('Type', 'NOTE'),
                ('Address', 1), ('Offset', 1), ('Size', 1), ('Flags', '')):
            item = model(); rows = copy.deepcopy(item.records); rows[EMPTY_INDEX][field] = value
            item.stdout = fixture.stdout_for(rows)
            self.reject(lambda: inspect(item), 'readelf/' + field)
        for label in ('missing', 'extra', 'duplicate', 'reorder', 'partial-block', 'unparsed-line'):
            item = model(); rows = copy.deepcopy(item.records)
            if label == 'missing': rows.pop()
            elif label == 'extra': rows.append(dict(rows[-1], Index=len(rows), Name='.extra'))
            elif label == 'duplicate': rows[EMPTY_INDEX]['Index'] = 4
            elif label == 'reorder': rows[4], rows[EMPTY_INDEX] = rows[EMPTY_INDEX], rows[4]
            elif label == 'partial-block': item.stdout = item.stdout.replace(b'Key to Flags:', b'Flags:')
            else: item.stdout = item.stdout.replace(b'Key to Flags:', b'unparsed line\nKey to Flags:')
            if label not in ('partial-block', 'unparsed-line'): item.stdout = fixture.stdout_for(rows)
            self.reject(lambda: inspect(item), label)
        for stdout in (bytearray(model().stdout), b'', b'\0', b'\xff'):
            item = model(); item.stdout = stdout
            self.reject(lambda: inspect(item), 'stdout type/grammar/' + type(stdout).__name__)

    def test_real_parsers_and_both_leaves_do_not_read_files_or_execute_processes(self):
        item = model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no object reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no readelf reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no filesystem I/O')):
            self.assertIs(inspect(item)['SlimIR'], True)
            self.reject(lambda: inspect(item, strict), 'strict same bytes/no I/O', 'nonempty stored nonallocated')


def main(argv=None):
    global INPUTS, subject, strict, fixture, transport
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no third-party ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for path in (LEAF, CONTRACT, STRICT, FIXTURE, TRANSPORT): INPUTS[path] = path.read_bytes()
    for path, pin in PINS.items():
        if sha(INPUTS[path]) != pin: raise ValueError('exact frozen source pin: ' + str(path))
    subject = inject('declaration_slim_ir_host_subject', LEAF, INPUTS[LEAF])
    strict = inject('declaration_slim_ir_strict_comparison', STRICT, INPUTS[STRICT])
    fixture = inject('declaration_slim_ir_frozen_synthetic_builder', FIXTURE, INPUTS[FIXTURE])
    transport = inject('declaration_slim_ir_frozen_transport', TRANSPORT, INPUTS[TRANSPORT])
    intended, captured = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO(); original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no third-party ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import), \
            patch.object(transport, 'regular', side_effect=AssertionError('no file admission')), \
            patch.object(transport, 'Probe', side_effect=AssertionError('no actual capture')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS, CallTraces=TRACES)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_DECLARATION_SLIM_IR_REAL_TRANSPORT_AND_STRICT_COMPARISON_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, ThirdPartyELFParserUsed=False,
        FrozenSourcePins={str(path): pin for path, pin in PINS.items()},
        Boundaries=dict(Parsers='UNCHANGED_PINNED_TRANSPORT_NO_RAW_OR_READELF_SUBSTITUTIONS',
            Fixture='EXACT_PINNED_OLD_HOST_SYNTHETIC_ELF_BUILDER_ONLY_NOT_ITS_SUITE',
            StrictComparison='SAME_EXACT_BYTES_WITH_UNCHANGED_PINNED_STRICT_LEAF',
            BootstrapMock='LOADER_CALL_SHAPE_ONLY_NOT_AN_INSPECTION'))
    report.update(dict.fromkeys(subject.NONCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    receipt = (output / 'results.json').read_bytes()
    if receipt != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('declaration_slim_ir_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
