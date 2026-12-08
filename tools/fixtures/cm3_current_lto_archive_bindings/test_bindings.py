"""Retained synthetic archive-binding controls; no admission, parser or tools."""
import argparse
import ast
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'bindings.py'
PINS = {
    'audit': ('tools/fixtures/cm3_lto_link_contract/audit.py', '9D6B4E1694A8C0A2D7F2E1C7B6D108B58B103131DD7C19D45CD08238E4CED759'),
    'bindings': ('tools/fixtures/cm3_lto_runtime_bindings/bindings.py', 'A8C994427DDE61619AB789D62E198B24DEC0B05EF8D1EE8E1C28BE86536E4C3B'),
    'base_fixture': ('tools/fixtures/cm3_lto_link_contract/test_audit.py', '3E215D413CC4ADBA6DE85901B394EE1550804EA0A714604AF0269C64D6B68B9D'),
    'fixture': ('tools/fixtures/cm3_lto_runtime_bindings/test_bindings.py', 'E879782FE6CD0149E4827757F17FFF6E8CCB9BB1EF683C8E1E30B8B50D1C75D1'),
    'core': ('tools/fixtures/classic_final_image/elf.py', '3A8F4E42B42189CDDAE44DE6AFA4468F24781B6EDFD13F02491C96C1E0729809'),
}
EXPECTED_METHODS = 8
NONCLAIMS = ('AllStartupVectorRelocationsAudited', 'OtherReverseConsumersAudited', 'CallerBodySemanticsProven',
    'CalleeRegisterPreservationProven', 'ControlFlowOrDominanceProven', 'Qualification', 'TypedABIProof',
    'FullABIProof', 'FullSemanticABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof',
    'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated', 'InstructionEquivalence',
    'PolicyEquivalence', 'FinalReferenceParity', 'CompleteObjectProof', 'KernelRuntimeProof',
    'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven', 'RequiredCellSatisfied')
subject = audit = original = fixture_api = core = output = None
buffers = {}
case_count = 0
active_test = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    result = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = result
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    return result


@contextmanager
def no_processes():
    with patch('subprocess.Popen', side_effect=AssertionError('synthetic controls cannot spawn')), \
            patch('os.system', side_effect=AssertionError('synthetic controls cannot use a shell')):
        yield


class LowLevelOnly:
    def __init__(self, module):
        self.module = module

    def __getattr__(self, name):
        if name in ('audit', 'inspect'):
            raise AssertionError('direct-only verdict delegation is forbidden: ' + name)
        return getattr(self.module, name)


def options(fixture, **changes):
    return dict(dict(emit_relocs=fixture.emit, machine_attributes_text=fixture_api.old.ATTRS,
                     attributes_text=fixture_api.old.ATTRS), **changes)


def invoke(fixture, selected):
    return subject.inspect(fixture.image, core, LowLevelOnly(audit), LowLevelOnly(original),
        selected['attributes_text'], emit_relocs=selected['emit_relocs'],
        machine_attributes_text=selected['machine_attributes_text'])


def retain(fixture, selected):
    global case_count
    directory = output / 'fixtures' / active_test / ('case-%03d' % case_count)
    case_count += 1
    directory.mkdir(parents=True)
    records = {}
    providers = [('machine', fixture.machine), ('startup', fixture.startup), ('final', fixture.final)]
    for label, elf in providers:
        (directory / (label + '.bin')).write_bytes(elf.data)
        records[label] = dict(Final=elf.final, Bytes=label + '.bin', Sha256=sha(elf.data),
            Sections=[dict(Name=section.name, Header=vars(section.header)) for section in elf.sections],
            Symbols=elf.symbols, Loads=elf.loads,
            Relocations=[dict(Section=section, Offset=offset, Kind=kind, Target=target)
                         for (section, offset), (kind, target) in sorted(elf.relocations.items())],
            LiteralRanges=fixture.literal_ranges.get(id(elf), []))
    snapshot = dict(Synthetic=True, Test=active_test, Options=selected, Providers=records,
        ProviderNames=list(fixture.image.providers), FloatABI=fixture.image.float_abi,
        LinkMapSha256=fixture.image.link_map_hash,
        Placements=[dict(Provider=provider, Section=section, Address=address, Size=size)
                    for (provider, section), (address, size) in sorted(fixture.image.placements.items())],
        Instructions=[dict(Section=section, Address=address, Mnemonic=row[0], Operands=row[1], Bytes=row[2].hex())
                      for (section, address), row in sorted(fixture.image.instructions.items())])
    (directory / 'input.json').write_bytes(encoded(snapshot))
    return directory


def check(fixture, **changes):
    selected = options(fixture, **changes)
    directory = retain(fixture, selected)
    try:
        report = invoke(fixture, selected)
    except BaseException as error:
        (directory / 'outcome.json').write_bytes(encoded(dict(Outcome='REJECT', Error=type(error).__name__ + ': ' + str(error))))
        raise
    (directory / 'outcome.json').write_bytes(encoded(dict(Outcome='ACCEPT', Report=report)))
    return report


class BindingTests(unittest.TestCase):
    def setUp(self):
        global active_test
        active_test = self._testMethodName

    def rejects(self, fixture, **changes):
        with self.assertRaises((subject.Rejected, audit.Rejected, original.Rejected)):
            check(fixture, **changes)

    def test_both_twins_have_archive_identity_exact_counts_and_raw_evidence(self):
        for emitted in (False, True):
            report = check(fixture_api.Fixture(emitted))
            self.assertEqual(report['Status'], 'CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED')
            self.assertEqual(report['Scope'], 'NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_RUNTIME_BINDINGS_ONLY')
            self.assertEqual((report['Profile'], report['Mode'], report['Linkage']), ('CM3', 'O2-lto', 'archive'))
            for key, count in dict(MandatoryDefinitionCount=30, ForwardProviderCount=8, ReverseProviderCount=4,
                    ReverseReferenceCount=5, ReverseBLReferences=4, TaskReturnABS32References=1,
                    ColdAnchorReadCount=2, StartupVectorReferenceCount=3, OriginalBindingRelocations=10,
                    AppliedBindingRelocations=10 if emitted else 0, OriginalPointerRelocations=7,
                    AppliedPointerRelocations=7 if emitted else 0, RequiredCellsSatisfied=0).items():
                self.assertIs(type(report[key]), int)
                self.assertEqual(report[key], count)
            self.assertEqual(len(report['MandatoryDefinitions']), 30)
            self.assertTrue(all(report[name] is False for name in NONCLAIMS))
            proof = report['LinkContract']
            self.assertEqual(proof['Status'], 'CM3-LTO-ARCHIVE-LINK-CONTRACT-PASS-NOT-QUALIFIED')
            self.assertEqual(proof['Scope'], 'NATIVE_CM3_O2_LTO_ARCHIVE_FINAL_LINK_CONTRACT_ONLY')
            self.assertEqual(proof['Linkage'], 'archive')
            self.assertEqual(len(proof['Symbols']), 26)
            self.assertEqual([len(row['Pointers']) for row in proof['PointerTables']], [2, 5])
            self.assertTrue(all(row['OriginalRelocationSymbol'] for table in proof['PointerTables'] for row in table['Pointers']))
            self.assertEqual(len(bytes.fromhex(proof['Vectors']['Bytes'])), 1024)
            self.assertEqual([row['Offset'] for row in report['StartupVectors']], [4, 44, 56])
            self.assertTrue(all(row['OriginalRelocationSymbol'] for row in report['ReverseReferences']))
            self.assertTrue(all(row['RetainedByteRead'] is True for row in report['ColdAnchorReads']))

    def test_inspection_has_no_io_mutation_or_direct_verdict_delegation(self):
        fixture = fixture_api.Fixture()
        before = [(elf.data, copy.deepcopy(elf.symbols), copy.deepcopy(elf.relocations))
                  for elf in (fixture.machine, fixture.startup, fixture.final)]
        selected = options(fixture)
        directory = retain(fixture, selected)
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('pure inspector read')), \
                patch.object(Path, 'write_bytes', side_effect=AssertionError('pure inspector wrote')), \
                patch('builtins.open', side_effect=AssertionError('pure inspector opened a file')):
            report = invoke(fixture, selected)
        self.assertEqual(before, [(elf.data, elf.symbols, elf.relocations)
                                 for elf in (fixture.machine, fixture.startup, fixture.final)])
        self.assertFalse(hasattr(fixture.image, '_contract_machine_owner'))
        (directory / 'outcome.json').write_bytes(encoded(dict(Outcome='ACCEPT', Report=report)))

    def test_copied_link_predicate_body_matches_frozen_audit_after_prefix_normalization(self):
        class Unprefix(ast.NodeTransformer):
            def visit_Attribute(self, node):
                if isinstance(node.value, ast.Name) and node.value.id == 'link_audit':
                    return ast.copy_location(ast.Name(id=node.attr, ctx=node.ctx), node)
                return self.generic_visit(node)

            def visit_keyword(self, node):
                if node.arg == 'Status' and isinstance(node.value, ast.Name) and node.value.id == 'LINK_STATUS':
                    node.value = ast.Constant('CM3-LTO-DIRECT-LINK-CONTRACT-PASS-NOT-QUALIFIED')
                elif node.arg == 'Scope' and isinstance(node.value, ast.Name) and node.value.id == 'LINK_SCOPE':
                    node.value = ast.Constant('NATIVE_CM3_O2_LTO_DIRECT_FINAL_LINK_CONTRACT_ONLY')
                elif node.arg == 'Linkage' and isinstance(node.value, ast.Constant) and node.value.value == 'archive':
                    node.value = ast.Constant('direct')
                return self.generic_visit(node)

        def body(path, name):
            tree = ast.parse(buffers[path])
            function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
            return function.body[1:]

        expected = ast.Module(body=body(ROOT / PINS['audit'][0], 'audit'), type_ignores=[])
        actual = Unprefix().visit(ast.Module(body=body(SUBJECT, '_link_contract'), type_ignores=[]))
        self.assertEqual(ast.dump(actual, include_attributes=False), ast.dump(expected, include_attributes=False))

    def test_literal_twin_mode_and_both_soft_cm3_attributes_are_required(self):
        for invalid in (None, 0, 1, 'true'):
            self.rejects(fixture_api.Fixture(), emit_relocs=invalid)
        for invalid in (None, '', fixture_api.old.ATTRS + '  Tag_MVE_arch: MVE\n'):
            self.rejects(fixture_api.Fixture(), machine_attributes_text=invalid)
            self.rejects(fixture_api.Fixture(), attributes_text=invalid)
        self.rejects(fixture_api.Fixture(), emit_relocs=False)
        self.rejects(fixture_api.Fixture(False), emit_relocs=True)

    def test_raw_headers_placement_private_bytes_and_local_slot_are_not_report_labels(self):
        for case in ('flags', 'placement', 'identity_byte', 'slot_binding', 'public_binding'):
            fixture = fixture_api.Fixture()
            if case == 'flags':
                fixture.final.write(36, struct.pack('<I', 0x05000400))
            elif case == 'placement':
                address, size = fixture.image.placements['machine.o', '.text']
                fixture.image.placements['machine.o', '.text'] = (address, size - 2)
            elif case == 'identity_byte':
                symbol = fixture.machine.symbol(audit.ANCHOR)
                h = fixture.machine.sections[symbol['section']].header
                fixture.machine.write(h.sh_offset + symbol['value'], b'\x02')
            else:
                name = audit.SLOT if case == 'slot_binding' else audit.PUBLIC[0]
                for elf in (fixture.machine, fixture.final):
                    elf.symbol(name)['binding'] = 'STB_GLOBAL' if case == 'slot_binding' else 'STB_WEAK'
            with self.subTest(case=case):
                self.rejects(fixture)

    def test_original_and_applied_pointer_table_targets_and_bytes_are_recomputed(self):
        for emitted in (False, True):
            for case in ('missing', 'kind', 'target', 'bytes'):
                fixture = fixture_api.Fixture(emitted)
                if case == 'missing':
                    del fixture.machine.relocations[4, 0]
                elif case == 'kind':
                    fixture.machine.relocations[4, 0] = (False, fixture.machine.symbol(audit.PUBLIC[0]))
                elif case == 'target':
                    fixture.machine.relocations[4, 0] = (2, fixture.machine.symbol(audit.PUBLIC[1]))
                else:
                    fixture.final.write(fixture.final.sections[4].header.sh_offset, bytes(4))
                with self.subTest(emitted=emitted, case=case):
                    self.rejects(fixture)
        fixture = fixture_api.Fixture()
        fixture.final.relocations[4, 0] = (2, fixture.final.symbol(audit.PUBLIC[1]))
        self.rejects(fixture)

    def test_reverse_raw_reference_multiplicity_symbol_and_call_bytes_are_recomputed(self):
        for case in ('missing', 'kind', 'symbol', 'instruction'):
            fixture = fixture_api.Fixture()
            _, target, offset, _ = fixture.call_sites[0]
            if case == 'missing':
                del fixture.machine.relocations[1, offset]
            elif case == 'kind':
                fixture.machine.relocations[1, offset] = (2, fixture.machine.symbol(target))
            elif case == 'symbol':
                forged = dict(fixture.machine.symbol(target), index=True)
                fixture.machine.relocations[1, offset] = (10, forged)
            else:
                fixture.machine.write(fixture.machine.sections[1].header.sh_offset + offset, bytes(4))
            with self.subTest(case=case):
                self.rejects(fixture)

    def test_cold_pointer_and_original_startup_vector_authorities_are_required(self):
        for case in ('cold', 'vector', 'vector_addend', 'final_vector'):
            fixture = fixture_api.Fixture()
            if case == 'cold':
                del fixture.machine.relocations[1, fixture.cold_sites[0][1]]
            elif case == 'vector':
                del fixture.startup.relocations[1, 44]
            elif case == 'vector_addend':
                fixture.startup.write(fixture.startup.sections[1].header.sh_offset + 44, struct.pack('<I', 1))
            else:
                fixture.final.write(fixture.final.sections[1].header.sh_offset + 44, bytes(4))
            with self.subTest(case=case):
                self.rejects(fixture)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    global output, buffers, subject, audit, original, fixture_api, core
    output = args.output_dir.resolve()
    if output.exists() or args.output_dir.is_symlink() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external durable output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized isolated -I -S -B Python required')
    paths = (Path(__file__).resolve(), SUBJECT, *(ROOT / path for path, _ in PINS.values()))
    buffers = {path: path.read_bytes() for path in paths}
    for relative, pin in PINS.values():
        if sha(buffers[ROOT / relative]) != pin:
            raise ValueError('frozen pure helper/fixture pin mismatch: ' + relative)
    opening = {str(path): sha(raw) for path, raw in buffers.items()}
    output.mkdir(parents=True)
    source_directory = output / 'source-buffers'
    source_directory.mkdir()
    copies = []
    for index, (path, raw) in enumerate(buffers.items()):
        captured = source_directory / ('%02d-' % index + path.name)
        captured.write_bytes(raw)
        copies.append(dict(Original=str(path), Captured=captured.relative_to(output).as_posix(), Sha256=sha(raw), Size=len(raw)))
    with no_processes():
        subject = load('_archive_binding_subject', SUBJECT, buffers[SUBJECT])
        modules = {name: load('_archive_binding_' + name, ROOT / relative, buffers[ROOT / relative])
                   for name, (relative, _) in PINS.items() if name != 'core'}
        audit, original, fixture_api = modules['audit'], modules['bindings'], modules['fixture']
        fixture_api.old = modules['base_fixture']
        core = fixture_api.core = fixture_api.core_primitives(buffers[ROOT / PINS['core'][0]])
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BindingTests)
        if suite.countTestCases() != EXPECTED_METHODS:
            raise ValueError('exact pure method count')
        result = unittest.TextTestRunner(verbosity=2).run(suite)

    def inventory():
        return {p.relative_to(output).as_posix(): dict(Size=p.stat().st_size, Sha256=sha(p.read_bytes()))
                for p in sorted(output.rglob('*')) if p.is_file()
                and p.relative_to(output).as_posix() not in ('results.json', 'fixture-manifest.json')}

    retained = inventory()
    manifest = encoded(dict(SourceBuffers=copies, Files=retained, Scope='SYNTHETIC_MODEL_BYTES_ONLY'))
    manifest_path = output / 'fixture-manifest.json'
    manifest_path.write_bytes(manifest)
    first = inventory()
    closing = {str(path): sha(path.read_bytes()) for path in paths}
    copies_match = all(first.get(row['Captured']) == dict(Size=row['Size'], Sha256=row['Sha256']) for row in copies)
    complete = (result.wasSuccessful() and result.testsRun == EXPECTED_METHODS and not result.skipped
        and retained == first and closing == opening and copies_match and manifest_path.read_bytes() == manifest)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun, FixtureCases=case_count,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors],
        SourceHashes=opening, ClosingSourceHashes=closing, SecondClosingSourceHashes=dict(closing), SourceBuffers=copies,
        SourceDrift=opening != closing, FixtureManifest='fixture-manifest.json', FixtureManifestSha256=sha(manifest),
        FixtureInventorySha256=sha(encoded(retained)), ClosingFixtureInventorySha256=sha(encoded(first)),
        SecondClosingFixtureInventorySha256=sha(encoded(first)), FixtureClosingChecks=2, AccountingVerified=complete,
        SyntheticInputs=True, Admission=False, ActualCaptureRead=False, ActualELFTested=False,
        CompilerInvocations=0, CpuExecution=False, BoardExecution=False, Qualification=False,
        RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
    receipt_path = output / 'results.json'
    intended = encoded(report)
    receipt_path.write_bytes(intended)
    second = inventory()
    second_sources = {str(path): sha(path.read_bytes()) for path in paths}
    complete = (complete and first == second and second_sources == opening
        and receipt_path.read_bytes() == intended and manifest_path.read_bytes() == manifest)
    report.update(Status='PASS' if complete else 'FAIL', AccountingVerified=complete,
        SecondClosingSourceHashes=second_sources, SourceDrift=closing != opening or second_sources != opening,
        SecondClosingFixtureInventorySha256=sha(encoded(second)))
    final = encoded(report)
    if final != intended:
        receipt_path.write_bytes(final)
    if receipt_path.read_bytes() != final:
        raise ValueError('intended synthetic receipt bytes')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(receipt_path), Sha256=sha(final))))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
