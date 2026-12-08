"""Independent host-only archive frontend controls; no compiler or target runs."""
import argparse
from contextlib import ExitStack, redirect_stderr, redirect_stdout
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
SUBJECT = HERE / 'capture.py'
subject = None
CASE_ROOT = None
COHORT = 'cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default'


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def complete_report(side):
    native = side == 'native'
    count = 9 if native else 4
    members = list(range(6)) if native else [0]
    explicit = [8, 7, 6] if native else [3, 2, 1]
    sources = [dict(Source='src/' + str(i) + '.c', Object='obj/' + str(i) + '.o',
                    ObjectSha256=sha(str(i).encode('ascii'))) for i in range(count)]
    archive_members = [dict(SourceIndex=i, Source=sources[i]['Source'], Object=sources[i]['Object'],
        Sha256=sources[i]['ObjectSha256'], Name=str(i) + '.o') for i in members]
    archive = dict(Path='capture/lib.a', Sha256='A' * 64, MemberCount=len(members),
        Members=archive_members, Format='GNU-ar-regular-32bit-index',
        DeterministicHeaderMetadata=True, RepeatedBuildByteDeterminismProven=False,
        Index=[dict(Member=str(i) + '.o') for i in members])
    report = dict(subject.select(side), CaptureContract='CURRENT_CM3_LTO_ARCHIVE_CAPTURE_V1',
        CurrentCaptureRoute='CM3/O2-lto/archive/' + side,
        SourceInventorySha256='69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313',
        Status='PASS', Error=None, PrimaryError=None, ClosingErrors=[], InputClosureVerified=True,
        LTO=True, RequiredCellSatisfied=False, RequiredCellsSatisfied=0, RequiredCellCount=2774,
        ArchiveCaptureComplete=True, NoForcedExtraction=True, SavedMachineObjects=2,
        FinalExecutableLinks=2, Sources=sources, TwinLoadImageCompared=True,
        TwinLoadImageIdentical=True, TwinAllocatedSectionsIdentical=True,
        TwinLoadImages=dict(Identical=True), Archive=archive, OutputSealVerified=True,
        Archiver=dict(Sha256='F90685490B207A237A5BD0D32CDC35A8653E682D9313BBE12907712D128299A5'),
        ReferenceBuilt=not native, ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878')
    report.update(dict.fromkeys(subject.NONCLAIMS, False))
    report['Commands'] = [dict(Status='PASS', Exit=0, State='TERMINAL', TimedOut=False,
        Error=None, ClosingErrors=[]) for _ in range(66 if native else 41)]
    report['Links'] = [dict(Kind=kind, LinkInputs=[*[sources[i]['Object'] for i in explicit], archive['Path']],
        Archive=archive['Path'], ArchiveSha256=archive['Sha256'],
        ArchiveExtractionRows=[dict(Member=str(i) + '.o') for i in members])
        for kind in ('ordinary', 'emit-relocs')]
    return report


def fake_probe(case, side='native'):
    directory = CASE_ROOT / case
    directory.mkdir()
    report = complete_report(side)
    report.update(SeedBuild='seed', SeedReceiptSha256='B' * 64,
                  SeedArtifactsSha256='C' * 64, SourceInventoryReceipt='inventory')

    class Base:
        def __init__(self, seed, args):
            self.output, self.report, self.inputs = directory, copy.deepcopy(report), []
            self.tool_hashes = {}

        def verify_tools(self):
            pass

    def same(actual, expected, label):
        if actual != expected:
            raise ValueError(label)

    api = SimpleNamespace(Probe=Base, same=same,
        files_under=lambda root: {p.relative_to(root).as_posix(): p for p in root.rglob('*') if p.is_file()})
    reads = []
    closure = SimpleNamespace(hashes={}, read=lambda path, digest: reads.append((path, digest)))
    env = dict(Modules=dict(api=api, archive=SimpleNamespace(probe_type=lambda _: Base)),
        Model=subject.select(side), Seed=SimpleNamespace(closure=closure), Watch=SimpleNamespace(identities={}),
        Current=dict(Bundle=dict(Descriptor={}, Root=Path('inventory'))),
        Group=dict(Root=Path('seed'), Descriptor=dict(ReceiptSha256='B' * 64, ArtifactsSha256='C' * 64)),
        Bootstrap={}, Producer={}, Helpers=[])
    if side == 'reference':
        env['Modules'].update(reference=None, reference_archive=SimpleNamespace(probe_type=lambda *args: Base))
    return subject.probe_type(env)(env['Seed'], None), env, reads


class CaptureTests(unittest.TestCase):
    def test_two_exact_routes_and_counts(self):
        for side, units, commands, members, explicit in (
                ('native', 9, 66, list(range(6)), [8, 7, 6]),
                ('reference', 4, 41, [0], [3, 2, 1])):
            with self.subTest(side=side):
                model = subject.select(side)
                self.assertEqual(model['Side'], side)
                self.assertEqual(model['Mode'], 'O2-lto')
                self.assertEqual(model['Route'], 'CM3/O2-lto/archive/' + side)
                self.assertEqual(model['Linkage'], 'archive')
                self.assertEqual(model['Profile'], 'CM3')
                self.assertEqual(model['Cohort'], COHORT)
                self.assertEqual(model['TranslationUnits'], units)
                self.assertEqual(model['SlimIRObjects'], units - 1)
                self.assertEqual(model['DriverCommands'], commands)
                self.assertEqual(model['ArchiveMemberIndices'], members)
                self.assertEqual(model['ExplicitObjectIndices'], explicit)

    def test_selector_is_pure(self):
        with ExitStack() as stack:
            for target in ('builtins.open', 'subprocess.Popen', 'os.system'):
                stack.enter_context(patch(target, side_effect=AssertionError('selector has side effects')))
            for method in ('read_bytes', 'write_bytes', 'mkdir', 'stat'):
                stack.enter_context(patch.object(Path, method, side_effect=AssertionError('selector touched filesystem')))
            self.assertEqual(subject.select('native')['DriverCommands'], 66)
            self.assertEqual(subject.select('reference')['DriverCommands'], 41)

    def test_selector_rejects_aliases(self):
        for value in (None, True, False, 0, 1, b'native', 'Native', 'reference ',
                      'CM3/O2-lto/archive/native', 'archive', 'direct', [], {}):
            with self.subTest(value=value):
                with self.assertRaises((ValueError, TypeError)):
                    subject.select(value)

    def test_selector_returns_independent_metadata(self):
        first = subject.select('native')
        saved = copy.deepcopy(first)
        first['ArchiveMemberIndices'].clear()
        first['ExplicitObjectIndices'].append(0)
        first['Mode'] = 'Os-lto'
        self.assertEqual(subject.select('native'), saved)
        self.assertEqual(subject.select('reference')['ArchiveMemberIndices'], [0])

    def test_missing_or_wrong_report_never_succeeds(self):
        for side in ('native', 'reference'):
            for value in (None, True, 1, [], {}, {'Status': 'PASS'},
                          {'Status': 'PASS', 'Linkage': 'direct', 'RequiredCellsSatisfied': 1}):
                with self.subTest(side=side, value=value):
                    self.assertIs(subject.succeeded(value, side), False)

    def test_cli_rejects_incomplete_inputs_before_preparation(self):
        with patch.object(subject, 'prepare', side_effect=AssertionError('incomplete CLI reached admission')):
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    subject.main([])
                self.assertEqual(error.exception.code, 2)

    def test_complete_reports_are_zero_credit_on_both_sides(self):
        for side in ('native', 'reference'):
            report = complete_report(side)
            self.assertIs(subject.succeeded(report, side), True)
            self.assertIs(type(report['RequiredCellsSatisfied']), int)
            self.assertEqual(report['RequiredCellsSatisfied'], 0)
            self.assertIs(subject.succeeded(report, 'reference' if side == 'native' else 'native'), False)

    def test_success_cannot_promote_or_omit_capture_fields(self):
        for side in ('native', 'reference'):
            original = complete_report(side)
            changes = dict(Status='FAIL', Error='failed', PrimaryError='original', ClosingErrors=['late'],
                Mode='Os-lto', Linkage='direct', CurrentCaptureRoute='CM3/O2-lto/direct/' + side,
                TranslationUnits=True, SlimIRObjects=True, LTO=1, RequiredCellSatisfied=0,
                RequiredCellsSatisfied=False, RequiredCellCount=True, SavedMachineObjects=True,
                FinalExecutableLinks=True, InputClosureVerified=1, OutputSealVerified=1,
                ArchiveCaptureComplete=1, NoForcedExtraction=1, TwinLoadImageIdentical=False,
                TwinAllocatedSectionsIdentical=False, Commands=[], Sources=[], Links=[])
            changes.update(dict.fromkeys(subject.NONCLAIMS, True))
            for key, value in changes.items():
                with self.subTest(side=side, field=key):
                    report = copy.deepcopy(original)
                    report[key] = value
                    self.assertIs(subject.succeeded(report, side), False)
            for key in original:
                if key in ('ReferenceBuilt', 'ReferenceCommit', 'Archiver', 'Side', 'Route', 'DriverCommands'):
                    continue
                with self.subTest(side=side, omitted=key):
                    report = copy.deepcopy(original)
                    del report[key]
                    self.assertIs(subject.succeeded(report, side), False)

    def test_nonterminal_failed_or_boolean_exit_commands_rejected(self):
        for side in ('native', 'reference'):
            for key, value in dict(Status='FAIL', Exit=False, State='RUNNING', TimedOut=True,
                                   Error='worker error', ClosingErrors=['late']).items():
                report = complete_report(side)
                report['Commands'][-1][key] = value
                with self.subTest(side=side, field=key):
                    self.assertIs(subject.succeeded(report, side), False)
            report = complete_report(side)
            del report['Commands'][0]['Error']
            self.assertIs(subject.succeeded(report, side), False)

    def test_archive_order_providers_index_and_extraction_are_required(self):
        for side in ('native', 'reference'):
            for change in ('member', 'boolean_member', 'hash', 'index', 'providers', 'extraction', 'link_kind', 'archive_hash'):
                report = complete_report(side)
                if change == 'member':
                    report['Archive']['Members'][0]['SourceIndex'] = True
                elif change == 'boolean_member':
                    report['Archive']['Members'][0]['SourceIndex'] = False
                elif change == 'hash':
                    report['Archive']['Members'][0]['Sha256'] = 'D' * 64
                elif change == 'index':
                    report['Archive']['Index'].clear()
                elif change == 'providers':
                    report['Links'][0]['LinkInputs'].reverse()
                elif change == 'extraction':
                    report['Links'][1]['ArchiveExtractionRows'].clear()
                elif change == 'link_kind':
                    report['Links'][1]['Kind'] = 'ordinary'
                else:
                    report['Links'][1]['ArchiveSha256'] = 'E' * 64
                with self.subTest(side=side, change=change):
                    self.assertIs(subject.succeeded(report, side), False)

    def test_only_one_identical_twin_helper_repeat_can_coalesce(self):
        row = dict(Original='helper.py', Captured='inputs/helper.py', Sha256='A' * 64)
        other = dict(Original='different.py', Captured='inputs/different.py', Sha256='B' * 64)
        catalog, repeat = subject.coalesce_twin_helper([row, other, dict(row)], 'helper.py', 'A' * 64)
        self.assertEqual(catalog, [row, other])
        self.assertEqual(repeat['RawRows'], 2)
        for rows in ([row, other], [row, dict(row), dict(row)], [other, dict(other), row, dict(row)],
                     [row, dict(row, Sha256='C' * 64)], [row, dict(row, Captured='another.py')]):
            with self.subTest(rows=rows):
                with self.assertRaises(ValueError):
                    subject.coalesce_twin_helper(rows, 'helper.py', 'A' * 64)

    def test_intended_lf_seal_and_exact_membership(self):
        for side in ('native', 'reference'):
            probe, _, _ = fake_probe('seal-' + side, side)
            (probe.output / 'payload.bin').write_bytes(b'\x00\xff\r\n')
            expected = probe.write_seal()
            receipt = (probe.output / 'results.json').read_bytes()
            manifest = (probe.output / 'artifacts.json').read_bytes()
            self.assertNotIn(b'\r', receipt + manifest)
            self.assertTrue(receipt.endswith(b'\n'))
            self.assertEqual(expected['results.json'], sha(receipt))
            self.assertEqual(json.loads(manifest)['Artifacts'], expected)
            self.assertEqual(probe.manifest_hash, sha(manifest))
            self.assertIs(json.loads(receipt)['OutputSealVerified'], True)

    def test_tool_clones_are_enrolled_with_physical_guard(self):
        probe, _, reads = fake_probe('tool-clone-enrollment')
        probe.tool_hashes = {Path('tools/ar.exe'): 'F' * 64, Path('tools/plugin.dll'): 'E' * 64}
        probe.verify_tools()
        self.assertEqual(reads, list(probe.tool_hashes.items()))

    def test_failure_persistence_revokes_pass_without_rebuilding(self):
        probe, _, _ = fake_probe('failure-persistence')
        probe.write_seal()
        probe.report.update(Status='FAIL', Error='late closing', PrimaryError='original failure')
        probe.persist_failure_evidence()
        recorded = json.loads((probe.output / 'results.json').read_bytes())
        self.assertEqual(recorded['Status'], 'FAIL')
        self.assertEqual(recorded['PrimaryError'], 'original failure')
        self.assertIs(recorded['InputClosureVerified'], False)
        self.assertIs(recorded['OutputSealVerified'], False)
        manifest = json.loads((probe.output / 'artifacts.json').read_bytes())
        self.assertEqual(manifest['Artifacts']['results.json'], sha((probe.output / 'results.json').read_bytes()))

    def test_failure_seal_clears_both_flags_even_with_existing_primary(self):
        for primary in (None, 'original failure'):
            probe, _, _ = fake_probe('fail-seal-' + ('empty' if primary is None else 'primary'))
            probe.report.update(Status='FAIL', InputClosureVerified=True, OutputSealVerified=True,
                                PrimaryError=primary, Error='incomplete build')
            probe.write_seal()
            recorded = json.loads((probe.output / 'results.json').read_bytes())
            self.assertEqual(recorded['Status'], 'FAIL')
            self.assertIs(recorded['InputClosureVerified'], False)
            self.assertIs(recorded['OutputSealVerified'], False)
            self.assertEqual(recorded['PrimaryError'], primary or 'incomplete build')

    def test_run_closes_once_and_revokes_unexpected_finish_result(self):
        for late in ('raise', 'false', 'incomplete', 'success'):
            calls = []
            output = CASE_ROOT / ('run-' + late)

            class Fake:
                def __init__(self, seed, args):
                    self.report = complete_report('native')

                def build(self):
                    calls.append('build')

                def finish(self, error):
                    calls.append(('finish', error))
                    (output / 'results.json').write_bytes(subject.encoded(self.report))
                    if late == 'raise':
                        raise RuntimeError('late closing')
                    if late == 'incomplete':
                        self.report['ArchiveCaptureComplete'] = False
                    return late != 'false'

            def revoke(probe, error):
                calls.append('revoke')
                probe.report.update(Status='FAIL', OutputSealVerified=False, InputClosureVerified=False,
                                    PrimaryError=str(error))
                (output / 'results.json').write_bytes(subject.encoded(probe.report))

            env = dict(Seed=SimpleNamespace(output=output), Args=None, Model=subject.select('native'),
                       Direct=SimpleNamespace(force_failure=revoke))
            with patch.object(subject, 'probe_type', return_value=Fake):
                result = subject.run(env)
            self.assertEqual(calls[:2], ['build', ('finish', None)])
            self.assertEqual(calls.count('build'), 1)
            written = json.loads((output / 'results.json').read_bytes())
            if late == 'success':
                self.assertEqual(calls, ['build', ('finish', None)])
                self.assertIs(subject.succeeded(result, 'native'), True)
            else:
                self.assertEqual(calls[-1], 'revoke')
                self.assertEqual(written['Status'], 'FAIL')
                self.assertIs(written['OutputSealVerified'], False)

    def test_run_preserves_build_primary_when_finish_also_raises(self):
        calls = []
        output = CASE_ROOT / 'run-primary'

        class Fake:
            def __init__(self, seed, args):
                self.report = complete_report('native')

            def build(self):
                calls.append('build')
                raise ValueError('first build failure')

            def finish(self, error):
                calls.append(('finish', type(error).__name__, str(error)))
                self_primary = self.report['PrimaryError']
                if self_primary != 'ValueError: first build failure':
                    raise AssertionError('primary not recorded before finishing')
                raise RuntimeError('later finish failure')

        def revoke(probe, error):
            calls.append(('revoke', str(error)))
            probe.report.update(Status='FAIL', OutputSealVerified=False)
            (output / 'results.json').write_bytes(subject.encoded(probe.report))

        env = dict(Seed=SimpleNamespace(output=output), Args=None, Model=subject.select('native'),
                   Direct=SimpleNamespace(force_failure=revoke))
        with patch.object(subject, 'probe_type', return_value=Fake):
            report = subject.run(env)
        self.assertEqual(calls, ['build', ('finish', 'ValueError', 'first build failure'),
                                 ('revoke', 'later finish failure')])
        self.assertEqual(report['PrimaryError'], 'ValueError: first build failure')


def main():
    global subject, CASE_ROOT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise SystemExit('fresh isolated unoptimized -I -S -B Python required')
    args.output_dir.mkdir(parents=True, exist_ok=False)
    CASE_ROOT = args.output_dir
    sources = (Path(__file__).resolve(), SUBJECT, HERE / 'CONTRACT.md')
    opening = {str(path): sha(path.read_bytes()) for path in sources}
    spec = importlib.util.spec_from_file_location('independent_current_archive_subject', SUBJECT)
    subject = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(subject)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CaptureTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    closing = {str(path): sha(path.read_bytes()) for path in sources}
    complete = (result.wasSuccessful() and result.testsRun == 17 and not result.skipped
                and not result.expectedFailures and not result.unexpectedSuccesses and opening == closing)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        SourceHashes=opening, ClosingSourceHashes=closing, SourceDrift=opening != closing,
        Admission=False, CompilerInvocations=0, CpuExecution=False, Qualification=False,
        Scope='Synthetic frontend boundary controls, not archive or cell qualification')
    receipt = args.output_dir / 'results.json'
    receipt.write_bytes((json.dumps(report, sort_keys=True, indent=2) + '\n').encode('ascii'))
    print(json.dumps(dict(Status=report['Status'], Receipt=str(receipt), Sha256=sha(receipt.read_bytes()))))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
