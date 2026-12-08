"""Independent synthetic archive-replay controls, never production admission."""
import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'witness.py'
REPLAY = ROOT / 'tools/freeze_replay.py'
LEGACY = HERE.with_name('cm3_lto_archive_join') / 'witness.py'
PASS = 'CM3-LTO-ARCHIVE-JOIN-PASS-NOT-QUALIFIED'
SCOPE = 'CM3_O2_LTO_P4_B16_ARCHIVE_SIX_CLOSED_ROOT_JOIN_ONLY'
SOURCE = '69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313'
COHORT = 'cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default'
NONCLAIMS = ('Qualification', 'FullABIProof', 'FullSemanticABIProof',
    'FinalReferenceParity', 'CompleteObjectProof', 'PolicyEquivalence', 'CpuExecution',
    'BoardExecution', 'GlobalFreezeQualified', 'HostedCIQualified', 'RequiredCellSatisfied',
    'SourceIRProof', 'SourceToIRSemanticProof', 'SourceToMachineSemanticProof',
    'OriginalTranslationUnitOwnership', 'InstructionEquivalence', 'KernelRuntimeProof',
    'HandlerRoutingProven', 'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven',
    'OrdinaryRootPreservationProven', 'ProducerCompilersReexecuted', 'NativeControlsReused')
ARGUMENTS = ('native_build', 'native_receipt_sha256', 'native_artifacts_sha256',
    'reference_build', 'reference_receipt_sha256', 'reference_artifacts_sha256',
    'inventory', 'inventory_receipt_sha256', 'inventory_artifacts_sha256', 'output_dir')
EXPECTED_METHODS = 30
CASE_ROOT = None
subject = replay = legacy = failure = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def module(name, path, raw):
    result = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = result
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    return result


@contextmanager
def no_processes():
    with patch('subprocess.Popen', side_effect=AssertionError('host controls cannot spawn')), \
            patch('os.system', side_effect=AssertionError('host controls cannot use a shell')):
        yield


def report_fixture():
    """Only report shape is modeled; these are not machine/protocol facts."""
    proof = dict(Verdict='CM3-CLOSED-ROOTS-PASS', ClosedBodies=6,
        RootEvidence=[dict(SyntheticBody=i) for i in range(6)],
        Mechanisms=[dict(Name=name) for name in ('first', 'svc', 'pendsv')],
        DifferenceIds=['SYNTHETIC-DIFFERENCE'])
    roots = {side: [dict(Name=name) for name in names] for side, names in (
        ('Native', ('fiber_port_start_first_context', 'SVC_Handler', 'PendSV_Handler')),
        ('Reference', ('prvPortStartFirstTask', 'vPortSVCHandler', 'xPortPendSVHandler')))}
    controls = {side: dict(
        Transport=[dict(Status='PASS', Files=[dict(Synthetic=True) for _ in range(5)],
            ImmutableInputBuffersConsumed=True, ClosingFilesVerified=5) for _ in range(16)],
        Canonical=[dict(Status='PASS', Files=[dict(Synthetic=True) for _ in range(6)],
            ImmutableInputBuffersConsumed=True, ClosingFilesVerified=6)])
        for side in ('Native', 'Reference')}
    report = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', Cohort=COHORT,
        Error=None, PrimaryError=None, ClosingErrors=[], SourceInventorySha256=SOURCE,
        CurrentReplayContract='CURRENT_E9_CM3_O2_LTO_ARCHIVE_REPLAY_V1',
        ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878',
        ClosedBodies=6, InputClosureVerified=True, OutputSealVerified=True, ImmutableInputsConsumed=True,
        ClosingFilesVerified=1, JoinProof=dict(ProtocolProof=proof, Roots=roots, ClosedBodies=6,
            CanonicalProtocolValidated=True), ProtocolProof=copy.deepcopy(proof),
        Mechanisms=copy.deepcopy(proof['Mechanisms']), DifferenceIds=list(proof['DifferenceIds']),
        RecomputedSides={side: dict(Twins=dict(Identical=True, Segments=[dict(Synthetic=True)]))
                         for side in ('Native', 'Reference')},
        Controls=controls, TransportControlsExecuted=32, CanonicalControlsExecuted=2,
        MutantsReexecuted=True, CanonicalProtocolValidated=True, FinalRootRelocationProof=True,
        RequiredCellsSatisfied=0, RequiredCellCount=2774, NativeCommandsExecuted=0,
        InputDrift=[], CapturedInputDrift=[], UnexpectedOutputMembers=[], MissingDeclaredOutputMembers=[])
    report.update(dict.fromkeys(NONCLAIMS, False))
    return report


def bootstrap_sources():
    sources = {ROOT / relative: b'synthetic bootstrap, never executed\n' for relative, _ in subject.PINS.values()}
    sources.update({SUBJECT: b'synthetic witness\n', HERE / 'CONTRACT.md': b'synthetic contract\n',
        ROOT / 'tools/fixtures/cm3_current_lto_archive/CONTRACT.md': b'synthetic capture contract\n'})
    return sources


def witness_class(*, replay_api=None, admission_helpers=None):
    capture = SimpleNamespace(__file__=str(ROOT / subject.PINS['capture'][0]), ROOT=ROOT,
        prepare=Mock(side_effect=AssertionError('host control entered capture admission')))
    helpers = (admission_helpers if admission_helpers is not None else
        SimpleNamespace(_descriptor=Mock(side_effect=AssertionError('host control admitted descriptors'))))
    return subject.witness_type(legacy, capture, replay if replay_api is None else replay_api,
                                helpers, extra_sources=bootstrap_sources())


def synthetic_witness(root, *, create=True):
    current = witness_class()
    witness = current.__new__(current)
    witness.output = root / 'output'
    if create:
        witness.output.mkdir(parents=True)
    witness.report = report_fixture()
    witness.expected = {'results.json', 'artifacts.json'}
    witness.api = SimpleNamespace(
        files_under=lambda path: {p.relative_to(path).as_posix(): p for p in path.rglob('*') if p.is_file()},
        same=lambda actual, expected, message: replay.same(actual, expected, message))
    witness.replay_api = replay
    path = root / 'synthetic-input'
    witness.watch = SimpleNamespace(hashes={path: 'A' * 64}, close=Mock())
    witness.outer_watch = SimpleNamespace(identities={path: (1, 2, 1, 3)})
    witness.identities, witness.groups = {}, {}
    return witness


def cli_args(root):
    values = {name: str(root / name) if name.endswith(('build', 'dir')) or name == 'inventory'
              else 'A' * 64 for name in ARGUMENTS}
    return [item for name in ARGUMENTS for item in ('--' + name.replace('_', '-'), values[name])]


def capture_closure_fixture(root):
    root.mkdir(parents=True)
    paths = [root / 'input-a.bin', root / 'input-b.bin']
    for path, raw in zip(paths, (b'A', b'second')):
        path.write_bytes(raw)
    hashes = {str(path): sha(path.read_bytes()) for path in paths}
    identities = {}
    for path in paths:
        info = path.stat()
        identities[str(path)] = [info.st_dev, info.st_ino, info.st_nlink, info.st_size]
    inputs = dict(Watched=[dict(Path=name, Sha256=digest) for name, digest in hashes.items()])
    catalog = root / 'inputs.json'
    raw = encoded(inputs)
    catalog.write_bytes(raw)
    guard = replay.Closure()

    def regular(name):
        path = replay.checked_path(name)
        if not path.is_file():
            raise ValueError('synthetic closure input must be a regular file')
        return path

    witness = SimpleNamespace(api=SimpleNamespace(regular=regular, digest_text=replay.digest),
        watch=SimpleNamespace(structured=guard.json, read=Mock(wraps=guard.read)), guard=guard)
    bundle = dict(Root=root, Result=dict(InputHashes=hashes, InputPhysicalIdentities=identities),
        Artifacts={'inputs.json': sha(raw)})
    return witness, bundle, inputs, paths


def rewrite_catalog(bundle, inputs):
    raw = encoded(inputs)
    (bundle['Root'] / 'inputs.json').write_bytes(raw)
    bundle['Artifacts']['inputs.json'] = sha(raw)


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.root = CASE_ROOT / self._testMethodName
        self.root.mkdir()

    def test_selector_is_pure_and_has_one_fixed_archive_route(self):
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('selector read')), \
                patch.object(Path, 'write_bytes', side_effect=AssertionError('selector wrote')), \
                patch.object(Path, 'stat', side_effect=AssertionError('selector stat')), \
                patch.object(Path, 'mkdir', side_effect=AssertionError('selector mkdir')), \
                patch('builtins.open', side_effect=AssertionError('selector open')):
            model = subject.select()
        for key, expected in dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
                Cohort=COHORT, CurrentReplayContract='CURRENT_E9_CM3_O2_LTO_ARCHIVE_REPLAY_V1',
                SourceInventorySha256=SOURCE, ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878',
                ClosedBodies=6, TransportControlsExecuted=32, CanonicalControlsExecuted=2,
                NativeCommandsExecuted=0, RequiredCellsSatisfied=0, RequiredCellCount=2774).items():
            self.assertIs(type(model[key]), type(expected))
            self.assertEqual(model[key], expected)
        self.assertEqual(len(model), 15)

    def test_selector_returns_fresh_metadata_and_rejects_arguments(self):
        first = subject.select()
        before = copy.deepcopy(first)
        first['Mode'] = 'Os-lto'
        for value in first.values():
            if isinstance(value, (list, dict)):
                value.clear()
        self.assertEqual(subject.select(), before)
        for value in ('native', 'reference', 'CM3/O2-lto/archive', None, True):
            with self.subTest(value=value), self.assertRaises(TypeError):
                subject.select(value)

    def test_complete_report_is_nonpromoting_and_not_mutated(self):
        report = report_fixture()
        before = copy.deepcopy(report)
        subject.require_report(report, sealed=True)
        self.assertIs(subject.succeeded(report), True)
        self.assertEqual(report, before)
        self.assertIs(type(report['RequiredCellsSatisfied']), int)
        self.assertEqual(report['RequiredCellsSatisfied'], 0)

    def test_unsealed_validation_does_not_require_a_completed_output_seal(self):
        report = report_fixture()
        report['OutputSealVerified'] = False
        subject.require_report(report, sealed=False)
        self.assertIs(subject.succeeded(report), False)

    def test_wrong_report_containers_and_empty_receipts_never_succeed(self):
        for value in (None, True, 1, 'PASS', [], {}, {'Status': PASS}):
            with self.subTest(value=value):
                self.assertIs(subject.succeeded(value), False)

    def test_identity_errors_drift_and_nullable_keys_are_required(self):
        changes = dict(Status='PASS', Scope='direct', Profile='CM4', Mode='Os-lto', Linkage='direct',
            Cohort='foreign', Error='failed', PrimaryError='primary', ClosingErrors=['secondary'],
            CurrentReplayContract='foreign', ReferenceCommit='0' * 40,
            SourceInventorySha256='0' * 64, InputDrift=['drift'], CapturedInputDrift=['drift'],
            UnexpectedOutputMembers=['extra'], MissingDeclaredOutputMembers=['missing'])
        for key, value in changes.items():
            with self.subTest(field=key):
                report = report_fixture()
                report[key] = value
                self.assertIs(subject.succeeded(report), False)
        for key in ('Status', 'Scope', 'Profile', 'Mode', 'Linkage', 'Cohort', 'Error', 'PrimaryError',
                    'ClosingErrors', 'SourceInventorySha256', 'InputClosureVerified', 'OutputSealVerified'):
            with self.subTest(omitted=key):
                report = report_fixture()
                del report[key]
                self.assertIs(subject.succeeded(report), False)

    def test_counts_reject_boolean_float_string_missing_and_wrong_values(self):
        for key, expected in dict(ClosedBodies=6, ClosingFilesVerified=1, TransportControlsExecuted=32,
                CanonicalControlsExecuted=2, RequiredCellsSatisfied=0, NativeCommandsExecuted=0).items():
            for value in (None, True, False, float(expected), str(expected), -1, expected + 1):
                if key == 'ClosingFilesVerified' and type(value) is int and value > 0:
                    continue
                with self.subTest(field=key, value=value):
                    report = report_fixture()
                    report[key] = value
                    self.assertIs(subject.succeeded(report), False)

    def test_literal_completion_and_every_stronger_nonclaim(self):
        for key in ('InputClosureVerified', 'OutputSealVerified', 'ImmutableInputsConsumed',
                    'MutantsReexecuted', 'CanonicalProtocolValidated', 'FinalRootRelocationProof'):
            for value in (False, 1, None):
                with self.subTest(completion=key, value=value):
                    report = report_fixture()
                    report[key] = value
                    self.assertIs(subject.succeeded(report), False)
        for key in NONCLAIMS:
            for value in (True, 0, None):
                with self.subTest(nonclaim=key, value=value):
                    report = report_fixture()
                    report[key] = value
                    self.assertIs(subject.succeeded(report), False)

    def test_six_unique_side_roots_and_actual_within_side_twins(self):
        for side in ('Native', 'Reference'):
            for change in ('missing', 'duplicate', 'cross_side', 'no_twins', 'false_twins', 'empty_segments'):
                report = report_fixture()
                rows = report['JoinProof']['Roots'][side]
                if change == 'missing':
                    rows.pop()
                elif change == 'duplicate':
                    rows[1] = copy.deepcopy(rows[0])
                elif change == 'cross_side':
                    del report['RecomputedSides'][side]
                elif change == 'no_twins':
                    del report['RecomputedSides'][side]['Twins']
                elif change == 'false_twins':
                    report['RecomputedSides'][side]['Twins']['Identical'] = 1
                else:
                    report['RecomputedSides'][side]['Twins']['Segments'].clear()
                with self.subTest(side=side, change=change):
                    self.assertIs(subject.succeeded(report), False)

    def test_full_protocol_body_mechanism_and_difference_catalogs(self):
        for change in ('verdict', 'count', 'bodies', 'mechanisms', 'duplicate_mechanism', 'differences', 'duplicate_difference'):
            report = report_fixture()
            proof = report['JoinProof']['ProtocolProof']
            if change == 'verdict':
                proof['Verdict'] = 'PASS'
            elif change == 'count':
                proof['ClosedBodies'] = True
            elif change == 'bodies':
                proof['RootEvidence'].pop()
            elif change == 'mechanisms':
                proof['Mechanisms'].pop()
            elif change == 'duplicate_mechanism':
                proof['Mechanisms'][1] = copy.deepcopy(proof['Mechanisms'][0])
            elif change == 'differences':
                proof['DifferenceIds'].clear()
            else:
                proof['DifferenceIds'] *= 2
            with self.subTest(change=change):
                self.assertIs(subject.succeeded(report), False)

    def test_fresh_side_control_counts_status_files_and_closing_types(self):
        for side in ('Native', 'Reference'):
            for kind in ('Transport', 'Canonical'):
                for change in ('missing', 'extra', 'failed', 'files', 'boolean_closing', 'wrong_closing'):
                    report = report_fixture()
                    rows = report['Controls'][side][kind]
                    if change == 'missing':
                        rows.pop()
                    elif change == 'extra':
                        rows.append(copy.deepcopy(rows[0]))
                    elif change == 'failed':
                        rows[0]['Status'] = 'FAIL'
                    elif change == 'files':
                        rows[0]['Files'].clear()
                    elif change == 'boolean_closing':
                        rows[0]['ClosingFilesVerified'] = True
                    else:
                        rows[0]['ClosingFilesVerified'] += 1
                    with self.subTest(side=side, kind=kind, change=change):
                        self.assertIs(subject.succeeded(report), False)

    def test_cli_rejects_incomplete_descriptors_extras_and_abbreviations(self):
        full = cli_args(self.root)
        invalid = [full[:i] + full[i + 2:] for i in range(0, len(full), 2)]
        invalid += [full + ['--mode', 'O2-lto'], ['--native-b', full[1], *full[2:]]]
        with patch.object(subject, 'witness_type', side_effect=AssertionError('invalid CLI reached factory')):
            for argv in invalid:
                with self.subTest(argv=argv), redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()), \
                        self.assertRaises(SystemExit) as error:
                    subject.main(argv)
                self.assertEqual(error.exception.code, 2)

    def test_factory_preserves_legacy_reader_and_run_without_admission(self):
        current = witness_class()
        self.assertIs(current._read, legacy.Witness._read)
        self.assertIs(current.run, legacy.Witness.run)
        self.assertTrue(issubclass(current, legacy.Witness))
        self.assertFalse((self.root / 'output').exists())

    def test_constructor_checks_real_fresh_path_before_descriptor_admission(self):
        class DescriptorBoundary(RuntimeError):
            pass

        sources = bootstrap_sources()
        for case in ('fresh', 'existing'):
            output = self.root / case
            if case == 'existing':
                output.mkdir()
                (output / 'retained.bin').write_bytes(b'old output must remain untouched')
            outer = SimpleNamespace(read=Mock(side_effect=lambda path, digest: sources[path]))
            snapshot = Mock(side_effect=AssertionError('host check reached actual inventory admission'))
            api = SimpleNamespace(checked_path=Mock(wraps=replay.checked_path),
                Closure=Mock(return_value=outer), Admission=Mock(return_value=SimpleNamespace(snapshot=snapshot)))
            descriptor = Mock(side_effect=DescriptorBoundary('synthetic descriptor boundary'))
            current = witness_class(replay_api=api, admission_helpers=SimpleNamespace(_descriptor=descriptor))
            args = SimpleNamespace(output_dir=str(output), inventory=str(self.root / 'synthetic-inventory'),
                inventory_receipt_sha256='A' * 64, inventory_artifacts_sha256='B' * 64)
            with self.subTest(case=case):
                if case == 'fresh':
                    with self.assertRaisesRegex(DescriptorBoundary, 'synthetic descriptor boundary'):
                        current(args)
                    descriptor.assert_called_once_with(api, args.inventory,
                        args.inventory_receipt_sha256, args.inventory_artifacts_sha256)
                    api.Admission.assert_called_once_with(outer)
                    self.assertEqual(outer.read.call_count, len(sources))
                    self.assertFalse(output.exists())
                else:
                    with self.assertRaisesRegex(ValueError, 'fresh output'):
                        current(args)
                    descriptor.assert_not_called()
                    api.Admission.assert_not_called()
                    outer.read.assert_not_called()
                    self.assertEqual((output / 'retained.bin').read_bytes(), b'old output must remain untouched')
                api.checked_path.assert_called_once_with(args.output_dir, directory=True, fresh=True)
                snapshot.assert_not_called()

    def test_seal_uses_intended_lf_bytes_and_exact_manifest_including_reseal(self):
        witness = synthetic_witness(self.root)
        payload = b'\x00\xff\r\n'
        (witness.output / 'payload.bin').write_bytes(payload)
        witness.expected.add('payload.bin')
        witness.report['OutputSealVerified'] = False
        for _ in range(2):
            witness._seal()
            receipt = (witness.output / 'results.json').read_bytes()
            manifest = (witness.output / 'artifacts.json').read_bytes()
            self.assertEqual(receipt, encoded(witness.report))
            self.assertNotIn(b'\r', receipt + manifest)
            self.assertEqual(json.loads(manifest), dict(Artifacts={'results.json': sha(receipt), 'payload.bin': sha(payload)}))
            self.assertEqual(witness.output_manifest_sha, sha(manifest))
            self.assertTrue(subject.succeeded(json.loads(receipt)))

    def test_seal_rejects_missing_unplanned_or_unbound_physical_inputs(self):
        for case in ('missing', 'extra', 'identity'):
            with self.subTest(case=case):
                witness = synthetic_witness(self.root / case)
                if case == 'missing':
                    witness.expected.add('missing.bin')
                elif case == 'extra':
                    (witness.output / 'unplanned.bin').write_bytes(b'unplanned')
                else:
                    witness.watch.hashes[self.root / 'synthetic-input'] = 'A' * 64
                with self.assertRaises(ValueError):
                    witness._seal()
                self.assertFalse((witness.output / 'results.json').exists())

    def test_seal_refuses_receipt_or_manifest_bytes_changed_during_write(self):
        original = Path.write_bytes
        for basename in ('results.json', 'artifacts.json'):
            witness = synthetic_witness(self.root / basename)
            def altered(path, raw):
                return original(path, raw + b' ' if path == witness.output / basename else raw)
            with self.subTest(file=basename), patch.object(Path, 'write_bytes', altered):
                with self.assertRaises(ValueError):
                    witness._seal()

    def test_direct_fail_seal_clears_flags_with_or_without_existing_primary(self):
        for index, primary in enumerate((None, 'original primary')):
            witness = synthetic_witness(self.root / str(index))
            witness.report.update(Status='FAIL', Error='later closing error', PrimaryError=primary)
            witness._seal()
            recorded = json.loads((witness.output / 'results.json').read_bytes())
            for key in ('InputClosureVerified', 'OutputSealVerified', 'CanonicalProtocolValidated',
                        'FinalRootRelocationProof', 'ImmutableInputsConsumed'):
                self.assertIs(recorded[key], False)
            self.assertEqual(recorded['PrimaryError'], primary if primary is not None else 'later closing error')
            self.assertIs(type(recorded['RequiredCellsSatisfied']), int)
            self.assertEqual(recorded['RequiredCellsSatisfied'], 0)
            self.assertFalse(subject.succeeded(recorded))

    def test_close_keeps_both_seed_closures_and_physical_identities_active(self):
        witness = synthetic_witness(self.root)
        native, reference = Mock(), Mock()
        witness.groups = {side: dict(Seed=SimpleNamespace(closure=closure))
                          for side, closure in (('Native', native), ('Reference', reference))}
        path = self.root / 'synthetic-input'
        witness.identities[path] = (1, 2, 1)
        witness._physical = Mock(return_value=(1, 2, 1))
        witness.close()
        witness.watch.close.assert_called_once_with()
        native.close.assert_called_once_with()
        reference.close.assert_called_once_with()
        witness._physical.assert_called_once_with(path)
        witness._physical.return_value = (1, 3, 1)
        with self.assertRaises(ValueError):
            witness.close()

    def test_inherited_run_revokes_late_closing_without_reader_retry(self):
        witness = synthetic_witness(self.root, create=False)
        witness._read = Mock()
        witness.close = Mock(side_effect=[None, ValueError('synthetic late closing')])
        self.assertIs(witness.run(), False)
        witness._read.assert_called_once_with()
        self.assertEqual(witness.close.call_count, 2)
        recorded = json.loads((witness.output / 'results.json').read_bytes())
        self.assertEqual(recorded['Status'], 'FAIL')
        self.assertIn('synthetic late closing', recorded['PrimaryError'])
        self.assertIs(recorded['InputClosureVerified'], False)
        self.assertIs(recorded['OutputSealVerified'], False)
        self.assertEqual(json.loads((witness.output / 'artifacts.json').read_bytes()),
                         dict(Artifacts={'results.json': sha((witness.output / 'results.json').read_bytes())}))

    def test_main_fallback_revokes_stale_pass_preserving_primary_without_rerun(self):
        witness = synthetic_witness(self.root)
        witness._seal()
        witness.run = Mock(side_effect=ValueError('synthetic primary replay failure'))
        witness._seal = Mock(side_effect=OSError('synthetic secondary sealing failure'))
        modules = dict(replay=replay, failure=failure)
        err = io.StringIO()
        with patch.object(subject, 'prepare', return_value=(witness, modules)), \
                redirect_stderr(err), redirect_stdout(io.StringIO()):
            self.assertEqual(subject.main(cli_args(self.root)), 1)
        witness.run.assert_called_once_with()
        witness._seal.assert_called_once_with()
        recorded = json.loads((witness.output / 'results.json').read_bytes())
        self.assertEqual(recorded['Status'], 'FAIL')
        self.assertIn('synthetic primary replay failure', recorded['PrimaryError'])
        self.assertIs(recorded['InputClosureVerified'], False)
        self.assertIs(recorded['OutputSealVerified'], False)
        self.assertTrue(any('synthetic secondary sealing failure' in item for item in recorded['ClosingErrors']))
        self.assertIn('synthetic primary replay failure', err.getvalue())
        self.assertEqual(json.loads((witness.output / 'artifacts.json').read_bytes()),
                         dict(Artifacts={'results.json': sha((witness.output / 'results.json').read_bytes())}))

    def test_capture_closure_accepts_exact_catalog_and_live_four_int_identities(self):
        witness, bundle, inputs, paths = capture_closure_fixture(self.root / 'positive')
        before = copy.deepcopy(bundle)
        subject.require_capture_closure(witness, bundle)
        self.assertEqual(bundle, before)
        self.assertEqual(witness.watch.read.call_count, 2)
        self.assertEqual(witness.watch.read.call_args_list,
            [unittest.mock.call(path, bundle['Result']['InputHashes'][str(path)]) for path in paths])
        for path in paths:
            self.assertEqual(list(witness.guard.identities[path]), bundle['Result']['InputPhysicalIdentities'][str(path)])
        self.assertEqual({row['Path']: row['Sha256'] for row in inputs['Watched']}, bundle['Result']['InputHashes'])

    def test_capture_side_accepts_native_absent_fields_and_exact_reference_facts_purely(self):
        native = dict(CurrentCaptureRoute='CM3/O2-lto/archive/native', ReferenceBuilt=False)
        reference = dict(CurrentCaptureRoute='CM3/O2-lto/archive/reference', SeedSide='Reference',
                         NativeBuilt=False, ReferenceBuilt=True)
        before = copy.deepcopy((native, reference))
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('side guard read')), \
                patch.object(Path, 'write_bytes', side_effect=AssertionError('side guard wrote')), \
                patch.object(Path, 'stat', side_effect=AssertionError('side guard stat')), \
                patch.object(Path, 'mkdir', side_effect=AssertionError('side guard mkdir')), \
                patch('builtins.open', side_effect=AssertionError('side guard open')):
            subject.require_capture_side(native, 'Native')
            subject.require_capture_side(reference, 'Reference')
        self.assertEqual((native, reference), before)
        self.assertNotIn('SeedSide', native)
        self.assertNotIn('NativeBuilt', native)

    def test_capture_side_rejects_cross_routes_ref_only_fields_and_boolean_aliases(self):
        records = dict(Native=dict(CurrentCaptureRoute='CM3/O2-lto/archive/native', ReferenceBuilt=False),
            Reference=dict(CurrentCaptureRoute='CM3/O2-lto/archive/reference', SeedSide='Reference',
                           NativeBuilt=False, ReferenceBuilt=True))
        changes = dict(Native=[('SeedSide', None), ('SeedSide', 'Native'), ('NativeBuilt', False),
                ('NativeBuilt', None), ('ReferenceBuilt', 0), ('ReferenceBuilt', 0.0), ('ReferenceBuilt', True)],
            Reference=[('SeedSide', 'reference'), ('SeedSide', 'Native'), ('SeedSide', True),
                ('NativeBuilt', 0), ('NativeBuilt', 0.0), ('NativeBuilt', True),
                ('ReferenceBuilt', 1), ('ReferenceBuilt', 1.0), ('ReferenceBuilt', False)])
        for side, original in records.items():
            other = 'reference' if side == 'Native' else 'native'
            routes = ('CM3/O2-lto/archive/' + other, 'CM3/O2-lto/direct/' + side.lower(),
                'CM3/Os-lto/archive/' + side.lower(), original['CurrentCaptureRoute'] + ' ', None)
            for key, value in changes[side] + [('CurrentCaptureRoute', route) for route in routes]:
                with self.subTest(side=side, field=key, value=value), self.assertRaises(ValueError):
                    subject.require_capture_side(dict(original, **{key: value}), side)
            for key in original:
                changed = dict(original)
                del changed[key]
                with self.subTest(side=side, omitted=key), self.assertRaises(ValueError):
                    subject.require_capture_side(changed, side)
        for side in (None, True, False, 0, 1, 'native', 'reference', 'Native ', b'Native'):
            with self.subTest(side_alias=side), self.assertRaises(ValueError):
                subject.require_capture_side(records['Native'], side)
        for record in (None, True, [], 'native'):
            with self.subTest(record=record), self.assertRaises(ValueError):
                subject.require_capture_side(record, 'Native')

    def test_capture_closure_rejects_catalog_hash_and_physical_surface_mismatch(self):
        cases = ('missing_row', 'extra_row', 'duplicate_row', 'row_digest', 'missing_hash',
                 'missing_identity', 'extra_identity', 'wrong_rows_container', 'empty_hashes')
        for case in cases:
            witness, bundle, inputs, paths = capture_closure_fixture(self.root / case)
            hashes = bundle['Result']['InputHashes']
            identities = bundle['Result']['InputPhysicalIdentities']
            if case == 'missing_row':
                inputs['Watched'].pop()
            elif case == 'extra_row':
                inputs['Watched'].append(copy.deepcopy(inputs['Watched'][0]))
            elif case == 'duplicate_row':
                inputs['Watched'][1] = copy.deepcopy(inputs['Watched'][0])
            elif case == 'row_digest':
                inputs['Watched'][0]['Sha256'] = '0' * 64
            elif case == 'missing_hash':
                hashes.pop(str(paths[0]))
                identities.pop(str(paths[0]))
            elif case == 'missing_identity':
                identities.pop(str(paths[0]))
            elif case == 'extra_identity':
                identities[str(self.root / 'foreign-input')] = [1, 2, 1, 1]
            elif case == 'wrong_rows_container':
                inputs['Watched'] = {}
            else:
                hashes.clear()
                identities.clear()
            rewrite_catalog(bundle, inputs)
            with self.subTest(case=case), self.assertRaises(ValueError):
                subject.require_capture_closure(witness, bundle)

    def test_capture_closure_requires_literal_four_int_identity_records(self):
        for index, invalid in enumerate((None, {}, 'identity', (), [1, 2, 1], [1, 2, 1, 1, 0])):
            witness, bundle, _, paths = capture_closure_fixture(self.root / ('shape-' + str(index)))
            bundle['Result']['InputPhysicalIdentities'][str(paths[0])] = invalid
            with self.subTest(shape=invalid), self.assertRaises(ValueError):
                subject.require_capture_closure(witness, bundle)
        for component in range(4):
            for kind in ('bool', 'float', 'string', 'changed'):
                witness, bundle, _, paths = capture_closure_fixture(self.root / (str(component) + '-' + kind))
                identity = bundle['Result']['InputPhysicalIdentities'][str(paths[0])]
                original = identity[component]
                identity[component] = {'bool': bool(original), 'float': float(original),
                    'string': str(original), 'changed': original + 1}[kind]
                with self.subTest(component=component, kind=kind), self.assertRaises(ValueError):
                    subject.require_capture_closure(witness, bundle)

    def test_capture_closure_rejects_live_hash_size_and_same_byte_identity_changes(self):
        for case in ('same_size_bytes', 'size', 'replacement', 'after_binding'):
            witness, bundle, _, paths = capture_closure_fixture(self.root / case)
            path = paths[0]
            if case == 'after_binding':
                subject.require_capture_closure(witness, bundle)
            if case == 'replacement':
                prior = path.with_name(path.name + '.prior')
                path.rename(prior)
                path.write_bytes(prior.read_bytes())
                self.assertNotEqual(path.stat().st_ino, prior.stat().st_ino)
            else:
                path.write_bytes(b'longer bytes' if case == 'size' else b'B')
            with self.subTest(case=case), self.assertRaises(ValueError):
                subject.require_capture_closure(witness, bundle)

    def test_capture_closure_rejects_invalid_or_self_consistent_but_unbound_hashes(self):
        for index, digest in enumerate(('0' * 64, 'A' * 63, 'a' * 64, True, None)):
            witness, bundle, inputs, paths = capture_closure_fixture(self.root / str(index))
            bundle['Result']['InputHashes'][str(paths[0])] = digest
            inputs['Watched'][0]['Sha256'] = digest
            rewrite_catalog(bundle, inputs)
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                subject.require_capture_closure(witness, bundle)

    def test_main_final_stdout_broken_pipe_revokes_pass_without_rerun(self):
        class BrokenOutput(io.StringIO):
            def flush(self):
                raise BrokenPipeError('synthetic final summary flush')

        witness = synthetic_witness(self.root)
        witness._seal()
        witness.run = Mock(return_value=True)
        modules = dict(replay=replay, failure=failure)
        err = io.StringIO()
        with patch.object(subject, 'prepare', return_value=(witness, modules)), \
                redirect_stdout(BrokenOutput()), redirect_stderr(err):
            self.assertEqual(subject.main(cli_args(self.root)), 1)
        witness.run.assert_called_once_with()
        recorded = json.loads((witness.output / 'results.json').read_bytes())
        self.assertEqual(recorded['Status'], 'FAIL')
        self.assertIn('synthetic final summary flush', recorded['PrimaryError'])
        self.assertIs(recorded['InputClosureVerified'], False)
        self.assertIs(recorded['OutputSealVerified'], False)
        self.assertIn('BrokenPipeError', err.getvalue())
        self.assertEqual(json.loads((witness.output / 'artifacts.json').read_bytes()),
                         dict(Artifacts={'results.json': sha((witness.output / 'results.json').read_bytes())}))

    def test_main_keeps_process_and_shell_guards_active_during_revocation(self):
        import os
        import subprocess

        for kind in ('process', 'shell'):
            witness = synthetic_witness(self.root / kind)
            witness._seal()
            witness.run = Mock(side_effect=ValueError('synthetic guarded failure'))
            blocked = []

            def revoke(selected, error):
                try:
                    if kind == 'process':
                        subprocess.Popen(['synthetic-never-launched'])
                    else:
                        os.system('synthetic-never-launched')
                except AssertionError as guard:
                    blocked.append(str(guard))
                failure.revoke_failure(selected, error)

            modules = dict(replay=replay, failure=SimpleNamespace(revoke_failure=Mock(side_effect=revoke)))
            with self.subTest(kind=kind), \
                    patch('subprocess.Popen', side_effect=AssertionError('outer process sentinel')) as outer_process, \
                    patch('os.system', side_effect=AssertionError('outer shell sentinel')) as outer_shell, \
                    patch.object(subject, 'prepare', return_value=(witness, modules)), \
                    redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(subject.main(cli_args(self.root)), 1)
            outer_process.assert_not_called()
            outer_shell.assert_not_called()
            self.assertEqual(len(blocked), 1)
            self.assertIn('archive replay cannot execute', blocked[0])
            modules['failure'].revoke_failure.assert_called_once()
            witness.run.assert_called_once_with()
            recorded = json.loads((witness.output / 'results.json').read_bytes())
            self.assertEqual(recorded['Status'], 'FAIL')
            self.assertIn('synthetic guarded failure', recorded['PrimaryError'])
            self.assertIs(recorded['InputClosureVerified'], False)
            self.assertIs(recorded['OutputSealVerified'], False)


def main(argv=None):
    import ast
    import stat

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    if output.exists() or args.output_dir.is_symlink() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external output directory required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized isolated -I -S -B Python required')
    global CASE_ROOT
    output.mkdir(parents=True, exist_ok=False)
    CASE_ROOT = output
    failure_path = ROOT / 'tools/fixtures/cm3_current_lto_replay/witness.py'
    paths = (Path(__file__).resolve(), SUBJECT, HERE / 'CONTRACT.md', REPLAY, LEGACY, failure_path)
    buffers = {path: path.read_bytes() for path in paths}
    opening = {str(path): sha(raw) for path, raw in buffers.items()}
    source_directory = output / 'source-buffers'
    source_directory.mkdir()
    source_copies = []
    for index, (path, raw) in enumerate(buffers.items()):
        captured = source_directory / ('%02d-' % index + path.name)
        captured.write_bytes(raw)
        source_copies.append(dict(Original=str(path), Captured=captured.relative_to(output).as_posix(),
                                  Size=len(raw), Sha256=sha(raw)))
    expected_copies = {row['Captured']: dict(Size=row['Size'], Sha256=row['Sha256']) for row in source_copies}
    test_tree = ast.parse(buffers[Path(__file__).resolve()])
    test_bodies = {node.name: ast.dump(node, include_attributes=False)
        for top in test_tree.body if isinstance(top, ast.ClassDef) and top.name == 'WitnessTests'
        for node in top.body if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')}
    test_ast_sha = sha('\n'.join(name + '\n' + body for name, body in sorted(test_bodies.items())).encode('utf-8'))
    global subject, replay, legacy, failure
    with no_processes():
        subject = module('_independent_archive_replay', SUBJECT, buffers[SUBJECT])
        replay = module('_independent_archive_report_schema', REPLAY, buffers[REPLAY])
        legacy = module('_independent_archive_legacy', LEGACY, buffers[LEGACY])
        failure = module('_independent_archive_failure', failure_path, buffers[failure_path])
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(WitnessTests)
        if suite.countTestCases() != EXPECTED_METHODS:
            raise ValueError('exact independent host method count required')
        method_directories = {case._testMethodName for case in suite}
        result = unittest.TextTestRunner(verbosity=2).run(suite)

    def inventory():
        directories, files = [], {}
        for path in sorted(output.rglob('*')):
            name = path.relative_to(output).as_posix()
            if name in ('results.json', 'fixture-manifest.json'):
                continue
            before = path.lstat()
            if path.is_symlink() or getattr(before, 'st_file_attributes', 0) & 0x400:
                raise ValueError('retained evidence must not contain symlinks/reparse points: ' + name)
            if stat.S_ISDIR(before.st_mode):
                directories.append(name)
                continue
            if not stat.S_ISREG(before.st_mode):
                raise ValueError('retained evidence must be regular files: ' + name)
            raw = path.read_bytes()
            after = path.stat()
            if ((before.st_dev, before.st_ino, before.st_nlink, before.st_size)
                    != (after.st_dev, after.st_ino, after.st_nlink, after.st_size)
                    or len(raw) != before.st_size):
                raise ValueError('retained evidence changed during inventory: ' + name)
            files[name] = dict(Size=len(raw), Sha256=sha(raw))
        return dict(Directories=directories, Files=files)

    def copied_sources(snapshot):
        return {name: row for name, row in snapshot['Files'].items() if name.startswith('source-buffers/')}

    def copies_match(snapshot):
        return (copied_sources(snapshot) == expected_copies
            and [name for name in snapshot['Directories'] if name.startswith('source-buffers')]
                == ['source-buffers'])

    baseline = inventory()
    roots = method_directories | {'source-buffers'}
    opening_membership = {path.name for path in output.iterdir()} == roots
    manifest = encoded(dict(SchemaVersion=1, Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY',
        SourceBuffers=source_copies, **baseline))
    manifest_hash = sha(manifest)
    manifest_path = output / 'fixture-manifest.json'
    manifest_path.write_bytes(manifest)
    manifest_verified = manifest_path.read_bytes() == manifest
    first_inventory = inventory()
    closing = {str(path): sha(path.read_bytes()) for path in paths}
    first_copies = {name: row['Sha256'] for name, row in copied_sources(first_inventory).items()}
    first_inventory_hash = sha(encoded(first_inventory))
    fixture_closed = baseline == first_inventory
    sources_copied = copies_match(baseline) and copies_match(first_inventory)
    complete = (result.wasSuccessful() and result.testsRun == EXPECTED_METHODS and not result.skipped
                and not result.expectedFailures and not result.unexpectedSuccesses and opening == closing
                and opening_membership and manifest_verified and fixture_closed and sources_copied)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        SourceHashes=opening, ClosingSourceHashes=closing, SecondClosingSourceHashes=dict(closing),
        SourceDrift=opening != closing, SourceBuffers=source_copies, SourceCopiesVerified=sources_copied,
        ClosingCopiedSourceHashes=first_copies, SecondClosingCopiedSourceHashes=dict(first_copies),
        TestBodiesAstSha256=test_ast_sha,
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors],
        Scope='INDEPENDENT_SYNTHETIC_CURRENT_CM3_ARCHIVE_REPLAY_CONTROLS_ONLY',
        FixtureRoot=str(CASE_ROOT), FixturesRetained=True,
        FixtureManifest='fixture-manifest.json', FixtureManifestSha256=manifest_hash,
        FixtureManifestSize=len(manifest), FixtureManifestVerified=manifest_verified,
        FixtureFilesRetained=sum(not name.startswith('source-buffers/') for name in baseline['Files']),
        FixtureMethodDirectories=len(method_directories), FixtureClosingChecks=2,
        FixtureInventorySha256=sha(encoded(baseline)), ClosingFixtureInventorySha256=first_inventory_hash,
        SecondClosingFixtureInventorySha256=first_inventory_hash, FixtureClosureVerified=fixture_closed,
        OutputMembershipVerified=opening_membership, AccountingVerified=complete,
        Admission=False, ActualCaptureRead=False, ActualELFTested=False, CompilerInvocations=0,
        NativeCommandsExecuted=0, CpuExecution=False, BoardExecution=False,
        Qualification=False, RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
    receipt = output / 'results.json'
    intended_receipt = encoded(report)
    receipt.write_bytes(intended_receipt)
    second_inventory = inventory()
    second_sources = {str(path): sha(path.read_bytes()) for path in paths}
    report.update(SecondClosingSourceHashes=second_sources,
        SecondClosingCopiedSourceHashes={name: row['Sha256'] for name, row in copied_sources(second_inventory).items()},
        SecondClosingFixtureInventorySha256=sha(encoded(second_inventory)),
        SourceDrift=opening != closing or opening != second_sources,
        SourceCopiesVerified=sources_copied and copies_match(second_inventory),
        FixtureClosureVerified=fixture_closed and baseline == second_inventory,
        OutputMembershipVerified=opening_membership
            and {path.name for path in output.iterdir()} == roots | {'fixture-manifest.json', 'results.json'},
        FixtureManifestVerified=manifest_verified and manifest_path.read_bytes() == manifest)
    complete = (complete and not report['SourceDrift'] and report['SourceCopiesVerified']
        and report['FixtureClosureVerified'] and report['OutputMembershipVerified']
        and report['FixtureManifestVerified'] and receipt.read_bytes() == intended_receipt)
    report.update(Status='PASS' if complete else 'FAIL', AccountingVerified=complete)
    final_receipt = encoded(report)
    if final_receipt != intended_receipt:
        receipt.write_bytes(final_receipt)
    if receipt.read_bytes() != final_receipt:
        raise ValueError('retention receipt differs from intended bytes')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(receipt), Sha256=sha(final_receipt))))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
