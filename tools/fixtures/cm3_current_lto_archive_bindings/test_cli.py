"""Synthetic archive-bindings CLI/seal failures, not capture or ELF admission."""
import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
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
ARGUMENTS = ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
    'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
    'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir')
EXPECTED_TESTS = 8
subject = output = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def no_process():
    for command, expected in (
            (lambda: __import__('subprocess').Popen(['not-executed']), 'archive bindings cannot execute processes'),
            (lambda: __import__('os').system('not-executed'), 'archive bindings cannot execute shell commands')):
        try:
            command()
        except AssertionError as error:
            if str(error) != expected:
                raise AssertionError('production guard absent; ambient guard is not authority') from error
            continue
        raise AssertionError('process/shell guard missing')


@contextmanager
def guarded():
    with patch('subprocess.Popen', side_effect=AssertionError('host suite cannot spawn')), \
            patch('os.system', side_effect=AssertionError('host suite cannot use shell')):
        yield


def witness_class():
    archive = SimpleNamespace(witness_type=lambda *args, **kwargs: object)
    modules = dict(archive=archive, legacy=None, capture=None, replay=None, admission=None)
    return subject.witness_type(modules, {})


def failure_fixture(directory):
    witness = SimpleNamespace(output=directory, created_output=True, replay_api=SimpleNamespace(),
        report=dict(Status='PASS', Error=None, PrimaryError=None, ClosingErrors=[],
            RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True, ArchiveAdmissionValidated=True,
            InputClosureVerified=True, OutputSealVerified=True, ImmutableInputsConsumed=True))
    witness._fail = Mock(side_effect=RuntimeError('failing failure hook'))
    witness._seal = Mock(side_effect=RuntimeError('failing seal hook'))
    return witness


class CliTests(unittest.TestCase):
    def directory(self, name):
        path = output / 'fixtures' / self._testMethodName / name
        path.mkdir(parents=True, exist_ok=False)
        return path

    def argv(self):
        return [item for name in ARGUMENTS for item in ('--' + name, 'synthetic-' + name)]

    def assert_revoked(self, report):
        self.assertEqual(report['Status'], 'FAIL')
        for field in ('RuntimeProviderBindingsValidated', 'FinalLinkContractValidated', 'ArchiveAdmissionValidated',
                      'InputClosureVerified', 'OutputSealVerified', 'ImmutableInputsConsumed'):
            self.assertIs(report[field], False, field)

    def test_admission_failure_is_guarded_and_does_not_attempt_recovery(self):
        reached = []

        def prepare(args):
            no_process()
            reached.append('production guards confirmed')
            raise ValueError('synthetic admission rejected')
        with patch.object(subject, 'prepare', side_effect=prepare) as prepared, \
                patch.object(subject, 'revoke_failure') as recovery, redirect_stderr(io.StringIO()), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(subject.main(self.argv()), 1)
        prepared.assert_called_once()
        self.assertEqual(reached, ['production guards confirmed'])
        recovery.assert_not_called()

    def test_ambient_harness_guard_cannot_satisfy_production_guard_probe(self):
        with guarded(), self.assertRaisesRegex(AssertionError, 'production guard absent'):
            no_process()

    def test_failed_output_creation_never_authorizes_recovery_writes(self):
        cls = witness_class()
        witness = object.__new__(cls)
        witness.output = self.directory('already-existing')
        witness.created_output = False
        witness.report = dict(Status='FAIL')
        witness.audit = Mock(side_effect=AssertionError('audit must not run'))
        marker = witness.output / 'owned-by-another-run.bin'
        marker.write_bytes(b'unchanged')
        with patch.object(subject, 'prepare', return_value=(witness, {})), \
                patch.object(subject, 'revoke_failure') as recovery, redirect_stderr(io.StringIO()):
            self.assertEqual(subject.main(self.argv()), 1)
        self.assertFalse(witness.created_output)
        witness.audit.assert_not_called()
        recovery.assert_not_called()
        self.assertEqual(marker.read_bytes(), b'unchanged')

    def test_recovery_force_clears_flags_when_both_hooks_throw(self):
        directory = self.directory('failed-hooks')
        witness = failure_fixture(directory)
        events = []

        def recover(facade, error):
            self.assertIs(facade.report, witness.report)
            facade.report['PrimaryError'] = facade.report.get('PrimaryError') or str(error)
            for name, call in (('fail', lambda: facade._fail(str(error))), ('seal', facade._seal)):
                try:
                    call()
                except RuntimeError:
                    events.append(name)
                self.assert_revoked(facade.report)

        subject.revoke_failure(witness, SimpleNamespace(revoke_failure=recover), ValueError('primary cause'))
        self.assertEqual(events, ['fail', 'seal'])
        self.assert_revoked(witness.report)
        self.assertEqual(witness.report['PrimaryError'], 'primary cause')
        (directory / 'observed.json').write_bytes(encoded(witness.report))

    def test_outer_recovery_failure_still_revokes_before_propagation(self):
        witness = failure_fixture(self.directory('outer-failure'))

        def recover(facade, error):
            facade.report.update(Status='PASS', RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True)
            raise RuntimeError('outer recovery failure')

        with self.assertRaisesRegex(RuntimeError, 'outer recovery failure'):
            subject.revoke_failure(witness, SimpleNamespace(revoke_failure=recover), ValueError('cause'))
        self.assert_revoked(witness.report)
        (witness.output / 'observed.json').write_bytes(encoded(witness.report))

    def test_summary_failure_runs_guarded_recovery_and_preserves_primary_error(self):
        witness = failure_fixture(self.directory('broken-summary'))
        events, run_guards, proof_guards = [], [], []

        def run():
            no_process()
            run_guards.append(True)
            return True

        def proof(*args, **kwargs):
            no_process()
            proof_guards.append(True)

        witness.run = Mock(side_effect=run)

        def recover(facade, error):
            no_process()
            events.append(type(error).__name__)
            facade.report['PrimaryError'] = str(error)
            (witness.output / 'recovered.json').write_bytes(encoded(facade.report))

        def printing(*args, **kwargs):
            if kwargs.get('file') is not sys.stderr:
                no_process()
                self.assertIs(kwargs.get('flush'), True)
                raise BrokenPipeError('synthetic summary closed')

        with patch.object(subject, 'prepare', return_value=(witness, dict(failure=SimpleNamespace(revoke_failure=recover)))), \
                patch.object(subject, 'require_report', side_effect=proof), patch('builtins.print', side_effect=printing):
            self.assertEqual(subject.main(self.argv()), 1)
        self.assertEqual(events, ['BrokenPipeError'])
        self.assertEqual(run_guards, [True])
        self.assertEqual(proof_guards, [True])
        self.assert_revoked(witness.report)
        self.assertEqual(witness.report['PrimaryError'], 'synthetic summary closed')

    def seal_fixture(self, directory):
        cls = witness_class()
        witness = object.__new__(cls)
        witness.output = directory
        witness.expected = {'results.json', 'artifacts.json', 'payload.bin'}
        (directory / 'payload.bin').write_bytes(b'synthetic immutable payload')
        witness.report = dict(Status=subject.PASS, Error=None)
        witness.watch = SimpleNamespace(hashes={})
        witness.outer_watch = SimpleNamespace(identities={})

        def same(actual, expected, label):
            if actual != expected:
                raise ValueError(label)

        witness.api = SimpleNamespace(files_under=lambda root: {
            p.relative_to(root).as_posix(): p for p in root.rglob('*') if p.is_file()}, same=same)
        return witness

    def test_late_receipt_manifest_and_membership_mutations_are_rejected(self):
        for mutation in ('receipt', 'manifest', 'member'):
            with self.subTest(mutation=mutation):
                directory = self.directory(mutation)
                witness = self.seal_fixture(directory)

                def close():
                    if mutation == 'receipt':
                        (directory / 'results.json').write_bytes(b'{"Status":"TAMPERED"}\n')
                    elif mutation == 'manifest':
                        (directory / 'artifacts.json').write_bytes(b'{"Artifacts":{}}\n')
                    else:
                        (directory / 'unexpected.bin').write_bytes(b'unplanned')

                witness.close = close
                with patch.object(subject, 'require_report'), self.assertRaises(ValueError):
                    witness._seal()

    def test_successful_synthetic_seal_has_intended_lf_and_exact_membership(self):
        directory = self.directory('clean-seal')
        witness = self.seal_fixture(directory)
        witness.close = Mock()
        with patch.object(subject, 'require_report'):
            witness._seal()
        witness.close.assert_called_once()
        report = json.loads((directory / 'results.json').read_bytes())
        self.assertIs(report['OutputSealVerified'], True)
        manifest = json.loads((directory / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(manifest), {'results.json', 'payload.bin'})
        self.assertEqual(set(witness.api.files_under(directory)), witness.expected)
        for name, digest in manifest.items():
            self.assertEqual(sha((directory / name).read_bytes()), digest)
        for name in ('results.json', 'artifacts.json'):
            raw = (directory / name).read_bytes()
            self.assertNotIn(b'\r', raw)
            self.assertTrue(raw.endswith(b'\n'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    global subject, output
    output = args.output_dir.resolve()
    if output.exists() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external durable output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh isolated unoptimized -I -S -B required')
    paths = (Path(__file__).resolve(), HERE / 'witness.py', HERE / 'bindings.py', HERE / 'CONTRACT.md')
    buffers = {p: p.read_bytes() for p in paths}
    opening = {str(p): sha(raw) for p, raw in buffers.items()}
    output.mkdir(parents=True, exist_ok=False)
    copied = []
    for index, (path, raw) in enumerate(buffers.items()):
        target = output / 'source-buffers' / ('%02d-' % index + path.name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        copied.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(), Sha256=sha(raw), Size=len(raw)))
    spec = importlib.util.spec_from_file_location('_archive_bindings_cli_subject', HERE / 'witness.py')
    subject = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = subject
    with guarded():
        exec(compile(buffers[HERE / 'witness.py'], str(HERE / 'witness.py'), 'exec'), subject.__dict__)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CliTests)
        if suite.countTestCases() != EXPECTED_TESTS:
            raise ValueError('exact CLI method count')
        result = unittest.TextTestRunner(verbosity=2).run(suite)

    def inventory():
        return {p.relative_to(output).as_posix(): dict(Size=p.stat().st_size, Sha256=sha(p.read_bytes()))
            for p in sorted(output.rglob('*')) if p.is_file()
            and p.relative_to(output).as_posix() not in ('results.json', 'fixture-manifest.json')}

    first = inventory()
    manifest = encoded(dict(Files=first, SourceBuffers=copied, Scope='SYNTHETIC_CLI_AND_SEAL_ONLY'))
    manifest_path = output / 'fixture-manifest.json'
    manifest_path.write_bytes(manifest)
    closing = {str(p): sha(p.read_bytes()) for p in paths}
    second = inventory()
    passed = (result.wasSuccessful() and result.testsRun == EXPECTED_TESTS and not result.skipped
        and first == second and opening == closing and manifest_path.read_bytes() == manifest)
    report = dict(Status='PASS' if passed else 'FAIL', Tests=result.testsRun, Failures=len(result.failures),
        Errors=len(result.errors), Skipped=len(result.skipped),
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors],
        SourceHashes=opening, ClosingSourceHashes=closing, SourceBuffers=copied, SourceDrift=opening != closing,
        FixtureManifestSha256=sha(manifest), FixtureFiles=len(first), ClosingFixtureInventorySha256=sha(encoded(second)),
        SecondClosingFixtureInventorySha256=sha(encoded(second)), SecondClosingSourceHashes=closing,
        AccountingVerified=passed, SyntheticInputs=True, Admission=False, ActualCaptureRead=False,
        ActualELFTested=False, CompilerInvocations=0, CpuExecution=False, BoardExecution=False,
        Qualification=False, RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
    receipt = output / 'results.json'
    intended = encoded(report)
    receipt.write_bytes(intended)
    third = inventory()
    final_sources = {str(p): sha(p.read_bytes()) for p in paths}
    passed = (passed and third == first and final_sources == opening and receipt.read_bytes() == intended
        and manifest_path.read_bytes() == manifest)
    report.update(Status='PASS' if passed else 'FAIL', AccountingVerified=passed,
        SecondClosingSourceHashes=final_sources, SourceDrift=final_sources != opening or closing != opening,
        SecondClosingFixtureInventorySha256=sha(encoded(third)))
    final = encoded(report)
    receipt.write_bytes(final)
    if receipt.read_bytes() != final:
        raise ValueError('intended CLI host result bytes')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(receipt), Sha256=sha(final))), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
