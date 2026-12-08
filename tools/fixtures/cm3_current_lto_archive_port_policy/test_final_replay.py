"""Pure host receipt/seal regressions; no ELF, compiler or capture execution."""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
SOURCE = (HERE / 'final_replay.py').read_bytes()
spec = importlib.util.spec_from_file_location('selected_final_replay_host', HERE / 'final_replay.py')
subject = importlib.util.module_from_spec(spec)
subject.__dict__['__executed_source_bytes__'] = SOURCE
exec(compile(SOURCE, str(HERE / 'final_replay.py'), 'exec'), subject.__dict__)
OUTPUT = None


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def checked_path(path, *, fresh):
    result = Path(path).resolve()
    if fresh and result.exists():
        raise ValueError('output must be fresh')
    return result


class Tests(unittest.TestCase):
    def output(self, suffix):
        return subject.Output(OUTPUT / (self._testMethodName + '-' + suffix),
            SimpleNamespace(checked_path=checked_path, files_under=files_under))

    def report(self):
        report = dict(Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
            OwnFinalInputsBound=True, FreshFinalCanonicalRootsRecomputed=True,
            CanonicalProtocolValidated=True, InputClosureVerified=True, OutputSealVerified=True,
            RequiredCellsSatisfied=0, NativeCommandsExecuted=0, TransportControlsExecuted=0,
            CanonicalControlsExecuted=0, Replay=dict(OwnFinalInputsBound=True, ReadFiles=12,
                CanonicalJoin=dict(ClosedBodies=6)), InputHashes={'sample': 'A' * 64},
            InputPhysicalIdentities={'sample': [1, 2, 1, 3]}, ClosingFilesVerified=1)
        report.update(dict.fromkeys(subject.NOCLAIMS, False))
        return report

    def test_current_source_and_pins(self):
        self.assertEqual((HERE / 'final_replay.py').read_bytes(), SOURCE)
        self.assertEqual(subject.sha((HERE / 'controls.py').read_bytes()), subject.POLICY_SHA)
        self.assertEqual(subject.sha((HERE / 'final.py').read_bytes()), subject.LEAF_SHA)
        self.assertEqual(subject.sha((HERE / 'FINAL_REPLAY_CONTRACT.md').read_bytes()), subject.LEAF_CONTRACT_SHA)
        for relative, digest in subject.HELPERS.values():
            self.assertEqual(subject.sha((subject.ROOT / relative).read_bytes()), digest)

    def test_exact_manifest_and_bytes(self):
        output = self.output('positive')
        output.put('data/empty.bin', b'')
        output.put('data/bytes.bin', bytes(range(256)))
        output.seal(self.report())
        output.verify()
        manifest = json.loads((output.path / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(manifest), {'data/empty.bin', 'data/bytes.bin', 'results.json'})
        for name, digest in manifest.items():
            self.assertEqual(subject.sha((output.path / name).read_bytes()), digest)

    def test_changed_artifact_rejected(self):
        output = self.output('changed')
        output.put('one.bin', b'original')
        (output.path / 'one.bin').write_bytes(b'altered')
        with self.assertRaisesRegex(ValueError, 'intended output hashes'):
            output.verify()

    def test_unexpected_member_rejected(self):
        output = self.output('extra')
        output.put('one.bin', b'original')
        (output.path / 'extra.bin').write_bytes(b'not declared')
        with self.assertRaisesRegex(ValueError, 'membership'):
            output.verify()

    def test_path_aliases_rejected(self):
        output = self.output('paths')
        for name in ('../escape', '/absolute', 'a/../b', 'a//b', 'a\\b', 'C:/escape'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'relative artifact'):
                output.put(name, b'')

    def test_late_failure_rewrites_pass_without_deleting_artifacts(self):
        output = self.output('revoked')
        report = self.report()
        output.put('evidence.bin', b'keep me')
        output.seal(report)
        output.revoke(report, BrokenPipeError('completion delivery failed'))
        observed = json.loads((output.path / 'results.json').read_bytes())
        self.assertEqual(observed['Status'], 'FAIL')
        self.assertFalse(observed['OutputSealVerified'])
        self.assertIn('BrokenPipeError', observed['PrimaryError'])
        self.assertEqual((output.path / 'evidence.bin').read_bytes(), b'keep me')
        manifest = json.loads((output.path / 'artifacts.json').read_bytes())['Artifacts']
        for name, digest in manifest.items():
            self.assertEqual(subject.sha((output.path / name).read_bytes()), digest)

    def test_report_rejects_bool_credit_and_stronger_claims(self):
        subject.require_report(self.report())
        for name in ('RequiredCellsSatisfied', 'NativeCommandsExecuted',
                     'TransportControlsExecuted', 'CanonicalControlsExecuted'):
            bad = self.report()
            bad[name] = False
            with self.subTest(name=name), self.assertRaises(ValueError):
                subject.require_report(bad)
        for name in subject.NOCLAIMS:
            bad = self.report()
            bad[name] = True
            with self.subTest(name=name), self.assertRaises(ValueError):
                subject.require_report(bad)

    def test_policy_physical_tuple_is_not_a_hash_only_check(self):
        output = self.output('physical')
        output.put('input.bin', b'input')
        path = output.path / 'input.bin'
        info = path.stat()
        report = dict(InputHashes={str(path): subject.sha(path.read_bytes())},
            InputPhysicalIdentities={str(path): [info.st_dev, info.st_ino, info.st_nlink, info.st_size]},
            ClosingFilesVerified=1)
        watch = SimpleNamespace(read=lambda actual, digest: actual.read_bytes())
        subject.require_physical_closure(report, watch)
        bad = copy.deepcopy(report)
        bad['InputPhysicalIdentities'][str(path)][1] += 1
        with self.assertRaisesRegex(ValueError, 'physical identity'):
            subject.require_physical_closure(bad, watch)
        bad = copy.deepcopy(report)
        bad['InputHashes'][str(path)] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'input hash'):
            subject.require_physical_closure(bad, watch)

    def test_text_reader_uses_only_snapshot_bytes(self):
        absent = Path('C:/not-an-admitted-real-input/decoder.dis')
        with patch.object(Path, 'read_bytes', return_value=b'captured\r\nbytes\n') as read:
            with patch.object(Path, 'read_text', subject.immutable_text):
                self.assertEqual(absent.read_text(), 'captured\r\nbytes\n')
            read.assert_called_once_with()
        for kwargs in (dict(encoding='utf-16'), dict(errors='ignore'), dict(newline='\r\n')):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, 'strict immutable'):
                subject.immutable_text(absent, **kwargs)

    def test_admission_cannot_substitute_later_self_source(self):
        output = self.output('bootstrap')
        path = output.path / 'final_replay.py'
        path.write_bytes(SOURCE)
        with patch.object(subject, '__file__', str(path)):
            raw = subject.executed_source()
            self.assertEqual(raw, SOURCE)
            path.write_bytes(SOURCE + b'\n# later disk version\n')
            class Watch:
                def read(self, actual, digest):
                    value = actual.read_bytes()
                    if subject.sha(value) != digest:
                        raise ValueError('executed source drift')
                    return value
            with self.assertRaisesRegex(ValueError, 'executed source drift'):
                subject.enroll_executed_source(Watch(), raw)

    def test_native_roles_are_owned_by_policy_bundle_and_output_commands(self):
        root = Path('C:/owned-selected-policy')
        directory = root / 'final-supported'
        names = dict(Machine='image.elf.ltrans0.ltrans.o', Final='image.elf',
            Disassembly='image.elf.dis', LinkMap='image.map',
            MachineDisassembly='image.elf.ltrans0.ltrans.o.dis')
        rows = {role: dict(Path=str(directory / name), Sha256='A' * 64)
                for role, name in names.items()}
        final = dict(Argv=['gcc', '-Wl,-Map=' + rows['LinkMap']['Path'], '-o', rows['Final']['Path']],
            ActualWorker=dict(Execution=dict(Assembler=dict(Argv=['as', '-o', rows['Machine']['Path'],
                str(directory / 'image.elf.ltrans0.ltrans.s')]))))
        commands = [None] * 37
        commands[34] = dict(Argv=copy.deepcopy(final['Argv']))
        commands[35] = dict(Argv=['objdump', '-drwC', '-z', rows['Final']['Path']])
        commands[36] = dict(Argv=['objdump', '-drwC', '-z', rows['Machine']['Path']])
        bundle = dict(Root=root, Artifacts={'final-supported/' + name: 'A' * 64
            for name in names.values()}, Result=dict(FinalLink=final, Commands=commands))
        subject.require_native_output_ownership(bundle, rows)
        for mutation in ('foreign', 'manifest', 'link-output', 'map', 'assembler', 'disassembly'):
            bad, roles = copy.deepcopy(bundle), copy.deepcopy(rows)
            if mutation == 'foreign':
                for role, name in names.items():
                    roles[role]['Path'] = str(Path('C:/foreign-already-watched') / name)
                bad['Result']['InputHashes'] = {row['Path']: row['Sha256'] for row in roles.values()}
            elif mutation == 'manifest':
                bad['Artifacts']['final-supported/image.elf'] = 'B' * 64
            elif mutation == 'link-output':
                bad['Result']['Commands'][34]['Argv'][-1] = 'C:\\foreign.elf'
            elif mutation == 'map':
                bad['Result']['FinalLink']['Argv'][1] = '-Wl,-Map=C:\\foreign.map'
                bad['Result']['Commands'][34]['Argv'] = bad['Result']['FinalLink']['Argv'][:]
            elif mutation == 'assembler':
                bad['Result']['FinalLink']['ActualWorker']['Execution']['Assembler']['Argv'][2] = 'C:\\foreign.o'
            else:
                bad['Result']['Commands'][35]['Argv'][-1] = 'C:\\foreign.elf'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                subject.require_native_output_ownership(bad, roles)


def main():
    global OUTPUT
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args()
    OUTPUT = Path(args.output_dir).resolve()
    if OUTPUT.exists():
        raise ValueError('fresh test directory required')
    OUTPUT.mkdir(parents=True)
    inputs = {HERE / 'test_final_replay.py': Path(__file__).read_bytes(),
              HERE / 'final_replay.py': SOURCE,
              HERE / 'FINAL_WITNESS_CONTRACT.md': (HERE / 'FINAL_WITNESS_CONTRACT.md').read_bytes()}
    captured = []
    for path, raw in inputs.items():
        target = OUTPUT / 'sources' / path.name
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(raw)
        captured.append(dict(Original=str(path), Captured=str(target), Sha256=subject.sha(raw)))
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    (OUTPUT / 'unittest.log').write_bytes(stream.getvalue().encode('utf-8'))
    closure = all(path.read_bytes() == raw for path, raw in inputs.items())
    report = dict(Status='PASS' if result.wasSuccessful() and closure else 'FAIL',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors),
        SourceClosureVerified=closure, CapturedSources=captured, CpuExecution=False,
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0)
    (OUTPUT / 'results.json').write_bytes(subject.encoded(report))
    manifest = {name: subject.sha(path.read_bytes()) for name, path in files_under(OUTPUT).items()
                if name != 'artifacts.json'}
    (OUTPUT / 'artifacts.json').write_bytes(subject.encoded(dict(Artifacts=manifest)))
    print(json.dumps(report, sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
