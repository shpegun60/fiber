"""Retained synthetic host checks; objdump is never executed by this suite."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import types
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
EVENTS = []
SUBJECT = None
OUTPUT = None
SERIAL = 0


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def fixture():
    global SERIAL
    SERIAL += 1
    case = OUTPUT / 'cases' / ('%03d' % SERIAL)
    root = case / 'native'
    root.mkdir(parents=True)
    artifacts = {}
    for name, raw in ((SUBJECT.TOOL, b'MOCK TOOL NEVER EXECUTED'),
                      (SUBJECT.ROLES[0][1], b'SYNTHETIC MACHINE NOT ELF'),
                      (SUBJECT.ROLES[1][1], b'SYNTHETIC FINAL NOT ELF')):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        artifacts[name] = sha(raw)
    r = dict(Status='PASS', Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        InputHashes={str(root / SUBJECT.TOOL): artifacts[SUBJECT.TOOL]},
        Links=[dict(Kind='ordinary'), dict(Kind='emit-relocs',
            Machine=str(root / SUBJECT.ROLES[0][1]), MachineSha256=artifacts[SUBJECT.ROLES[0][1]],
            Path=str(root / SUBJECT.ROLES[1][1]), Sha256=artifacts[SUBJECT.ROLES[1][1]])])
    receipt = encoded(r)
    (root / 'results.json').write_bytes(receipt)
    artifacts['results.json'] = sha(receipt)
    manifest = encoded(dict(Artifacts=artifacts))
    (root / 'artifacts.json').write_bytes(manifest)
    args = NS(native_build=str(root), native_receipt_sha256=sha(receipt),
        native_artifacts_sha256=sha(manifest), output_dir=str(case / 'out'))
    return NS(root=root, output=case / 'out', report=r, manifest=dict(Artifacts=artifacts), args=args)


def success(argv, cwd):
    raw = ('\n' + argv[-1] + ':     file format elf32-littlearm\n\n'
           'Disassembly of section .text:\n00000000 <mock>:\n   0: bf00 nop\n').encode('ascii')
    return NS(returncode=0, stdout=raw, stderr=b'', timed_out=False)


class Tests(unittest.TestCase):
    def reject(self, function, label):
        with self.assertRaises((ValueError, UnicodeError, FileNotFoundError, FileExistsError)) as failure:
            function()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Error=str(failure.exception)))

    def test_plan_exact_route_tool_and_owned_pair(self):
        m = fixture()
        result = SUBJECT.plan(m.root, m.report, m.manifest)
        self.assertEqual([row['Role'] for row in result['Commands']], ['Machine', 'Final'])
        self.assertEqual(result['Commands'][0]['Argv'][1:-1], list(SUBJECT.OPTIONS))
        for label in ('profile', 'mode', 'linkage', 'lto-bool', 'kind', 'path', 'hash', 'tool'):
            item = fixture()
            if label == 'profile': item.report['Profile'] = 'CM4'
            elif label == 'mode': item.report['Mode'] = 'Os-lto'
            elif label == 'linkage': item.report['Linkage'] = 'direct'
            elif label == 'lto-bool': item.report['LTO'] = 1
            elif label == 'kind': item.report['Links'].reverse()
            elif label == 'path': item.report['Links'][1]['Machine'] += '.stale'
            elif label == 'hash': item.report['Links'][1]['Sha256'] = '0' * 64
            else: item.report['InputHashes'][str(item.root / SUBJECT.TOOL)] = '0' * 64
            self.reject(lambda: SUBJECT.plan(item.root, item.report, item.manifest), label)

    def test_json_and_manifest_grammar(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":1e999}'):
            self.reject(lambda: SUBJECT.parsed(raw), raw.decode())
        for name in ('../escape', 'bad\\path', '/absolute', 'bad\nname', 'bad:drive', 'a//b'):
            m = fixture()
            m.manifest['Artifacts'][name] = '0' * 64
            self.reject(lambda: SUBJECT.plan(m.root, m.report, m.manifest), name)
        m = fixture()
        m.manifest['Artifacts']['RESULTS.JSON'] = '0' * 64
        self.reject(lambda: SUBJECT.plan(m.root, m.report, m.manifest), 'case-alias')

    def test_dump_disposition_and_unfiltered_input_header(self):
        m = fixture()
        argv = SUBJECT.plan(m.root, m.report, m.manifest)['Commands'][0]['Argv']
        SUBJECT.require_dump(success(argv, ''), argv)
        for label in ('exit', 'bool-exit', 'empty', 'stderr', 'wrong-input', 'prefix-input',
                      'suffix-format', 'duplicate-header', 'ellipsis', 'nonascii', 'timeout'):
            result = success(argv, '')
            if label == 'exit': result.returncode = 1
            elif label == 'bool-exit': result.returncode = False
            elif label == 'empty': result.stdout = b''
            elif label == 'stderr': result.stderr = b'warning'
            elif label == 'wrong-input': result.stdout = result.stdout.replace(argv[-1].encode(), b'other')
            elif label == 'prefix-input': result.stdout = result.stdout.replace(argv[-1].encode(), b'WRONG' + argv[-1].encode())
            elif label == 'suffix-format': result.stdout = result.stdout.replace(b'elf32-littlearm', b'elf32-littlearm-WRONG')
            elif label == 'duplicate-header': result.stdout += (argv[-1] + ':     file format elf32-littlearm\n').encode()
            elif label == 'ellipsis': result.stdout += b'\t...\n'
            elif label == 'nonascii': result.stdout += b'\xff'
            else: result.timed_out = True
            self.reject(lambda: SUBJECT.require_dump(result, argv), label)

    def test_mock_run_copies_journals_and_exact_output_seal(self):
        m = fixture()
        with patch.object(SUBJECT, 'execute', side_effect=success) as command:
            report = SUBJECT.run(m.args)
        self.assertEqual(command.call_count, 2)
        self.assertEqual(report['Status'], SUBJECT.STATUS)
        self.assertEqual(len(report['InputHashes']), 7)
        self.assertEqual(len(report['InputCopies']), 6)
        self.assertTrue(report['InputClosureVerified'] and report['OutputSealVerified'])
        self.assertTrue(all(report[key] is False for key in SUBJECT.NONCLAIMS))
        manifest = json.loads((m.output / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(len(manifest), 13)
        self.assertEqual(set(manifest) | {'artifacts.json'},
            {path.relative_to(m.output).as_posix() for path in m.output.rglob('*') if path.is_file()})
        for name, digest in manifest.items(): self.assertEqual(sha((m.output / name).read_bytes()), digest)
        for row in report['InputCopies']:
            self.assertEqual(Path(row['Original']).read_bytes(), Path(row['Captured']).read_bytes())
        for index, row in enumerate(report['Commands']):
            self.assertEqual(json.loads((m.output / ('commands/%03d.json' % index)).read_bytes()), row)

    def test_input_and_output_admission_before_process(self):
        for label in ('receipt', 'manifest', 'tool', 'existing-output', 'overlap'):
            m = fixture()
            if label == 'receipt': m.args.native_receipt_sha256 = '0' * 64
            elif label == 'manifest': m.args.native_artifacts_sha256 = '0' * 64
            elif label == 'tool': (m.root / SUBJECT.TOOL).write_bytes(b'changed')
            elif label == 'existing-output': m.output.mkdir()
            else: m.args.output_dir = str(m.root / 'out')
            with patch.object(SUBJECT, 'execute', side_effect=AssertionError('no command before admission')):
                self.reject(lambda: SUBJECT.run(m.args), label)

    def test_actual_input_drift_revokes_and_retains_first_stream(self):
        m = fixture()
        def mutate(argv, cwd):
            result = success(argv, cwd)
            Path(argv[-1]).write_bytes(b'changed after inspection')
            return result
        with patch.object(SUBJECT, 'execute', side_effect=mutate) as command:
            self.reject(lambda: SUBJECT.run(m.args), 'input-content-drift')
        self.assertEqual(command.call_count, 1)
        r = json.loads((m.output / 'results.json').read_bytes())
        self.assertEqual(r['Status'], 'FAIL')
        self.assertFalse(r['InputClosureVerified'] or r['OutputSealVerified'])
        self.assertTrue((m.output / 'commands/000.stdout').is_file())

    def test_output_extra_and_hash_drift_reject(self):
        for label in ('extra-file', 'stream-hash'):
            m = fixture()
            def mutate(argv, cwd):
                result = success(argv, cwd)
                if argv[-1].endswith('image.elf'):
                    target = m.output / ('extra.bin' if label == 'extra-file' else 'commands/000.stdout')
                    target.write_bytes(b'unexpected')
                return result
            with patch.object(SUBJECT, 'execute', side_effect=mutate):
                self.reject(lambda: SUBJECT.run(m.args), label)
            r = json.loads((m.output / 'results.json').read_bytes())
            self.assertEqual(r['Status'], 'FAIL')
            self.assertFalse(r['OutputSealVerified'])

    def test_late_input_closure_revokes_published_metadata(self):
        m = fixture()
        original = SUBJECT.Watch.close
        calls = []
        def closing(watch):
            calls.append(None)
            if len(calls) == 7:
                (m.root / SUBJECT.ROLES[0][1]).write_bytes(b'late change')
            return original(watch)
        with patch.object(SUBJECT, 'execute', side_effect=success), patch.object(SUBJECT.Watch, 'close', closing):
            self.reject(lambda: SUBJECT.run(m.args), 'post-seal-input-drift')
        r = json.loads((m.output / 'results.json').read_bytes())
        self.assertEqual(r['Status'], 'FAIL')
        self.assertFalse(r['InputClosureVerified'] or r['OutputSealVerified'])
        manifest = json.loads((m.output / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(manifest['results.json'], sha((m.output / 'results.json').read_bytes()))

    def test_extra_empty_directory_and_mock_dangling_alias_reject(self):
        m = fixture()
        def directory(argv, cwd):
            (m.output / 'unexpected-empty').mkdir(exist_ok=True)
            return success(argv, cwd)
        with patch.object(SUBJECT, 'execute', side_effect=directory):
            self.reject(lambda: SUBJECT.run(m.args), 'empty-directory')
        m = fixture()
        original_rglob, original_symlink = Path.rglob, Path.is_symlink
        alias = m.output / 'mock-dangling-alias'
        def listing(path, *args, **kwargs):
            yield from original_rglob(path, *args, **kwargs)
            if path == m.output: yield alias
        def symlink(path):
            return path == alias or original_symlink(path)
        with patch.object(SUBJECT, 'execute', side_effect=success), patch.object(Path, 'rglob', listing), \
                patch.object(Path, 'is_symlink', symlink):
            self.reject(lambda: SUBJECT.run(m.args), 'mock-dangling-alias')

    def test_late_manifest_identity_drift_revokes_receipt_first(self):
        m = fixture()
        original = SUBJECT.stamp
        calls = []
        def identity(path):
            value = original(path)
            if path == m.output / 'artifacts.json':
                calls.append(None)
                if len(calls) >= 2: value[1] += 1
            return value
        with patch.object(SUBJECT, 'execute', side_effect=success), patch.object(SUBJECT, 'stamp', identity):
            self.reject(lambda: SUBJECT.run(m.args), 'mock-late-manifest-replacement')
        report = json.loads((m.output / 'results.json').read_bytes())
        self.assertEqual(report['Status'], 'FAIL')
        self.assertFalse(report['InputClosureVerified'] or report['OutputSealVerified'])
        manifest = json.loads((m.output / 'artifacts.json').read_bytes())['Artifacts']
        self.assertNotEqual(manifest['results.json'], sha((m.output / 'results.json').read_bytes()))

    def test_timeout_keeps_partial_streams_and_literal_argv(self):
        argv = ['mock-tool', '-drwC', '-z', '-Mreg-names-std', 'input']
        with patch.object(SUBJECT.subprocess, 'run', side_effect=subprocess.TimeoutExpired(argv, 120, output=b'partial')) as native:
            result = SUBJECT.execute(argv, 'mock-cwd')
        self.assertEqual(native.call_args.args[0], argv)
        self.assertFalse(native.call_args.kwargs['shell'])
        self.assertEqual(native.call_args.kwargs['timeout'], 120)
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)
        self.assertEqual(result.stdout, b'partial')


def main():
    global SUBJECT, OUTPUT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and not sys.flags.optimize and sys.dont_write_bytecode):
        raise ValueError('fresh unoptimized -I -S -B host interpreter')
    OUTPUT = Path(args.output_dir)
    if not OUTPUT.is_absolute() or OUTPUT.exists(): raise ValueError('fresh absolute host output')
    OUTPUT.mkdir(parents=True)
    paths = (Path(__file__).resolve(), HERE / 'census_dumps.py', HERE / 'CENSUS_DUMPS_CONTRACT.md')
    sources = {path: path.read_bytes() for path in paths}
    if sources[paths[0]] != globals().get('__executed_source_bytes__'):
        raise ValueError('exact executed host source')
    module = types.ModuleType('census_dumps_host_subject')
    module.__dict__.update(__file__=str(paths[1]), __executed_source_bytes__=sources[paths[1]])
    exec(compile(sources[paths[1]], str(paths[1]), 'exec'), module.__dict__)
    SUBJECT = module
    log = io.StringIO()
    result = unittest.TextTestRunner(stream=log, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    (OUTPUT / 'unittest.log').write_bytes(log.getvalue().encode('ascii'))
    (OUTPUT / 'diagnostics.json').write_bytes(encoded(dict(Events=EVENTS)))
    captured = []
    for index, (path, raw) in enumerate(sources.items()):
        target = OUTPUT / ('sources/%02d-%s' % (index, path.name))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        captured.append(dict(Original=str(path), Captured=str(target), Sha256=sha(raw)))
    closing = [str(path) for path, raw in sources.items() if path.read_bytes() != raw]
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedRejections=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, ActualObjdumpExecuted=False, RealELFParsed=False,
        FullNativeAdmissionTested=False, MockSubprocess=True, Qualification=False, RequiredCellsSatisfied=0)
    (OUTPUT / 'results.json').write_bytes(encoded(report))
    manifest = {path.relative_to(OUTPUT).as_posix(): sha(path.read_bytes())
                for path in sorted(OUTPUT.rglob('*')) if path.is_file()}
    (OUTPUT / 'artifacts.json').write_bytes(encoded(dict(Artifacts=manifest)))
    print(json.dumps({key: report[key] for key in ('Status', 'TestsRun', 'ExpectedRejections')}, sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    namespace = dict(__name__='census_dumps_exact_host', __file__=str(path),
                     __executed_source_bytes__=raw)
    exec(compile(raw, str(path), 'exec'), namespace)
    return namespace['main']()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
