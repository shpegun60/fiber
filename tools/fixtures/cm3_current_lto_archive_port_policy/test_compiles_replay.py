"""Synthetic compile-caller terminal and byte-copy joins, not orchestration."""
import argparse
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
subject = None
INPUTS, EVENTS = {}, []
GROUPS = ('positive', 'positive', 'positive', 'mutant-engine', 'mutant-state', 'mutant-panic',
          'stress-protected', 'stress-unprotected')


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def fixture():
    path = str(Path('C:/synthetic-compile-input') / 'a.o'); digest = sha(b'a')
    catalog = [('Isolation', 'isolated')] * 3 + [('Attributes', name) for name in GROUPS]
    proof = dict(FreshDependencyMembershipRecomputed=True, CompileFlagsRecomputed=True,
        PrivateSourceCopiesReproduced=True, SlimIRStructureRecomputed=True,
        Compilations=11, DependencyFiles=22, ReadelfInspections=11, PrivateSourceGroups=5,
        RequiredCellsSatisfied=0, UnresolvedAttribution=[],
        Results=[dict(Experiment=experiment, Group=group) for experiment, group in catalog],
        CpuExecution=False, BoardExecution=False)
    admission = dict(InputHashes={path: digest}, Synthetic=True)
    evidence = dict(ExperimentAdmission=admission, CompileFacts=proof, CompileInputs=dict(Synthetic=True),
        CompileInputCopies=[dict(Original=path, Captured='C:/synthetic-compile-copy/a.o', Sha256=digest)],
        ExecutedReaderBuffers=[], Invocation=dict(Synthetic=True))
    report = dict(evidence, Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=subject.SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        CompilationsInspected=11, DependencyFilesInspected=22, ReadelfInspections=11,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        **dict.fromkeys(subject.NOCLAIMS, False), **dict.fromkeys(subject.PHASES, True))
    return NS(report=report, expected=copy.deepcopy(evidence), base=NS(require_report=Mock()),
        admission_expected=dict(Synthetic=True), leaf=NS(GROUPS=GROUPS, NONCLAIMS=('CpuExecution', 'BoardExecution')))


def inspect(item): subject.require_report(item.report, item.expected, item.base, item.admission_expected, item.leaf)


class Tests(unittest.TestCase):
    def reject(self, item, label):
        with self.assertRaises((ValueError, KeyError, TypeError, RuntimeError)) as caught: inspect(item)
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(caught.exception)))

    def test_constructor_and_helper_pins_and_valid_terminal(self):
        self.assertEqual(sha(INPUTS[HERE / 'experiments_replay.py']), subject.BASE_SHA)
        for relative, pin in subject.HELPERS.values(): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        for name, pin in subject.LEAF_PINS.items(): self.assertEqual(sha(INPUTS[HERE / name]), pin)
        item = fixture(); before = copy.deepcopy(item.report)
        self.assertIsNone(inspect(item)); self.assertEqual(item.report, before)
        item.base.require_report.assert_called_once_with(item.report['ExperimentAdmission'], item.admission_expected)

    def test_all_terminal_fields_and_exact_schema(self):
        for key, value in fixture().report.items():
            item = fixture()
            if type(value) is dict: item.report[key]['Extra'] = True
            elif type(value) is list: item.report[key].append('drift')
            elif value is None: item.report[key] = 'error'
            elif type(value) is bool: item.report[key] = not value
            elif type(value) is int: item.report[key] = True if value == 0 else value + 1
            else: item.report[key] += '-drift'
            self.reject(item, 'terminal/' + key)
        for key in fixture().report:
            item = fixture(); del item.report[key]; self.reject(item, 'missing/' + key)
        item = fixture(); item.report['Extra'] = True; self.reject(item, 'extra')

    def test_exact_compile_catalog_counts_and_fresh_phase_nonclaims(self):
        for key, value in fixture().report['CompileFacts'].items():
            item = fixture(); proof = item.report['CompileFacts']
            if type(value) is bool: proof[key] = not value
            elif type(value) is int: proof[key] = True if value == 0 else value + 1
            elif key == 'Results': proof[key] = list(reversed(value))
            else: proof[key] = ['unresolved']
            item.expected['CompileFacts'] = copy.deepcopy(proof)
            self.reject(item, 'fresh/' + key)
        item = fixture(); item.base.require_report.side_effect = ValueError('embedded admission failure')
        self.reject(item, 'embedded-validator')

    def test_copy_hash_join_and_duplicate_original(self):
        for drift in ('hash', 'original', 'duplicate'):
            item = fixture(); copies = item.report['CompileInputCopies']
            if drift == 'hash': copies[0]['Sha256'] = '0' * 64
            elif drift == 'original': copies[0]['Original'] += '-drift'
            else: copies.append(copy.deepcopy(copies[0]))
            item.expected['CompileInputCopies'] = copy.deepcopy(copies)
            self.reject(item, drift)

    def test_complete_byte_copies_exclude_only_tools_and_detect_conflicts(self):
        path = str(Path('C:/synthetic-input/a.o')); tool = str(Path('C:/synthetic-input/gcc.exe'))
        data = dict(Path=path, Sha256=sha(b'a')); executable = dict(Path=tool, Sha256=sha(b'tool'))
        leaf = NS(records=Mock(return_value=[data, executable, data]))
        plan = dict(Tools={'gcc': executable}); emitted = {}
        output = NS(path=Path('C:/synthetic-output'), put=lambda name, raw: emitted.update({name: raw}))
        read = Mock(return_value=b'a'); copies = subject.copy_inputs(plan, leaf, read, output)
        self.assertEqual(len(copies), 1); self.assertEqual(list(emitted.values()), [b'a'])
        read.assert_called_once_with(Path(path), data['Sha256'])
        for drift in ('conflict', 'bytes'):
            leaf.records.return_value = [data, dict(Path=path, Sha256='0' * 64)] if drift == 'conflict' else [data]
            if drift == 'bytes': read.return_value = b'drift'
            with self.assertRaises(ValueError) as caught: subject.copy_inputs(plan, leaf, read, output)
            EVENTS.append(dict(Test=self._testMethodName, Case=drift, Rejection=str(caught.exception)))


def main(argv=None):
    global subject, INPUTS
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True); args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('compiles_replay.py', 'COMPILES_REPLAY_CONTRACT.md', 'compile_facts.py', 'slim_ir.py', 'experiments_replay.py'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('compiles_caller_host', HERE / 'compiles_replay.py', INPUTS[HERE / 'compiles_replay.py'])
    for relative, pin in subject.HELPERS.values():
        path = subject.ROOT / relative; INPUTS[path] = path.read_bytes()
        if sha(INPUTS[path]) != pin: raise ValueError('unchanged helper pin')
    intended, captured = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native commands')), \
            patch('os.system', side_effect=AssertionError('no shell')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8')); put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = [str(path) for path, raw in INPUTS.items() if path.read_bytes() != raw]
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=captured,
        Scope='PURE_HOST_SYNTHETIC_COMPILE_CALLER_TERMINAL_AND_COPY_JOINS_ONLY',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, ActualCaptureInspected=False,
        FullOrchestrationTested=False, Qualification=False, HostedCIQualified=False, CpuExecution=False, BoardExecution=False,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)))
    put('results.json', encoded(report)); manifest = encoded(dict(Artifacts=intended))
    (output / 'artifacts.json').write_bytes(manifest)
    files = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(files) != set(intended) | {'artifacts.json'} or any(sha(files[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    if any(path.read_bytes() != raw for path, raw in INPUTS.items()): raise ValueError('late host source drift')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'], Errors=report['Errors'],
        DiagnosticEvents=len(EVENTS), ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('compiles_caller_host_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
