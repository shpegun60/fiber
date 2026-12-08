"""Synthetic terminal validation only, not actual admission or orchestration."""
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
EVENTS = []
INPUTS = {}
GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic', 'stress-protected', 'stress-unprotected')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def fixture():
    plans, copies, hashes = [], [], {}
    for group in GROUPS:
        row = dict(Group=group)
        for role in ('Object', 'Worker'):
            path = str(Path('C:/synthetic-lowering') / group / (role + '.o'))
            digest = sha((group + role).encode('ascii'))
            row[role] = dict(Path=path, Sha256=digest); hashes[path] = digest
            copies.append(dict(Group=group, Role=role, Original=path, Sha256=digest,
                               Captured='C:/synthetic-output/' + group + '-' + role + '.o'))
        plans.append(row)
    effects = dict(FreshEffectsRecomputed=True, MachineCount=12, CleanPredicateRejects=8,
        UnresolvedAttribution=[], RequiredCellsSatisfied=0, Results=[dict(Group=name) for name in GROUPS],
        CpuExecution=False, BoardExecution=False)
    admission = dict(InputHashes=hashes, Synthetic=True)
    evidence = dict(ExperimentAdmission=admission, LoweringEffects=effects, LoweringInputs=plans,
        MachineCopies=copies, ExecutedReaderBuffers=[], Invocation=dict(Synthetic=True))
    report = dict(evidence, Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=subject.SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        MachineImagesInspected=12, CleanPredicateRejects=8, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        **dict.fromkeys(subject.NOCLAIMS, False), **dict.fromkeys(subject.PHASES, True))
    return NS(report=report, expected=copy.deepcopy(evidence), base=NS(require_report=Mock(return_value=None)),
              admission_expected=dict(Synthetic=True), leaf=NS(GROUPS=GROUPS, NONCLAIMS=('CpuExecution', 'BoardExecution')))


def inspect(item):
    return subject.require_report(item.report, item.expected, item.base, item.admission_expected, item.leaf)


class Tests(unittest.TestCase):
    def reject(self, item, label):
        with self.assertRaises((ValueError, KeyError, TypeError, RuntimeError)) as caught: inspect(item)
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(caught.exception)))

    def test_admission_and_helper_pins(self):
        self.assertEqual(sha(INPUTS[HERE / 'experiments_replay.py']), subject.BASE_SHA)
        for relative, pin in subject.HELPERS.values(): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        self.assertEqual(len(subject.PHASES), 5)
        self.assertEqual(subject.LEAF_SHA, sha(INPUTS[HERE / 'lowering_effects.py']))

    def test_twelve_roles_eight_rejections_and_embedded_validator(self):
        item = fixture(); before = copy.deepcopy(item.report)
        self.assertIsNone(inspect(item))
        item.base.require_report.assert_called_once_with(item.report['ExperimentAdmission'], item.admission_expected)
        self.assertEqual(item.report, before)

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
        for label in ('extra', 'missing'):
            item = fixture()
            if label == 'extra': item.report['Extra'] = True
            else: del item.report['Scope']
            self.reject(item, label)

    def test_leaf_scalar_catalog_and_nonclaim_checks_after_detached_join(self):
        changes = [('FreshEffectsRecomputed', 1), ('FreshEffectsRecomputed', False), ('MachineCount', 12.0),
            ('MachineCount', True), ('MachineCount', 10), ('CleanPredicateRejects', 8.0), ('CleanPredicateRejects', 7),
            ('UnresolvedAttribution', [dict(Unresolved=True)]), ('RequiredCellsSatisfied', False),
            ('RequiredCellsSatisfied', 1), ('CpuExecution', True), ('BoardExecution', 0)]
        for key, value in changes:
            item = fixture(); item.report['LoweringEffects'][key] = value
            item.expected['LoweringEffects'] = copy.deepcopy(item.report['LoweringEffects'])
            self.reject(item, key + '/' + repr(value))
        for label in ('missing', 'order', 'duplicate'):
            item = fixture(); rows = item.report['LoweringEffects']['Results']
            if label == 'missing': rows.pop()
            elif label == 'order': rows.reverse()
            else: rows[-1] = copy.deepcopy(rows[0])
            item.expected['LoweringEffects'] = copy.deepcopy(item.report['LoweringEffects'])
            self.reject(item, 'groups/' + label)

    def test_each_copy_role_hash_source_and_count_join(self):
        for index in range(12):
            for field in ('Group', 'Role', 'Original', 'Sha256'):
                item = fixture(); item.report['MachineCopies'][index][field] += '-drift'
                item.expected['MachineCopies'] = copy.deepcopy(item.report['MachineCopies'])
                self.reject(item, '%d/%s' % (index, field))
        for label in ('copy-missing', 'copy-extra', 'plan-missing', 'input-unenrolled'):
            item = fixture()
            if label == 'copy-missing': item.report['MachineCopies'].pop()
            elif label == 'copy-extra': item.report['MachineCopies'].append(copy.deepcopy(item.report['MachineCopies'][0]))
            elif label == 'plan-missing': item.report['LoweringInputs'].pop()
            else: item.report['ExperimentAdmission']['InputHashes'].pop(item.report['MachineCopies'][0]['Original'])
            for key in ('MachineCopies', 'LoweringInputs', 'ExperimentAdmission'): item.expected[key] = copy.deepcopy(item.report[key])
            self.reject(item, label)

    def test_embedded_validator_rejects_and_detached_expected_is_immutable(self):
        item = fixture(); before = copy.deepcopy(item.expected)
        item.base.require_report.side_effect = ValueError('synthetic embedded admission rejection')
        self.reject(item, 'embedded rejection')
        self.assertEqual(item.expected, before)
        item = fixture(); item.report['LoweringInputs'][0]['Object']['Sha256'] = '0' * 64
        self.assertNotEqual(item.expected['LoweringInputs'], item.report['LoweringInputs'])
        self.reject(item, 'detached input')


def main(argv=None):
    global subject, INPUTS
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('lowerings_replay.py', 'LOWERINGS_REPLAY_CONTRACT.md', 'lowering_effects.py', 'experiments_replay.py'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('lowerings_caller_host', HERE / 'lowerings_replay.py', INPUTS[HERE / 'lowerings_replay.py'])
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
        Scope='PURE_HOST_SYNTHETIC_LOWERING_CALLER_TERMINAL_AND_COPY_JOINS_ONLY',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, ActualCaptureInspected=False, RealELFParsed=False,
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
    return inject('lowerings_caller_host_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
