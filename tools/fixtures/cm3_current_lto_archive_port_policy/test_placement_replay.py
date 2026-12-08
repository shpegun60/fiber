"""Synthetic caller orchestration only; never admit a capture or parse ELF."""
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
OUTPUT = None
INPUTS = {}
EVENTS = []
subject = replay = None
PHASES = ('OwnFinalInputsBound', 'FreshBindingsRecomputed', 'SlotIsolationValidated',
    'SameFinalBindingOriginsValidated', 'CanonicalProtocolValidated', 'ExactAttributeTransferValidated',
    'SourceFactsRecomputed', 'ThreadPlacementJoined', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Replay', 'Bindings', 'RootBindingJoin', 'Isolation', 'ThreadPlacement',
    'SourceFacts', 'SourceInputs', 'SourceCopies', 'AttributeProducers', 'AttributeOriginals',
    'SlotInputs', 'BinaryInputs', 'CapturedSourceBuffers', 'ExecutedReaderBuffers',
    'ExecutedSourcePredicates', 'InputHashes', 'InputPhysicalIdentities',
    'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation')
PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def checked(path, *, fresh):
    result = Path(path).resolve()
    if fresh and result.exists(): raise ValueError('fresh synthetic output')
    return result


def model(output):
    item = NS(buffers={}, roles={}, source_roles={})
    def binding(group, name):
        path = Path('C:/synthetic-placement') / group / name
        raw = (group + '/' + name).encode('ascii')
        item.buffers[path] = raw
        return dict(Path=str(path), Sha256=sha(raw))
    for side in ('Native', 'Reference'):
        item.roles[side] = {name: binding(side, name + '.bin')
            for name in ('Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'MachineDisassembly')}
    item.originals = {name: binding('Originals', name + '.bin')
        for name in ('OriginalMachine', 'OriginalFinal', 'MachineAttributes', 'FinalAttributes')}
    item.slot_inputs = {name: binding('Slot', name + '.bin') for name in ('PortSource', 'GeneratedAssembly')}
    for name in PATHS: item.source_roles[name] = binding('Seed', name)
    item.watch = NS(hashes={path: sha(raw) for path, raw in item.buffers.items()})
    def read(path, digest):
        raw = item.buffers[path]
        if sha(raw) != digest: raise ValueError('synthetic input hash drift')
        return raw
    item.watch.read = Mock(side_effect=read)
    identities = {path: (1, index + 1, 1, len(raw)) for index, (path, raw) in enumerate(item.buffers.items())}
    item.suite = NS(output=output, watch=item.watch, api=NS(checked_path=checked, files_under=files_under),
        admitted=NS(buffers={}, master=b'synthetic master', policy=b'synthetic policy', close=Mock(),
                    outer_watch=NS(identities=identities)))
    item.bundle = dict(Result={}, Descriptor=dict(Build='synthetic-selected-policy'))
    item.captures = {'Native': dict(Root='synthetic-native', Result={})}
    item.facts = dict(SourceHashes={name: row['Sha256'] for name, row in item.source_roles.items()})
    item.source_leaf = NS(inspect=Mock(return_value=item.facts))
    native = item.roles['Native']
    hashes = {field: native[role]['Sha256'] for field, role in
        (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('LinkMapSha256', 'LinkMap'))}
    item.binding = dict(hashes, MandatoryDefinitions={})
    item.slot = dict(hashes, CommonBodies=[])
    item.placement = dict(hashes, ThreadPlacementJoined=True,
        Origins=[dict(Name=name) for name in ('ctxrt_v1_current', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context')],
        SourceAnnotationAnchors=[dict(Index=index) for index in range(6)])
    item.thread_leaf = NS(inspect=Mock(return_value=item.placement))
    item.roots = dict(OwnFinalInputsBound=True, CanonicalJoin=dict(ClosedBodies=6), TransportRoots=dict(Native={}))
    item.positive = NS(inspect=Mock(return_value=item.roots))
    item.binding_leaf = NS(inspect=Mock(return_value=dict(BindingProof=item.binding)),
                           join_origins=Mock(return_value=dict(SharedOriginCount=5)))
    item.slot_leaf = NS(inspect=Mock(return_value=dict(SlotProof=item.slot)))
    item.binding_validator = NS(require_proof=Mock(side_effect=lambda proof, **kwargs: proof))
    item.slot_validator = NS(require_slot_result=Mock(return_value=None))
    graph = NS(executed=[], load=Mock(side_effect=lambda name, path:
        item.binding_validator if name == 'placement_binding_binding_validator' else
        item.slot_validator if name == 'placement_slot_slot_validator' else object()))
    item.image = object()
    item.core = NS(FinalImage=Mock(return_value=item.image), _ELF=Mock(return_value=object()))
    @contextlib.contextmanager
    def immutable_reader(suite, paths):
        actual = Path.read_bytes
        with patch.object(Path, 'read_bytes', lambda path: item.buffers[path] if path in item.buffers else actual(path)):
            yield item.core, graph
    item.modules = {'links': NS(immutable_reader=immutable_reader)}
    item.base = NS(HELPERS=dict(slot_validator=('synthetic-slot.py', 'A' * 64)))
    item.binding_api = NS(HELPERS=dict(binding_validator=('synthetic-binding.py', 'B' * 64)))
    item.replay = NS(Output=replay.Output, HELPERS={}, immutable_text=replay.immutable_text,
                     require_physical_closure=Mock())
    item.state = (item.suite, item.modules, NS(require_report=Mock()), item.positive,
                  item.bundle, item.captures, item.roles)
    item.prepared = (item.binding_api, item.replay, item.state, item.binding_leaf,
                     item.originals, [], item.slot_leaf, item.slot_inputs)
    item.prepare_result = (item.base, item.prepared, item.source_leaf, item.thread_leaf, {}, item.source_roles)
    return item


class Tests(unittest.TestCase):
    def reject(self, action, label):
        with self.assertRaises((ValueError, KeyError, TypeError, RuntimeError)) as caught: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(caught.exception)))

    def output(self, label):
        return OUTPUT / 'cases' / (self._testMethodName + '-' + label)

    def run_model(self, item, completed=None):
        with patch.object(subject, 'prepare', return_value=item.prepare_result):
            return subject.run(argparse.Namespace(output_dir=str(item.suite.output)), completed=completed)

    def test_catalogs_pins_and_no_actual_prepare(self):
        self.assertEqual(subject.PHASES, PHASES)
        self.assertEqual(subject.EVIDENCE, EVIDENCE)
        for name, pin in (('isolation_replay.py', subject.BASE_SHA),
                ('sources_replay.py', subject.SOURCE_ADMISSION_SHA),
                ('final_sources.py', subject.SOURCE_LEAF_SHA),
                ('final_thread_placement.py', subject.THREAD_LEAF_SHA)):
            self.assertEqual(sha(INPUTS[HERE / name]), pin)

    def test_positive_actual_call_choreography_and_detached_callback(self):
        item = model(self.output('positive'))
        def completed(report): report['ThreadPlacement']['Origins'].clear()
        report = self.run_model(item, completed)
        self.assertEqual(report['Status'], subject.PASS)
        self.assertEqual(report['ReadFiles'], 26)
        self.assertEqual(len(report['BinaryInputs']), 18)
        self.assertEqual(len(report['SourceCopies']), 8)
        self.assertEqual(len(report['ThreadPlacement']['Origins']), 3)
        item.source_leaf.inspect.assert_called_once()
        item.positive.inspect.assert_called_once()
        item.binding_leaf.inspect.assert_called_once()
        item.slot_leaf.inspect.assert_called_once()
        self.assertEqual(item.slot_leaf.inspect.call_args.args[2], item.image)
        self.assertIs(item.binding_leaf.inspect.call_args.args[0], item.image)
        self.assertEqual(item.thread_leaf.inspect.call_count, 3)
        self.assertGreaterEqual(item.suite.admitted.close.call_count, 3)

    def test_terminal_schema_no_claims_phases_and_evidence_mutations(self):
        item = model(self.output('schema'))
        report = self.run_model(item)
        expected = copy.deepcopy(report)
        expected['Roles'] = copy.deepcopy(item.roles)
        def require(candidate):
            subject.require_report(candidate, expected, item.thread_leaf, item.binding_validator, item.slot_validator)
        require(report)
        for field in tuple(PHASES) + tuple(subject.NOCLAIMS):
            candidate = copy.deepcopy(report); candidate[field] = not candidate[field]
            self.reject(lambda: require(candidate), field)
        for field in EVIDENCE:
            candidate = copy.deepcopy(report); candidate[field] = None
            self.reject(lambda: require(candidate), 'evidence/' + field)
        for field in ('RequiredCellsSatisfied', 'NativeCommandsExecuted', 'ReadFiles', 'ReadBinaryFiles',
                      'ReadSourceFiles', 'ReadProducerFiles'):
            candidate = copy.deepcopy(report); candidate[field] = True
            self.reject(lambda: require(candidate), 'type/' + field)
        for label in ('extra', 'missing'):
            candidate = copy.deepcopy(report)
            if label == 'extra': candidate['Surprise'] = True
            else: candidate.pop('ThreadPlacement')
            self.reject(lambda: require(candidate), label)

    def test_failures_in_fresh_predicates_readers_join_and_closing_revoke(self):
        for label in ('sources', 'roots', 'bindings', 'slot', 'thread', 'closure'):
            item = model(self.output(label))
            target = dict(sources=item.source_leaf.inspect, roots=item.positive.inspect,
                bindings=item.binding_leaf.inspect, slot=item.slot_leaf.inspect,
                thread=item.thread_leaf.inspect, closure=item.suite.admitted.close)[label]
            target.side_effect = ValueError('synthetic ' + label + ' failure')
            self.reject(lambda: self.run_model(item), label)
            failed = json.loads((item.suite.output / 'results.json').read_bytes())
            self.assertEqual(failed['Status'], 'FAIL')
            self.assertTrue(all(failed[name] is False for name in PHASES))

    def test_late_callback_return_and_output_tampering_revoke(self):
        for label in ('return', 'extra', 'changed'):
            item = model(self.output(label))
            def completed(report):
                if label == 'return': return True
                if label == 'extra': (item.suite.output / 'unexpected.bin').write_bytes(b'late')
                else: (item.suite.output / 'source-inputs' / PATHS[0]).write_bytes(b'late drift')
            self.reject(lambda: self.run_model(item, completed), label)
            failed = json.loads((item.suite.output / 'results.json').read_bytes())
            self.assertEqual(failed['Status'], 'FAIL')
            self.assertIs(failed['OutputSealVerified'], False)


def main(argv=None):
    global OUTPUT, INPUTS, subject, replay
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap')
    OUTPUT = Path(args.output_dir).resolve()
    if OUTPUT.exists(): raise ValueError('fresh host output')
    OUTPUT.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('placement_replay.py', 'PLACEMENT_REPLAY_CONTRACT.md', 'final_replay.py',
                 'isolation_replay.py', 'sources_replay.py', 'final_sources.py', 'final_thread_placement.py'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('thread_caller_host_subject', HERE / 'placement_replay.py', INPUTS[HERE / 'placement_replay.py'])
    replay = inject('thread_caller_host_output', HERE / 'final_replay.py', INPUTS[HERE / 'final_replay.py'])
    intended, captured = {}, []
    def put(name, raw):
        path = OUTPUT / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(OUTPUT / name), Sha256=sha(raw)))
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native process')), \
            patch('os.system', side_effect=AssertionError('no shell execution')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = [str(path) for path, raw in INPUTS.items() if path.read_bytes() != raw]
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_THREAD_CALLER_ONLY', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False,
        SourcePredicateGrammarExecuted=False, ThreadLeafPredicatesExecuted=False)
    put('results.json', encoded(report))
    for name, path in files_under(OUTPUT).items():
        if name not in intended: intended[name] = sha(path.read_bytes())
    manifest = encoded(dict(Artifacts=intended)); (OUTPUT / 'artifacts.json').write_bytes(manifest)
    actual = files_under(OUTPUT)
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[n].read_bytes()) != h for n, h in intended.items()):
        raise ValueError('exact synthetic output membership/hash')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], RejectionEvents=len(EVENTS), ReceiptSha256=sha((OUTPUT/'results.json').read_bytes()),
        ManifestSha256=sha(manifest)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('thread_caller_host_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
