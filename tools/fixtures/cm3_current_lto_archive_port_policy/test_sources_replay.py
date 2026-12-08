"""Retained synthetic source-enclosure tests; not source grammar or ELF proof."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
OUTPUT = None
INPUTS = {}
EVENTS = []
subject = replay = source_leaf = None
PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
PHASES = ('ActualSourceRolesBound', 'TextualCommonSourcePredicatesValidated',
    'SourceAnnotationsValidated', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('SourceFacts', 'SourceInputs', 'SourceCopies', 'CapturedSourceBuffers',
    'ExecutedPredicateBuffers', 'PolicyAuthority', 'OriginalNativeAuthority',
    'Invocation', 'InputHashes', 'InputPhysicalIdentities')
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'CpuFreeCommonValidated',
    'GeneratedEffectsValidated', 'AttributeEffectsProven', 'ThreadPlacementProven',
    'ActualProviderProof', 'OriginalTranslationUnitOwnership', 'SelectedFinalImageInspected',
    'RuntimeProviderBindingsValidated', 'SlotIsolationValidated', 'SourceToMachineSemanticProof',
    'FullABIProof', 'FullSemanticABIProof', 'WholeCellSatisfied', 'CompilerExperimentsComposed',
    'NegativeControlsReused', 'CanonicalProtocolValidated', 'FreshFinalCanonicalRootsRecomputed',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def binding(path, digest):
    if type(path) is not str or type(digest) is not str or re.fullmatch('[A-F0-9]{64}', digest) is None:
        raise ValueError('synthetic binding rejects path/hash')
    return dict(Path=path, Sha256=digest)


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def checked_path(path, *, fresh):
    result = Path(path).resolve()
    if fresh and result.exists(): raise ValueError('fresh host output required')
    return result


API = SimpleNamespace(checked_path=checked_path, files_under=files_under)


def model():
    item = SimpleNamespace()
    seed = Path('C:/synthetic-source-seed')
    item.roles = {name: dict(Path=str(seed / 'source' / name),
        Sha256=sha(('synthetic input ' + name).encode('ascii'))) for name in PATHS}
    item.buffers = {Path(row['Path']): ('synthetic input ' + name).encode('ascii')
                    for name, row in item.roles.items()}
    for relative, _ in subject.HELPERS.values():
        path = subject.ROOT / relative
        item.buffers[path] = INPUTS[path]
    sources = [dict(Source=item.roles[name]['Path'], SourceSha256=item.roles[name]['Sha256']) for name in PATHS[:3]]
    sources.extend(dict(Source='C:\\synthetic-other\\unit%d.c' % index, SourceSha256='A' * 64) for index in range(6))
    item.captures = {'Native': dict(Root='C:\\synthetic-native', ReceiptSha256='B' * 64,
                                   Result=dict(Sources=sources))}
    item.facts = dict(Status='PASS', Scope=source_leaf.SCOPE, SourceFactsOnly=True,
        SourcePaths=list(PATHS), SourceHashes={name: row['Sha256'] for name, row in item.roles.items()},
        TextualCommonSourcePredicatesValidated=True, SourceAnnotationsValidated=True, RequiredCellsSatisfied=0)
    item.facts.update(dict.fromkeys(source_leaf.NONCLAIMS, False))
    item.leaf = SimpleNamespace(SOURCE_PATHS=PATHS, SCOPE=source_leaf.SCOPE, NONCLAIMS=source_leaf.NONCLAIMS,
                               inspect=Mock(return_value=item.facts))
    item.helpers = dict(ownership=object(), attributes=object())
    def read(path, digest):
        raw = item.buffers[path]
        if sha(raw) != digest: raise ValueError('synthetic immutable-reader hash mismatch')
        return raw
    item.watch = SimpleNamespace(read=Mock(side_effect=read),
        hashes={path: sha(raw) for path, raw in item.buffers.items()})
    item.identities = {path: (1, index + 1, 1, len(raw)) for index, (path, raw) in enumerate(item.buffers.items())}
    admitted = SimpleNamespace(buffers={}, close=Mock(),
        outer_watch=SimpleNamespace(hashes=item.watch.hashes, identities=item.identities))
    item.suite = SimpleNamespace(base=seed, bundle=dict(Artifacts={'source/' + name: row['Sha256']
        for name, row in item.roles.items()}), admitted=admitted, watch=item.watch, api=API)
    item.policy_bundle = dict(Descriptor=dict(Build='synthetic-selected-policy', ReceiptSha256='C' * 64), Result={})
    forbidden = Mock(side_effect=AssertionError('source replay cannot run selected-final inspection'))
    item.positive = SimpleNamespace(binding=binding, inspect=forbidden)
    item.modules = {'links': SimpleNamespace(immutable_reader=forbidden)}
    item.state = (item.suite, item.modules, object(), item.positive, item.policy_bundle, item.captures, 'unused-binary-roles')
    item.base = SimpleNamespace(prepare=Mock(return_value=(replay, item.state, None, None, None)), run=forbidden)
    return item


def report_model():
    item = model()
    report = dict(Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=subject.SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, SourceFilesInspected=8,
        SourceFacts=item.facts, SourceInputs=item.roles, SourceCopies=[], CapturedSourceBuffers=[],
        ExecutedPredicateBuffers=[dict(Name=name, Path=str(subject.ROOT / relative), Sha256=pin)
                                  for name, (relative, pin) in subject.HELPERS.items()],
        PolicyAuthority=item.policy_bundle['Descriptor'], OriginalNativeAuthority=dict(Root='C:\\synthetic-native'),
        Invocation=dict(Interpreter='synthetic-python', Argv=['synthetic'], Arguments={}),
        InputHashes={str(path): digest for path, digest in item.watch.hashes.items()},
        InputPhysicalIdentities={str(path): list(value) for path, value in item.identities.items()},
        ClosingFilesVerified=len(item.watch.hashes))
    report.update(dict.fromkeys(PHASES, True))
    report.update(dict.fromkeys(NOCLAIMS, False))
    for name, row in item.roles.items():
        report['SourceCopies'].append(dict(Name=name, Original=row['Path'], Sha256=row['Sha256'],
                                          Captured=str(Path('C:/synthetic-output') / name)))
    return item, report, copy.deepcopy({field: report[field] for field in EVIDENCE})


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised:
            action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def output(self, suffix):
        return OUTPUT / 'cases' / (self._testMethodName + '-' + suffix)

    def test_exact_sources_pins_and_independent_enclosure_catalogs(self):
        self.assertEqual(subject.SOURCE_PATHS, PATHS)
        self.assertEqual(subject.PHASES, PHASES)
        self.assertEqual(subject.EVIDENCE, EVIDENCE)
        self.assertEqual(subject.NOCLAIMS, NOCLAIMS)
        self.assertEqual(sha(INPUTS[HERE / 'bindings_replay.py']), subject.BASE_SHA)
        self.assertEqual(sha(INPUTS[HERE / 'final_sources.py']), subject.LEAF_SHA)
        self.assertEqual(set(subject.HELPERS), {'ownership', 'attributes'})
        for relative, pin in subject.HELPERS.values(): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        for module, name in ((subject, 'sources_replay.py'), (replay, 'final_replay.py')):
            self.assertEqual(module.__executed_source_bytes__, INPUTS[HERE / name])

    def test_source_roles_derive_eight_seed_paths_hashes_and_native_providers_without_reads(self):
        item = model()
        before = copy.deepcopy((item.suite.bundle, item.captures))
        bind = Mock(side_effect=binding)
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('metadata only')):
            actual = subject.source_roles(item.suite, item.captures, item.leaf, binding=bind)
        self.assertEqual(actual, item.roles)
        self.assertEqual([call.args for call in bind.call_args_list],
            [(str(item.suite.base / 'source' / name), item.suite.bundle['Artifacts']['source/' + name]) for name in PATHS])
        self.assertEqual((item.suite.bundle, item.captures), before)
        item.suite.role_overrides = {'context/context_core.c': 'foreign watched source'}
        self.assertEqual(subject.source_roles(item.suite, item.captures, item.leaf, binding=binding), item.roles)

    def test_source_roles_reject_catalog_native_count_order_path_hash_and_seed_digest(self):
        for label in ('leaf-tuple-order', 'leaf-list', 'native-short', 'native-long', 'native-tuple',
                'native-swapped', 'seed-root', 'seed-hash') + tuple('%s-%d' % (kind, index)
                    for kind in ('native-path', 'native-hash') for index in range(3)):
            item = model()
            native = item.captures['Native']['Result']['Sources']
            if label == 'leaf-tuple-order': item.leaf.SOURCE_PATHS = tuple(reversed(PATHS))
            elif label == 'leaf-list': item.leaf.SOURCE_PATHS = list(PATHS)
            elif label == 'native-short': native.pop()
            elif label == 'native-long': native.append(copy.deepcopy(native[0]))
            elif label == 'native-tuple': item.captures['Native']['Result']['Sources'] = tuple(native)
            elif label == 'native-swapped': native[0], native[1] = native[1], native[0]
            elif label == 'seed-root': item.suite.base = Path('C:/foreign-already-watched')
            elif label == 'seed-hash': item.suite.bundle['Artifacts']['source/' + PATHS[0]] = '0' * 64
            elif label.startswith('native-path'): native[int(label[-1])]['Source'] = 'C:\\foreign-already-watched\\source.c'
            else: native[int(label[-1])]['SourceSha256'] = '0' * 64
            self.reject(lambda: subject.source_roles(item.suite, item.captures, item.leaf, binding=binding), label)
        item = model()
        item.suite.bundle['Artifacts']['source/' + PATHS[4]] = 'lowercase'
        self.reject(lambda: subject.source_roles(item.suite, item.captures, item.leaf, binding=binding), 'header hash callback')
        item = model()
        for row in item.captures['Native']['Result']['Sources'][:3]: row['Source'] = 'C:\\same.bin'
        self.reject(lambda: subject.source_roles(item.suite, item.captures, item.leaf,
            binding=lambda path, digest: dict(Path='C:\\same.bin', Sha256=digest)), 'aliased callback paths')

    @contextlib.contextmanager
    def prepared(self, item, *, same_identity=False):
        def load(name, path, raw):
            self.assertEqual(raw, INPUTS[path])
            if name == 'source_predicate_binding_admission': return item.base
            if name == 'admitted_source_predicate_leaf': return item.leaf
            return item.helpers[name.removeprefix('admitted_source_predicate_')]
        def stat(path, *args, **kwargs):
            identity = item.identities[path]
            return SimpleNamespace(st_dev=identity[0], st_ino=1 if same_identity else identity[1])
        with patch.object(Path, 'read_bytes', lambda path: item.buffers[path]), \
                patch.object(Path, 'stat', stat), patch.object(subject, 'load', side_effect=load):
            yield

    def test_prepare_only_reuses_admission_and_enrolls_exact_six_new_source_buffers(self):
        item = model()
        item.buffers.update(INPUTS)
        args = object()
        with self.prepared(item): actual = subject.prepare(args)
        self.assertEqual(actual, (item.base, replay, item.state, item.leaf, item.helpers, item.roles))
        item.base.prepare.assert_called_once_with(args)
        item.base.run.assert_not_called()
        item.leaf.inspect.assert_not_called()
        expected = {HERE / name for name in ('sources_replay.py', 'final_sources.py',
                    'FINAL_SOURCES_CONTRACT.md', 'SOURCES_REPLAY_CONTRACT.md')}
        expected.update(subject.ROOT / relative for relative, _ in subject.HELPERS.values())
        self.assertEqual(set(item.suite.admitted.buffers), expected)
        for path, raw in item.suite.admitted.buffers.items(): self.assertEqual(raw, INPUTS[path])
        item.suite.admitted.close.assert_called_once_with()

    def test_prepare_rejects_pin_drift_conflicting_enrollment_unowned_aliased_or_changed_inputs(self):
        paths = [HERE / 'bindings_replay.py', HERE / 'final_sources.py']
        paths.extend(subject.ROOT / relative for relative, _ in subject.HELPERS.values())
        for target in paths:
            item = model()
            item.buffers.update(INPUTS)
            item.buffers[target] += b'\n# drift\n'
            # Pin rejection must precede loading the changed source buffer.
            with patch.object(Path, 'read_bytes', lambda path: item.buffers[path]), \
                    patch.object(subject, 'load', return_value=item.base):
                self.reject(lambda: subject.prepare(object()), str(target))
            item.suite.admitted.close.assert_not_called()
        for label in ('conflict', 'unowned', 'physical-alias', 'source-drift'):
            item = model()
            item.buffers.update(INPUTS)
            if label == 'conflict': item.suite.admitted.buffers[HERE / 'sources_replay.py'] = b'other source'
            elif label == 'unowned': item.watch.hashes.pop(Path(item.roles[PATHS[0]]['Path']))
            elif label == 'source-drift': item.buffers[Path(item.roles[PATHS[7]]['Path'])] += b'changed'
            with self.prepared(item, same_identity=label == 'physical-alias'):
                self.reject(lambda: subject.prepare(object()), label)
            item.suite.admitted.close.assert_not_called()

    def test_bootstrap_executes_exact_captured_a_and_rejects_later_disk_b(self):
        raw = INPUTS[HERE / 'sources_replay.py']
        for value in (None, b'', bytearray(raw), 'text'):
            with patch.object(subject, '__executed_source_bytes__', value): self.reject(subject.executed_source, type(value).__name__)
        with patch.object(Path, 'read_bytes', return_value=raw): self.assertEqual(subject.executed_source(), raw)
        with patch.object(Path, 'read_bytes', return_value=raw + b'\n# disk B\n'): self.reject(subject.executed_source, 'disk drift')
        raw_a = raw + b"\nMARKER = 'A'\ndef main(argv=None):\n    return executed_source()\n"
        current, seen = [raw_a], []
        real_compile = builtins.compile
        def compiling(raw, filename, mode, **kwargs):
            seen.append(raw)
            current[0] = raw_a.replace(b"MARKER = 'A'", b"MARKER = 'B'")
            return real_compile(raw, filename, mode, **kwargs)
        with patch.dict(sys.modules), patch.object(Path, 'read_bytes', lambda path: current[0]), \
                patch.object(builtins, 'compile', compiling):
            self.reject(subject.bootstrap, 'bootstrap captured A before disk B')
            module = sys.modules['source_predicate_bootstrapped_runtime']
            self.assertEqual(module.MARKER, 'A')
            self.assertEqual(module.__executed_source_bytes__, raw_a)
        self.assertEqual(seen, [raw_a])

    def test_terminal_positive_role_mapping_order_is_not_authority(self):
        item, report, expected = report_model()
        subject.require_report(report, item.leaf, expected)
        report['SourceInputs'] = dict(reversed(list(report['SourceInputs'].items())))
        subject.require_report(report, item.leaf, expected)

    def test_terminal_literal_schema_counts_phases_and_no_claims(self):
        item, baseline, expected = report_model()
        changes = [('Status', 'PASS'), ('Scope', 'ALL_CELLS'), ('Profile', 'CM55'), ('Mode', 'O3'),
            ('Linkage', 'direct'), ('Error', 'hidden'), ('PrimaryError', 'hidden'),
            ('ClosingErrors', ['late']), ('RuntimeSourceExecution', 'LIVE_DISK')]
        for field in PHASES: changes.extend((field, value) for value in (False, 1, None))
        for field in NOCLAIMS: changes.extend((field, value) for value in (True, 0, None))
        for field, count in (('RequiredCellsSatisfied', 0), ('NativeCommandsExecuted', 0),
                ('SourceFilesInspected', 8), ('ClosingFilesVerified', baseline['ClosingFilesVerified'])):
            changes.extend((field, value) for value in (True, False, float(count), str(count), count + 1, None))
        for field, value in changes:
            report = copy.deepcopy(baseline)
            report[field] = value
            self.reject(lambda: subject.require_report(report, item.leaf, expected), field + '=' + repr(value))
        for field in baseline:
            report = copy.deepcopy(baseline)
            del report[field]
            self.reject(lambda: subject.require_report(report, item.leaf, expected), 'missing/' + field)
        report = copy.deepcopy(baseline)
        report['ExtraExperimentCredit'] = True
        self.reject(lambda: subject.require_report(report, item.leaf, expected), 'unknown field')

    def test_terminal_detached_evidence_and_role_copy_predicate_hash_bindings(self):
        item, baseline, expected = report_model()
        for field in EVIDENCE:
            report = copy.deepcopy(baseline)
            report[field] = None
            self.reject(lambda: subject.require_report(report, item.leaf, expected), field)
        for label in ('facts-path-order', 'copies-order', 'copies-missing', 'copies-alias', 'copy-hash',
                'fact-hash', 'closure-hash', 'predicate-order', 'predicate-path', 'predicate-hash',
                'leaf-phase', 'leaf-credit', 'leaf-scope', 'leaf-claim', 'identity-membership'):
            report = copy.deepcopy(baseline)
            if label == 'facts-path-order': report['SourceFacts']['SourcePaths'].reverse()
            elif label == 'copies-order': report['SourceCopies'].reverse()
            elif label == 'copies-missing': report['SourceCopies'].pop()
            elif label == 'copies-alias': report['SourceCopies'][1]['Captured'] = report['SourceCopies'][0]['Captured']
            elif label == 'copy-hash': report['SourceCopies'][0]['Sha256'] = '0' * 64
            elif label == 'fact-hash': report['SourceFacts']['SourceHashes'][PATHS[0]] = '0' * 64
            elif label == 'closure-hash': report['InputHashes'][report['SourceCopies'][0]['Original']] = '0' * 64
            elif label == 'predicate-order': report['ExecutedPredicateBuffers'].reverse()
            elif label == 'predicate-path': report['ExecutedPredicateBuffers'][0]['Path'] = 'C:\\foreign\\predicate.py'
            elif label == 'predicate-hash': report['ExecutedPredicateBuffers'][0]['Sha256'] = '0' * 64
            elif label == 'leaf-phase': report['SourceFacts']['SourceFactsOnly'] = 1
            elif label == 'leaf-credit': report['SourceFacts']['RequiredCellsSatisfied'] = False
            elif label == 'leaf-scope': report['SourceFacts']['Scope'] = 'ALL_CELLS'
            elif label == 'leaf-claim': report['SourceFacts']['ElfProof'] = True
            else: report['InputPhysicalIdentities'].pop(next(iter(report['InputPhysicalIdentities'])))
            detached = copy.deepcopy({field: report[field] for field in EVIDENCE})
            self.reject(lambda: subject.require_report(report, item.leaf, detached), label)

    def run_model(self, suffix):
        item = model()
        item.buffers.update(INPUTS)
        item.watch.hashes.update({path: sha(raw) for path, raw in INPUTS.items()})
        item.identities.update({path: (1, index + 100, 1, len(raw)) for index, (path, raw) in enumerate(INPUTS.items())})
        item.suite.output = self.output(suffix)
        item.suite.admitted.buffers.update(INPUTS)
        fake_replay = SimpleNamespace(Output=replay.Output, require_physical_closure=Mock())
        item.prepared = (item.base, fake_replay, item.state, item.leaf, item.helpers, item.roles)
        return item

    def manifest(self, root):
        actual = files_under(root)
        declared = json.loads((root / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(declared), set(actual) - {'artifacts.json'})
        for name, digest in declared.items(): self.assertEqual(sha(actual[name].read_bytes()), digest)

    def test_run_exact_eight_buffers_and_copies_no_elf_or_binding_replay(self):
        item = self.run_model('positive')
        args = argparse.Namespace(output_dir=str(item.suite.output), options=dict(rows=['original']))
        before = copy.deepcopy(vars(args))
        def completed(receipt):
            receipt['SourceFacts']['SourceFactsOnly'] = False
            receipt['SourceCopies'].clear()
        with patch.object(subject, 'prepare', return_value=item.prepared) as prepare:
            report = subject.run(args, completed=completed)
        self.assertEqual(report['Status'], subject.PASS)
        self.assertEqual(vars(args), before)
        self.assertIsNot(prepare.call_args.args[0], args)
        self.assertEqual(vars(prepare.call_args.args[0]), before)
        item.leaf.inspect.assert_called_once_with({name: item.buffers[Path(row['Path'])]
            for name, row in item.roles.items()}, item.helpers)
        item.base.run.assert_not_called()
        self.assertIs(report['SourceFacts']['SourceFactsOnly'], True)
        self.assertEqual(len(report['SourceCopies']), 8)
        for row in report['SourceCopies']:
            self.assertEqual(Path(row['Captured']).read_bytes(), item.buffers[Path(row['Original'])])
            self.assertEqual(sha(Path(row['Captured']).read_bytes()), row['Sha256'])
        for row in report['CapturedSourceBuffers']:
            self.assertEqual(Path(row['Captured']).read_bytes(), INPUTS[Path(row['Original'])])
        self.assertEqual((item.suite.output / 'results.json').read_bytes(), encoded(report))
        self.assertEqual((report['RequiredCellsSatisfied'], report['NativeCommandsExecuted']), (0, 0))
        self.manifest(item.suite.output)

    def test_run_predicate_callback_and_post_seal_failure_revocation_retains_diagnostics(self):
        for label in ('predicate-error', 'callback-error', 'callback-verdict', 'late-bytes', 'late-membership', 'late-close'):
            item = self.run_model(label)
            def completed(receipt):
                if label == 'callback-error': raise BrokenPipeError('synthetic completion delivery')
                if label == 'callback-verdict': return True
                if label == 'late-bytes': Path(receipt['SourceCopies'][0]['Captured']).write_bytes(b'late diagnostics')
                if label == 'late-membership': (item.suite.output / 'unexpected-diagnostic.bin').write_bytes(b'keep diagnostic')
            if label == 'predicate-error': item.leaf.inspect.side_effect = ValueError('synthetic predicate rejection')
            if label == 'late-close': item.suite.admitted.close.side_effect = [None, ValueError('synthetic post-seal closure')]
            with patch.object(subject, 'prepare', return_value=item.prepared):
                self.reject(lambda: subject.run(argparse.Namespace(output_dir=str(item.suite.output)), completed=completed),
                    label, exception=BrokenPipeError if label == 'callback-error' else ValueError)
            report = json.loads((item.suite.output / 'results.json').read_bytes())
            self.assertEqual(report['Status'], 'FAIL')
            for field in PHASES: self.assertIs(report[field], False)
            self.assertTrue(report['PrimaryError'])
            self.assertEqual(len(list((item.suite.output / 'source-inputs').rglob('*.*'))), 8)
            if label == 'late-membership': self.assertEqual((item.suite.output / 'unexpected-diagnostic.bin').read_bytes(), b'keep diagnostic')
            if label == 'late-bytes': self.assertEqual((item.suite.output / 'source-inputs' / PATHS[0]).read_bytes(), b'late diagnostics')
            self.manifest(item.suite.output)


def main(argv=None):
    global OUTPUT, INPUTS, subject, replay, source_leaf
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap bytes required')
    OUTPUT = checked_path(args.output_dir, fresh=True)
    OUTPUT.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('sources_replay.py', 'final_sources.py', 'bindings_replay.py', 'final_replay.py',
                 'FINAL_SOURCES_CONTRACT.md', 'SOURCES_REPLAY_CONTRACT.md'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('source_replay_host_enclosure', HERE / 'sources_replay.py', INPUTS[HERE / 'sources_replay.py'])
    replay = inject('source_replay_host_output', HERE / 'final_replay.py', INPUTS[HERE / 'final_replay.py'])
    source_leaf = inject('source_replay_host_leaf_catalog', HERE / 'final_sources.py', INPUTS[HERE / 'final_sources.py'])
    # The grammar predicates are captured/pin-checked only, never imported or run.
    for relative, _ in subject.HELPERS.values():
        path = subject.ROOT / relative
        if {'cm33f_secure_transfer_reference', 'm55_secure_closed_parity'}.intersection(path.parts): raise ValueError('protected source')
        INPUTS[path] = path.read_bytes()
    captured, intended = [], {}
    def put(name, raw):
        path = OUTPUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name)
        put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(OUTPUT / name), Sha256=sha(raw)))
    stream = io.StringIO()
    original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_AUTHENTICATED_SOURCE_ENCLOSURE_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors),
        Skipped=len(result.skipped), ExpectedFailures=len(result.expectedFailures),
        UnexpectedSuccesses=len(result.unexpectedSuccesses), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=captured,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False,
        RealELFParsed=False, SourcePredicateGrammarExecuted=False, FreshNegativeControlsExecuted=False)
    report.update(dict.fromkeys(NOCLAIMS, False))
    put('results.json', encoded(report))
    for name, path in files_under(OUTPUT).items():
        if name not in intended: intended[name] = sha(path.read_bytes())
    manifest = encoded(dict(Artifacts=intended))
    (OUTPUT / 'artifacts.json').write_bytes(manifest)
    actual = files_under(OUTPUT)
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    receipt = (OUTPUT / 'results.json').read_bytes()
    if receipt != encoded(report) or (OUTPUT / 'artifacts.json').read_bytes() != manifest: raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(OUTPUT)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('sources_replay_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
