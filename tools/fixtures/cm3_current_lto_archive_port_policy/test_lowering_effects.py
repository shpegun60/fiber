"""Synthetic lowering adapter tests; real shape checker, mocked ELF predicates."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PureWindowsPath
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ATTRIBUTES = ROOT / 'tools/fixtures/cm3_lto_attributes/attributes.py'
UTILS = ROOT / 'tools/fixtures/cm3_lto_attributes/runner.py'
PINS = {ATTRIBUTES: '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0',
        UTILS: '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A'}
GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic', 'stress-protected', 'stress-unprotected')
MUTATIONS = {'mutant-engine': 'ctxrt_v1_current', 'mutant-state': 'fiber_internal_runtime_load_current_context',
    'mutant-panic': 'fiber_panic', 'stress-unprotected': 'ctxrt_attribute_stress'}
NAMES = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open', 'fiber_panic')
NONCLAIMS = ('InputAuthenticationProof', 'WorkerExecutionRecomputed', 'WorkerOptionsRecomputed',
    'CompileDependenciesRecomputed', 'HostileFlagsRecomputed', 'SelectedFinalImageInspected',
    'SelectedFinalEffectsProven', 'AttributeCausalityProven', 'CompilerExperimentsComposed',
    'FullCompilerComposition', 'FullAttributeEquivalence', 'FullABIProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'WholeCellSatisfied',
    'RequiredCellSatisfied', 'CompilerExecution', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified')
INPUTS = {}
EVENTS = []
TRACES = []
subject = frozen_attributes = frozen_utils = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


class SyntheticELF:
    """No ELF structure or parser: this fixture models the authenticated type/bytes gate."""
    def __init__(self, path, group, role):
        self.path, self.group, self.role = path, group, role
        self.data, self.final = ('synthetic machine ' + group + '/' + role).encode('ascii'), False


def bind(path, digest):
    return dict(Path=path, Sha256=digest)


def proof_for(image):
    group = image.group
    mutation, stress = MUTATIONS.get(group), group.startswith('stress-')
    names = ('ctxrt_attribute_stress',) if stress else NAMES
    roots = []
    for name in names:
        references = []
        if name == mutation:
            hooks = ['__cyg_profile_func_enter'] + ([] if name == 'fiber_panic' else ['__cyg_profile_func_exit'])
            references = [dict(CompilerHook=True, OriginalHookTransferValidated=True, Target=dict(name=hook)) for hook in hooks]
        roots.append(dict(Name=name, BodySha256=sha(('synthetic body ' + name).encode('ascii')),
            InstructionCount=1, References=references, MappedData=[], Symbol=dict(name=name),
            DirectCompilerEffects=len(references), AnnotationMutant=name == mutation))
    proof = dict(Status='CONTEXT-LTO-ANNOTATION-MUTANT-DETECTED' if mutation else 'CONTEXT-LTO-DIRECT-ATTRIBUTE-CHECKS-PASS',
        Scope='CM3_O2_LTO_CONTEXT_ATTRIBUTE_EFFECT_COMPONENT_ONLY', ObjectSha256=sha(image.data),
        ProtectedFunctions=len(names), RequiredCellCount=0, RootEvidence=roots, UnresolvedAttribution=[],
        Undefined=[] if stress else ['synthetic_external'], AllProtectedBodiesClean=mutation is None,
        CompiledAnnotationMutantDetected=mutation is not None, StressFamiliesActivated=group == 'stress-unprotected',
        ThreadSectionValidated=not stress, OrdinaryColdActivityValidated=not stress, ColdInlineAttributionValidated=True)
    proof.update(dict.fromkeys(('TransitiveProtection', 'FullABI', 'FullIRSemantics', 'FullInstructionSemantics',
        'FullAttributeEquivalence', 'CPUExecution', 'BoardExecution', 'GlobalQualification'), False))
    return proof


def model():
    item = SimpleNamespace(images={}, trace=[], produced=[], primary_errors={}, primary_returns={}, clean_returns={}, transform=None)
    root = PureWindowsPath('C:/synthetic-attribute-experiments')
    records, artifacts = [], {}
    for group in GROUPS:
        rows = {}
        for role, filename in (('Object', 'aggregate.o'), ('Worker', 'aggregate.o.ltrans0.ltrans.o')):
            path = str(root / 'lowered' / group / filename)
            image = SyntheticELF(path, group, role)
            item.images[path] = image
            rows[role] = bind(path, sha(image.data))
            artifacts['lowered/' + group + '/' + filename] = sha(image.data)
        records.append(dict(Group=group, Mutation=MUTATIONS.get(group), Stress=group.startswith('stress-'),
            Object=rows['Object']['Path'], ObjectSha256=rows['Object']['Sha256'],
            ActualWorker=dict(Machine=rows['Worker']['Path'], MachineSha256=rows['Worker']['Sha256'],
                              Execution='old worker metadata must not be read'),
            Effects='old aggregate verdict is not an input', WorkerEffects='old worker verdict is not an input',
            OriginalProtectedPredicateRejected=True))
    item.bundle = dict(Root=str(root), Result=dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
                       Status='OLD-PASS-NOT-REUSED', Lowerings=records), Artifacts=artifacts)
    item.plans = subject.inputs(item.bundle, bind)
    item.core = SimpleNamespace(_ELF=SyntheticELF)
    def predicate(image, core, **kwargs):
        item.trace.append(dict(Path=image.path, Group=image.group, Role=image.role, Arguments=copy.deepcopy(kwargs)))
        if 'mutation' in kwargs:
            if image.path in item.primary_errors: raise item.primary_errors[image.path]
            if image.path in item.primary_returns: return item.primary_returns[image.path]
            proof = proof_for(image)
            if item.transform is not None: item.transform(proof, image)
            item.produced.append((image.path, proof))
            return proof
        result = item.clean_returns.get(image.path, 'EXACT_SYNTHETIC_REJECTION')
        if result == 'EXACT_SYNTHETIC_REJECTION':
            raise frozen_attributes.Rejected('synthetic unchanged clean rejection/' + image.group + '/' + image.role)
        if isinstance(result, BaseException): raise result
        return result
    item.attributes = SimpleNamespace(Rejected=frozen_attributes.Rejected, inspect_lowered=Mock(side_effect=predicate))
    forbidden = Mock(side_effect=AssertionError('worker evidence/facades must not be called'))
    item.utils = SimpleNamespace(effects_pass=Mock(wraps=frozen_utils.effects_pass),
        worker_evidence_pass=forbidden, inspect_lowerings=forbidden, succeeded=forbidden)
    return item


def inspect(item):
    return subject.inspect(item.plans, item.images, item.core, item.attributes, item.utils)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def no_helpers(self, item):
        item.attributes.inspect_lowered.assert_not_called()
        item.utils.effects_pass.assert_not_called()

    def test_exact_sources_pins_and_independent_group_catalog(self):
        self.assertEqual(subject.GROUPS, GROUPS)
        self.assertEqual(subject.MUTATIONS, MUTATIONS)
        self.assertEqual(subject.NONCLAIMS, NONCLAIMS)
        self.assertEqual(frozen_utils.LOWERS, GROUPS)
        self.assertEqual(frozen_utils.ROOTS, NAMES)
        for module, path in ((subject, HERE / 'lowering_effects.py'), (frozen_attributes, ATTRIBUTES), (frozen_utils, UTILS)):
            self.assertEqual(module.__executed_source_bytes__, INPUTS[path])
        for path, pin in PINS.items(): self.assertEqual(sha(INPUTS[path]), pin)

    def test_inputs_exact_twelve_owned_paths_hashes_and_no_old_pass_reuse(self):
        item = model(); before = copy.deepcopy(item.bundle); callback = Mock(side_effect=bind)
        plans = subject.inputs(item.bundle, callback)
        self.assertEqual(tuple(row['Group'] for row in plans), GROUPS)
        self.assertEqual(callback.call_count, 12)
        self.assertEqual(len({row[role]['Path'].casefold() for row in plans for role in ('Object', 'Worker')}), 12)
        for group, row in zip(GROUPS, plans):
            self.assertEqual(set(row), {'Group', 'Mutation', 'Stress', 'Object', 'Worker'})
            self.assertEqual(row['Mutation'], MUTATIONS.get(group))
            self.assertIs(row['Stress'], group.startswith('stress-'))
        self.assertEqual(item.bundle, before)
        for row in item.bundle['Result']['Lowerings']:
            row['Effects'], row['WorkerEffects'], row['OriginalProtectedPredicateRejected'] = None, True, False
            row['ActualWorker']['Execution'] = object()
        item.bundle['Result']['Status'] = 'FAIL'
        self.assertEqual(subject.inputs(item.bundle, bind), plans)
        plans[0]['Object']['Sha256'] = '0' * 64
        self.assertEqual(item.bundle['Result']['Lowerings'][0]['ObjectSha256'], before['Result']['Lowerings'][0]['ObjectSha256'])

    def test_inputs_reject_profile_catalog_literal_mutation_and_stress_types(self):
        for field, value in (('Profile', 'CM55'), ('Mode', 'O3'), ('Linkage', 'direct'), ('LTO', 1), ('LTO', False)):
            item = model(); item.bundle['Result'][field] = value; callback = Mock(side_effect=bind)
            self.reject(lambda: subject.inputs(item.bundle, callback), field)
            callback.assert_not_called()
        for index in range(6):
            for field, value in (('Group', 'other'), ('Mutation', False), ('Mutation', 'wrong'), ('Stress', 0), ('Stress', 1)):
                item = model(); item.bundle['Result']['Lowerings'][index][field] = value
                self.reject(lambda: subject.inputs(item.bundle, bind), str(index) + '/' + field + '=' + repr(value))
        for label in ('short', 'long', 'tuple', 'reordered'):
            item = model(); rows = item.bundle['Result']['Lowerings']
            if label == 'short': rows.pop()
            elif label == 'long': rows.append(copy.deepcopy(rows[0]))
            elif label == 'tuple': item.bundle['Result']['Lowerings'] = tuple(rows)
            else: rows.reverse()
            self.reject(lambda: subject.inputs(item.bundle, bind), label)

    def test_inputs_reject_foreign_path_manifest_hash_and_callback_substitution(self):
        for index in range(6):
            for role in ('Object', 'Worker'):
                for label in ('foreign', 'recorded-hash', 'manifest-hash', 'lowercase-hash'):
                    item = model(); row = item.bundle['Result']['Lowerings'][index]
                    target = row if role == 'Object' else row['ActualWorker']
                    path_key, hash_key = ('Object', 'ObjectSha256') if role == 'Object' else ('Machine', 'MachineSha256')
                    relative = 'lowered/' + GROUPS[index] + '/' + ('aggregate.o' if role == 'Object' else 'aggregate.o.ltrans0.ltrans.o')
                    if label == 'foreign': target[path_key] = 'C:\\foreign-already-watched\\aggregate.o'
                    elif label == 'recorded-hash': target[hash_key] = '0' * 64
                    elif label == 'manifest-hash': item.bundle['Artifacts'][relative] = '0' * 64
                    else:
                        target[hash_key] = 'a' * 64; item.bundle['Artifacts'][relative] = 'a' * 64
                    self.reject(lambda: subject.inputs(item.bundle, bind), '%d/%s/%s' % (index, role, label))
        item = model()
        for callback in (lambda path, digest: dict(Path=path.lower(), Sha256=digest),
                         lambda path, digest: dict(Path=path, Sha256='0' * 64),
                         lambda path, digest: dict(Path=path, Sha256=digest, Extra=True)):
            self.reject(lambda: subject.inputs(item.bundle, callback), 'substituted callback')

    def test_canonical_windows_root_and_role_aliases_are_rejected(self):
        for root in ('relative', 'C:relative', 'C:/alternate/separators', '\\\\server\\share',
                'C:\\root\\..\\elsewhere', 'C:\\root\\trailing.', 'C:\\root\\trailing ',
                'C:\\CON\\root', 'C:\\root\\NUL.txt', 'C:\\root\\part:stream', 'C:\\root\\\\duplicate'):
            item = model(); item.bundle['Root'] = root
            self.reject(lambda: subject.inputs(item.bundle, bind), root)
        item = model(); item.plans[1]['Object']['Path'] = item.plans[0]['Object']['Path']
        self.reject(lambda: inspect(item), 'cross-group role alias'); self.no_helpers(item)
        item = model(); item.plans[0]['Worker'] = copy.deepcopy(item.plans[0]['Object'])
        self.reject(lambda: inspect(item), 'worker/object alias'); self.no_helpers(item)

    def test_inspect_preflights_closed_plan_image_catalog_and_all_hashes_before_calls(self):
        for label in ('plan-extra', 'plan-short', 'plan-tuple', 'image-extra', 'image-short', 'image-key-type',
                      'image-class', 'image-final-int', 'image-mutable', 'last-image-hash'):
            item = model(); last = item.plans[-1]['Worker']['Path']
            if label == 'plan-extra': item.plans[0]['OldEffects'] = {'PASS': True}
            elif label == 'plan-short': item.plans.pop()
            elif label == 'plan-tuple': item.plans = tuple(item.plans)
            elif label == 'image-extra': item.images['C:\\foreign.o'] = item.images[last]
            elif label == 'image-short': item.images.pop(last)
            elif label == 'image-key-type': item.images[PureWindowsPath(last)] = item.images.pop(last)
            elif label == 'image-class': item.images[last] = SimpleNamespace(data=item.images[last].data, final=False)
            elif label == 'image-final-int': item.images[last].final = 0
            elif label == 'image-mutable': item.images[last].data = bytearray(item.images[last].data)
            else: item.images[last].data += b'changed'
            self.reject(lambda: inspect(item), label); self.no_helpers(item)

    def test_twelve_fresh_effect_calls_eight_exact_clean_rejects_and_no_worker_facade(self):
        item = model(); before = copy.deepcopy((item.bundle, item.plans))
        result = inspect(item)
        self.assertEqual(set(result), set(NONCLAIMS) | {'Scope', 'FreshEffectsRecomputed', 'MachineCount',
            'CleanPredicateRejects', 'UnresolvedAttribution', 'Results', 'RequiredCellsSatisfied'})
        self.assertEqual(result['Scope'], subject.SCOPE)
        self.assertIs(result['FreshEffectsRecomputed'], True)
        self.assertEqual((result['MachineCount'], result['CleanPredicateRejects'], result['RequiredCellsSatisfied']), (12, 8, 0))
        for field in ('MachineCount', 'CleanPredicateRejects', 'RequiredCellsSatisfied'): self.assertIs(type(result[field]), int)
        self.assertEqual(result['UnresolvedAttribution'], [])
        self.assertEqual(tuple(row['Group'] for row in result['Results']), GROUPS)
        self.assertEqual(item.attributes.inspect_lowered.call_count, 20)
        self.assertEqual(item.utils.effects_pass.call_count, 12)
        item.utils.worker_evidence_pass.assert_not_called()
        item.utils.inspect_lowerings.assert_not_called()
        item.utils.succeeded.assert_not_called()
        for plan, row in zip(item.plans, result['Results']):
            self.assertEqual(set(row), {'Group', 'Mutation', 'Stress', 'Object', 'Worker', 'Effects', 'WorkerEffects',
                'OriginalCleanPredicateRejected', 'WorkerCleanPredicateRejected'})
            for key in ('Group', 'Mutation', 'Stress', 'Object', 'Worker'): self.assertEqual(row[key], plan[key])
            for role in ('Object', 'Worker'):
                image = item.images[plan[role]['Path']]
                item.attributes.inspect_lowered.assert_any_call(image, item.core, mutation=plan['Mutation'], stress=plan['Stress'])
                if plan['Mutation'] is not None:
                    item.attributes.inspect_lowered.assert_any_call(image, item.core, stress=plan['Stress'])
            self.assertIs(row['OriginalCleanPredicateRejected'], plan['Mutation'] is not None)
            self.assertIs(row['WorkerCleanPredicateRejected'], plan['Mutation'] is not None)
        for field in NONCLAIMS: self.assertIs(result[field], False)
        self.assertEqual((item.bundle, item.plans), before)
        TRACES.append(dict(Test=self._testMethodName, Calls=copy.deepcopy(item.trace)))

    def test_effect_proofs_and_returned_bindings_are_detached(self):
        item = model(); result = inspect(item)
        original = copy.deepcopy(result)
        for _, proof in item.produced: proof['RootEvidence'].clear()
        item.plans[0]['Object']['Sha256'] = '0' * 64
        self.assertEqual(result, original)
        result['Results'][0]['Worker']['Path'] = 'receipt-only-change'
        self.assertNotEqual(item.plans[0]['Worker']['Path'], 'receipt-only-change')

    def test_unchanged_real_checker_rejects_effect_shape_counts_flags_and_hook_evidence(self):
        for label in ('scope', 'object-hash', 'protected-bool', 'cell-bool', 'stronger-claim', 'root-count',
                      'root-name', 'body-hash', 'instruction-bool', 'direct-count-bool', 'mutant-flag', 'missing-hooks'):
            item = model()
            def transform(proof, image):
                if image.group != 'mutant-engine' or image.role != 'Object': return
                if label == 'scope': proof['Scope'] = 'ALL_CELLS'
                elif label == 'object-hash': proof['ObjectSha256'] = '0' * 64
                elif label == 'protected-bool': proof['ProtectedFunctions'] = True
                elif label == 'cell-bool': proof['RequiredCellCount'] = False
                elif label == 'stronger-claim': proof['FullABI'] = True
                elif label == 'root-count': proof['RootEvidence'].pop()
                elif label == 'root-name': proof['RootEvidence'][0]['Name'] = 'other'
                elif label == 'body-hash': proof['RootEvidence'][0]['BodySha256'] = 'not-a-hash'
                elif label == 'instruction-bool': proof['RootEvidence'][0]['InstructionCount'] = True
                elif label == 'direct-count-bool': proof['RootEvidence'][0]['DirectCompilerEffects'] = False
                elif label == 'mutant-flag': proof['CompiledAnnotationMutantDetected'] = 1
                else:
                    row = next(row for row in proof['RootEvidence'] if row['Name'] == MUTATIONS['mutant-engine'])
                    row['References'] = []; row['DirectCompilerEffects'] = 0
            item.transform = transform
            self.reject(lambda: inspect(item), label, 'unchanged complete effect proof')

    def test_expected_status_unresolved_and_undefined_evidence_must_be_exact(self):
        for label in ('status', 'pending-status', 'unresolved', 'unresolved-tuple', 'undefined-tuple',
                      'undefined-bool', 'undefined-duplicate', 'worker-undefined-mismatch'):
            item = model()
            def transform(proof, image):
                if image.group != 'positive' or image.role != 'Worker': return
                if label == 'status': proof['Status'] = 'CONTEXT-LTO-ANNOTATION-MUTANT-DETECTED'
                elif label == 'pending-status': proof['Status'] = 'CONTEXT-LTO-ATTRIBUTES-ATTRIBUTION-PENDING'
                elif label == 'unresolved': proof['UnresolvedAttribution'] = [{'Pending': True}]
                elif label == 'unresolved-tuple': proof['UnresolvedAttribution'] = ()
                elif label == 'undefined-tuple': proof['Undefined'] = tuple(proof['Undefined'])
                elif label == 'undefined-bool': proof['Undefined'] = [True]
                elif label == 'undefined-duplicate': proof['Undefined'] *= 2
                else: proof['Undefined'] = ['other_external']
            item.transform = transform
            self.reject(lambda: inspect(item), label)

    def test_predicate_and_checker_exceptions_propagate_without_old_verdict_fallback(self):
        for kind in ('predicate', 'checker'):
            item = model(); error = RuntimeError('synthetic unchanged ' + kind + ' rejection')
            if kind == 'predicate': item.primary_errors[item.plans[0]['Object']['Path']] = error
            else: item.utils.effects_pass.side_effect = error
            with self.assertRaises(RuntimeError) as raised: inspect(item)
            self.assertIs(raised.exception, error)
            EVENTS.append(dict(Test=self._testMethodName, Case=kind, Rejection=str(error)))
        for value in (None, True, False, []):
            item = model(); item.primary_returns[item.plans[0]['Object']['Path']] = value
            self.reject(lambda: inspect(item), 'non-dict predicate=' + repr(value))

    def test_checker_must_return_literal_true_not_truthy_credit(self):
        for value in (None, False, 0, 1, 'PASS', {}):
            item = model(); item.utils.effects_pass.side_effect = None
            item.utils.effects_pass.return_value = value
            self.reject(lambda: inspect(item), 'checker=' + repr(value), 'unchanged complete effect proof')

    def test_each_of_eight_clean_calls_must_actually_raise_not_return_a_verdict(self):
        for plan in model().plans:
            if plan['Mutation'] is None: continue
            for role in ('Object', 'Worker'):
                for value in (None, False, True, {'Status': 'old clean rejection'}):
                    item = model(); item.clean_returns[plan[role]['Path']] = value
                    self.reject(lambda: inspect(item), plan['Group'] + '/' + role + '/' + repr(value),
                                'clean predicate must reject actual mutant')

    def test_clean_rejection_class_is_exact_and_foreign_exceptions_propagate(self):
        class DerivedRejection(frozen_attributes.Rejected):
            pass
        for role in ('Object', 'Worker'):
            item = model(); path = item.plans[1][role]['Path']
            item.clean_returns[path] = DerivedRejection('not the exact frozen rejection class')
            self.reject(lambda: inspect(item), 'subclass/' + role, 'exact unchanged clean-predicate rejection class')
            for error in (ValueError('foreign value error'), RuntimeError('foreign runtime error')):
                item = model(); item.clean_returns[path] = error
                with self.assertRaises(type(error)) as raised: inspect(item)
                self.assertIs(raised.exception, error)
                EVENTS.append(dict(Test=self._testMethodName, Case='foreign/' + role, Rejection=str(error)))

    def test_helpers_do_not_read_files_or_execute_the_old_facade(self):
        item = model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no machine file reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no text reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no filesystem I/O')):
            self.assertIs(inspect(item)['FreshEffectsRecomputed'], True)
        item.utils.worker_evidence_pass.assert_not_called()
        item.utils.inspect_lowerings.assert_not_called()


def main(argv=None):
    global INPUTS, subject, frozen_attributes, frozen_utils
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for path in (HERE / 'lowering_effects.py', HERE / 'LOWERING_EFFECTS_CONTRACT.md', ATTRIBUTES, UTILS):
        INPUTS[path] = path.read_bytes()
    subject = inject('lowering_effects_host_subject', HERE / 'lowering_effects.py', INPUTS[HERE / 'lowering_effects.py'])
    frozen_attributes = inject('lowering_effects_frozen_attributes', ATTRIBUTES, INPUTS[ATTRIBUTES])
    frozen_utils = inject('lowering_effects_frozen_runner', UTILS, INPUTS[UTILS])
    intended, captured = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO()
    original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import), \
            patch.object(frozen_attributes, 'inspect_lowered', side_effect=AssertionError('semantic predicate is explicitly mocked')), \
            patch.object(frozen_utils, 'inspect_lowerings', side_effect=AssertionError('no old lowering facade')), \
            patch.object(frozen_utils, 'worker_evidence_pass', side_effect=AssertionError('no old worker evidence')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS, CallTraces=TRACES)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_LOWERING_ADAPTER_REAL_EFFECT_SHAPE_CHECKER_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False,
        MockBoundaries=dict(ImageReader='SYNTHETIC_TYPE_AND_BYTES_NO_ELF_PARSER',
            AttributePredicate='MOCKED_EFFECT_METADATA_AND_EXACT_FROZEN_REJECTION_CLASS',
            ShapeChecker='UNCHANGED_FROZEN_RUNNER_EFFECTS_PASS_EXECUTED'),
        FrozenHelperPins={str(path): pin for path, pin in PINS.items()})
    report.update(dict.fromkeys(NONCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    receipt = (output / 'results.json').read_bytes()
    if receipt != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('lowering_effects_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
