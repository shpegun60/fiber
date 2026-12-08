"""Small stdout-only pure unit tests; no retained receipt or byte inspectors.

MOCK BOUNDARY: records() and, for join tests, inputs() are replaced explicitly.
The route-constructor test mocks only the downstream _records() admission.
These tests exercise JSON/binding predicates, report-to-facts projection, and
constructor comparison. They do not prove planner admission, raw parsing,
compiler execution, archive extraction, ELF semantics, or runtime behavior.
"""
import sys
sys.dont_write_bytecode = True

import copy
from pathlib import Path
from types import ModuleType
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
LEAF = HERE / 'selected_control_facts.py'
subject = ModuleType('selected_control_facts_pure_unit_subject')
subject.__file__ = str(LEAF)
exec(compile(LEAF.read_bytes(), str(LEAF), 'exec'), subject.__dict__)
VIRTUAL = Path(HERE.anchor) / 'selected-control-facts-unit-memory'
HASH = 'A' * 64
CASES = (
    ('stale-nvic-expectation', 6, 3, 7),
    ('stale-storage-application', 7, 8, 12),
    ('stale-reverse-anchor', 1, 13, 19),
    ('duplicate-svc', 3, 20, 24),
    ('duplicate-pendsv', 3, 25, 29),
)
SUMMARY = dict(SelectedLinkControlCausesJoined=True, ControlCompiles=5,
    DependencyFiles=10, IntendedUndefinedCauses=3, IntendedDuplicateCauses=2,
    RequiredCellsSatisfied=0)


def binding(path):
    return dict(Path=str(path), Sha256=HASH)


def fixture():
    """MOCK admitted report schema, not an inputs()/records()-admitted plan."""
    root = VIRTUAL / 'control'
    compilations, controls, results, artifacts = [], [], [], {}
    for name, index, start, link_index in CASES:
        source = binding(root / 'sources' / (name + '.c'))
        obj = binding(root / 'objects' / (name + '.o'))
        link_map = binding(root / 'links' / name / 'image.map')
        final = str(root / 'links' / name / 'image.elf')
        deltas = [dict(MockSourceDelta=True, Count=1, Before='00', After='01')]
        dependencies = [source, binding(VIRTUAL / 'include' / 'header.h')]
        slim = dict(MockInspector=True, Sha256=HASH)
        classification = dict(MockInspector=True, Case=name)
        consumed = [obj, binding(VIRTUAL / 'selected' / 'library.a')]
        expected = 'mock-expected-' + name
        compiled = dict(Name=name, Source=source['Path'], SourceSha256=HASH,
            Object=obj['Path'], ObjectSha256=HASH, SourceDeltas=deltas,
            Dependencies=dependencies)
        control = dict(Name=name, Expected=expected,
            SlimIR=dict(Object=obj['Path'], **slim), Classification=classification,
            ConsumedInputs=consumed, FinalPath=final, MapPath=link_map['Path'])
        if index in (6, 7):
            evidence = dict(MockInspector=True, Imports=[expected])
            control['ImportEvidence'] = evidence
            cause = dict(Imports=evidence)
        else:
            definitions = [dict(Name='mock-definition-' + name, Kind='D' if index == 1 else 'T')]
            control['ChangedDefinitions'] = definitions
            cause = dict(Definitions=definitions)
            if index == 1:
                imports = dict(MockInspector=True, Imports=[])
                replacement = dict(MockInspector=True, ReplacedMember=1)
                control.update(ChangedImports=imports, ReplacementArchive=dict(Evidence=replacement))
                cause.update(ChangedImports=imports, ReplacementArchive=replacement)
        compilations.append(compiled)
        controls.append(control)
        artifacts[Path(link_map['Path']).relative_to(root).as_posix()] = HASH
        results.append(dict(Name=name, Expected=expected, Source=source, Object=obj,
            SourceDeltas=deltas, Dependencies=dependencies, SlimIR=slim, Cause=cause,
            Classification=classification, ConsumedInputs=consumed,
            LinkCommandIndex=link_index, FinalPath=final, Map=link_map))
    definitions = [dict(Name='mock-runtime', Kind='T')]
    boot = dict(Object=str(VIRTUAL / 'boot.o'), Plugin=str(VIRTUAL / 'plugin'),
        RawNmSha256=HASH, Imports=['mock-boot'], ExpectedImport='mock-boot')
    positive = dict(Final=binding(root / 'positive.elf'), Map=binding(root / 'positive.map'),
        Comparison=dict(Identical=True, MockInspector=True), ExtractionRows=[dict(MockInspector=True)],
        ArchiveWorkerInputs=dict(MockInspector=True), WpaOptions=dict(MockInspector=True),
        LtransOptions=dict(MockInspector=True))
    report = dict(Compilations=compilations, Controls=controls,
        SelectedHandlerAuthority=dict(Definitions=definitions), SelectedBootAuthority=boot,
        PositiveAuthority=dict(Path=positive['Final']['Path'], Sha256=HASH, Map=positive['Map'],
            LoadImageComparison=positive['Comparison'], ExtractionRows=positive['ExtractionRows'],
            ArchiveWorkerInputs=positive['ArchiveWorkerInputs'], WpaOptions=positive['WpaOptions'],
            LtransOptions=positive['LtransOptions']))
    plan = dict(Descriptor=dict(Build=str(root)), Report=report, Artifacts=artifacts,
        Archive=binding(VIRTUAL / 'selected' / 'library.a'))
    facts = dict(Scope='CURRENT_CM3_RETAINED_SELECTED_LINK_CONTROL_CAUSES_ONLY',
        Results=results, RuntimeDefinitions=definitions, BootImports=boot, Positive=positive,
        ArchiveSha256=HASH, NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        ControlCompiles=5, DependencyFiles=10, SlimIRContainers=5,
        IntendedUndefinedCauses=3, IntendedDuplicateCauses=2,
        **dict.fromkeys(subject.PHASES, True), **dict.fromkeys(subject.NONCLAIMS, False))
    # Detach fixtures so changing facts cannot silently change report authority.
    return copy.deepcopy(plan), copy.deepcopy(facts)


def scalar_paths(value, path=()):
    if type(value) is dict:
        for key, item in value.items():
            yield from scalar_paths(item, path + (key,))
    elif type(value) is list:
        for index, item in enumerate(value):
            yield from scalar_paths(item, path + (index,))
    else:
        yield path, value


class Tests(unittest.TestCase):
    def setUp(self):
        # All source reads finished above; the unit domain forbids further I/O.
        for target in ('builtins.open', 'io.open'):
            guard = patch(target, side_effect=AssertionError('no unit-test file I/O'))
            guard.start()
            self.addCleanup(guard.stop)

    def test_fixed_case_catalog(self):
        self.assertEqual(subject.CASES, CASES)

    def test_json_duplicate_keys_at_any_depth(self):
        for raw in (b'{"x":1,"x":2}', b'{"outer":{"x":1,"x":1}}',
                    b'[{"x":0,"\\u0078":1}]'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
                subject.parsed(raw)

    def test_json_nonfinite_constants_and_malformed_input(self):
        for token in (b'NaN', b'Infinity', b'-Infinity'):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, 'nonfinite JSON'):
                subject.parsed(b'{"x":[' + token + b']}')
        for raw in (b'', b'{', b'{"x":}', b'{} trailing'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                subject.parsed(raw)
        self.assertEqual(subject.parsed(b'{"x":[0,true,false,null]}'), dict(x=[0, True, False, None]))

    def test_binding_canonical_absolute_uppercase_hash(self):
        valid = binding(VIRTUAL / 'input.o')
        self.assertIs(subject.binding(valid), valid)
        invalid = [dict(valid, Path='relative.o'), dict(valid, Path=str(VIRTUAL / '..' / 'input.o')),
            dict(valid, Path=valid['Path'] + '/./child'), dict(valid, Path=Path(valid['Path'])),
            dict(valid, Sha256=HASH.lower()), dict(valid, Sha256='G' * 64),
            dict(valid, Sha256='A' * 63), dict(valid, Sha256='A' * 65),
            dict(valid, Sha256=True), dict(valid, Extra=True), dict(Path=valid['Path'])]
        for item in invalid:
            with self.subTest(item=item), self.assertRaises(ValueError):
                subject.binding(item)

    def test_require_facts_exact_projection_is_pure(self):
        plan, facts = fixture()
        before = copy.deepcopy((plan, facts))
        # MOCK records admission only; the report projection itself is real.
        with patch.object(subject, 'records', return_value=[]) as records:
            self.assertEqual(subject.require_facts(plan, facts), SUMMARY)
        records.assert_called_once_with(plan)
        self.assertEqual((plan, facts), before)

    def test_inputs_rederive_full_route_before_mocked_record_admission(self):
        gcc = binding(VIRTUAL / 'tools' / 'gcc.exe')
        final, link_map = binding(VIRTUAL / 'selected.elf'), binding(VIRTUAL / 'selected.map')
        consumed = [binding(VIRTUAL / (name + '.o')) for name in ('startup', 'application', 'expectation')]
        consumed.append(binding(VIRTUAL / 'library.a'))
        argv = [gcc['Path'], '-v', *(item['Path'] for item in consumed), '-o', final['Path']]
        original = [gcc['Path'], 'original-native-inputs', '-o', str(VIRTUAL / 'native.elf')]
        provider = dict(SeedRoot=str(VIRTUAL / 'source'), ProjectSources={}, NativeSources=[],
            SelectedArchive=consumed[-1], SelectedMembers=[], Final=final, LinkMap=link_map,
            FinalArgv=argv, FinalConsumedInputs=consumed, OriginalLinkCommand=dict(Argv=original))
        route = dict(OriginalArgv=argv, DiagnosticArgv=[arg for arg in argv if arg != '-v'],
            DiagnosticDelta=[dict(Removed='-v', Count=1, Reason='CLOSED_LINK_DIAGNOSTIC_GRAMMAR_ONLY')],
            Inputs=consumed, CapturedFinal=final, CapturedMap=link_map, NativeOrdinaryArgv=original)
        group = dict(Descriptor=dict(Build=str(VIRTUAL / 'controls')),
            Report=dict(Route=route, Commands=[]), Artifacts={})
        auxiliary = dict(Authority=dict(LinkControls=copy.deepcopy(group)))
        tools, linker = dict(gcc=gcc), binding(VIRTUAL / 'tools' / 'ld.exe')
        before = copy.deepcopy((auxiliary, provider, tools, linker))
        with patch.object(subject, '_records', return_value=[]) as records:
            result = subject.inputs(auxiliary, provider, tools, linker, lambda p, h: self.fail('no mocked input records'))
            self.assertEqual(result['Report']['Route'], route)
            self.assertEqual(result['Files'], [])
            records.assert_called_once()
        self.assertEqual((auxiliary, provider, tools, linker), before)
        for key in route:
            changed = copy.deepcopy(auxiliary)
            changed['Authority']['LinkControls']['Report']['Route'][key] = 'foreign'
            with self.subTest(route=key), patch.object(subject, '_records', side_effect=AssertionError('route check first')):
                with self.assertRaisesRegex(ValueError, 'entire control route'):
                    subject.inputs(changed, provider, tools, linker, lambda p, h: None)
        forged = copy.deepcopy(auxiliary)
        for key in ('OriginalArgv', 'DiagnosticArgv'):
            forged['Authority']['LinkControls']['Report']['Route'][key][0] = str(VIRTUAL / 'foreign-gcc.exe')
        forged['Authority']['LinkControls']['Report']['Commands'] = [dict(Argv=[str(VIRTUAL / 'foreign-gcc.exe')])]
        with patch.object(subject, '_records', side_effect=AssertionError('route check first')):
            with self.assertRaisesRegex(ValueError, 'entire control route'):
                subject.inputs(forged, provider, tools, linker, lambda p, h: None)
            bad_provider = copy.deepcopy(provider)
            bad_provider['FinalArgv'][0] = str(VIRTUAL / 'foreign-gcc.exe')
            with self.assertRaisesRegex(ValueError, 'independent complete selected provider recipe'):
                subject.inputs(auxiliary, bad_provider, tools, linker, lambda p, h: None)

    def test_require_facts_rejects_missing_extra_and_reordered_results(self):
        plan, facts = fixture()
        with patch.object(subject, 'records', return_value=[]):
            for key in facts:
                changed = copy.deepcopy(facts)
                del changed[key]
                with self.subTest(missing=key), self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                    subject.require_facts(plan, changed)
            for changed in (dict(facts, Extra=True), dict(facts, Results=list(reversed(facts['Results']))),
                            dict(facts, Results=facts['Results'][:-1])):
                with self.subTest(change='schema/order'), self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                    subject.require_facts(plan, changed)
            for index, row in enumerate(facts['Results']):
                for key in row:
                    changed = copy.deepcopy(facts)
                    del changed['Results'][index][key]
                    with self.subTest(result=index, missing=key), self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                        subject.require_facts(plan, changed)

    def test_require_facts_revokes_every_nested_scalar(self):
        plan, facts = fixture()
        with patch.object(subject, 'records', return_value=[]):
            for path, value in scalar_paths(facts):
                changed = copy.deepcopy(facts)
                parent = changed
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = (not value if type(value) is bool else
                    value + 1 if type(value) is int else value + '.changed')
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                    subject.require_facts(plan, changed)

    def test_require_facts_rejects_bool_int_and_float_count_aliases(self):
        plan, facts = fixture()
        counts = ('ControlCompiles', 'DependencyFiles', 'SlimIRContainers',
            'IntendedUndefinedCauses', 'IntendedDuplicateCauses', 'NativeCommandsExecuted', 'RequiredCellsSatisfied')
        with patch.object(subject, 'records', return_value=[]):
            for key in counts:
                for value in (bool(facts[key]), float(facts[key])):
                    with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                        subject.require_facts(plan, dict(facts, **{key: value}))
            for key in (*subject.PHASES, *subject.NONCLAIMS):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                    subject.require_facts(plan, dict(facts, **{key: int(facts[key])}))

    def test_require_facts_propagates_record_revocation_and_slim_object_mismatch(self):
        plan, facts = fixture()
        with patch.object(subject, 'records', side_effect=ValueError('mock records revoked')) as records:
            with self.assertRaisesRegex(ValueError, 'mock records revoked'):
                subject.require_facts(plan, facts)
        records.assert_called_once_with(plan)
        plan['Report']['Controls'][0]['SlimIR']['Object'] += '.foreign'
        with patch.object(subject, 'records', return_value=[]):
            with self.assertRaisesRegex(ValueError, 'same control slim object'):
                subject.require_facts(plan, facts)

    def test_join_uses_constructor_and_real_fact_projection(self):
        plan, facts = fixture()
        auxiliary, provider, tools, linker = ({'MockAuthority': name}
            for name in ('auxiliary', 'provider', 'tools', 'linker'))
        before = copy.deepcopy((plan, facts, auxiliary, provider, tools, linker))
        # MOCK constructor/admission; do not claim real inputs route validation.
        with patch.object(subject, 'inputs', return_value=copy.deepcopy(plan)) as constructor, \
                patch.object(subject, 'records', return_value=[]):
            self.assertEqual(subject.join(plan, facts, auxiliary, provider, tools, linker), SUMMARY)
        args = constructor.call_args.args
        self.assertEqual(len(args), 5)
        for actual, expected in zip(args[:4], (auxiliary, provider, tools, linker)):
            self.assertIs(actual, expected)
        self.assertEqual(args[4]('mock-path', HASH), dict(Path='mock-path', Sha256=HASH))
        self.assertEqual((plan, facts, auxiliary, provider, tools, linker), before)

    def test_join_constructor_mismatch_precedes_fact_validation(self):
        plan, facts = fixture()
        changed = copy.deepcopy(plan)
        changed['Report']['ForeignConstructorField'] = True
        with patch.object(subject, 'inputs', return_value=changed), \
                patch.object(subject, 'require_facts', side_effect=AssertionError('must compare constructor first')) as validate:
            with self.assertRaisesRegex(ValueError, 'same independent auxiliary/provider/native/tool control inputs'):
                subject.join(plan, facts, {}, {}, {}, {})
        validate.assert_not_called()

    def test_join_revokes_facts_and_does_not_cache_constructor(self):
        plan, facts = fixture()
        changed = copy.deepcopy(plan)
        changed['Archive']['Sha256'] = 'B' * 64
        with patch.object(subject, 'inputs', side_effect=[copy.deepcopy(plan), changed]) as constructor, \
                patch.object(subject, 'records', return_value=[]):
            self.assertEqual(subject.join(plan, facts, {}, {}, {}, {}), SUMMARY)
            with self.assertRaisesRegex(ValueError, 'same independent'):
                subject.join(plan, facts, {}, {}, {}, {})
        self.assertEqual(constructor.call_count, 2)
        with patch.object(subject, 'inputs', return_value=copy.deepcopy(plan)), \
                patch.object(subject, 'records', return_value=[]):
            with self.assertRaisesRegex(ValueError, 'exact raw-derived'):
                subject.join(plan, dict(facts, RequiredCellsSatisfied=False), {}, {}, {}, {})


if __name__ == '__main__':
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
