"""Retained synthetic host tests; no real ELF, captures, tools or execution."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PureWindowsPath
import re
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
OUTPUT = None
INPUTS = {}
EVENTS = []
leaf = enclosure = replay = None
SLOT = 'fiber_internal_runtime_current_context_slot'
COMMON = ('fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_context_configuration_is_open',
    'fiber_internal_runtime_select_scheduler_candidate',
    'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'ctxrt_v1_set_dispatcher')
SHARED = (SLOT, COMMON[2], COMMON[4], COMMON[5], COMMON[3])
UNSHARED = COMMON[:2]
ORIGIN_FIELDS = ('Name', 'Provider', 'Original', 'Final', 'Size', 'SymbolOffset',
    'Entry', 'InputSection', 'InputSectionIndex', 'OutputSectionIndex',
    'OutputSectionOffset', 'SectionAddress', 'SectionSize')
NONCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'CommonSourceOwnershipValidated',
    'CpuFreeCommonCompilationReused', 'AttributeEffectsProven', 'CompleteHandlerBodiesValidated',
    'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof', 'FullABIProof',
    'FullSemanticABIProof', 'OriginalTranslationUnitOwnership', 'SourceToMachineSemanticProof',
    'OrdinaryTwinInspected', 'LoadTwinEqualityProven', 'ReferenceSlotIsolationProven',
    'NegativeControlsReused', 'FinalReferenceParity', 'HostedCIQualified',
    'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('OwnFinalInputsBound', 'FreshBindingsRecomputed', 'SlotIsolationValidated',
    'SameFinalBindingOriginsValidated', 'CanonicalProtocolValidated', 'ExactAttributeTransferValidated',
    'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Replay', 'Bindings', 'RootBindingJoin', 'Isolation', 'AttributeProducers',
    'AttributeOriginals', 'SlotInputs', 'BinaryInputs', 'CapturedSourceBuffers',
    'ExecutedReaderBuffers', 'InputHashes', 'InputPhysicalIdentities',
    'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation')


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
        raise ValueError('synthetic binding hash/path rejection')
    return dict(Path=path, Sha256=digest)


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def checked_path(path, *, fresh):
    result = Path(path).resolve()
    if fresh and result.exists():
        raise ValueError('fresh host output required')
    return result


API = SimpleNamespace(checked_path=checked_path, files_under=files_under)


def role_fixture():
    root = PureWindowsPath('C:/synthetic-isolation-policy')
    source = PureWindowsPath('C:/synthetic-native/source/fiber/port/ARM_CM3/fiber_port.c')
    assembly = root / 'final-supported/image.elf.ltrans0.ltrans.s'
    machine = root / 'final-supported/image.elf.ltrans0.ltrans.o'
    sources = [dict(Source='C:\\synthetic-native\\source\\unit%d.c' % index,
                    SourceSha256=sha(('source%d' % index).encode('ascii'))) for index in range(9)]
    sources[3] = dict(Source=str(source), SourceSha256=sha(b'synthetic port source'))
    worker = dict(Machine=str(machine), Execution=dict(CompilerReportedWorkerExecutionVerified=True,
        Assembler=dict(Argv=['synthetic-as', '-o', str(machine), str(assembly)])))
    policy = dict(PositiveSources=copy.deepcopy(sources),
        SelectedSourceHashes={'fiber/port/ARM_CM3/fiber_port.c': sources[3]['SourceSha256']},
        FinalLink=dict(Path=str(root / 'final-supported/image.elf'), ActualWorker=worker))
    bundle = dict(Root=str(root), Result=policy,
        Artifacts={'final-supported/' + assembly.name: sha(b'synthetic generated assembly')},
        Descriptor=dict(Build=str(root), ReceiptSha256='A' * 64))
    captures = {'Native': dict(Root='C:\\synthetic-native', Result=dict(Sources=sources))}
    return bundle, captures


def fixture():
    source, assembly = b'synthetic port source', b'synthetic generated assembly'
    image = SimpleNamespace(prelink=SimpleNamespace(data=b'synthetic selected machine'),
        final=SimpleNamespace(data=b'synthetic selected final'), link_map_hash=sha(b'synthetic selected map'))
    proof = dict(SourceSha256=sha(source), AssemblySha256=sha(assembly),
        MachineSha256=sha(image.prelink.data), FinalSha256=sha(image.final.data), LinkMapSha256=image.link_map_hash)
    origins = {}
    for name in (SLOT,) + COMMON:
        origins[name] = dict(Name=name, Provider='own-machine', Original=dict(st_value=0,
            st_info=dict(bind='STB_GLOBAL', type='STT_FUNC'), audit=[dict(index=1)]),
            Final=dict(st_value=1, st_info=dict(bind='STB_GLOBAL', type='STT_FUNC')),
            Size=8, SymbolOffset=0, Entry=1, InputSection='.text.' + name,
            InputSectionIndex=1, OutputSectionIndex=1, OutputSectionOffset=0,
            SectionAddress=1, SectionSize=8, GeneratedMachineOriginBound=True)
    proof['SlotOrigin'] = copy.deepcopy(origins[SLOT])
    proof['CommonBodies'] = [dict(Name=name, CompleteBodyValidated=True, Origin=copy.deepcopy(origins[name]))
                            for name in COMMON]
    bindings = {key: proof[key] for key in ('MachineSha256', 'FinalSha256', 'LinkMapSha256')}
    bindings['MandatoryDefinitions'] = {name: copy.deepcopy(origins[name]) for name in SHARED}
    bindings['MandatoryDefinitions'].update({'synthetic-definition-%02d' % index:
        dict(Name='synthetic-definition-%02d' % index) for index in range(25)})
    bindings['AdditionalConsumerOrigins'] = [dict(Name='synthetic-consumer-%d' % index) for index in range(3)]
    helpers = dict(archive_slot=SimpleNamespace(inspect=Mock(return_value=proof)), slot_core=object(),
                   slot_validator=SimpleNamespace(require_slot_result=Mock(return_value=None)))
    return SimpleNamespace(source=source, assembly=assembly, image=image, core=object(),
        proof=proof, bindings=bindings, helpers=helpers)


def inspect(item):
    return leaf.inspect(item.source, item.assembly, item.image, item.core, item.bindings, item.helpers)


def model():
    item = fixture()
    item.bundle, item.captures = role_fixture()
    item.slot_inputs = leaf.role_bindings(item.bundle, item.captures, binding=binding, require_policy=lambda policy: None)
    item.roles, item.originals, item.buffers = {}, {}, {}
    for side in ('Native', 'Reference'):
        item.roles[side] = {}
        for role, raw in dict(Machine=item.image.prelink.data, Final=item.image.final.data,
                LinkMap=b'synthetic selected map', Startup=b'synthetic startup',
                Disassembly=b'synthetic disassembly', MachineDisassembly=b'synthetic machine disassembly').items():
            path = Path('C:/synthetic-isolation-' + side) / (role + '.bin')
            raw = raw if side == 'Native' else b'reference ' + raw
            item.roles[side][role] = dict(Path=str(path), Sha256=sha(raw))
            item.buffers[path] = raw
    for role in ('OriginalMachine', 'OriginalFinal', 'MachineAttributes', 'FinalAttributes'):
        path = Path('C:/synthetic-isolation-original') / (role + '.bin')
        raw = ('synthetic ' + role).encode('ascii')
        item.originals[role] = dict(Path=str(path), Sha256=sha(raw))
        item.buffers[path] = raw
    for role, raw in (('PortSource', item.source), ('GeneratedAssembly', item.assembly)):
        item.buffers[Path(item.slot_inputs[role]['Path'])] = raw
    item.producers = []
    for role, index in (('MachineAttributes', 60), ('FinalAttributes', 63)):
        files = {}
        for kind in ('Journal', 'Stdout', 'Stderr'):
            path = Path('C:/synthetic-isolation-original') / ('%d-%s' % (index, kind))
            raw = ('synthetic ' + str(index) + kind).encode('ascii')
            item.buffers[path] = raw
            files[kind] = dict(Path=str(path), Sha256=sha(raw))
        item.producers.append(dict(Role=role, CommandIndex=index, Files=files))
    def read(path, digest):
        raw = item.buffers[path]
        if sha(raw) != digest: raise ValueError('synthetic immutable-reader hash mismatch')
        return raw
    item.watch = SimpleNamespace(read=Mock(side_effect=read),
        hashes={path: sha(raw) for path, raw in item.buffers.items()})
    item.identities = {path: (1, index + 1, 1, len(raw)) for index, (path, raw) in enumerate(item.buffers.items())}
    item.roots = dict(OwnFinalInputsBound=True, CanonicalJoin=dict(ClosedBodies=6),
                      TransportRoots=dict(Native=[dict(Name='synthetic root marker')]))
    item.root_join = dict(SharedOriginCount=5, SyntheticOnly=True)
    item.binding_leaf = SimpleNamespace(inspect=Mock(return_value=dict(BindingProof=item.bindings)),
        join_origins=Mock(return_value=item.root_join))
    item.binding_validator = SimpleNamespace(require_proof=Mock(side_effect=lambda proof, **kwargs: proof))
    return item


def report_fixture():
    item = model()
    report = dict(Status=enclosure.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=leaf.SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, TransportControlsExecuted=0,
        CanonicalControlsExecuted=0, ReadFiles=18, ReadProducerFiles=6,
        Replay=item.roots, Bindings=dict(BindingProof=item.bindings), RootBindingJoin=item.root_join,
        Isolation=inspect(item), AttributeProducers=item.producers, AttributeOriginals=item.originals,
        SlotInputs=item.slot_inputs, BinaryInputs=[], CapturedSourceBuffers=[], ExecutedReaderBuffers={},
        PolicyAuthority=item.bundle['Descriptor'], OriginalNativeAuthority=dict(Root='C:\\synthetic-native'),
        Invocation=dict(Interpreter='synthetic-python', Argv=['synthetic'], Arguments={}),
        InputHashes={str(path): digest for path, digest in item.watch.hashes.items()},
        InputPhysicalIdentities={str(path): list(value) for path, value in item.identities.items()},
        ClosingFilesVerified=len(item.watch.hashes))
    report.update(dict.fromkeys(PHASES, True))
    report.update(dict.fromkeys(enclosure.NOCLAIMS, False))
    for group, rows in list(item.roles.items()) + [('AttributeOriginals', item.originals), ('SlotInputs', item.slot_inputs)]:
        for role, row in rows.items():
            report['BinaryInputs'].append(dict(Group=group, Role=role, Original=row['Path'],
                Sha256=row['Sha256'], Captured='C:\\synthetic-output\\' + group + '-' + role))
    expected = copy.deepcopy({key: report[key] for key in EVIDENCE})
    expected['Roles'] = copy.deepcopy(item.roles)
    return item, report, expected


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised:
            action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def output(self, suffix):
        return OUTPUT / 'cases' / (self._testMethodName + '-' + suffix)

    def require(self, item, report, expected, **changes):
        enclosure.require_report(report, changes.get('binding_leaf', item.binding_leaf), leaf,
            changes.get('binding_validator', item.binding_validator),
            changes.get('slot_validator', item.helpers['slot_validator']), expected)

    def test_exact_source_pins_and_independent_fixed_catalogs(self):
        self.assertEqual(leaf.COMMON, COMMON)
        self.assertEqual(leaf.SHARED, SHARED)
        self.assertEqual(leaf.UNSHARED, UNSHARED)
        self.assertEqual(leaf.ORIGIN_FIELDS, ORIGIN_FIELDS)
        self.assertEqual(leaf.NONCLAIMS, NONCLAIMS)
        self.assertEqual(enclosure.PHASES, PHASES)
        self.assertEqual(enclosure.EVIDENCE, EVIDENCE)
        self.assertEqual(sha(INPUTS[HERE / 'final_isolation.py']), enclosure.LEAF_SHA)
        self.assertEqual(sha(INPUTS[HERE / 'bindings_replay.py']), enclosure.BASE_SHA)
        self.assertEqual(set(enclosure.HELPERS), {'archive_slot', 'slot_core', 'slot_validator'})
        for relative, pin in enclosure.HELPERS.values(): self.assertEqual(sha(INPUTS[enclosure.ROOT / relative]), pin)
        for module, name in ((leaf, 'final_isolation.py'), (enclosure, 'isolation_replay.py'), (replay, 'final_replay.py')):
            self.assertEqual(module.__executed_source_bytes__, INPUTS[HERE / name])

    def test_roles_derive_source_provider3_and_actual_assembler_input_only(self):
        bundle, captures = role_fixture()
        before = copy.deepcopy((bundle, captures))
        validator, bind = Mock(return_value=None), Mock(side_effect=binding)
        rows = leaf.role_bindings(bundle, captures, binding=bind, require_policy=validator)
        self.assertEqual(tuple(rows), ('PortSource', 'GeneratedAssembly'))
        self.assertEqual(rows['PortSource'], dict(Path=captures['Native']['Result']['Sources'][3]['Source'],
                                                Sha256=sha(b'synthetic port source')))
        self.assertEqual(rows['GeneratedAssembly'], dict(Path=str(PureWindowsPath(bundle['Root']) /
            'final-supported/image.elf.ltrans0.ltrans.s'), Sha256=sha(b'synthetic generated assembly')))
        validator.assert_called_once_with(bundle['Result'])
        self.assertEqual(bind.call_count, 2)
        self.assertEqual((bundle, captures), before)
        bundle['SlotInputs'] = {'PortSource': 'foreign watched file'}
        self.assertEqual(leaf.role_bindings(bundle, captures, binding=binding, require_policy=lambda policy: None), rows)

    def test_roles_unchanged_policy_validator_contract(self):
        for value in (True, False, {}, 0, 'PASS'):
            bundle, captures = role_fixture()
            bind = Mock(side_effect=binding)
            self.reject(lambda: leaf.role_bindings(bundle, captures, binding=bind,
                require_policy=lambda policy: value), 'validator=' + repr(value), 'unchanged policy')
            bind.assert_not_called()
        validator = Mock(side_effect=ValueError('unchanged validator rejection'))
        bundle, captures = role_fixture()
        self.reject(lambda: leaf.role_bindings(bundle, captures, binding=binding, require_policy=validator),
                    'validator exception', 'unchanged validator rejection')

    def test_roles_reject_source_counts_paths_hashes_and_selected_worker_drift(self):
        cases = ('sources-short', 'sources-long', 'different-sources', 'wrong-port', 'selected-hash',
            'source-hash', 'assembly-hash', 'final-path', 'machine-path', 'worker-false', 'worker-int',
            'argv-tuple', 'argv-duplicate-output', 'argv-machine', 'argv-assembly', 'argv-extra')
        for label in cases:
            bundle, captures = role_fixture()
            policy, native = bundle['Result'], captures['Native']['Result']
            worker = policy['FinalLink']['ActualWorker']
            argv = worker['Execution']['Assembler']['Argv']
            if label in ('sources-short', 'sources-long'):
                if label == 'sources-short': native['Sources'].pop()
                else: native['Sources'].append(copy.deepcopy(native['Sources'][0]))
                policy['PositiveSources'] = copy.deepcopy(native['Sources'])
            elif label == 'different-sources': policy['PositiveSources'][0]['Source'] = 'foreign'
            elif label == 'wrong-port':
                native['Sources'][3]['Source'] = 'C:\\foreign\\fiber_port.c'
                policy['PositiveSources'] = copy.deepcopy(native['Sources'])
            elif label == 'selected-hash': policy['SelectedSourceHashes'][leaf.PORT_SOURCE] = '0' * 64
            elif label == 'source-hash':
                native['Sources'][3]['SourceSha256'] = 'lowercase'
                policy['PositiveSources'] = copy.deepcopy(native['Sources'])
            elif label == 'assembly-hash': bundle['Artifacts'][next(iter(bundle['Artifacts']))] = None
            elif label == 'final-path': policy['FinalLink']['Path'] = 'C:\\foreign\\image.elf'
            elif label == 'machine-path': worker['Machine'] = 'C:\\foreign\\image.o'
            elif label in ('worker-false', 'worker-int'):
                worker['Execution']['CompilerReportedWorkerExecutionVerified'] = False if label.endswith('false') else 1
            elif label == 'argv-tuple': worker['Execution']['Assembler']['Argv'] = tuple(argv)
            elif label == 'argv-duplicate-output': argv[1:1] = ['-o', 'other.o']
            elif label == 'argv-machine': argv[-2] = 'C:\\foreign\\machine.o'
            elif label == 'argv-assembly': argv[-1] = 'C:\\foreign\\old.s'
            else: argv.append('--extra')
            self.reject(lambda: leaf.role_bindings(bundle, captures, binding=binding, require_policy=lambda policy: None), label)

    def test_recursive_type_exact_comparison_and_no_mutation(self):
        same = dict(symbol=dict(value=1, parts=[dict(index=0, flags=[True, 'GLOBAL'])]))
        before = copy.deepcopy(same)
        self.assertIs(leaf.same(same, copy.deepcopy(same)), True)
        for left, right in ((True, 1), (False, 0), (1, 1.0), ([], ()), (b'a', 'a'),
                ({'value': [dict(index=True)]}, {'value': [dict(index=1)]}),
                ({'a': 1}, {'b': 1}), ([1], [1, 2])):
            self.assertIs(leaf.same(left, right), False)
        self.assertEqual(same, before)

    def test_join_exact_five_overlap_two_unshared_and_no_promotion(self):
        item = fixture()
        before = copy.deepcopy((item.proof, item.bindings))
        joined = leaf.join_origins(item.proof, item.bindings)
        self.assertEqual([row['Name'] for row in joined['Origins']], list(SHARED))
        self.assertEqual(joined['UnsharedCommonOrigins'], list(UNSHARED))
        self.assertIs(joined['SharedIsolationOriginsValidated'], True)
        self.assertIs(type(joined['SharedOriginCount']), int)
        self.assertEqual(joined['SharedOriginCount'], 5)
        self.assertIs(joined['OtherBindingOriginsProven'], False)
        self.assertEqual(joined['RequiredCellsSatisfied'], 0)
        self.assertEqual((item.proof, item.bindings), before)

    def test_join_each_shared_field_and_nested_raw_symbol_type_drift(self):
        for name in SHARED:
            for field in ORIGIN_FIELDS:
                item = fixture()
                row = item.bindings['MandatoryDefinitions'][name]
                value = row[field]
                if type(value) is dict: value['st_value'] += 1
                else: row[field] = value + 1 if type(value) is int else value + '-drift'
                self.reject(lambda: leaf.join_origins(item.proof, item.bindings), name + '/' + field)
        for label in ('outer-bool', 'original-bool', 'nested-list-bool', 'final-float', 'bound-int'):
            item = fixture()
            row = item.bindings['MandatoryDefinitions'][SLOT]
            if label == 'outer-bool': row['Entry'] = True
            elif label == 'original-bool': row['Original']['st_value'] = False
            elif label == 'nested-list-bool': row['Original']['audit'][0]['index'] = True
            elif label == 'final-float': row['Final']['st_value'] = 1.0
            else: row['GeneratedMachineOriginBound'] = 1
            self.reject(lambda: leaf.join_origins(item.proof, item.bindings), label)

    def test_join_catalog_order_count_disjointness_completion_and_image_hashes(self):
        for label in ('body-short', 'body-reordered', 'body-tuple', 'body-false', 'body-int', 'body-name',
                'mandatory-short', 'consumers-short', 'consumers-duplicate', 'consumer-overlap', 'unshared-bound',
                'machine', 'final', 'map'):
            item = fixture()
            bodies = item.proof['CommonBodies']
            if label == 'body-short': bodies.pop()
            elif label == 'body-reordered': bodies[3], bodies[4] = bodies[4], bodies[3]
            elif label == 'body-tuple': item.proof['CommonBodies'] = tuple(bodies)
            elif label in ('body-false', 'body-int'): bodies[0]['CompleteBodyValidated'] = False if label.endswith('false') else 1
            elif label == 'body-name': bodies[0]['Origin']['Name'] = 'foreign'
            elif label == 'mandatory-short': item.bindings['MandatoryDefinitions'].pop('synthetic-definition-00')
            elif label == 'consumers-short': item.bindings['AdditionalConsumerOrigins'].pop()
            elif label == 'consumers-duplicate': item.bindings['AdditionalConsumerOrigins'][1]['Name'] = 'synthetic-consumer-0'
            elif label == 'consumer-overlap': item.bindings['AdditionalConsumerOrigins'][1]['Name'] = SLOT
            elif label == 'unshared-bound': item.bindings['AdditionalConsumerOrigins'][1]['Name'] = UNSHARED[0]
            else: item.proof[{'machine': 'MachineSha256', 'final': 'FinalSha256', 'map': 'LinkMapSha256'}[label]] = '0' * 64
            self.reject(lambda: leaf.join_origins(item.proof, item.bindings), label)

    def test_inspect_uses_actual_bytes_image_and_unchanged_none_return_validator(self):
        item = fixture()
        result = inspect(item)
        item.helpers['archive_slot'].inspect.assert_called_once_with(item.source, item.assembly, item.image,
            item.core, slot_core=item.helpers['slot_core'], emit_relocs=True)
        item.helpers['slot_validator'].require_slot_result.assert_called_once_with(item.proof)
        self.assertIs(result['SlotProof'], item.proof)
        self.assertEqual(result['BindingOriginJoin'], leaf.join_origins(item.proof, item.bindings))
        self.assertEqual(set(result), set(NONCLAIMS) | {'Scope', 'SlotIsolationValidated',
            'SameFinalBindingOriginsValidated', 'SlotProof', 'BindingOriginJoin', 'RequiredCellsSatisfied'})
        for field in NONCLAIMS: self.assertIs(result[field], False)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        self.assertIs(type(result['RequiredCellsSatisfied']), int)

    def test_inspect_rejects_mutable_inputs_and_nonexact_helper_catalog_before_inspector(self):
        for label in ('source-mutable', 'source-text', 'assembly-view', 'helpers-short', 'helpers-extra', 'helpers-list'):
            item = fixture()
            inspector = item.helpers['archive_slot'].inspect
            if label == 'source-mutable': item.source = bytearray(item.source)
            elif label == 'source-text': item.source = 'text'
            elif label == 'assembly-view': item.assembly = memoryview(item.assembly)
            elif label == 'helpers-short': item.helpers.pop('slot_core')
            elif label == 'helpers-extra': item.helpers['foreign'] = object()
            else: item.helpers = list(item.helpers)
            self.reject(lambda: inspect(item), label)
            inspector.assert_not_called()

    def test_inspect_hash_and_validator_rejections_do_not_reach_join(self):
        for field in ('SourceSha256', 'AssemblySha256', 'MachineSha256', 'FinalSha256', 'LinkMapSha256'):
            item = fixture()
            item.proof[field] = '0' * 64
            with patch.object(leaf, 'join_origins') as join:
                self.reject(lambda: inspect(item), field, 'actual selected')
                join.assert_not_called()
        for value in (True, False, {}, 0, 'PASS'):
            item = fixture()
            item.helpers['slot_validator'].require_slot_result.return_value = value
            with patch.object(leaf, 'join_origins') as join:
                self.reject(lambda: inspect(item), 'validator=' + repr(value), 'unchanged slot validator')
                join.assert_not_called()
        item = fixture()
        item.helpers['slot_validator'].require_slot_result.side_effect = ValueError('frozen slot rejection')
        self.reject(lambda: inspect(item), 'validator exception', 'frozen slot rejection')

    def test_prepare_pins_enrolls_exact_buffers_and_admits_eighteen_roles(self):
        item = model()
        item.buffers.update(INPUTS)
        admitted = SimpleNamespace(buffers={}, close=Mock(), outer_watch=SimpleNamespace(hashes=item.watch.hashes))
        suite = SimpleNamespace(admitted=admitted, watch=item.watch)
        policy, positive = SimpleNamespace(require_report=Mock(return_value=None)), SimpleNamespace(binding=binding)
        state = (suite, {}, policy, positive, item.bundle, item.captures, item.roles)
        base = SimpleNamespace(prepare=Mock(return_value=(replay, state, item.binding_leaf, item.originals, item.producers)))
        def load(name, path, raw):
            self.assertEqual(raw, INPUTS[path])
            return base if name == 'selected_isolation_binding_enclosure' else leaf
        def stat(path, *args, **kwargs):
            identity = item.identities[path]
            return SimpleNamespace(st_dev=identity[0], st_ino=identity[1])
        with patch.object(Path, 'read_bytes', lambda path: item.buffers[path]), \
                patch.object(Path, 'stat', stat), patch.object(enclosure, 'load', side_effect=load) as loading:
            prepared = enclosure.prepare(object())
        self.assertEqual(prepared, (base, replay, state, item.binding_leaf, item.originals, item.producers, leaf, item.slot_inputs))
        self.assertEqual(loading.call_count, 2)
        paths = {HERE / name for name in ('isolation_replay.py', 'final_isolation.py', 'FINAL_ISOLATION_CONTRACT.md')}
        paths.update(enclosure.ROOT / relative for relative, _ in enclosure.HELPERS.values())
        self.assertEqual(set(admitted.buffers), paths)
        for path, raw in admitted.buffers.items(): self.assertEqual(raw, INPUTS[path])
        admitted.close.assert_called_once_with()

    def test_prepare_rejects_source_pin_drift_and_enrollment_conflict(self):
        paths = [HERE / 'bindings_replay.py', HERE / 'final_isolation.py']
        paths.extend(enclosure.ROOT / relative for relative, _ in enclosure.HELPERS.values())
        for target in paths + [None]:
            item = model()
            item.buffers.update(INPUTS)
            admitted = SimpleNamespace(buffers={}, close=Mock())
            suite = SimpleNamespace(admitted=admitted, watch=item.watch)
            state = (suite, {}, object(), object(), {}, {}, {})
            base = SimpleNamespace(prepare=Mock(return_value=(replay, state, None, None, None)))
            if target is None: admitted.buffers[HERE / 'isolation_replay.py'] = b'other executed source'
            else: item.buffers[target] += b'\n# drift\n'
            with patch.object(Path, 'read_bytes', lambda path: item.buffers[path]), patch.object(enclosure, 'load', return_value=base):
                self.reject(lambda: enclosure.prepare(object()), str(target))
            admitted.close.assert_not_called()

    def test_bootstrap_exact_buffer_execution_and_later_disk_drift(self):
        raw = INPUTS[HERE / 'isolation_replay.py']
        for value in (None, b'', bytearray(raw), 'text'):
            with patch.object(enclosure, '__executed_source_bytes__', value): self.reject(enclosure.executed_source, type(value).__name__)
        with patch.object(Path, 'read_bytes', return_value=raw): self.assertEqual(enclosure.executed_source(), raw)
        with patch.object(Path, 'read_bytes', return_value=raw + b'\n# later B\n'): self.reject(enclosure.executed_source, 'disk drift')
        raw_a = raw + b"\nMARKER = 'A'\ndef main(argv=None):\n    return executed_source()\n"
        current, seen = [raw_a], []
        real_compile = builtins.compile
        def compiling(raw, filename, mode, **kwargs):
            seen.append(raw)
            current[0] = raw_a.replace(b"MARKER = 'A'", b"MARKER = 'B'")
            return real_compile(raw, filename, mode, **kwargs)
        with patch.dict(sys.modules), patch.object(Path, 'read_bytes', lambda path: current[0]), \
                patch.object(builtins, 'compile', compiling):
            self.reject(enclosure.bootstrap, 'captured A cannot be replaced by B')
            module = sys.modules['selected_isolation_bootstrapped_runtime']
            self.assertEqual(module.MARKER, 'A')
            self.assertEqual(module.__executed_source_bytes__, raw_a)
        self.assertEqual(seen, [raw_a])

    def test_terminal_exact_schema_literals_and_no_claims(self):
        item, baseline, expected = report_fixture()
        self.require(item, baseline, expected)
        changes = [('Profile', 'CM55'), ('Mode', 'O3'), ('Linkage', 'direct'), ('Status', 'PASS'),
            ('Scope', 'ALL_CELLS'), ('Error', 'hidden'), ('PrimaryError', 'hidden'),
            ('ClosingErrors', ['late']), ('RuntimeSourceExecution', 'LIVE_DISK')]
        for field in PHASES: changes.extend((field, value) for value in (False, 1, None))
        for field in enclosure.NOCLAIMS: changes.extend((field, value) for value in (True, 0, None))
        for field, count in (('RequiredCellsSatisfied', 0), ('NativeCommandsExecuted', 0),
                ('TransportControlsExecuted', 0), ('CanonicalControlsExecuted', 0), ('ReadFiles', 18),
                ('ReadProducerFiles', 6), ('ClosingFilesVerified', baseline['ClosingFilesVerified'])):
            changes.extend((field, value) for value in (True, False, float(count), str(count), count + 1, None))
        for field, value in changes:
            report = copy.deepcopy(baseline)
            report[field] = value
            self.reject(lambda: self.require(item, report, expected), field + '=' + repr(value))
        for field in baseline:
            report = copy.deepcopy(baseline)
            del report[field]
            self.reject(lambda: self.require(item, report, expected), 'missing/' + field)
        report = copy.deepcopy(baseline)
        report['UnknownProof'] = True
        self.reject(lambda: self.require(item, report, expected), 'unknown key')

    def test_terminal_detached_evidence_mutations_and_unchanged_validators(self):
        item, baseline, expected = report_fixture()
        for field in EVIDENCE:
            report = copy.deepcopy(baseline)
            report[field] = None
            self.reject(lambda: self.require(item, report, expected), field)
        for value in (None, True, False, copy.deepcopy(item.bindings)):
            self.reject(lambda: self.require(item, baseline, expected,
                binding_validator=SimpleNamespace(require_proof=Mock(return_value=value))), 'binding validator=' + repr(value))
        for value in (True, False, 0, {}):
            self.reject(lambda: self.require(item, baseline, expected,
                slot_validator=SimpleNamespace(require_slot_result=Mock(return_value=value))), 'slot validator=' + repr(value))
        for label in ('slot-origin', 'root-join'):
            report = copy.deepcopy(baseline)
            if label == 'slot-origin': report['Isolation']['BindingOriginJoin']['Origins'] = []
            else: report['RootBindingJoin'] = {}
            detached = copy.deepcopy(expected)
            detached['Isolation'], detached['RootBindingJoin'] = copy.deepcopy(report['Isolation']), copy.deepcopy(report['RootBindingJoin'])
            self.reject(lambda: self.require(item, report, detached), label)

    def fake_run(self, suffix):
        item = model()
        source_path = HERE / 'isolation_replay.py'
        admitted = SimpleNamespace(buffers={source_path: INPUTS[source_path]}, master=b'synthetic master',
            policy=b'synthetic policy', close=Mock(), outer_watch=SimpleNamespace(identities=item.identities))
        suite = SimpleNamespace(admitted=admitted, watch=item.watch, api=API, output=self.output(suffix))
        positive = SimpleNamespace(inspect=Mock(return_value=item.roots))
        core = SimpleNamespace(FinalImage=Mock(return_value=item.image), _ELF=Mock(return_value=object()))
        graph = SimpleNamespace(executed={'synthetic-only': 'not ELF evidence'})
        def load(name, path):
            if name == 'selected_slot_binding_binding_validator': return item.binding_validator
            for key in item.helpers:
                if name == 'selected_slot_' + key: return item.helpers[key]
            return object()
        graph.load = Mock(side_effect=load)
        real_read = Path.read_bytes
        @contextlib.contextmanager
        def reader(actual_suite, paths):
            self.assertIs(actual_suite, suite)
            self.assertEqual(len(paths), 18)
            with patch.object(Path, 'read_bytes', lambda path: item.buffers[path] if path in item.buffers else real_read(path)):
                yield core, graph
        modules = {'links': SimpleNamespace(immutable_reader=reader)}
        state = (suite, modules, SimpleNamespace(require_report=Mock()), positive, item.bundle, item.captures, item.roles)
        fake_replay = SimpleNamespace(Output=replay.Output, HELPERS=replay.HELPERS,
            immutable_text=replay.immutable_text, require_physical_closure=Mock())
        base = SimpleNamespace(HELPERS={'binding_validator': ('synthetic-not-loaded.py', 'A' * 64)})
        item.prepared = (base, fake_replay, state, item.binding_leaf, item.originals, item.producers, leaf, item.slot_inputs)
        item.suite, item.positive, item.core_reader = suite, positive, core
        return item

    def manifest(self, root):
        actual = files_under(root)
        declared = json.loads((root / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(declared), set(actual) - {'artifacts.json'})
        for name, digest in declared.items(): self.assertEqual(sha(actual[name].read_bytes()), digest)

    def test_run_one_synthetic_image_exact_source_copies_and_no_inherited_credit(self):
        item = self.fake_run('positive')
        args = argparse.Namespace(output_dir=str(item.suite.output), options=dict(values=['original']))
        before = copy.deepcopy(vars(args))
        with patch.object(enclosure, 'prepare', return_value=item.prepared) as prepare:
            report = enclosure.run(args)
        self.assertEqual(report['Status'], enclosure.PASS)
        self.assertEqual(report['ReadFiles'], 18)
        self.assertEqual(report['ReadProducerFiles'], 6)
        self.assertEqual(report['RequiredCellsSatisfied'], 0)
        self.assertEqual(report['NativeCommandsExecuted'], 0)
        self.assertEqual(vars(args), before)
        self.assertIsNot(prepare.call_args.args[0], args)
        self.assertEqual(vars(prepare.call_args.args[0]), before)
        item.core_reader.FinalImage.assert_called_once()
        self.assertIs(item.binding_leaf.inspect.call_args.args[0], item.image)
        self.assertIs(item.helpers['archive_slot'].inspect.call_args.args[2], item.image)
        for row in report['CapturedSourceBuffers']:
            self.assertEqual(Path(row['Captured']).read_bytes(), INPUTS[Path(row['Original'])])
            self.assertEqual(sha(Path(row['Captured']).read_bytes()), row['Sha256'])
        self.assertEqual((item.suite.output / 'results.json').read_bytes(), encoded(report))
        self.manifest(item.suite.output)

    def test_run_late_seal_callback_and_reader_failures_revoke_all_phases(self):
        for label in ('callback-error', 'callback-verdict', 'late-bytes', 'reader-error'):
            item = self.fake_run(label)
            def completed(report):
                if label == 'callback-error': raise BrokenPipeError('synthetic completion failure')
                if label == 'callback-verdict': return True
                if label == 'late-bytes': Path(report['CapturedSourceBuffers'][0]['Captured']).write_bytes(b'late diagnostics')
            if label == 'reader-error': item.positive.inspect.side_effect = ValueError('synthetic reader rejection')
            with patch.object(enclosure, 'prepare', return_value=item.prepared):
                self.reject(lambda: enclosure.run(argparse.Namespace(output_dir=str(item.suite.output)), completed=completed),
                    label, exception=BrokenPipeError if label == 'callback-error' else ValueError)
            report = json.loads((item.suite.output / 'results.json').read_bytes())
            self.assertEqual(report['Status'], 'FAIL')
            for field in PHASES: self.assertIs(report[field], False)
            self.assertTrue(report['PrimaryError'])
            self.assertTrue((item.suite.output / 'source-buffers').is_dir())
            if label == 'late-bytes':
                self.assertEqual(next((item.suite.output / 'source-buffers').iterdir()).read_bytes(), b'late diagnostics')
            self.manifest(item.suite.output)


def main(argv=None):
    global OUTPUT, INPUTS, leaf, enclosure, replay
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules):
        raise ValueError('no ELF parsers in host tests')
    raw = globals().get('__executed_source_bytes__')
    if type(raw) is not bytes or not raw or Path(__file__).read_bytes() != raw:
        raise ValueError('exact captured host bootstrap bytes required')
    OUTPUT = checked_path(args.output_dir, fresh=True)
    OUTPUT.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): raw}
    for name in ('final_isolation.py', 'isolation_replay.py', 'bindings_replay.py',
                 'final_replay.py', 'FINAL_ISOLATION_CONTRACT.md'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    leaf = inject('selected_isolation_host_leaf', HERE / 'final_isolation.py', INPUTS[HERE / 'final_isolation.py'])
    enclosure = inject('selected_isolation_host_enclosure', HERE / 'isolation_replay.py', INPUTS[HERE / 'isolation_replay.py'])
    replay = inject('selected_isolation_host_output', HERE / 'final_replay.py', INPUTS[HERE / 'final_replay.py'])
    # Pin-check and retain these three buffers; do not execute their code.
    for relative, _ in enclosure.HELPERS.values():
        path = enclosure.ROOT / relative
        if {'cm33f_secure_transfer_reference', 'm55_secure_closed_parity'}.intersection(path.parts):
            raise ValueError('protected fixture outside host test scope')
        INPUTS[path] = path.read_bytes()
    intended, captured = {}, []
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
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no real ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native host test processes')), \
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
        Scope='PURE_HOST_SYNTHETIC_FINAL_ISOLATION_AND_ENCLOSURE_HELPERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors),
        Skipped=len(result.skipped), ExpectedFailures=len(result.expectedFailures),
        UnexpectedSuccesses=len(result.unexpectedSuccesses), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=captured,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False,
        FreshNegativeControlsExecuted=False)
    report.update(dict.fromkeys(set(NONCLAIMS) | set(enclosure.NOCLAIMS), False))
    put('results.json', encoded(report))
    for name, path in files_under(OUTPUT).items():
        if name not in intended: intended[name] = sha(path.read_bytes())
    manifest = encoded(dict(Artifacts=intended))
    (OUTPUT / 'artifacts.json').write_bytes(manifest)
    actual = files_under(OUTPUT)
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership and hashes')
    receipt = (OUTPUT / 'results.json').read_bytes()
    if receipt != encoded(report) or (OUTPUT / 'artifacts.json').read_bytes() != manifest:
        raise ValueError('exact host receipt and manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(OUTPUT)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('selected_isolation_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
