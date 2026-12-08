"""Retained synthetic host tests; never compiler, capture, admission, or ELF proof."""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'controls.py'
HOST_ROOT = None
BUFFERS = {}
S = U = A = P = L = REC = None
SAFETY_POPEN = SAFETY_SYSTEM = None
EXPECTED_TESTS = 14
COMPILE_STARTS = (1, 5, 9, 15, 21, 27, 33, 39)
LOWER_STARTS = (13, 19, 25, 31, 37, 43)
CLI_NAMES = ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
    'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
    'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir')
SUPPORT = {
    'probes': 'tools/fixtures/cm0_final_cell/components.py',
    'recovery': 'tools/fixtures/cm3_lto_abi_controls/controls.py',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_nlink, info.st_size]


def load(name, path):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(BUFFERS[path], str(path), 'exec'), module.__dict__)
    return module


def commands():
    return [dict(Label=name, State='TERMINAL', Status='PASS', Exit=0, ExpectedExit=0,
        TimedOut=False, JournalErrors=[]) for name in U.command_plan()]


def original_flags(root):
    return ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto',
        '-fno-fat-lto-objects', '-ffreestanding', '-DFIBER_SCHEDULER_BASEPRI=16',
        '-I' + str(root / 'fiber/port/ARM_CM3'), '-I', str(root.parent / 'cmsis'),
        '-include', str(root / 'tools/fixtures/classic_final_image/main.h')]


def effects(group, digest):
    """Invented leaf records, explicitly not actual machine-code observations."""
    stress = group.startswith('stress-')
    mutation = A.STRESS if group == 'stress-unprotected' else S.MUTANTS.get(group)
    names = (A.STRESS,) if stress else S.ROOTS
    rows = []
    for name in names:
        hooks = []
        if name == mutation:
            hooks = ['__cyg_profile_func_enter']
            if name != 'fiber_panic':
                hooks.append('__cyg_profile_func_exit')
        refs = [dict(CompilerHook=True, CompilerCounter=False, OriginalHookTransferValidated=True,
            Target=dict(name=hook)) for hook in hooks]
        rows.append(dict(Name=name, Symbol=dict(name=name), BodySha256=sha(name.encode('ascii')),
            InstructionCount=4, References=refs, MappedData=[], DirectCompilerEffects=len(refs),
            AnnotationMutant=name == mutation))
    return dict(Status='CONTEXT-LTO-ANNOTATION-MUTANT-DETECTED' if mutation else
        'CONTEXT-LTO-DIRECT-ATTRIBUTE-CHECKS-PASS',
        Scope='CM3_O2_LTO_CONTEXT_ATTRIBUTE_EFFECT_COMPONENT_ONLY', ObjectSha256=digest,
        ProtectedFunctions=len(names), RequiredCellCount=0, RootEvidence=rows, Undefined=[],
        UnresolvedAttribution=[], AllProtectedBodiesClean=mutation is None,
        CompiledAnnotationMutantDetected=mutation is not None,
        StressFamiliesActivated=group == 'stress-unprotected', ThreadSectionValidated=not stress,
        OrdinaryColdActivityValidated=not stress, ColdInlineAttributionValidated=True,
        **dict.fromkeys(('TransitiveProtection', 'FullABI', 'FullIRSemantics', 'FullInstructionSemantics',
            'FullAttributeEquivalence', 'CPUExecution', 'BoardExecution', 'GlobalQualification'), False))


def fixture(root):
    compiled, lowered, controls = [], [], []
    source_root = root / 'seed/source'
    flags = P.isolated_flags(original_flags(source_root), source_root) + list(A.HOSTILE_FLAGS)
    sequence = [('positive', i) for i in range(3)]
    sequence += [(name, i) for i, name in enumerate(S.LOWERS[1:4])]
    sequence += [(name, 0) for name in S.LOWERS[4:]]
    for (group, index), start in zip(sequence, COMPILE_STARTS):
        name = 'stress.c' if group.startswith('stress-') else S.COMMON[index]
        source = (source_root if group == 'positive' else root / 'private' / group) / name
        obj = root / 'ir' / group / (Path(name).stem + '.o')
        source_hash, obj_hash = sha(str(source).encode('ascii')), sha(str(obj).encode('ascii'))
        deps = [dict(Path=str(source), Sha256=source_hash)]
        compiled.append(dict(Group=group, Role=S.ROLES[index], TemplateIndex=index,
            Source=str(source), SourceSha256=source_hash, Object=str(obj), ObjectSha256=obj_hash,
            CompileFlags=list(flags), OriginalCompileFlags=original_flags(source_root),
            CompileDependenciesVerified=True, CpuFreeIncludes=True, RawIRIdentityClaim=False,
            SourceToMachineSemanticProof=False, CommandIndices=list(range(start, start + 4)),
            DiscoveryDependencies=copy.deepcopy(deps), Dependencies=deps,
            SlimIR=dict(Object=str(obj), Sha256=obj_hash, SlimIR=True)))
    positive = [dict(Path=row['Object'], Sha256=row['ObjectSha256']) for row in compiled[:3]]
    for index, (group, start) in enumerate(zip(S.LOWERS, LOWER_STARTS)):
        inputs = copy.deepcopy(positive)
        if group in S.MUTANTS:
            row = compiled[index + 2]
            inputs[index - 1] = dict(Path=row['Object'], Sha256=row['ObjectSha256'])
        elif group.startswith('stress-'):
            row = compiled[index + 2]
            inputs = [dict(Path=row['Object'], Sha256=row['ObjectSha256'])]
        obj = root / 'lowered' / group / 'aggregate.o'
        machine = Path(str(obj) + '.ltrans0.ltrans.o')
        obj_hash, machine_hash = sha(str(obj).encode('ascii')), sha(str(machine).encode('ascii'))
        execution = dict(CompilerReportedWorkerExecutionVerified=True, OsProcessTraceVerified=False,
            TranscriptSha256=sha(('synthetic transcript ' + group).encode('ascii')),
            WorkerInvocations=[dict(Stage=marker, Executable='synthetic/lto1.exe',
                ExecutableSha256=sha(b'synthetic lto1'), ResponseSha256=sha(marker.encode('ascii')),
                Argv=['synthetic/lto1.exe', marker, *A.HOSTILE_FLAGS]) for marker in ('-fwpa', '-fltrans')],
            Assembler=dict(ExecutableSha256=sha(b'synthetic assembler'), Argv=['synthetic/as.exe']))
        mutation = A.STRESS if group == 'stress-unprotected' else S.MUTANTS.get(group)
        lowered.append(dict(Group=group, Object=str(obj), ObjectSha256=obj_hash, Inputs=inputs,
            Disassembly=str(obj.with_suffix('.dis')), DisassemblySha256=sha(b'synthetic disassembly'),
            Mutation=mutation, Stress=group.startswith('stress-'), CommandIndices=[start, start + 1],
            ActualWorker=dict(ActualHostileOptionsVerified=True, RuntimeLibraryProvided=False,
                Machine=str(machine), MachineSha256=machine_hash, WpaInputs=copy.deepcopy(inputs),
                DriverSpecsSha256=sha(b'synthetic specs'), Execution=execution),
            Effects=effects(group, obj_hash), WorkerEffects=effects(group, machine_hash),
            OriginalProtectedPredicateRejected=mutation is not None,
            WorkerProtectedPredicateRejected=mutation is not None))
    for index, role in enumerate(S.ROLES):
        controls.append(dict(Role=role, Function=S.MUTANTS['mutant-' + role], Detected=True,
            OriginalProtectedPredicateRejected=True, ReplacedIRRole=role,
            UnchangedIR=[row['Path'] for i, row in enumerate(positive) if i != index],
            Edits=[dict(Synthetic=True, Role=role)]))
    stress = A.stress_sources()
    hashes = {row['Source']: row['SourceSha256'] for row in compiled}
    return dict(Status=S.PASS, Scope=S.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        Error=None, PrimaryError=None, ClosingErrors=[], NativeCommandsReconstructed=66,
        ReferenceCommandsReconstructed=41, RequiredCellCount=2774, RequiredCellsSatisfied=0,
        BacklogCount=26, ScopeBacklog=['synthetic backlog %02d' % i for i in range(26)],
        FreshLinksExecuted=0, HostileCommonCompilations=8, ActualLoweringsExecuted=6,
        Commands=commands(), CommandsSha256=sha(encoded(commands())), Compilations=compiled,
        Lowerings=lowered, AnnotationControls=controls,
        InputHashes=hashes, InputPhysicalIdentities={path: [1, i + 1, 1, 10] for i, path in enumerate(hashes)},
        ClosingFilesVerified=len(hashes), WorkerPathAdapter=copy.deepcopy(S.PATH_ADAPTER),
        SourceAnnotations=dict(ProtectedDefinitions=14, ProtectedDeclarations=14,
            Records=[dict(Synthetic=True, Index=i) for i in range(28)]),
        DriverAdapter=dict(OnlyRemovedBytes='-lgcov', InstrumentationCounterFlagsAdded=False,
            OriginalSha256=sha(b'synthetic original specs'), AdaptedSha256=sha(b'synthetic specs')),
        PairedStress=dict(Function=stress['Function'], RequiredFamilies=stress['RequiredFamilies'],
            OnlyDifference=stress['OnlyDifference'], ProtectedSha256=sha(stress['Protected']),
            UnprotectedSha256=sha(stress['Unprotected'])),
        _WorkerChecks={row['Group']: dict(Validated=U.worker_evidence_pass(row['ActualWorker']),
            EvidenceSha256=S.evidence_hash(row['ActualWorker'])) for row in lowered},
        _EffectChecks={row['Group']: dict(Validated=(U.effects_pass(row['Effects'], row['Group'], row['ObjectSha256'])
            and U.effects_pass(row['WorkerEffects'], row['Group'], row['ActualWorker']['MachineSha256'])),
            EvidenceSha256=S.evidence_hash([row['Effects'], row['WorkerEffects']])) for row in lowered},
        **dict.fromkeys(S.PHASES, True), **dict.fromkeys(S.NONCLAIMS, False))


class HostTests(unittest.TestCase):
    def setUp(self):
        self.root = HOST_ROOT / self._testMethodName
        self.root.mkdir()

    def note(self, name, value):
        (self.root / (name + '.json')).write_bytes(encoded(value))

    def revoked(self, report):
        self.assertEqual(report['Status'], 'FAIL')
        for field in (*S.PHASES, 'FrozenEvidenceRecordsValidated'):
            self.assertIs(report[field], False, field)

    def rejected(self, value):
        self.assertFalse(S.succeeded(value))
        with self.assertRaises((ValueError, TypeError, KeyError, IndexError)):
            S.require_report(value)

    def guard(self):
        # Distinguish the driver's phase guard from this harness's outer safety net.
        self.assertIsNot(subprocess.Popen, SAFETY_POPEN)
        self.assertIsNot(os.system, SAFETY_SYSTEM)
        self.assertIsInstance(subprocess.Popen, Mock)
        self.assertIsInstance(os.system, Mock)
        with self.assertRaises(AssertionError):
            subprocess.Popen(['NEVER_EXECUTE_SYNTHETIC'])
        with self.assertRaises(AssertionError):
            os.system('NEVER_EXECUTE_SYNTHETIC')

    def test_exact_command_plan_and_literal_terminal_types(self):
        self.assertEqual(S.command_plan(), U.command_plan())
        self.assertEqual(len(S.command_plan()), 45)
        good = commands()
        self.assertTrue(S.commands_pass(good))
        variants = [good[:-1], good + [good[0]], list(reversed(good)), tuple(good)]
        for field, value in (('Exit', False), ('ExpectedExit', 0.0), ('State', 'RUNNING'),
                ('Status', 'EXPECTED-NONZERO'), ('TimedOut', 0), ('JournalErrors', ['late writer'])):
            rows = copy.deepcopy(good)
            rows[15][field] = value
            variants.append(rows)
        for rows in variants:
            self.assertFalse(S.commands_pass(rows))
        self.note('plan', list(S.command_plan()))

    def test_archive_report_phases_nonclaims_and_no_inherited_verdict(self):
        good = fixture(self.root)
        before = encoded(good)
        forbidden = Mock(side_effect=AssertionError('historical direct verdict forbidden'))
        with patch.object(U, 'succeeded', forbidden), patch.object(U, 'run', forbidden), \
                patch.object(U, 'prepare', forbidden), patch.object(U, 'suite_type', forbidden), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('report predicate reads files')):
            S.require_report(good)
            self.assertTrue(S.succeeded(good))
        forbidden.assert_not_called()
        self.assertEqual(before, encoded(good))
        variants = [('Status', U.PASS), ('Linkage', 'direct'), ('Scope', U.SCOPE),
            ('HostileCommonCompilations', True), ('ActualLoweringsExecuted', 6.0),
            ('RequiredCellsSatisfied', False), ('ClosingFilesVerified', len(good['InputHashes']) - 1),
            ('WorkerPathAdapter', {}), ('SourceAnnotations', {}), ('PairedStress', {}),
            ('Error', 'late writer failure'), ('PrimaryError', 'earlier error')]
        variants += [(field, False) for field in S.PHASES]
        variants += [(field, True) for field in S.NONCLAIMS]
        for field, value in variants:
            with self.subTest(field=field):
                self.rejected(dict(good, **{field: value}))
        self.note('good-modeled-report', good)

    def test_source_index_group_inputs_order_and_control_binding(self):
        good = fixture(self.root)
        cases = [
            (('Compilations', 0, 'TemplateIndex'), False),
            (('Compilations', 3, 'TemplateIndex'), 1),
            (('Compilations', 4, 'Role'), 'engine'),
            (('Compilations', 4, 'Group'), 'mutant-engine'),
            (('Compilations', 6, 'CommandIndices'), [32, 33, 34, 35]),
            (('Compilations', 1, 'SlimIR', 'Object'), 'foreign.o'),
            (('Compilations', 2, 'DiscoveryDependencies'), []),
            (('Lowerings', 2, 'Inputs'), good['Lowerings'][1]['Inputs']),
            (('Lowerings', 1, 'ActualWorker', 'WpaInputs'), good['Lowerings'][0]['Inputs']),
            (('Lowerings', 5, 'CommandIndices'), [42, 43]),
            (('Lowerings', 3, 'WorkerProtectedPredicateRejected'), False),
            (('Lowerings', 0, 'ActualWorker', 'Machine'), good['Lowerings'][1]['ActualWorker']['Machine']),
            (('AnnotationControls', 1, 'Function'), S.MUTANTS['mutant-engine']),
            (('AnnotationControls', 0, 'UnchangedIR'), []),
            (('AnnotationControls', 2, 'ReplacedIRRole'), 'engine'),
            (('AnnotationControls', 2, 'Detected'), 1),
        ]
        for route, bad in cases:
            value = copy.deepcopy(good)
            node = value
            for key in route[:-1]:
                node = node[key]
            node[route[-1]] = copy.deepcopy(bad)
            with self.subTest(route=route):
                self.rejected(value)
        for name in ('Compilations', 'Lowerings', 'AnnotationControls'):
            self.rejected(dict(good, **{name: list(reversed(good[name]))}))
        value = copy.deepcopy(good)
        value['Lowerings'][0]['Inputs'].reverse()
        self.rejected(value)
        for counter in ('-O0', '-fno-instrument-functions', '-fno-stack-protector', '-fno-profile-arcs',
                '-fno-test-coverage', '-fno-sanitize=undefined', '-fno-lto'):
            value = copy.deepcopy(good)
            value['Compilations'][0]['CompileFlags'].insert(0, counter)
            self.rejected(value)
        self.note('mutated-routes', [list(route) for route, _ in cases])

    def test_stale_worker_and_effect_cache_cannot_attest_changed_evidence(self):
        good = fixture(self.root)
        for key in ('_WorkerChecks', '_EffectChecks'):
            for bad in (True, dict(Validated=1, EvidenceSha256='A' * 64),
                    dict(Validated=True, EvidenceSha256='B' * 64)):
                value = copy.deepcopy(good)
                value[key]['positive'] = bad
                self.rejected(value)
            value = copy.deepcopy(good)
            value[key]['foreign-group'] = value[key]['positive']
            self.rejected(value)
        for field in ('Effects', 'WorkerEffects'):
            value = copy.deepcopy(good)
            value['Lowerings'][0][field]['RootEvidence'][0]['InstructionCount'] += 1
            self.rejected(value)
        value = copy.deepcopy(good)
        value['Lowerings'][2]['ActualWorker']['Execution']['WorkerInvocations'][0]['Argv'].append('-O0')
        self.rejected(value)
        self.note('stale-worker-report', value)

    def test_actual_utility_compile_vectors_source_bytes_and_dependencies(self):
        root, output = self.root / 'seed/source', self.root / 'output'
        source = root / S.COMMON[1]
        source.parent.mkdir(parents=True)
        raw = b'SYNTHETIC SOURCE NOT COMPILED\n'
        source.write_bytes(raw)
        flags = original_flags(root)
        events, reads = [], []
        def read(path, expected=None):
            self.assertEqual(Path(path), source)
            data = source.read_bytes()
            if expected is not None and sha(data) != expected:
                raise ValueError('synthetic source hash drift')
            reads.append([str(path), expected])
            return data
        suite = SimpleNamespace(base=root.parent, output=output, commands=[], report=dict(Compilations=[]),
            modules=dict(probes=P, attributes=SimpleNamespace(HOSTILE_FLAGS=A.HOSTILE_FLAGS,
                inspect_ir_undefined=Mock(return_value=dict(UndefinedValidated=True)))),
            sources=[dict(ActualCompileDependencies=[]) for _ in range(3)], source=lambda i: dict(CompileFlags=flags),
            tools=dict(gcc=self.root / 'NEVER_EXECUTE_gcc.exe'), watch=SimpleNamespace(read=read),
            api=SimpleNamespace(checked_path=Path), native=SimpleNamespace(
                read_dependencies=lambda path: [str(source)], require_compile_dependencies=lambda a, b: self.assertEqual(a, b)),
            record_output=lambda path, **kwargs: dict(Sha256=sha(b'SYNTHETIC IR')),
            inspect_ir=lambda path: dict(SlimIR=True), _undefined=lambda path, name: ([], []))
        def command(argv, label):
            events.append(dict(Argv=argv, Label=label))
            suite.commands.append(dict(Label=label))
            return SimpleNamespace(stdout=b'', stderr=b'')
        suite.command = command
        U.compile_ir(suite, 'positive', 1, root, {S.COMMON[1]: raw})
        expected = P.isolated_flags(flags, root) + list(A.HOSTILE_FLAGS)
        for event in events:
            self.assertEqual(event['Argv'][1:1 + len(expected)], expected)
            self.assertEqual(event['Argv'].count(str(source)), 1)
            for flag in A.HOSTILE_FLAGS:
                self.assertEqual(event['Argv'].count(flag), 1)
        self.assertIn('-M', events[0]['Argv'])
        self.assertIn('-MD', events[1]['Argv'])
        self.assertIn('-c', events[1]['Argv'])
        row = suite.report['Compilations'][0]
        self.assertEqual((row['TemplateIndex'], row['Role'], row['SourceSha256']), (1, 'state', sha(raw)))
        self.assertEqual(row['CompileFlags'], expected)
        source.write_bytes(b'INTENTIONAL SYNTHETIC DRIFT\n')
        with self.assertRaisesRegex(ValueError, 'source hash drift'):
            U.compile_ir(suite, 'positive', 1, root, {S.COMMON[1]: raw})
        self.assertEqual(len(events), 2)
        self.note('compile-vectors', dict(Events=events, SourceReads=reads, Report=row))

    def test_worker_facades_delegate_without_mutating_admitted_authority(self):
        token, other = object(), object()
        base = SimpleNamespace(stable=Mock(return_value=token), untouched=other)
        original = SimpleNamespace(base=base, watch=object(), modules=object(), close=Mock(), buffers={})
        base_state, admitted_state = dict(vars(base)), dict(vars(original))
        facade = S.WorkerAdmissionFacade(original)
        self.assertIs(facade.original, original)
        self.assertIs(facade.base.original, base)
        self.assertIs(facade.base.stable_path('unresolved/synthetic'), token)
        base.stable.assert_called_once_with('unresolved/synthetic')
        for field in ('watch', 'modules', 'buffers', 'close'):
            self.assertIs(getattr(facade, field), getattr(original, field))
        facade.close()
        original.close.assert_called_once_with()
        self.assertIs(facade.base.untouched, other)
        self.assertEqual(vars(base), base_state)
        self.assertEqual(vars(original), admitted_state)
        self.assertFalse(hasattr(base, 'stable_path'))
        base.stable.side_effect = ValueError('lexical rejection propagated')
        with self.assertRaisesRegex(ValueError, 'lexical rejection'):
            facade.base.stable_path('../rejected')
        self.note('adapter', S.PATH_ADAPTER)

    def test_saved_worker_arguments_six_flags_and_exact_ordered_ir_chain(self):
        lowered = self.root / 'aggregate.o'
        specs = self.root / 'owned.specs'
        objects = [self.root / ('input-%d.o' % i) for i in range(3)]
        prefix = str(lowered)
        intermediate, machine = Path(prefix + '.ltrans0.o'), Path(prefix + '.ltrans0.ltrans.o')
        lto, assembler = self.root / 'bin/lto1.exe', self.root / 'bin/as.exe'
        def arguments(values):
            return ('\n'.join(value.replace('\\', '\\\\') for value in values) + '\n').encode('ascii')
        options = [*A.HOSTILE_FLAGS, '-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2',
            '-flto-partition=one', '-nostdlib', '-r', '-flinker-output=nolto-rel', '-specs=' + str(specs)]
        wpa, ltrans = Path(prefix + '.ltrans_args'), Path(prefix + '.ltrans0.ltrans_args')
        wpa_response, ltrans_response = Path(prefix + '.wpa.args.0'), Path(prefix + '.ltrans0.ltrans.args.0')
        raw = {specs: b'SYNTHETIC SPECS\n', intermediate: b'SYNTHETIC INTERMEDIATE NOT IR\n',
            machine: b'SYNTHETIC MACHINE NOT ELF\n', lto: b'NEVER EXECUTE LTO1\n',
            assembler: b'NEVER EXECUTE ASSEMBLER\n',
            wpa: arguments(options + ['-fwpa', *(str(path) for path in objects)]),
            ltrans: arguments(options + ['-fltrans', '-o', str(machine), str(intermediate)]),
            wpa_response: arguments([str(path) for path in objects]),
            ltrans_response: arguments([str(intermediate)]),
            Path(prefix + '.ltrans.out'): ('0\n' + str(intermediate) + '\n').encode('ascii')}
        raw.update({path: ('SYNTHETIC IR %d\n' % i).encode('ascii') for i, path in enumerate(objects)})
        def read(path, expected=None):
            data = raw[Path(path)]
            if expected is not None:
                self.assertEqual(sha(data), expected)
            return data
        base = SimpleNamespace(stable=Mock(side_effect=Path))
        admitted = SimpleNamespace(base=base, watch=object(), close=Mock())
        suite = SimpleNamespace(modules=dict(attributes=A), admitted=S.WorkerAdmissionFacade(admitted),
            api=SimpleNamespace(checked_path=Path), watch=SimpleNamespace(read=read),
            transport=SimpleNamespace(require_elf32le=Mock(return_value=dict(SyntheticOnly=True))),
            result=dict(ResolvedWorkers={name: dict(Path=str(path), Sha256=sha(raw[path]))
                for name, path in (('lto1', lto), ('as', assembler))}))
        diagnostic = (' ' + str(lto) + ' ' + ' '.join(A.HOSTILE_FLAGS) + ' -fwpa @' + str(wpa_response) + '\n'
            + ' ' + str(lto) + ' ' + ' '.join(A.HOSTILE_FLAGS) + ' -fltrans -o ' + prefix
            + '.ltrans0.ltrans.s @' + str(ltrans_response) + '\n'
            + ' ' + str(assembler) + ' -o ' + str(machine) + ' ' + prefix + '.ltrans0.ltrans.s\n').encode('ascii')
        actual, proof = U.worker_chain(suite, lowered, objects, specs, diagnostic)
        self.assertEqual(actual, machine)
        self.assertEqual(proof['WpaInputs'], [dict(Path=str(path), Sha256=sha(raw[path])) for path in objects])
        self.assertEqual(base.stable.call_count, 3)
        self.assertFalse(hasattr(base, 'stable_path'))
        self.assertTrue(U.worker_evidence_pass(proof))
        for flag in A.HOSTILE_FLAGS:
            with self.subTest(missing=flag):
                original = raw[ltrans]
                raw[ltrans] = arguments([arg for arg in U.argument_lines(original) if arg != flag])
                with self.assertRaises(ValueError):
                    U.worker_chain(suite, lowered, objects, specs, diagnostic)
                raw[ltrans] = original
                with self.assertRaises(ValueError):
                    U.worker_chain(suite, lowered, objects, specs,
                        diagnostic.replace(flag.encode('ascii') + b' ', b'', 1))
        original = raw[wpa_response]
        raw[wpa_response] = arguments([str(path) for path in reversed(objects)])
        with self.assertRaisesRegex(ValueError, 'ordered IR cohort'):
            U.worker_chain(suite, lowered, objects, specs, diagnostic)
        raw[wpa_response] = original
        raw[ltrans_response] = arguments([str(objects[0])])
        with self.assertRaisesRegex(ValueError, 'LTRANS input response'):
            U.worker_chain(suite, lowered, objects, specs, diagnostic)
        self.note('worker-chain', proof)

    def test_source_buffers_require_authority_and_private_copy_namespace_is_fresh(self):
        root = self.root / 'seed/source'
        names = (*S.COMMON, 'tools/runtime_sources.json', 'context/private_header.h')
        raw = {name: ('SYNTHETIC BUFFER ' + name + '\n').encode('ascii') for name in names}
        reads = []
        def read(path, expected):
            relative = Path(path).relative_to(root).as_posix()
            if sha(raw[relative]) != expected:
                raise ValueError('synthetic bound source changed')
            reads.append(relative)
            return raw[relative]
        suite = SimpleNamespace(base=root.parent, output=self.root / 'output',
            modules=dict(ownership=SimpleNamespace(REQUIRED_SOURCES=names[:-1])),
            sources=[dict(ActualCompileDependencies=[
                dict(Path=str(root / 'context/private_header.h')),
                dict(Path=str(root / 'tools/fixtures/classic_final_image/main.h'))]) for _ in range(3)],
            bundle=dict(Artifacts={'source/' + name: sha(data) for name, data in raw.items()}),
            watch=SimpleNamespace(read=read))
        def write(name, data):
            target = suite.output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            return target
        suite.write_input = write
        buffers = U.source_buffers(suite)
        self.assertEqual(buffers, raw)
        self.assertEqual(reads, sorted(raw))
        copied = U.copy_sources(suite, 'mutant-state', buffers)
        for name, data in raw.items():
            self.assertEqual((copied / name).read_bytes(), data)
        with self.assertRaisesRegex(ValueError, 'fresh private source namespace'):
            U.copy_sources(suite, 'mutant-state', buffers)
        del suite.bundle['Artifacts']['source/context/private_header.h']
        with self.assertRaisesRegex(ValueError, 'source-copy authority'):
            U.source_buffers(suite)
        self.note('bound-source-copies', dict(SourceHashes={name: sha(data) for name, data in buffers.items()},
            CopiedRoot=str(copied), ReadOrder=reads))

    def make_suite(self, name):
        owner = self
        class Base:
            def finish(self, *args):
                raise AssertionError('inherited verdict/finalizer forbidden')
            def _failure(self, error):
                message = type(error).__name__ + ': ' + str(error)
                self.report['PrimaryError'] = self.report.get('PrimaryError') or message
                self.report['Error'] = self.report.get('Error') or message
            def _save(self, name, value):
                raw = encoded(value)
                (self.output / name).write_bytes(raw)
                self.expected[name] = sha(raw)
            def _verify_outputs(self):
                for name, digest in self.expected.items():
                    if sha((self.output / name).read_bytes()) != digest:
                        raise ValueError('synthetic output drift: ' + name)
        suite = object.__new__(S.suite_type(Base))
        suite.output = self.root / name
        suite.output.mkdir()
        suite.output_identity = tuple(identity(suite.output)[:2])
        suite.report = fixture(suite.output)
        suite.commands, suite.expected = suite.report['Commands'], {}
        suite.api = SimpleNamespace(checked_path=lambda value, **kwargs: Path(value))
        suite.watch = SimpleNamespace(hashes={Path(path): digest for path, digest in suite.report['InputHashes'].items()})
        suite.admitted = SimpleNamespace(close=Mock(side_effect=self.guard),
            outer_watch=SimpleNamespace(identities={Path(path): value
                for path, value in suite.report['InputPhysicalIdentities'].items()}))
        def persist(target):
            owner.revoked(target.report)
            target._save('results.json', target.report)
            target._save('artifacts.json', dict(Artifacts={name: digest for name, digest in target.expected.items()
                if name != 'artifacts.json'}))
        def recover(target, error):
            with patch.object(REC, 'persist_failure', side_effect=persist):
                REC.revoke_failure(target, error)
        recovery = SimpleNamespace(revoke_failure=recover)
        suite.modules = dict(links=L, recovery=recovery)
        suite.verify_objects = Mock(side_effect=self.guard)
        suite._started = suite._attributes_done = True
        suite._finished = False
        suite.command = Mock(side_effect=AssertionError('no tools during finalization/recovery'))
        suite._save('commands.json', suite.commands)
        return suite

    def test_finalization_late_writers_drift_and_original_output_identity(self):
        for mode in ('good', 'results-writer', 'manifest-writer', 'post-close-drift', 'output-identity'):
            with self.subTest(mode=mode):
                suite = self.make_suite(mode)
                writes, closes = [], []
                original = suite._save
                def saving(name, value):
                    self.guard()
                    writes.append(name)
                    if ((mode == 'results-writer' and name == 'results.json')
                            or (mode == 'manifest-writer' and name == 'artifacts.json')) and writes.count(name) == 1:
                        raise OSError('synthetic late ' + mode)
                    original(name, value)
                suite._save = saving
                def closing():
                    self.guard()
                    closes.append(True)
                    if mode == 'post-close-drift' and len(closes) == 2:
                        (suite.output / 'commands.json').write_bytes(b'{"SyntheticDrift": true}\n')
                suite.admitted.close = closing
                if mode == 'output-identity':
                    suite.output_identity = (suite.output_identity[0], suite.output_identity[1] + 1)
                result = suite.finish()
                if mode == 'good':
                    self.assertTrue(S.succeeded(result), result.get('PrimaryError'))
                    self.assertEqual(len(closes), 2)
                    receipt = (suite.output / 'results.json').read_bytes()
                    manifest = json.loads((suite.output / 'artifacts.json').read_bytes())['Artifacts']
                    self.assertEqual(manifest['results.json'], sha(receipt))
                    self.assertNotIn('artifacts.json', manifest)
                else:
                    self.revoked(result)
                    self.assertIsNotNone(result['PrimaryError'])
                    if mode != 'output-identity':
                        self.revoked(json.loads((suite.output / 'results.json').read_bytes()))
                suite.command.assert_not_called()
                self.note(mode, dict(Report=result, Writes=writes, Closes=len(closes)))

    def test_revoke_failure_preserves_primary_and_resists_restoring_throwing_hooks(self):
        for throwing in (False, True):
            suite = self.make_suite('hook-' + str(throwing))
            suite._started = False
            suite.report.update(PrimaryError='ValueError: first', Error='ValueError: first')
            def hook(error):
                suite.report.update(Status=S.PASS, **dict.fromkeys(S.PHASES, True))
                if throwing:
                    raise OSError('secondary hook error')
            suite._failure = hook
            with S.no_process('synthetic recovery test'):
                S.revoke_failure(suite, BrokenPipeError('secondary pipe error'))
            self.revoked(suite.report)
            self.assertIs(suite._failure, hook)
            self.assertEqual(suite.report['PrimaryError'], 'ValueError: first')
            self.assertEqual(bool(suite.report['ClosingErrors']), throwing)
            suite.command.assert_not_called()
            self.note('hook-' + str(throwing), suite.report)

    def test_prepare_pins_enrollment_and_no_process_before_mocked_admission(self):
        enrolled, loaded, constructed = {}, [], []
        admitted = SimpleNamespace(buffers={}, base=SimpleNamespace(stable=Path))
        admitted.watch = SimpleNamespace(read=lambda path, digest: enrolling(path, digest))
        admitted.close = self.guard
        def enrolling(path, digest):
            self.assertEqual(digest, sha(BUFFERS[path]))
            enrolled[path] = BUFFERS[path]
            return BUFFERS[path]
        class Original:
            admitted = None
            def finish(self):
                raise AssertionError('old finalizer forbidden')
        original = Original()
        original.admitted = admitted
        def preparing(args):
            self.guard()
            return original, dict(SharedIdentity=original)
        def loading(name, path, raw):
            self.guard()
            self.assertEqual(raw, BUFFERS[path])
            loaded.append(str(path))
            if path == ROOT / S.PINS['links'][0]:
                return SimpleNamespace(prepare=preparing)
            self.assertIn(path, admitted.buffers)
            if path == ROOT / S.PINS['utils'][0]:
                return U
            if path == ROOT / S.PINS['attributes'][0]:
                return A
            return SimpleNamespace()
        def factory(base):
            self.assertIs(base, Original)
            def construct(args, actual, modules, buffers):
                self.guard()
                self.assertIsInstance(actual, S.WorkerAdmissionFacade)
                self.assertIs(actual.original, admitted)
                self.assertIs(actual.watch, admitted.watch)
                self.assertIs(actual.buffers, admitted.buffers)
                self.assertEqual(enrolled, buffers)
                self.assertEqual(admitted.buffers, buffers)
                constructed.append(True)
                return original
            return construct
        with patch.object(S, 'load', side_effect=loading), patch.object(S, 'suite_type', side_effect=factory):
            returned, modules = S.prepare(SimpleNamespace())
        self.assertIs(returned, original)
        self.assertIs(modules['SharedIdentity'], original)
        self.assertEqual(constructed, [True])
        self.assertEqual(set(enrolled), {ROOT / row[0] for row in S.PINS.values()} | {SUBJECT, HERE / 'CONTRACT.md'})
        changed = dict(S.PINS)
        relative, digest = changed['utils']
        changed['utils'] = (relative, ('0' if digest[0] != '0' else '1') + digest[1:])
        with patch.object(S, 'PINS', changed), patch.object(S, 'load') as loader:
            with self.assertRaisesRegex(ValueError, 'helper hash'):
                S.prepare(SimpleNamespace())
            loader.assert_not_called()
        self.note('enrolled', {str(path): sha(raw) for path, raw in enrolled.items()})

    def modeled_run(self, name, fail=None):
        suite = self.make_suite(name)
        model = copy.deepcopy(suite.report)
        if fail == 'invalid-worker-evidence':
            model['Lowerings'][0]['ActualWorker']['ActualHostileOptionsVerified'] = False
        suite.report.update(Compilations=[], Lowerings=[], AnnotationControls=[], _WorkerChecks={}, _EffectChecks={})
        suite.report.update(dict.fromkeys(S.PHASES, False))
        suite._attributes_done = False
        suite.commands = []
        suite.admitted.close = Mock()
        events, compile_calls, lower_calls, reader_roles = [], [], [], []
        suite.base = suite.output / 'seed'
        suite.tools = dict(gcc=suite.output / 'NEVER_EXECUTE_gcc.exe')
        suite.start = lambda: None
        sources = {name: ('SYNTHETIC ' + name + '\n').encode('ascii') for name in S.COMMON}
        def checkpoint(phase):
            if phase == fail:
                raise ValueError('synthetic phase failure: ' + phase)
        def add(labels):
            for label in labels:
                checkpoint(label)
                events.append(label)
                suite.commands.append(copy.deepcopy(commands()[len(suite.commands)]))
                self.assertEqual(suite.commands[-1]['Label'], label)
        def command(argv, label):
            add([label])
            return SimpleNamespace(stdout=b'SYNTHETIC SPECS\n', stderr=b'')
        suite.command = command
        def write(name, raw):
            checkpoint(name)
            target = suite.output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            return target
        suite.write_input = write
        def compile_ir(actual, group, index, root, buffers, *, stress=False):
            self.assertIs(actual, suite)
            checkpoint('compile ' + group)
            row = copy.deepcopy(model['Compilations'][len(compile_calls)])
            self.assertEqual((group, index), (row['Group'], row['TemplateIndex']))
            relative = 'stress.c' if stress else S.COMMON[index]
            self.assertIn(relative, buffers)
            self.assertEqual(root, suite.base / 'source' if group == 'positive' else suite.output / 'private' / group)
            compile_calls.append([group, index, str(root), stress])
            add([commands()[i]['Label'] for i in row['CommandIndices']])
            suite.report['Compilations'].append(row)
            return Path(row['Object'])
        def lower(actual, group, objects, specs, *, mutation=None, stress=False):
            self.assertIs(actual, suite)
            checkpoint('lower ' + group)
            row = copy.deepcopy(model['Lowerings'][len(lower_calls)])
            self.assertEqual([str(path) for path in objects], [item['Path'] for item in row['Inputs']])
            self.assertEqual((group, mutation, stress), (row['Group'], row['Mutation'], row['Stress']))
            lower_calls.append([group, [str(path) for path in objects], mutation, stress])
            add([commands()[i]['Label'] for i in row['CommandIndices']])
            for field in ('Effects', 'WorkerEffects', 'OriginalProtectedPredicateRejected', 'WorkerProtectedPredicateRejected'):
                row.pop(field)
            suite.report['Lowerings'].append(row)
            return row
        class Rejected(ValueError):
            pass
        images = {Path(row[key] if key == 'Object' else row['ActualWorker']['Machine']): (row, key)
            for row in model['Lowerings'] for key in ('Object', 'Machine')}
        def inspect(image, core, *, mutation=None, stress=False):
            row, key = images[image]
            checkpoint('effects ' + row['Group'])
            if row['Mutation'] is not None and mutation is None:
                if fail == 'accepted-worker-mutant' and key == 'Machine':
                    return copy.deepcopy(row['WorkerEffects'])
                raise Rejected('synthetic intended protected-predicate rejection')
            self.assertEqual((mutation, stress), (row['Mutation'], row['Stress']))
            result = copy.deepcopy(row['Effects' if key == 'Object' else 'WorkerEffects'])
            if fail == 'imported-direct-leaf-status':
                result['Status'] = U.PASS
            if fail == 'invalid-effect-evidence':
                result['RootEvidence'][0]['DirectCompilerEffects'] = 999
            return result
        @contextlib.contextmanager
        def reader(actual, paths):
            self.assertIs(actual, suite)
            self.assertEqual(len(paths), 12)
            self.assertEqual(len(set(paths)), 12)
            self.assertEqual(set(paths), set(images))
            reader_roles.extend(str(path) for path in paths)
            checkpoint('reader')
            with S.no_process('synthetic immutable reader'):
                self.guard()
                yield SimpleNamespace(_ELF=lambda path, kind: path), SimpleNamespace(executed=[])
        def ownership(buffers):
            checkpoint('ownership')
            self.assertEqual(buffers, sources)
            return dict(SyntheticOnly=True)
        def annotations(buffers):
            checkpoint('annotations')
            self.assertEqual(buffers, sources)
            return copy.deepcopy(model['SourceAnnotations'])
        attrs = SimpleNamespace(Rejected=Rejected, STRESS=A.STRESS, inspect_lowered=inspect,
            inspect_sources=annotations, stress_sources=A.stress_sources,
            adapt_specs=lambda raw: dict(model['DriverAdapter'], Specs=b'SYNTHETIC ADAPTED SPECS\n'),
            annotation_mutant=lambda role, buffers: dict(Sources=dict(buffers),
                Function=S.MUTANTS['mutant-' + role], Edits=[dict(Synthetic=True)]))
        utils = SimpleNamespace(source_buffers=lambda actual: sources, compile_ir=compile_ir, lower=lower,
            copy_sources=lambda actual, group, buffers: suite.output / 'private' / group,
            worker_evidence_pass=U.worker_evidence_pass, effects_pass=U.effects_pass)
        modules = dict(suite.modules, utils=utils, attributes=attrs,
            ownership=SimpleNamespace(REQUIRED_SOURCES=S.COMMON, validate_common_sources=ownership),
            links=SimpleNamespace(immutable_reader=reader, revoke_failure=L.revoke_failure))
        suite.modules = modules
        result = S.run(suite, modules)
        self.note(name, dict(Report=result, Events=events, Compiles=compile_calls,
            Lowers=lower_calls, ReaderRoles=reader_roles))
        return result, events, compile_calls, lower_calls

    def test_full_mocked_run_eight_ir_six_lowers_and_own_immutable_machines(self):
        forbidden = Mock(side_effect=AssertionError('old direct admission/run/verdict forbidden'))
        with patch.object(U, 'prepare', forbidden), patch.object(U, 'run', forbidden), \
                patch.object(U, 'succeeded', forbidden), patch.object(U, 'suite_type', forbidden):
            report, events, compiled, lowered = self.modeled_run('complete')
        self.assertTrue(S.succeeded(report), report.get('PrimaryError'))
        self.assertEqual(events, list(U.command_plan()))
        self.assertEqual((len(compiled), len(lowered)), (8, 6))
        forbidden.assert_not_called()
        rejected_cases = (
            ('invalid-worker-evidence', 'frozen low-level worker/effect checks'),
            ('invalid-effect-evidence', 'frozen low-level worker/effect checks'),
            ('accepted-worker-mutant', 'rejects both actual intended mutants'),
            ('imported-direct-leaf-status', 'explicit frozen bounded leaf status'),
        )
        for mode, expected in rejected_cases:
            with self.subTest(mode=mode):
                report, _, _, _ = self.modeled_run(mode, fail=mode)
                self.revoked(report)
                self.assertIn(expected, report['PrimaryError'])

    def test_run_phase_failures_revoke_without_retries(self):
        for index, phase in enumerate(('ownership', 'annotations', 'driver/no-auto-gcov.specs',
                'compile positive', 'lower positive', 'compile mutant-state', 'lower stress-unprotected',
                'reader', 'effects mutant-panic')):
            with self.subTest(phase=phase):
                report, events, _, _ = self.modeled_run('phase-%02d' % index, phase)
                self.revoked(report)
                self.assertIn('synthetic phase failure: ' + phase, report['PrimaryError'])
                self.assertEqual(events, list(U.command_plan()[:len(events)]))

    def test_cli_exact_arguments_completion_guard_and_flush_failure(self):
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'synthetic-' + name)]
        for bad in ([], argv[:-2], argv + ['--linkage', 'direct'], argv + ['--recipe', 'rescue']):
            with patch.object(S, 'prepare') as preparing, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(S.main(bad), 1)
                preparing.assert_not_called()
        suite = self.make_suite('cli')
        report = suite.report
        original = S.require_report
        def requiring(value):
            self.guard()
            original(value)
        with patch.object(S, 'prepare', return_value=(suite, suite.modules)), \
                patch.object(S, 'run', return_value=report), patch.object(S, 'require_report', side_effect=requiring), \
                contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(S.main(argv), 0)
        self.note('summary', json.loads(stream.getvalue()))
        def printing(*args, **kwargs):
            if kwargs.get('file') is sys.stderr:
                return
            self.guard()
            self.assertIs(kwargs.get('flush'), True)
            raise BrokenPipeError('synthetic summary flush error')
        with patch.object(S, 'prepare', return_value=(suite, suite.modules)), \
                patch.object(S, 'run', return_value=report), patch.object(S, 'print', side_effect=printing, create=True):
            self.assertEqual(S.main(argv), 1)
        self.revoked(report)
        self.assertIn('BrokenPipeError', report['PrimaryError'])
        self.note('summary-revoked', report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    temporary = [Path(value).resolve() for key in ('TEMP', 'TMP') if (value := os.environ.get(key))]
    if (not args.output_dir.is_absolute() or output.exists() or args.output_dir.is_symlink()
            or output.is_relative_to(ROOT) or ROOT.is_relative_to(output)
            or any(output.is_relative_to(path) for path in temporary)):
        parser.error('fresh absolute external non-TEMP retained output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized -I -S -B interpreter required')
    output.mkdir(parents=True, exist_ok=False)
    global HOST_ROOT, BUFFERS, S, U, A, P, L, REC, SAFETY_POPEN, SAFETY_SYSTEM
    HOST_ROOT = output / 'cases'
    HOST_ROOT.mkdir()
    log, result, failure = io.StringIO(), None, None
    source_records, opening = [], {}
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('host safety net: process forbidden')) as popen, \
                patch('os.system', side_effect=AssertionError('host safety net: shell forbidden')) as system, \
                contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            SAFETY_POPEN, SAFETY_SYSTEM = popen, system
            BUFFERS = {path: path.read_bytes() for path in (SUBJECT, Path(__file__).resolve(), HERE / 'CONTRACT.md')}
            own = BUFFERS[Path(__file__).resolve()]
            if not own.isascii() or b'\r' in own or not own.endswith(b'\n') or own.endswith(b'\n\n'):
                raise ValueError('host source must be ASCII LF with one EOF newline')
            S = load('_host_current_archive_attributes', SUBJECT)
            paths = {name: ROOT / row[0] for name, row in S.PINS.items()}
            paths.update({name: ROOT / relative for name, relative in SUPPORT.items()})
            for path in paths.values():
                if not path.is_relative_to(ROOT) or any(part in path.parts for part in
                        ('cm33f_secure_transfer_reference', 'm55_secure_closed_parity')):
                    raise ValueError('forbidden helper path')
                BUFFERS[path] = path.read_bytes()
            for relative, expected in S.PINS.values():
                if sha(BUFFERS[ROOT / relative]) != expected:
                    raise ValueError('fixed helper pin mismatch: ' + relative)
            U, A, P, L, REC = (load('_host_current_archive_attributes_' + name, paths[name])
                for name in ('utils', 'attributes', 'probes', 'links', 'recovery'))
            opening = {str(path): identity(path) for path in BUFFERS}
            for path, raw in sorted(BUFFERS.items()):
                target = output / 'source-buffers' / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                source_records.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(),
                    Sha256=sha(raw), Size=len(raw)))
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(HostTests)
            if suite.countTestCases() != EXPECTED_TESTS:
                raise ValueError('exact focused host method count required')
            result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    except BaseException:
        failure = traceback.format_exc()
        log.write(failure)
    (output / 'tests.log').write_bytes(log.getvalue().encode('ascii', errors='backslashreplace'))
    def inventory():
        return {path.relative_to(output).as_posix(): dict(Size=path.stat().st_size, Sha256=sha(path.read_bytes()))
            for path in sorted(output.rglob('*')) if path.is_file()
            and path.name not in ('host-results.json', 'fixture-manifest.json')}
    closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    closed = (bool(opening) and {str(path): sha(raw) for path, raw in BUFFERS.items()} == closing
        and opening == {str(path): identity(path) for path in BUFFERS})
    copied = bool(source_records) and all((output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])]
        for row in source_records)
    successful = (result is not None and result.wasSuccessful() and result.testsRun == EXPECTED_TESTS
        and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    good = successful and failure is None and closed and copied
    report = dict(Status='PASS' if good else 'FAIL', Scope='SYNTHETIC_CURRENT_ARCHIVE_ATTRIBUTE_DRIVER_ONLY',
        Tests=0 if result is None else result.testsRun, ExpectedTests=EXPECTED_TESTS,
        Failures=0 if result is None else len(result.failures), Errors=1 if failure else len(result.errors),
        HarnessError=failure, SourceBuffers=source_records, SourcePhysicalIdentities=opening,
        ClosingSourceHashes=closing, SourceClosureVerified=closed, SourceCopiesVerified=copied,
        CompilerInvocations=0, Admission=False, AdmissionMocked=True, ActualCaptureRead=False,
        ActualELFTested=False, ReaderMocked=True, CpuExecution=False, BoardExecution=False,
        Qualification=False, RequiredCellsSatisfied=0)
    (output / 'host-results.json').write_bytes(encoded(report))
    artifacts = inventory()
    artifacts['host-results.json'] = dict(Size=(output / 'host-results.json').stat().st_size,
        Sha256=sha((output / 'host-results.json').read_bytes()))
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', Artifacts=artifacts))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (inventory() != {name: value for name, value in artifacts.items() if name != 'host-results.json'}
            or any(path.read_bytes() != raw or identity(path) != opening[str(path)] for path, raw in BUFFERS.items())):
        raise ValueError('post-accounting source or fixture closure changed; evidence retained')
    print(json.dumps(dict(Status=report['Status'], Tests=report['Tests'], Failures=report['Failures'],
        Errors=report['Errors'], Receipt=str(output / 'host-results.json'),
        TestedDriverSha256=sha(BUFFERS[SUBJECT]), ManifestSha256=sha(manifest)), sort_keys=True), flush=True)
    return 0 if good else 1


if __name__ == '__main__':
    raise SystemExit(main())
