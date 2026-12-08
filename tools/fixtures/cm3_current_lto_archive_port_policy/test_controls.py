"""Retained synthetic host controls, never capture, compiler, ELF or board proof."""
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
MODULES = {}
S = U = None
SAFETY_POPEN = SAFETY_SYSTEM = None
EXPECTED_TESTS = 11
RAW = ('-finstrument-functions', '-fstack-protector-all', '-fprofile-arcs',
    '-ftest-coverage', '-fsanitize=undefined', '-fsanitize-coverage=trace-pc')
COUNTERS = ('-fno-instrument-functions', '-fno-stack-protector', '-fno-profile-arcs',
    '-fno-test-coverage', '-fno-sanitize=all', '-fno-sanitize-coverage=trace-pc', '-mgeneral-regs-only')
CLI_NAMES = ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
    'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
    'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir')
SUPPORT = {'recovery': ('tools/fixtures/cm3_lto_abi_controls/controls.py',
    '7984A228966FC17641BD83D23486DB7E50BC2B7E5BC12D70A712F6E83800F14F')}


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
    return [dict(Label=label, State='TERMINAL', Status='PASS', Exit=0, ExpectedExit=0,
        TimedOut=False, JournalErrors=[]) for label in S.command_plan()]


def original_flags(root):
    return ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto',
        '-fno-fat-lto-objects', '-ffreestanding', '-DFIBER_SCHEDULER_BASEPRI=16',
        '-I' + str(root / 'fiber/port/ARM_CM3'), '-I', str(root.parent / 'cmsis'),
        '-include', str(root / 'tools/fixtures/classic_final_image/main.h')]


def cache(value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
    return dict(Validated=True, EvidenceSha256=sha(raw))


def refresh_cache(report, role):
    row = report['FinalLink'] if role == 'final' else report['Lowerings'][S.GROUPS.index(role)]
    keys = ('ActualWorker', 'Effects', 'WorkerEffects', 'Disassembly', 'WorkerDisassembly')
    keys += ('TransferRoots', 'Sha256') if role == 'final' else ('ObjectSha256',)
    report['EvidenceChecks'][role] = cache({key: row[key] for key in keys})


def fixture(root):
    """Invented cached leaf facts exercise record wiring, never semantic truth."""
    sources = []
    for index in range(9):
        source = root / 'seed/source' / (S.SELECTED[index - 3] if 3 <= index <= 5 else 'SYNTHETIC-%d.c' % index)
        obj = root / 'capture' / ('SYNTHETIC-%d.o' % index)
        sources.append(dict(Source=str(source), SourceSha256=sha(str(source).encode('ascii')),
            Object=str(obj), ObjectSha256=sha(str(obj).encode('ascii')), CompileFlags=original_flags(root / 'seed/source')))
    compiled, lowered = [], []
    sequence = [('selected', 3), ('selected', 4), ('selected', 5), ('stress-supported', 3), ('stress-raw', 3)]
    for (group, index), start, span in zip(sequence, (1, 6, 11, 19, 26), (5, 5, 5, 4, 4)):
        source = sources[index]['Source'] if group == 'selected' else str(root / group / 'stress.c')
        source_hash = sources[index]['SourceSha256'] if group == 'selected' else sha(b'SYNTHETIC IDENTICAL STRESS\n')
        obj = str(root / 'ir' / group / (Path(source).stem + '.o'))
        deps = [dict(Path=source, Sha256=source_hash)]
        compiled.append(dict(Group=group, TemplateIndex=index, Source=source, SourceSha256=source_hash,
            Object=obj, ObjectSha256=sha(obj.encode('ascii')), OriginalCompileFlags=sources[index]['CompileFlags'],
            CompileFlags=sources[index]['CompileFlags'] + list(RAW) + (list(COUNTERS) if group != 'stress-raw' else []),
            DiscoveryDependencies=copy.deepcopy(deps), Dependencies=deps, CompileDependenciesVerified=True,
            CpuFreeIncludes=False, SupportedPolicy=group != 'stress-raw', OriginalSelectedSourceUnchanged=group == 'selected',
            SlimIR=dict(Object=obj, Sha256=sha(obj.encode('ascii')), SlimIR=True),
            CommandIndices=list(range(start, start + span)), IRDefinitions=[dict(SyntheticOnly=True)]))
    for group, start in zip(S.GROUPS, (16, 23, 30)):
        rows = compiled[:3] if group == 'selected' else [compiled[3 if group == 'stress-supported' else 4]]
        obj = str(root / 'lowered' / group / 'aggregate.o')
        inputs = [dict(Path=row['Object'], Sha256=row['ObjectSha256']) for row in rows]
        lowered.append(dict(Group=group, Object=obj, ObjectSha256=sha(obj.encode('ascii')), Inputs=inputs,
            ActualWorker=dict(SyntheticOnly=True, Machine=obj + '.worker.o', MachineSha256=sha((obj + '.worker').encode('ascii')),
                WpaInputs=copy.deepcopy(inputs)), Effects=dict(SyntheticOnly=True), WorkerEffects=dict(SyntheticOnly=True),
            Disassembly=dict(Path=obj + '.dis', Sha256=sha(b'SYNTHETIC AGGREGATE DISASSEMBLY')),
            WorkerDisassembly=dict(Path=obj + '.worker.dis', Sha256=sha(b'SYNTHETIC WORKER DISASSEMBLY')),
            SupportedPolicy=group != 'stress-raw', OriginalCleanPredicateRejected=group == 'stress-raw',
            CommandIndices=[start, start + 1, start + 2]))
    archive = str(root / 'selected-archive/libcm3_context.a')
    members = [dict(Name=name, OriginalSha256=sources[index]['ObjectSha256'],
        ReplacementSha256=sources[index]['ObjectSha256'] if index < 3 else compiled[index - 3]['ObjectSha256'],
        ReplacementDataOffset=128 + index * 128) for index, name in enumerate(S.MEMBERS)]
    facts = dict(SyntheticOnly=True, RuntimePayloadsBound=True, CommonPayloadsPreserved=True, OriginalPayloadsBound=True,
        IndexRowsIdentical=True, Scope='NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_SELECTED_PAYLOAD_SUBSTITUTION_BYTES_ONLY',
        RequiredCellsSatisfied=0, Members=members, ReplacementArchive=dict(SyntheticOnly=True, Members=copy.deepcopy(members)))
    replacement = dict(Path=archive, Sha256=sha(archive.encode('ascii')), CommandIndex=33,
        ReplacementValidated=True, Evidence=facts)
    inputs = [dict(Kind='ExplicitIR', Ordinal=ordinal, Path=sources[index]['Object'],
        Sha256=sources[index]['ObjectSha256'], Name=Path(sources[index]['Object']).name, DataOffset=None, MemberOrdinal=None)
        for ordinal, index in enumerate((7, 6))]
    inputs += [dict(Kind='ArchivePayload', Ordinal=index + 2, MemberOrdinal=index,
        Path=archive + '@0x' + format(member['ReplacementDataOffset'], 'x'), Sha256=member['ReplacementSha256'],
        Name=member['Name'], DataOffset=member['ReplacementDataOffset']) for index, member in enumerate(members)]
    final_path = str(root / 'final-supported/image.elf')
    consumed = [dict(Path=sources[index]['Object'], Sha256=sources[index]['ObjectSha256']) for index in (8, 7, 6)]
    consumed.append(dict(Path=archive, Sha256=replacement['Sha256']))
    argv = ['NEVER_EXECUTE_gcc', '-v', *RAW, *COUNTERS, '-Wl,--emit-relocs', *[row['Path'] for row in consumed], '-o', final_path]
    final = dict(Path=final_path, Sha256=sha(final_path.encode('ascii')), Map=str(root / 'final-supported/image.map'),
        ActualWorker=dict(SyntheticOnly=True, Machine=final_path + '.worker.o', MachineSha256=sha(b'SYNTHETIC FINAL MACHINE'),
            ArchiveInputs=dict(Scope='NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_WPA_INPUT_BYTES_ONLY',
                ArchivePath=archive, ArchiveSha256=replacement['Sha256'], ArchiveFacts=copy.deepcopy(facts['ReplacementArchive']),
                Inputs=inputs, ExpectedOrderedEntries=[row['Path'] for row in inputs])),
        Effects=dict(SyntheticOnly=True, FinalELF=True), WorkerEffects=dict(SyntheticOnly=True, FinalELF=False),
        Disassembly=dict(Path=final_path + '.dis', Sha256=sha(b'SYNTHETIC FINAL DISASSEMBLY')),
        WorkerDisassembly=dict(Path=final_path + '.worker.dis', Sha256=sha(b'SYNTHETIC FINAL WORKER DISASSEMBLY')),
        TransferRoots=[dict(Name=name, SyntheticOnly=True) for name in ('fiber_port_start_first_context', 'SVC_Handler', 'PendSV_Handler')],
        ConsumedInputs=consumed, UnchangedOtherSixObjects=[dict(Index=index, Path=sources[index]['Object'],
            Sha256=sources[index]['ObjectSha256']) for index in (0, 1, 2, 6, 7, 8)],
        ExtractionRows=[dict(SyntheticOnly=True, Name=name) for name in S.MEMBERS], Argv=argv,
        GlobalSupportedCounterPolicy=True, UnchangedOtherSixGeneratedBodies=False, CommandIndices=[34, 35, 36])
    hashes = {row['Source']: row['SourceSha256'] for row in sources}
    result = dict(Status=S.PASS, Scope=S.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        Error=None, PrimaryError=None, ClosingErrors=[], NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41,
        RequiredCellCount=2774, RequiredCellsSatisfied=0, BacklogCount=26, FreshLinksExecuted=1, FreshArchivesCreated=1,
        SelectedPolicyCompilations=5, ActualLoweringsExecuted=3, Commands=commands(), CommandsSha256=sha(encoded(commands())),
        RawFlags=list(RAW), SupportedCounterFlags=list(COUNTERS), ScopeBacklog=['SYNTHETIC backlog %d' % i for i in range(26)],
        InputHashes=hashes, InputPhysicalIdentities={path: [1, index + 1, 1, 10] for index, path in enumerate(hashes)},
        ClosingFilesVerified=len(hashes), PositiveSources=sources, Compilations=compiled, Lowerings=lowered,
        IRDefinitionSurface=dict(IRDefinitionsValidated=True, PublicFunctions=29, CohortObjects=2,
            Definitions=[dict(SyntheticOnly=True, Index=i) for i in range(31)]),
        SelectedArchive=replacement, FinalLink=final, EvidenceChecks={},
        **dict.fromkeys(S.PHASES, True), **dict.fromkeys(S.NONCLAIMS, False))
    result['Commands'][34]['Argv'] = list(argv)
    for role in (*S.GROUPS, 'final'):
        refresh_cache(result, role)
    return result


class HostTests(unittest.TestCase):
    def setUp(self):
        self.root = HOST_ROOT / self._testMethodName
        self.root.mkdir()

    def note(self, name, value):
        (self.root / (name + '.json')).write_bytes(encoded(value))

    def guard(self):
        self.assertIsNot(subprocess.Popen, SAFETY_POPEN)
        self.assertIsNot(os.system, SAFETY_SYSTEM)
        self.assertIsInstance(subprocess.Popen, Mock)
        self.assertIsInstance(os.system, Mock)
        with self.assertRaises(AssertionError):
            subprocess.Popen(['NEVER_EXECUTE_SYNTHETIC'])
        with self.assertRaises(AssertionError):
            os.system('NEVER_EXECUTE_SYNTHETIC')

    def rejected(self, report):
        self.assertFalse(S.succeeded(report))
        with self.assertRaises((ValueError, TypeError, KeyError, IndexError)):
            S.require_report(report)

    def revoked(self, report):
        self.assertEqual(report['Status'], 'FAIL')
        for name in (*S.PHASES, 'FrozenEvidenceRecordsValidated'):
            self.assertIs(report[name], False, name)

    def test_report_own_phases_nonclaims_roles_and_no_inherited_verdict(self):
        good = fixture(self.root)
        before = encoded(good)
        forbidden = Mock(side_effect=AssertionError('old direct verdict forbidden'))
        with patch.object(U, 'succeeded', forbidden), patch.object(U, 'prepare', forbidden), \
                patch.object(U, 'run', forbidden), patch.object(U, 'suite_type', forbidden), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('predicate reads physical files')):
            S.require_report(good)
            self.assertTrue(S.succeeded(good))
        forbidden.assert_not_called()
        self.assertEqual(encoded(good), before)
        self.assertEqual(S.RAW_FLAGS, RAW)
        self.assertEqual(S.COUNTER_FLAGS, COUNTERS)
        self.assertEqual(S.PHASES, (*U.PHASES[:6], 'ArchiveReplacementValidated',
            'ArchiveWorkerInputsValidated', *U.PHASES[6:]))
        self.assertEqual(set(S.NONCLAIMS), set(U.FALSE_CLAIMS) | {'ArchiveExtractionQualified', 'RawIRIdentityClaim'})
        variants = [('Status', U.PASS), ('Scope', U.SCOPE), ('Linkage', 'direct'), ('LTO', 1),
            ('RequiredCellsSatisfied', False), ('FreshLinksExecuted', True), ('SelectedPolicyCompilations', 5.0),
            ('ClosingFilesVerified', len(good['InputHashes']) - 1), ('Error', 'late writer'),
            ('PrimaryError', 'first failure'), ('ClosingErrors', ['secondary']), ('ScopeBacklog', [])]
        variants += [(name, False) for name in S.PHASES] + [(name, True) for name in S.NONCLAIMS]
        for name, bad in variants:
            with self.subTest(field=name):
                self.rejected(dict(good, **{name: bad}))
        routes = [
            (('Compilations', 0, 'TemplateIndex'), True), (('Compilations', 1, 'TemplateIndex'), 3),
            (('Compilations', 3, 'Group'), 'selected'), (('Compilations', 4, 'CommandIndices'), [25, 26, 27, 28]),
            (('Compilations', 1, 'SourceSha256'), sha(b'FOREIGN SOURCE')),
            (('Compilations', 2, 'SlimIR', 'Object'), 'foreign.o'),
            (('Compilations', 3, 'SupportedPolicy'), False), (('Compilations', 4, 'Dependencies'), []),
            (('Compilations', 0, 'CompileFlags'), good['Compilations'][0]['CompileFlags'][:-1]),
            (('Lowerings', 0, 'Inputs'), good['Lowerings'][1]['Inputs']),
            (('Lowerings', 1, 'ActualWorker', 'WpaInputs'), good['Lowerings'][2]['Inputs']),
            (('Lowerings', 2, 'OriginalCleanPredicateRejected'), False),
            (('SelectedArchive', 'Evidence', 'Members', 0, 'ReplacementSha256'), sha(b'CHANGED COMMON')),
            (('SelectedArchive', 'Evidence', 'Members', 5, 'ReplacementSha256'), sha(b'WRONG SELECTED IR')),
            (('FinalLink', 'UnchangedOtherSixObjects'), []), (('FinalLink', 'CommandIndices'), [33, 34, 35]),
        ]
        for route, bad in routes:
            report = copy.deepcopy(good)
            node = report
            for key in route[:-1]:
                node = node[key]
            node[route[-1]] = copy.deepcopy(bad)
            with self.subTest(route=route):
                self.rejected(report)
        for name in ('Compilations', 'Lowerings'):
            self.rejected(dict(good, **{name: list(reversed(good[name]))}))
        self.note('synthetic-complete-report', good)

    def test_hash_bound_cache_and_archive_offset_order_no_standalone_rescue(self):
        good = fixture(self.root)
        for role in (*S.GROUPS, 'final'):
            for bad in (True, dict(Validated=1, EvidenceSha256='A' * 64),
                    dict(Validated=True, EvidenceSha256='B' * 64)):
                report = copy.deepcopy(good)
                report['EvidenceChecks'][role] = bad
                self.rejected(report)
            report = copy.deepcopy(good)
            row = report['FinalLink'] if role == 'final' else report['Lowerings'][S.GROUPS.index(role)]
            row['WorkerEffects']['SYNTHETIC LATE EDIT'] = True
            self.rejected(report)
        report = copy.deepcopy(good)
        report['EvidenceChecks']['foreign'] = report['EvidenceChecks']['selected']
        self.rejected(report)
        for field, bad in (('ExpectedOrderedEntries', []), ('ArchiveFacts', {}),
                ('ArchiveSha256', sha(b'FOREIGN ARCHIVE')), ('Inputs', [])):
            report = copy.deepcopy(good)
            report['FinalLink']['ActualWorker']['ArchiveInputs'][field] = bad
            refresh_cache(report, 'final')
            self.rejected(report)
        for defect in ('order', 'offset', 'rescue', 'startup-ir', 'wrong-archive'):
            report = copy.deepcopy(good)
            facts = report['FinalLink']['ActualWorker']['ArchiveInputs']
            if defect == 'order':
                facts['Inputs'].reverse()
                facts['ExpectedOrderedEntries'].reverse()
            elif defect == 'offset':
                facts['Inputs'][2]['DataOffset'] += 60
            elif defect == 'rescue':
                report['FinalLink']['ConsumedInputs'].append(dict(Path='rescue.o', Sha256=sha(b'RESCUE')))
            elif defect == 'startup-ir':
                facts['Inputs'][0]['Path'] = report['PositiveSources'][8]['Object']
            else:
                facts['ArchivePath'] = 'foreign.a'
            refresh_cache(report, 'final')
            with self.subTest(defect=defect):
                self.rejected(report)
        report = copy.deepcopy(good)
        report['FinalLink']['Argv'].insert(-2, 'standalone-rescue.o')
        report['Commands'][34]['Argv'] = list(report['FinalLink']['Argv'])
        self.rejected(report)
        self.note('cached-facts', good['EvidenceChecks'])

    def test_archive_final_recipe_and_own_wpa_wrapper(self):
        report = fixture(self.root)
        objects = tuple(Path(row['Object']) for row in report['PositiveSources'])
        original_archive = self.root / 'capture/original.a'
        replacement = Path(report['SelectedArchive']['Path'])
        original = ['NEVER_EXECUTE_gcc', '-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2',
            '-flto', '-v', '-nostdlib', *map(str, (objects[8], objects[7], objects[6], original_archive)),
            '-Wl,-Map=original.map', '-o', 'original.elf']
        suite = SimpleNamespace(output=self.root, objects=objects, archive=original_archive, selected_archive=replacement,
            result=dict(Commands=[dict(Label='link ordinary', Argv=list(original))], Links=[dict(Path='original.elf')]))
        argv, output, link_map, consumed, captured = S.final_arguments(suite)
        expected = [*map(str, (objects[8], objects[7], objects[6])), str(replacement)]
        self.assertEqual(consumed, expected)
        self.assertEqual([arg for arg in argv if arg.endswith(('.o', '.a'))], expected)
        self.assertEqual(argv[argv.index('-finstrument-functions'):argv.index('-mgeneral-regs-only') + 1], list(RAW + COUNTERS))
        self.assertEqual(argv.count('-Wl,--emit-relocs'), 1)
        self.assertIn('-Wl,-Map=' + str(link_map), argv)
        self.assertFalse(any('whole-archive' in arg or arg.startswith('-specs=') for arg in argv))
        self.assertEqual(captured, original)
        for inputs in ([*map(str, objects)], [*expected[:3], str(original_archive), str(objects[3])], list(reversed(expected))):
            suite.result['Commands'][0]['Argv'] = ['NEVER_EXECUTE_gcc', '-v', *inputs, '-o', 'original.elf']
            with self.assertRaises(ValueError):
                S.final_arguments(suite)
        prefix = str(output)
        intermediate, machine = Path(prefix + '.ltrans0.o'), Path(prefix + '.ltrans0.ltrans.o')
        entries = report['FinalLink']['ActualWorker']['ArchiveInputs']['ExpectedOrderedEntries']
        options = original_flags(self.root / 'seed/source') + list(RAW + COUNTERS)
        def argument_bytes(values):
            return ('\n'.join(value.replace('\\', '\\\\') for value in values) + '\n').encode('ascii')
        raw = {Path(prefix + '.ltrans_args'): argument_bytes(options + ['-fwpa', *entries]),
            Path(prefix + '.wpa.args.0'): argument_bytes(entries),
            Path(prefix + '.ltrans0.ltrans_args'): argument_bytes(options + ['-fltrans', '-o', str(machine), str(intermediate)]),
            Path(prefix + '.ltrans0.ltrans.args.0'): argument_bytes([str(intermediate)]),
            Path(prefix + '.ltrans.out'): ('0\n' + str(intermediate) + '\n').encode('ascii'),
            intermediate: b'SYNTHETIC INTERMEDIATE NOT IR', machine: b'SYNTHETIC NOT ELF', replacement: b'SYNTHETIC NOT AR'}
        for index in (7, 6):
            raw[objects[index]] = ('SYNTHETIC EXPLICIT %d' % index).encode('ascii')
            report['PositiveSources'][index]['ObjectSha256'] = sha(raw[objects[index]])
        def read(path, expected=None):
            data = raw[Path(path)]
            if expected is not None:
                self.assertEqual(sha(data), expected)
            return data
        inspector = Mock(return_value=copy.deepcopy(report['FinalLink']['ActualWorker']['ArchiveInputs']))
        suite.sources = report['PositiveSources']
        suite.selected_archive_hash = sha(raw[replacement])
        suite.watch = SimpleNamespace(read=read)
        suite.transport = SimpleNamespace(require_elf32le=Mock(return_value=dict(SyntheticOnly=True)))
        suite.modules = dict(MODULES, workers=SimpleNamespace(inspect=inspector))
        with patch.object(U, 'worker_diagnostics', return_value=dict(SyntheticOnly=True)) as diagnostics:
            proof = S.final_worker_chain(suite, output, b'SYNTHETIC COMPILER TRANSCRIPT')
        self.assertEqual(inspector.call_args.args[:4], (options + ['-fwpa', *entries], entries, str(replacement), raw[replacement]))
        self.assertEqual(inspector.call_args.args[4], [dict(Path=str(objects[index]), Sha256=sha(raw[objects[index]])) for index in (7, 6)])
        self.assertEqual(len(proof['ArchiveInputs']['Inputs']), 8)
        self.assertEqual(proof['ArchiveInputs']['Inputs'][2]['DataOffset'], 128)
        diagnostics.assert_called_once_with(suite, b'SYNTHETIC COMPILER TRANSCRIPT', output, supported=True)
        raw[Path(prefix + '.ltrans0.ltrans.args.0')] = argument_bytes([str(objects[7])])
        with self.assertRaisesRegex(ValueError, 'LTRANS response'):
            S.final_worker_chain(suite, output, b'SYNTHETIC TRANSCRIPT')
        self.note('final-recipe-and-worker', dict(Argv=argv, Proof=proof))

    def make_suite(self, name):
        class Base:
            def finish(self, *args):
                raise AssertionError('old verdict/finalizer forbidden')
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
            outer_watch=SimpleNamespace(identities={Path(path): value for path, value in suite.report['InputPhysicalIdentities'].items()}))
        def persist(target):
            self.revoked(target.report)
            target._save('results.json', target.report)
            target._save('artifacts.json', dict(Artifacts={name: digest for name, digest in target.expected.items()
                if name != 'artifacts.json'}))
        def recover(target, error):
            with patch.object(MODULES['recovery'], 'persist_failure', side_effect=persist):
                MODULES['recovery'].revoke_failure(target, error)
        suite.modules = dict(links=MODULES['links'], recovery=SimpleNamespace(revoke_failure=recover))
        suite.verify_objects = Mock(side_effect=self.guard)
        suite._started = suite._policy_done = True
        suite._finished = False
        suite.command = Mock(side_effect=AssertionError('no tools during finalization/recovery'))
        suite._save('commands.json', suite.commands)
        return suite

    def test_current_finalization_and_late_closure_revoke_all_phases(self):
        for mode in ('good', 'results-writer', 'manifest-writer', 'late-close', 'post-close-drift', 'output-identity', 'incomplete'):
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
                    if len(closes) == 2:
                        if mode == 'late-close':
                            raise ValueError('synthetic late source closure failure')
                        if mode == 'post-close-drift':
                            (suite.output / 'commands.json').write_bytes(b'{"SyntheticDrift":true}\n')
                suite.admitted.close = closing
                if mode == 'output-identity':
                    suite.output_identity = (suite.output_identity[0], suite.output_identity[1] + 1)
                if mode == 'incomplete':
                    suite.report['ArchiveWorkerInputsValidated'] = False
                result = suite.finish()
                if mode == 'good':
                    self.assertTrue(S.succeeded(result), result.get('PrimaryError'))
                    self.assertEqual(len(closes), 2)
                    receipt = (suite.output / 'results.json').read_bytes()
                    manifest = json.loads((suite.output / 'artifacts.json').read_bytes())['Artifacts']
                    self.assertEqual(manifest['results.json'], sha(receipt))
                    self.assertNotIn('artifacts.json', manifest)
                    self.revoked(suite.finish())
                else:
                    self.revoked(result)
                    self.assertTrue(result['PrimaryError'])
                    self.revoked(json.loads((suite.output / 'results.json').read_bytes()))
                suite.command.assert_not_called()
                self.note(mode, dict(Report=result, Writes=writes, Closes=len(closes)))

    def test_force_and_recovery_cannot_restore_pass_or_replace_primary(self):
        for throwing in (False, True):
            suite = self.make_suite('hook-' + str(throwing))
            # Isolate hostile hooks from persistence, exercised by the late-closure test.
            suite._started = False
            S.force_failure(suite)
            self.revoked(suite.report)
            suite.report.update(PrimaryError='ValueError: first', Error='ValueError: first')
            def hook(error):
                suite.report.update(Status=S.PASS, **dict.fromkeys(S.PHASES, True))
                if throwing:
                    raise OSError('synthetic secondary hook failure')
            suite._failure = hook
            with S.no_process('synthetic recovery'):
                S.revoke_failure(suite, BrokenPipeError('synthetic secondary pipe'))
            self.note('recovery-' + str(throwing), suite.report)
            self.revoked(suite.report)
            self.assertEqual(suite.report['PrimaryError'], 'ValueError: first')
            self.assertEqual(bool(suite.report['ClosingErrors']), throwing)
            self.assertIs(suite._failure, hook)
            suite.command.assert_not_called()

    def test_prepare_enrolls_authenticated_buffers_before_constructing_current_suite(self):
        enrolled, loaded = {}, []
        def read(path, expected):
            self.guard()
            self.assertEqual(sha(BUFFERS[path]), expected)
            enrolled[path] = BUFFERS[path]
            return BUFFERS[path]
        admitted = SimpleNamespace(base=SimpleNamespace(stable=Mock(side_effect=Path)),
            watch=SimpleNamespace(read=read), buffers={}, close=Mock(side_effect=self.guard))
        class Original:
            def finish(self):
                raise AssertionError('old finalizer forbidden')
        original = Original()
        original.admitted = admitted
        def preparing(args):
            self.guard()
            return original, dict(SyntheticInheritedIdentity=original)
        def loading(name, path, raw):
            self.guard()
            self.assertEqual(raw, BUFFERS[path])
            loaded.append(path)
            if path == ROOT / S.PINS['links'][0]:
                return SimpleNamespace(prepare=preparing)
            self.assertIn(path, admitted.buffers)
            return MODULES[next(key for key, row in S.PINS.items() if ROOT / row[0] == path)]
        def factory(base):
            self.assertIs(base, Original)
            def construct(args, actual, modules, buffers):
                self.guard()
                self.assertIs(actual.original, admitted)
                self.assertIs(actual.watch, admitted.watch)
                self.assertEqual(enrolled, buffers)
                self.assertEqual(admitted.buffers, buffers)
                return original
            return construct
        with patch.object(S, 'load', side_effect=loading), patch.object(S, 'suite_type', side_effect=factory):
            actual, modules = S.prepare(SimpleNamespace())
        self.assertIs(actual, original)
        self.assertIs(modules['SyntheticInheritedIdentity'], original)
        self.assertEqual(set(enrolled), {ROOT / row[0] for row in S.PINS.values()} | {SUBJECT, HERE / 'CONTRACT.md'})
        self.assertTrue(all(path.suffix == '.py' for path in loaded))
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
        suite.report.update(Compilations=[], Lowerings=[], EvidenceChecks={})
        suite.report.update(dict.fromkeys(S.PHASES, False))
        suite._policy_done = False
        suite.commands = []
        suite.objects = tuple(Path(row['Object']) for row in model['PositiveSources'])
        suite.tools = dict(gcc=suite.output / 'NEVER_EXECUTE_gcc.exe')
        suite.admitted.close = Mock()
        suite.start = lambda: None
        events, compiles, lowers, reader_paths = [], [], [], []
        def checkpoint(label):
            if fail == label:
                raise ValueError('synthetic phase failure: ' + label)
        def add(label):
            checkpoint(label)
            row = copy.deepcopy(model['Commands'][len(suite.commands)])
            self.assertEqual(label, row['Label'])
            events.append(label)
            suite.commands.append(row)
            suite._save('commands.json', suite.commands)
        def command(argv, label):
            add(label)
            return SimpleNamespace(stdout=b'SYNTHETIC SPECS', stderr=b'')
        suite.command = command
        def write(name, raw):
            target = suite.output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            return target
        suite.write_input = write
        def compile_ir(actual, group, index, *, stress_source=None):
            self.assertIs(actual, suite)
            row = copy.deepcopy(model['Compilations'][len(compiles)])
            self.assertEqual((group, index), (row['Group'], row['TemplateIndex']))
            self.assertEqual(stress_source, None if group == 'selected' else b'SYNTHETIC STRESS')
            compiles.append((group, index))
            for ordinal in row['CommandIndices']:
                add(model['Commands'][ordinal]['Label'])
            suite.report['Compilations'].append(row)
            return Path(row['Object'])
        def lower(actual, group, objects, *, specs=None):
            self.assertIs(actual, suite)
            row = copy.deepcopy(model['Lowerings'][len(lowers)])
            self.assertEqual([str(path) for path in objects], [item['Path'] for item in row['Inputs']])
            self.assertEqual(specs, suite.output / 'driver/no-auto-gcov.specs' if group == 'stress-raw' else None)
            lowers.append(group)
            for ordinal in row['CommandIndices']:
                add(model['Commands'][ordinal]['Label'])
            suite.report['Lowerings'].append(row)
            return row
        def archive():
            add('create selected-policy archive')
            suite.report.update(SelectedArchive=copy.deepcopy(model['SelectedArchive']), FreshArchivesCreated=1,
                ArchiveReplacementValidated=True)
        suite.build_archive = archive
        def final(actual):
            self.assertIs(actual, suite)
            for label in S.command_plan()[-3:]:
                add(label)
            suite.report.update(FinalLink=copy.deepcopy(model['FinalLink']), FreshLinksExecuted=1, ArchiveWorkerInputsValidated=True)
        class Rejected(ValueError):
            pass
        raw_images = {Path(value) for row in model['Lowerings'] if row['Group'] == 'stress-raw'
            for value in (row['Object'], row['ActualWorker']['Machine'])}
        def stress(image, core, text, attributes, *, supported):
            if image in raw_images and supported and fail != 'accepted-raw':
                raise Rejected('synthetic intended raw rejection')
            return dict(SyntheticOnly=True)
        policy = SimpleNamespace(Rejected=Rejected, inspect_stress=stress,
            inspect_lowered=lambda *args, **kwargs: dict(SyntheticOnly=True, FinalELF=False),
            inspect_final=lambda *args: dict(SyntheticOnly=True, FinalELF=True),
            inspect_ir_definitions=lambda rows: copy.deepcopy(model['IRDefinitionSurface']),
            stress_source=lambda attrs: dict(Source=b'SYNTHETIC STRESS', SourceSha256=sha(b'SYNTHETIC STRESS')))
        @contextlib.contextmanager
        def reader(actual, paths):
            self.assertIs(actual, suite)
            self.assertEqual(len(paths), 18)
            self.assertEqual(len(set(paths)), 18)
            reader_paths.extend(map(str, paths))
            checkpoint('reader')
            with S.no_process('synthetic immutable reader'):
                self.guard()
                yield SimpleNamespace(_ELF=lambda path, kind: path), SimpleNamespace(executed=[])
        for row in [*model['Lowerings'], model['FinalLink']]:
            for field in ('Disassembly', 'WorkerDisassembly'):
                path = Path(row[field]['Path'])
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'SYNTHETIC DISASSEMBLY NOT MACHINE EVIDENCE')
        utils = SimpleNamespace(source_buffers=lambda actual: {name: b'SYNTHETIC SOURCE' for name in S.SELECTED},
            compile_ir=compile_ir, lower=lower, machine_pass=Mock(return_value=fail != 'invalid-machine'),
            worker_pass=Mock(return_value=fail != 'invalid-worker'), stress_pass=Mock(return_value=True),
            require_raw_stress_rejected=U.require_raw_stress_rejected, PUBLIC_FUNCTIONS=U.PUBLIC_FUNCTIONS)
        attrs = SimpleNamespace(Rejected=Rejected,
            adapt_specs=lambda raw: dict(Specs=b'SYNTHETIC ADAPTED SPECS'))
        transport = SimpleNamespace(NativeCM3LTOImage=lambda *args, **kwargs: SimpleNamespace(
            function=lambda name: dict(Name=name, GeneratedMachineBoundRootPreservation=fail != 'invalid-root', SyntheticOnly=True)))
        modules = dict(suite.modules, utils=utils, policy=policy, attributes=attrs, attribute_runner=MODULES['attribute_runner'],
            transport_roots=transport, links=SimpleNamespace(immutable_reader=reader, revoke_failure=MODULES['links'].revoke_failure))
        suite.modules = modules
        with patch.object(S, 'link_final', side_effect=final):
            result = S.run(suite, modules)
        self.note(name, dict(Report=result, Events=events, Compiles=compiles, Lowers=lowers, ReaderPaths=reader_paths))
        return result, events, compiles, lowers

    def test_full_synthetic_run_five_ir_three_lowers_own_reader_and_false_promotions(self):
        forbidden = Mock(side_effect=AssertionError('old direct orchestration/verdict forbidden'))
        with patch.object(U, 'prepare', forbidden), patch.object(U, 'run', forbidden), \
                patch.object(U, 'succeeded', forbidden), patch.object(U, 'suite_type', forbidden), \
                patch.object(U, 'inspect_outputs', forbidden):
            result, events, compiles, lowers = self.modeled_run('complete')
        self.assertTrue(S.succeeded(result), result.get('PrimaryError'))
        self.assertEqual(events, list(S.command_plan()))
        self.assertEqual(compiles, [('selected', 3), ('selected', 4), ('selected', 5), ('stress-supported', 3), ('stress-raw', 3)])
        self.assertEqual(lowers, list(S.GROUPS))
        forbidden.assert_not_called()
        for defect in ('invalid-machine', 'invalid-worker', 'accepted-raw', 'invalid-root',
                'compile selected fiber_port_boot', 'create selected-policy archive', 'link final-supported', 'reader'):
            with self.subTest(defect=defect):
                result, events, _, _ = self.modeled_run('failure-' + defect.replace(' ', '-'), defect)
                self.revoked(result)
                self.assertTrue(result['PrimaryError'])
                self.assertEqual(events, list(S.command_plan()[:len(events)]))

    def test_cli_completion_and_summary_flush_failure_revoke(self):
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'SYNTHETIC-' + name)]
        for bad in ([], argv[:-2], argv + ['--linkage', 'direct'], argv + ['--recipe', 'rescue']):
            with patch.object(S, 'prepare') as preparing, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    S.main(bad)
                self.assertEqual(error.exception.code, 2)
                preparing.assert_not_called()
        suite = self.make_suite('cli')
        requiring = S.require_report
        def checked(report):
            self.guard()
            requiring(report)
        with patch.object(S, 'prepare', return_value=(suite, suite.modules)), \
                patch.object(S, 'run', return_value=suite.report), patch.object(S, 'require_report', side_effect=checked), \
                contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(S.main(argv), 0)
        self.note('summary', json.loads(stream.getvalue()))
        def printing(*args, **kwargs):
            if kwargs.get('file') is sys.stderr:
                return
            self.guard()
            self.assertIs(kwargs.get('flush'), True)
            raise BrokenPipeError('synthetic summary flush failure')
        with patch.object(S, 'prepare', return_value=(suite, suite.modules)), \
                patch.object(S, 'run', return_value=suite.report), patch.object(S, 'print', side_effect=printing, create=True):
            self.assertEqual(S.main(argv), 1)
        self.revoked(suite.report)
        self.assertIn('BrokenPipeError', suite.report['PrimaryError'])
        self.note('summary-revoked', suite.report)

    def test_exact_37_command_plan_and_literal_terminal_types(self):
        old = U.command_plan()
        plan = S.command_plan()
        self.assertEqual(len(old), 36)
        self.assertEqual(len(plan), 37)
        self.assertEqual(plan[:33], old[:33])
        self.assertEqual(plan[-3:], old[-3:])
        self.assertEqual(plan[33], 'create selected-policy archive')
        good = commands()
        self.assertTrue(S.commands_pass(good))
        variants = [good[:-1], good + [good[0]], list(reversed(good)), tuple(good)]
        for field, bad in (('Exit', False), ('ExpectedExit', 0.0), ('State', 'RUNNING'),
                ('Status', 'EXPECTED-NONZERO'), ('TimedOut', 0), ('JournalErrors', ['late writer'])):
            rows = copy.deepcopy(good)
            rows[33][field] = bad
            variants.append(rows)
        for rows in variants:
            self.assertFalse(S.commands_pass(rows))
        self.note('exact-plan', list(plan))

    def test_frozen_lower_serializes_actual_flags_not_characters(self):
        """Real frozen lower, fake command/worker data; no machine or tool run."""
        events = []
        root = self.root / 'seed/source'
        for group in ('selected', 'stress-supported', 'stress-raw'):
            with self.subTest(group=group):
                output = self.root / group
                objects = [self.root / ('SYNTHETIC-input-%d.o' % i)
                    for i in range(3 if group == 'selected' else 1)]
                specs = self.root / 'SYNTHETIC.specs' if group == 'stress-raw' else None
                suite = SimpleNamespace(output=output, commands=[], report=dict(Lowerings=[]),
                    tools=dict(gcc=self.root / 'NEVER_EXECUTE_gcc.exe'),
                    source=lambda index: dict(CompileFlags=original_flags(root)),
                    watch=SimpleNamespace(read=lambda path: b'SYNTHETIC NOT AN OBJECT\n'))
                def command(argv, label):
                    events.append(dict(Group=group, Label=label, Argv=list(map(str, argv))))
                    suite.commands.append(dict(Label=label))
                    return SimpleNamespace(stdout=b'', stderr=b'SYNTHETIC NEVER COMPILED\n')
                suite.command = command
                worker = dict(Machine=str(output / 'SYNTHETIC-machine.o'))
                with patch.object(U, 'saved_outputs', return_value=output / 'SYNTHETIC-wrapper'), \
                        patch.object(U, 'worker_chain', return_value=worker) as chain, \
                        patch.object(U, 'disassemble', return_value=dict(SyntheticOnly=True)):
                    row = U.lower(suite, group, objects, specs=specs)
                argv = events[-1]['Argv']
                expected = original_flags(root) + list(RAW)
                if group != 'stress-raw':
                    expected += list(COUNTERS)
                self.assertEqual(argv[1:1 + len(expected)], expected)
                self.assertTrue(all(len(value) > 1 for value in argv[1:1 + len(expected)]))
                for flag in (*RAW, *(COUNTERS if group != 'stress-raw' else ())):
                    self.assertEqual(argv.count(flag), 1)
                self.assertEqual([arg for arg in argv if arg.startswith('-specs=')],
                    [] if specs is None else ['-specs=' + str(specs)])
                self.assertEqual(argv[-(len(objects) + 2):], [*map(str, objects), '-o', row['Object']])
                self.assertEqual(chain.call_args.args[2], objects)
                self.assertIs(chain.call_args.kwargs['supported'], group != 'stress-raw')
                self.assertEqual(chain.call_args.kwargs['specs'], specs)
        self.note('frozen-lower-argv', events)

    def test_frozen_compile_source_indices_dependency_and_flag_vectors(self):
        """Synthetic source/IR markers and callbacks, not a compiler or ELF parser."""
        root, output = self.root / 'seed/source', self.root / 'output'
        flags, events, reads = original_flags(root), [], []
        header = root / 'SYNTHETIC.h'
        raw = {header: b'SYNTHETIC HEADER\n'}
        for name in U.SELECTED:
            raw[root / name] = ('SYNTHETIC SOURCE ' + name + '\n').encode('ascii')
        def read(path, expected=None):
            path = Path(path)
            data = raw[path]
            if expected is not None and sha(data) != expected:
                raise ValueError('synthetic bound source/header changed')
            reads.append(str(path))
            return data
        def write(name, data):
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            raw[target] = data
            return target
        sources = [dict(ActualCompileDependencies=[]) for _ in range(9)]
        for index, name in enumerate(U.SELECTED, 3):
            sources[index].update(Source=str(root / name), SourceSha256=sha(raw[root / name]),
                CompileFlags=list(flags), ActualCompileDependencies=[dict(Path=str(header), Sha256=sha(raw[header]))])
        dependencies = {}
        suite = SimpleNamespace(base=root.parent, output=output, commands=[], sources=sources,
            report=dict(Compilations=[]), tools={name: self.root / ('NEVER_EXECUTE_' + name + '.exe')
                for name in ('gcc', 'nm')}, plugin=self.root / 'NEVER_LOAD_plugin.dll',
            source=lambda index: copy.deepcopy(sources[index]), watch=SimpleNamespace(read=read),
            write_input=write, api=SimpleNamespace(checked_path=Path),
            native=SimpleNamespace(read_dependencies=lambda path: dependencies[Path(path)],
                require_compile_dependencies=lambda before, after: self.assertEqual(before, after)))
        def command(argv, label):
            events.append(dict(Label=label, Argv=list(map(str, argv))))
            suite.commands.append(dict(Label=label))
            if '-MF' in argv:
                source = Path(argv[argv.index('-c') + 1] if '-c' in argv else argv[-1])
                dependencies[Path(argv[argv.index('-MF') + 1])] = [source, header]
            return SimpleNamespace(stdout=b'fake_definition T 0 4\n' if label.startswith('definitions ') else b'', stderr=b'')
        suite.command = command
        suite.record_output = lambda path, required=True: (dict(Sha256=sha(str(path).encode('ascii')))
            if required else None)
        def slim(path):
            command(['NEVER_EXECUTE_readelf', str(path)], 'inspect slim ' + path.stem)
            return dict(Object=str(path), Sha256=sha(str(path).encode('ascii')), SlimIR=True)
        def undefined(path, label):
            command(['NEVER_EXECUTE_nm', str(path)], 'imports ' + label)
            return [], dict(SyntheticOnly=True)
        suite.inspect_ir, suite._undefined = slim, undefined
        sequence = [('selected', 3), ('selected', 4), ('selected', 5),
            ('stress-supported', 3), ('stress-raw', 3)]
        stress = b'SYNTHETIC IDENTICAL ORDINARY STRESS NOT COMPILED\n'
        for group, index in sequence:
            U.compile_ir(suite, group, index, stress_source=stress if group != 'selected' else None)
        rows = suite.report['Compilations']
        self.assertEqual([(row['Group'], row['TemplateIndex']) for row in rows], sequence)
        self.assertEqual([row['CommandIndices'] for row in rows],
            [list(range(start, start + count)) for start, count in ((0, 5), (5, 5), (10, 5), (15, 4), (19, 4))])
        for row in rows:
            expected = flags + list(RAW) + (list(COUNTERS) if row['Group'] != 'stress-raw' else [])
            self.assertEqual(row['CompileFlags'], expected)
            self.assertEqual(row['OriginalCompileFlags'], flags)
            self.assertEqual(row['DiscoveryDependencies'], row['Dependencies'])
            self.assertEqual(row['Dependencies'][0]['Path'], row['Source'])
            for index in row['CommandIndices'][:2]:
                argv = events[index]['Argv']
                self.assertEqual(argv[1:1 + len(expected)], expected)
                self.assertEqual(argv.count(row['Source']), 1)
                self.assertEqual(argv[argv.index('-MT') + 1], 'pilot-source-' + str(row['TemplateIndex']))
        self.assertEqual(rows[3]['SourceSha256'], rows[4]['SourceSha256'])
        self.assertEqual(rows[3]['CompileFlags'], rows[4]['CompileFlags'] + list(COUNTERS))
        self.assertEqual(sources[3]['CompileFlags'], flags)
        self.note('frozen-compile', dict(Rows=rows, Events=events, Reads=reads))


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
    global HOST_ROOT, BUFFERS, MODULES, S, U, SAFETY_POPEN, SAFETY_SYSTEM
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
            S = load('_host_current_archive_port_policy', SUBJECT)
            paths = {name: ROOT / row[0] for name, row in S.PINS.items()}
            paths.update({name: ROOT / row[0] for name, row in SUPPORT.items()})
            for path in paths.values():
                if not path.is_relative_to(ROOT) or any(part in path.parts for part in
                        ('cm33f_secure_transfer_reference', 'm55_secure_closed_parity')):
                    raise ValueError('forbidden helper path')
                BUFFERS[path] = path.read_bytes()
            for relative, expected in (*S.PINS.values(), *SUPPORT.values()):
                if sha(BUFFERS[ROOT / relative]) != expected:
                    raise ValueError('fixed helper pin mismatch: ' + relative)
            MODULES = {name: load('_host_current_archive_port_policy_' + name, path)
                for name, path in paths.items() if path.suffix == '.py'}
            U = MODULES['utils']
            opening = {str(path): identity(path) for path in BUFFERS}
            for path, raw in sorted(BUFFERS.items()):
                target = output / 'source-buffers' / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                source_records.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(),
                    Sha256=sha(raw), Size=len(raw), CapturedPhysicalIdentity=identity(target)))
            tests = unittest.defaultTestLoader.loadTestsFromTestCase(HostTests)
            if tests.countTestCases() != EXPECTED_TESTS:
                raise ValueError('exact focused host method count required')
            result = unittest.TextTestRunner(stream=log, verbosity=2).run(tests)
    except BaseException:
        failure = traceback.format_exc()
        log.write(failure)
    (output / 'tests.log').write_bytes(log.getvalue().encode('ascii', errors='backslashreplace'))
    closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    closed = (bool(opening) and {str(path): sha(raw) for path, raw in BUFFERS.items()} == closing
        and opening == {str(path): identity(path) for path in BUFFERS})
    copied = bool(source_records) and all((output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])]
        and identity(output / row['Captured']) == row['CapturedPhysicalIdentity'] for row in source_records)
    successful = (result is not None and result.wasSuccessful() and result.testsRun == EXPECTED_TESTS
        and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    good = successful and failure is None and closed and copied
    report = dict(Status='PASS' if good else 'FAIL', Scope='SYNTHETIC_CURRENT_ARCHIVE_PORT_POLICY_DRIVER_ONLY',
        Tests=0 if result is None else result.testsRun, ExpectedTests=EXPECTED_TESTS,
        Failures=0 if result is None else len(result.failures), Errors=1 if failure else len(result.errors),
        HarnessError=failure, SourceBuffers=source_records, SourcePhysicalIdentities=opening,
        ClosingSourceHashes=closing, SourceClosureVerified=closed, SourceCopiesVerified=copied,
        CompilerInvocations=0, Admission=False, AdmissionMocked=True, ActualCaptureRead=False,
        ActualELFTested=False, ReaderMocked=True, CpuExecution=False, BoardExecution=False,
        Qualification=False, RequiredCellsSatisfied=0)
    (output / 'host-results.json').write_bytes(encoded(report))
    def inventory():
        return {path.relative_to(output).as_posix(): dict(Size=path.stat().st_size, Sha256=sha(path.read_bytes()))
            for path in sorted(output.rglob('*')) if path.is_file() and path.name != 'fixture-manifest.json'}
    artifacts = inventory()
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', Artifacts=artifacts))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (inventory() != artifacts or any(path.read_bytes() != raw or identity(path) != opening[str(path)]
            for path, raw in BUFFERS.items())):
        raise ValueError('post-accounting source or fixture closure changed; evidence retained')
    print(json.dumps(dict(Status=report['Status'], Tests=report['Tests'], Failures=report['Failures'],
        Errors=report['Errors'], Receipt=str(output / 'host-results.json'),
        TestedDriverSha256=sha(BUFFERS[SUBJECT]), ManifestSha256=sha(manifest)), sort_keys=True), flush=True)
    return 0 if good else 1


if __name__ == '__main__':
    raise SystemExit(main())
