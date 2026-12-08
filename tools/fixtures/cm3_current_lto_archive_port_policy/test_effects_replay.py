"""Synthetic producer/origin/terminal checks, not capture admission or ELF."""
import argparse
import builtins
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
COMMON = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open', 'fiber_panic')
SLOT = (COMMON[6], COMMON[12], COMMON[7], COMMON[8], COMMON[9], COMMON[4])
THREAD = (COMMON[2], COMMON[5], COMMON[6])
BOUND = COMMON[:6] + COMMON[7:10] + COMMON[13:]


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def origins():
    hashes = dict(MachineSha256='A' * 64, FinalSha256='B' * 64, LinkMapSha256='C' * 64)
    rows = [dict(Name=name, Provider='synthetic-machine', Original=dict(Name=name, Value=index * 8),
        Final=dict(Name=name, Value=1024 + index * 8), Size=8, SymbolOffset=index * 8, Entry=1024 + index * 8,
        InputSection='.text', InputSectionIndex=1, OutputSectionIndex=2, OutputSectionOffset=index * 8,
        SectionAddress=1024, SectionSize=1024) for index, name in enumerate(COMMON)]
    by_name = {row['Name']: row for row in rows}
    effects = dict(hashes, CommonBodyEffectsInspected=True, ProtectedFunctions=14, Origins=rows)
    binding = dict(hashes, MandatoryDefinitions={name: copy.deepcopy(by_name[name]) for name in BOUND},
        AdditionalConsumerOrigins=[])
    slot = dict(hashes, CommonBodies=[dict(Name=name, Origin=copy.deepcopy(by_name[name])) for name in SLOT])
    placement = dict(hashes, Origins=[copy.deepcopy(by_name[name]) for name in THREAD])
    return effects, binding, slot, placement


def producer_model():
    root = Path('C:/synthetic-effects-policy')
    roles = {name: dict(Path=str(root / (name + '.bin')), Sha256='0' * 64)
             for name in ('Machine', 'Final', 'MachineDisassembly', 'Disassembly')}
    data, artifacts, commands = {}, {}, [{} for _ in range(37)]
    for index, role, output in ((35, 'Final', 'Disassembly'), (36, 'Machine', 'MachineDisassembly')):
        dump = ('synthetic full stdout/' + role).encode('ascii')
        roles[output]['Sha256'] = sha(dump)
        data[Path(roles[output]['Path'])] = dump
        cmd = dict(Argv=['C:/synthetic-objdump.exe', '-drwC', '-z', roles[role]['Path']], Cwd=str(root),
            Exit=0, ExpectedExit=0, State='TERMINAL', Status='PASS', TimedOut=False,
            Stdout='commands/%03d.stdout' % index, Stderr='commands/%03d.stderr' % index,
            StdoutSha256=sha(dump), StderrSha256=sha(b''))
        commands[index] = cmd
        for suffix, raw in (('json', encoded(cmd)), ('stdout', dump), ('stderr', b'')):
            name = 'commands/%03d.%s' % (index, suffix)
            artifacts[name] = sha(raw); data[root / name] = raw
    bundle = dict(Root=root, Result=dict(Commands=commands), Artifacts=artifacts)
    def read(path, digest):
        raw = data[path]
        if sha(raw) != digest: raise ValueError('synthetic source/hash drift')
        return raw
    return NS(watch=NS(read=Mock(side_effect=read))), bundle, roles, data


class Tests(unittest.TestCase):
    def reject(self, action, label):
        with self.assertRaises((ValueError, KeyError, TypeError, RuntimeError)) as caught: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(caught.exception)))

    def test_pins_and_catalogs(self):
        self.assertEqual(sha(INPUTS[HERE / 'placement_replay.py']), subject.BASE_SHA)
        self.assertEqual(sha(INPUTS[HERE / 'final_common_effects.py']), subject.LEAF_SHA)
        self.assertEqual(len(COMMON), 14)
        self.assertEqual(len(BOUND), 10)

    def test_three_overlap_catalogs_and_detached_join(self):
        item = origins(); before = copy.deepcopy(item)
        proof = subject.join_origins(*item)
        self.assertIs(proof['CommonOriginsJoined'], True)
        self.assertEqual([row['Names'] for row in proof['Catalogs']], [list(BOUND), list(SLOT), list(THREAD)])
        self.assertEqual(item, before)
        proof['Catalogs'][0]['Names'].clear()
        self.assertEqual(subject.join_origins(*item)['Catalogs'][0]['Names'], list(BOUND))

    def test_origin_field_drift_across_all_shared_sites(self):
        for index in (1, 2, 3):
            base = origins()
            rows = (list(base[1]['MandatoryDefinitions'].values()) if index == 1 else
                [row['Origin'] for row in base[2]['CommonBodies']] if index == 2 else base[3]['Origins'])
            for number, row in enumerate(rows):
                for key in tuple(row):
                    item = copy.deepcopy(base)
                    actual = (list(item[1]['MandatoryDefinitions'].values()) if index == 1 else
                        [entry['Origin'] for entry in item[2]['CommonBodies']] if index == 2 else item[3]['Origins'])[number]
                    if key == 'Name': actual[key] = COMMON[10]
                    elif isinstance(actual[key], dict): actual[key]['Extra'] = True
                    elif type(actual[key]) is int: actual[key] += 1
                    else: actual[key] += '-drift'
                    self.reject(lambda: subject.join_origins(*item), '%d/%d/%s' % (index, number, key))

    def test_image_hash_and_typed_credit_boundaries(self):
        for index in (1, 2, 3):
            for field in ('MachineSha256', 'FinalSha256', 'LinkMapSha256'):
                item = origins(); item[index][field] = 'D' * 64
                self.reject(lambda: subject.join_origins(*item), '%d/%s' % (index, field))
        for phase in (False, 1, None):
            item = origins(); item[0]['CommonBodyEffectsInspected'] = phase
            self.reject(lambda: subject.join_origins(*item), 'effects phase/' + repr(phase))

    def test_fixed_catalogs_cannot_shrink_reorder_or_add_origins(self):
        for name in BOUND:
            item = origins(); del item[1]['MandatoryDefinitions'][name]
            self.reject(lambda: subject.join_origins(*item), 'missing binding/' + name)
        for index in range(6):
            item = origins(); del item[2]['CommonBodies'][index]
            self.reject(lambda: subject.join_origins(*item), 'missing slot/%d' % index)
        for index in range(3):
            item = origins(); del item[3]['Origins'][index]
            self.reject(lambda: subject.join_origins(*item), 'missing Thread/%d' % index)
        for label in ('effects order', 'slot order', 'Thread order', 'additional common', 'duplicate effects', 'float count'):
            item = origins()
            if label == 'effects order': item[0]['Origins'].reverse()
            elif label == 'slot order': item[2]['CommonBodies'].reverse()
            elif label == 'Thread order': item[3]['Origins'].reverse()
            elif label == 'additional common': item[1]['AdditionalConsumerOrigins'].append(copy.deepcopy(item[0]['Origins'][10]))
            elif label == 'duplicate effects': item[0]['Origins'][-1] = copy.deepcopy(item[0]['Origins'][0])
            else: item[0]['ProtectedFunctions'] = 14.0
            self.reject(lambda: subject.join_origins(*item), label)

    def test_actual_dump_command_and_complete_stdout_bindings(self):
        suite, bundle, roles, _ = producer_model()
        proof = subject.dump_producers(suite, bundle, roles)
        self.assertEqual([row['CommandIndex'] for row in proof], [35, 36])
        self.assertTrue(all(row['JournalEqualsCommand'] and row['StdoutEqualsDisassembly'] and row['EmptyStderr'] for row in proof))
        proof[0]['Command']['Argv'].clear()
        self.assertEqual(len(bundle['Result']['Commands'][35]['Argv']), 4)

    def test_causal_producer_drift_and_boolean_exit(self):
        for index in (35, 36):
            for field, value in (('Exit', True), ('ExpectedExit', False), ('Status', 'FAIL'), ('TimedOut', True),
                                 ('State', 'PRELAUNCH'), ('Cwd', 'C:/foreign'), ('StdoutSha256', '0' * 64),
                                 ('StderrSha256', '0' * 64), ('Stdout', 'foreign.stdout'), ('Stderr', 'foreign.stderr')):
                suite, bundle, roles, data = producer_model()
                command = bundle['Result']['Commands'][index]; command[field] = value
                name = 'commands/%03d.json' % index
                data[bundle['Root'] / name] = encoded(command)
                bundle['Artifacts'][name] = sha(data[bundle['Root'] / name])
                self.reject(lambda: subject.dump_producers(suite, bundle, roles), '%d/%s' % (index, field))
            for label in ('argv', 'journal', 'stdout', 'stderr', 'duplicate-json-key'):
                suite, bundle, roles, data = producer_model()
                name = 'commands/%03d.json' % index
                if label == 'argv':
                    bundle['Result']['Commands'][index]['Argv'][-1] += '.foreign'
                    data[bundle['Root'] / name] = encoded(bundle['Result']['Commands'][index])
                elif label == 'journal':
                    data[bundle['Root'] / name] = encoded(dict(bundle['Result']['Commands'][index], Extra=True))
                elif label == 'duplicate-json-key':
                    raw = data[bundle['Root'] / name]
                    data[bundle['Root'] / name] = b'{"Exit":0,' + raw[1:]
                else:
                    name = 'commands/%03d.%s' % (index, label)
                    data[bundle['Root'] / name] += b'drift'
                bundle['Artifacts'][name] = sha(data[bundle['Root'] / name])
                self.reject(lambda: subject.dump_producers(suite, bundle, roles), '%d/%s' % (index, label))

    def test_no_io_or_native_execution_for_pure_joins(self):
        item = origins(); model = producer_model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no host file reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no file opens')):
            self.assertIs(subject.join_origins(*item)['CommonOriginsJoined'], True)
            self.assertEqual(len(subject.dump_producers(*model[:3])), 2)

    def test_terminal_schema_bounded_claims_and_detached_evidence(self):
        leaf = inject('effects_terminal_leaf', HERE / 'final_common_effects.py', INPUTS[HERE / 'final_common_effects.py'])
        effects, binding, slot, placement = origins()
        effects.update(Scope=leaf.SCOPE, Bodies=[dict(Name=name) for name in COMMON],
            CompleteCommonBodiesPreserved=True, WholeImageNamedCompilerArtifactsAbsent=True,
            ProtectedCloneNamesAbsent=True, RequiredCellsSatisfied=0, **dict.fromkeys(leaf.NONCLAIMS, False))
        original = dict(Bindings=dict(BindingProof=binding), Isolation=dict(SlotProof=slot), ThreadPlacement=placement)
        proof = dict(Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=subject.SCOPE,
            Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
            RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', SourcePlacement=original, CommonEffects=effects,
            CommonOriginJoin=subject.join_origins(effects, binding, slot, placement), IRDefinitionSurface=dict(Synthetic=True),
            DumpProducers=[], Invocation=dict(Synthetic=True), **dict.fromkeys(subject.NOCLAIMS, False),
            **dict.fromkeys(subject.PHASES, True))
        base = NS(require_report=Mock(return_value=None))
        expected = copy.deepcopy(proof)
        def check(row): return subject.require_report(row, expected, base, {}, None, (None, None), leaf)
        self.assertIsNone(check(proof))
        for key, value in proof.items():
            row = copy.deepcopy(proof)
            if type(value) is dict: row[key]['Extra'] = True
            elif type(value) is list: row[key].append('drift')
            elif value is None: row[key] = 'error'
            elif type(value) is bool: row[key] = not value
            elif type(value) is int: row[key] = True if value == 0 else value + 1
            else: row[key] += '-drift'
            self.reject(lambda: check(row), 'terminal/' + key)
        row = copy.deepcopy(proof); row['Extra'] = True
        self.reject(lambda: check(row), 'extra terminal field')
        self.assertGreaterEqual(base.require_report.call_count, 1)


def main(argv=None):
    global subject, INPUTS
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap bytes')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('effects_replay.py', 'EFFECTS_REPLAY_CONTRACT.md', 'final_common_effects.py',
                 'FINAL_COMMON_EFFECTS_CONTRACT.md', 'placement_replay.py'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('effects_caller_host_subject', HERE / 'effects_replay.py', INPUTS[HERE / 'effects_replay.py'])
    intended, copies = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        copies.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native process')), \
            patch('os.system', side_effect=AssertionError('no shell')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8')); put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = [str(path) for path, raw in INPUTS.items() if path.read_bytes() != raw]
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=copies,
        Scope='PURE_HOST_SYNTHETIC_EFFECTS_PRODUCER_AND_ORIGIN_JOINS_ONLY',
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        ActualCaptureInspected=False, RealELFParsed=False, FullOrchestrationTested=False,
        Qualification=False, HostedCIQualified=False, CpuExecution=False, BoardExecution=False,
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    if any(path.read_bytes() != raw for path, raw in INPUTS.items()): raise ValueError('late host source drift')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'],
        Errors=report['Errors'], DiagnosticEvents=len(EVENTS), ResultsSha256=sha(encoded(report)),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('effects_caller_host_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
