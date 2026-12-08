"""Retained synthetic worker-chain tests using unchanged saved-byte parsers."""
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
ROOT = HERE.parents[2]
LEAF = HERE / 'worker_chains.py'
CONTRACT = HERE / 'WORKER_CHAINS_CONTRACT.md'
ATTRIBUTES = ROOT / 'tools/fixtures/cm3_lto_attributes/attributes.py'
UTILS = ROOT / 'tools/fixtures/cm3_lto_attributes/runner.py'
PINS = {LEAF: '8676C261DCFFF35BC3E6858899068C4B214716C3DC5FBB04124661F74DBE7C9A',
    ATTRIBUTES: '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0',
    UTILS: '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A'}
GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic', 'stress-protected', 'stress-unprotected')
STARTS = (13, 19, 25, 31, 37, 43)
COMMON = ('context_core', 'context_runtime_state', 'context_panic')
SUFFIXES = ('', '.ltrans_args', '.ltrans0.ltrans_args', '.wpa.args.0',
    '.ltrans0.ltrans.args.0', '.ltrans.out', '.ltrans0.o', '.ltrans0.ltrans.o', '.ltrans0.ltrans.s')
HOSTILE = ('-finstrument-functions', '-fstack-protector-all', '-fprofile-arcs',
    '-ftest-coverage', '-fsanitize=undefined', '-fsanitize-coverage=trace-pc')
TARGET = ('-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2',
    '-flto-partition=one', '-nostdlib', '-r', '-flinker-output=nolto-rel')
NONCLAIMS = ('Qualification', 'FullCellSatisfied', 'FreshCompilerExecuted',
    'OsProcessTraceVerified', 'DependenciesRecomputed', 'SlimIRRecomputed',
    'MachineEffectsRecomputed', 'ResolutionFileSemantics', 'WrapperExecutionProved',
    'SourceToMachineSemanticProof', 'FullAttributeEquivalence', 'TransitiveProtection',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
SPEC_TOKEN = b'%{fprofile-arcs|fcondition-coverage|fprofile-generate*|coverage:-lgcov}'
SPEC_REPLACEMENT = b'%{fprofile-arcs|fcondition-coverage|fprofile-generate*|coverage:}'
INPUTS, EVENTS, TRACES = {}, [], []
subject = attributes = utils = SYNTHETIC_ROOT = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def binding(path, digest):
    if type(path) is not str or not Path(path).is_absolute(): raise AssertionError('synthetic absolute path boundary')
    return dict(Path=path, Sha256=digest)


def saved(args):
    return ('\n'.join(value.replace('\\', '\\\\') for value in args) + '\n').encode('ascii')


def header_only(raw):
    """Explicit stub: no real ELF structures, parser, or machine semantics."""
    if not raw.startswith(b'\x7fELF\x01\x01'): raise ValueError('synthetic header boundary')
    return dict(SyntheticHeaderOnly=True, Class=32, Endianness='little')


def model():
    item = NS(root=SYNTHETIC_ROOT / 'owned', raw={}, reads=[])
    artifacts = {}
    def own(relative, raw):
        path = item.root / relative
        item.raw[path] = raw
        artifacts[relative] = sha(raw)
        return binding(str(path), sha(raw))
    gcc = SYNTHETIC_ROOT / 'tools/gcc.exe'
    workers = {}
    for name in ('lto1', 'as'):
        path = SYNTHETIC_ROOT / ('tools/' + name + '.exe')
        item.raw[path] = ('synthetic executable identity/' + name).encode('ascii')
        workers[name] = binding(str(path), sha(item.raw[path]))
    item.raw[gcc] = b'synthetic compiler identity, never executed'
    hashes = {str(path): sha(raw) for path, raw in item.raw.items()}
    item.native = dict(CapturedCompiler=str(gcc), InputHashes=copy.deepcopy(hashes), ResolvedWorkers=workers)
    original = b'*link:\n' + SPEC_TOKEN + b'\n*other:\nunchanged\n'
    specs = own('driver/no-auto-gcov.specs', original.replace(SPEC_TOKEN, SPEC_REPLACEMENT))
    own('driver/original.specs', original)
    own('commands/000.stdout', original)
    positive = [own('ir/positive/' + name + '.o', ('IR/positive/' + name).encode('ascii')) for name in COMMON]
    flags = [*TARGET[:4], '-flto', '-fno-fat-lto-objects', *HOSTILE]
    commands = [dict(Argv=[], Label='unused', Cwd=str(item.root), Exit=0,
        ExpectedExit=0, TimedOut=False, Status='PASS') for _ in range(45)]
    commands[0]['Argv'] = [str(gcc), '-dumpspecs']
    rows = []
    for index, (group, start) in enumerate(zip(GROUPS, STARTS)):
        objects = copy.deepcopy(positive)
        if 1 <= index <= 3:
            name = COMMON[index - 1]
            objects[index - 1] = own('ir/' + group + '/' + name + '.o', ('IR/' + group + '/' + name).encode('ascii'))
        elif index >= 4:
            objects = [own('ir/' + group + '/stress.o', ('IR/' + group + '/stress').encode('ascii'))]
        prefix = 'lowered/' + group + '/aggregate.o'
        lowered = str(item.root / prefix)
        intermediate, machine, assembly = (lowered + suffix for suffix in
            ('.ltrans0.o', '.ltrans0.ltrans.o', '.ltrans0.ltrans.s'))
        wpa = [*TARGET, *HOSTILE, '-fwpa', '-specs=' + specs['Path'], *(row['Path'] for row in objects)]
        ltrans = [*TARGET, *HOSTILE, '-fltrans', '-specs=' + specs['Path'], '-o', machine, intermediate]
        buffers = [b'synthetic aggregate/' + group.encode('ascii'), saved(wpa), saved(ltrans),
            saved([row['Path'] for row in objects]), saved([intermediate]),
            ('1\n' + intermediate + '\n').encode('ascii'), b'synthetic intermediate/' + group.encode('ascii'),
            b'\x7fELF\x01\x01synthetic machine/' + group.encode('ascii'), b'synthetic assembly, never assembled\n']
        files = [own(prefix + suffix, raw) for suffix, raw in zip(SUFFIXES, buffers)]
        wpa_command = [workers['lto1']['Path'], *TARGET, *HOSTILE, '-fwpa', '@' + lowered + '.wpa.args.0']
        ltrans_command = [workers['lto1']['Path'], *TARGET, *HOSTILE, '-fltrans', '-o', assembly,
            '@' + lowered + '.ltrans0.ltrans.args.0']
        assembler = [workers['as']['Path'], '-march=armv7-m', '-mfloat-abi=soft', '-o', machine, assembly]
        transcript = ('\n' + '\n'.join(' ' + ' '.join(argv) for argv in
            (wpa_command, ltrans_command, assembler)) + '\n').encode('ascii')
        command = commands[start]
        command.update(Argv=[str(gcc), *flags, '-specs=' + specs['Path'], '-v',
            '-flto-partition=one', '-save-temps=obj', '-Wl,-plugin-opt=-save-temps',
            '-nostdlib', '-r', '-flinker-output=nolto-rel', *(row['Path'] for row in objects), '-o', lowered],
            Label='lower ' + group)
        for role, extension, raw in (('Stdout', 'stdout', b''), ('Stderr', 'stderr', transcript)):
            relative = 'commands/%03d.%s' % (start, extension)
            own(relative, raw)
            command[role], command[role + 'Sha256'] = relative, sha(raw)
        rows.append(dict(Group=group, Inputs=objects, Object=lowered, ObjectSha256=files[0]['Sha256'],
            CommandIndices=[start, start + 1], ActualWorker='old proof is not consumed',
            Effects='old effects are not consumed'))
    item.bundle = dict(Root=item.root, Artifacts=artifacts, Result=dict(InputHashes=copy.deepcopy(hashes),
        Compilations=[dict(CompileFlags=flags)], Commands=commands, Lowerings=rows))
    item.plan = subject.inputs(item.bundle, item.native, binding)
    item.attrs = NS(HOSTILE_FLAGS=attributes.HOSTILE_FLAGS,
        adapt_specs=Mock(wraps=attributes.adapt_specs), require_hostile_options=Mock(wraps=attributes.require_hostile_options))
    item.helpers = NS(worker_chain=Mock(wraps=utils.worker_chain), worker_evidence_pass=Mock(wraps=utils.worker_evidence_pass))
    item.checked = Mock(side_effect=lambda path: Path(path))
    item.stable = Mock(side_effect=lambda path: path)
    item.header = Mock(side_effect=header_only)
    return item


def records(plan):
    result = [plan[key] for key in ('Specs', 'OriginalSpecs', 'DumpSpecs')] + list(plan['Workers'].values())
    for row in plan['Plans']: result += row['Inputs'] + row['Files'] + list(row['Streams'].values())
    return result


def reenroll(item, path, raw):
    """Change synthetic admitted bytes and their bindings, so real parsers see drift."""
    path = Path(path)
    item.raw[path] = raw
    for row in records(item.plan):
        if row['Path'] == str(path): row['Sha256'] = sha(raw)


def inspect(item, read=None):
    def synthetic_read(path, digest):
        item.reads.append(dict(Path=str(path), Sha256=digest))
        return item.raw[path]
    return subject.inspect(item.plan, read or synthetic_read, item.helpers, item.attrs,
        checked_path=item.checked, stable_path=item.stable, require_elf32le=item.header)


def file_at(item, index):
    return Path(item.plan['Plans'][0]['Files'][index]['Path'])


def transcript_change(item, stage, transform):
    path = Path(item.plan['Plans'][0]['Streams']['Stderr']['Path'])
    lines = item.raw[path].decode('ascii').splitlines()
    # The synthetic transcript begins with an empty line; three actual invocations follow.
    lines[stage + 1] = ' ' + ' '.join(transform(lines[stage + 1].split()))
    reenroll(item, path, ('\n'.join(lines) + '\n').encode('ascii'))


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def no_parsers(self, item):
        item.attrs.adapt_specs.assert_not_called()
        item.attrs.require_hostile_options.assert_not_called()
        item.helpers.worker_chain.assert_not_called()
        item.header.assert_not_called()

    def test_exact_source_buffers_pins_catalogs_and_bootstrap_injection(self):
        for module, path in ((subject, LEAF), (attributes, ATTRIBUTES), (utils, UTILS)):
            self.assertEqual(module.__executed_source_bytes__, INPUTS[path])
        for path, pin in PINS.items(): self.assertEqual(sha(INPUTS[path]), pin)
        for key, expected in (('GROUPS', GROUPS), ('STARTS', STARTS), ('COMMON', COMMON),
                              ('SUFFIXES', SUFFIXES), ('NONCLAIMS', NONCLAIMS)):
            self.assertEqual(getattr(subject, key), expected)
        self.assertEqual(tuple(attributes.HOSTILE_FLAGS), HOSTILE)
        own = Path(__file__).resolve()
        main = Mock(return_value=29)
        loader = Mock(return_value=NS(main=main))
        with patch.object(Path, 'read_bytes', return_value=INPUTS[own]), patch.dict(bootstrap.__globals__, inject=loader):
            self.assertEqual(bootstrap(), 29)
        self.assertEqual(loader.call_args.args[1:], (own, INPUTS[own]))
        main.assert_called_once_with()

    def test_six_real_chains_outputs_and_snapshot_reads_no_old_proof_reuse(self):
        item = model(); before = copy.deepcopy(item.plan)
        callback = Mock(side_effect=binding)
        self.assertEqual(subject.inputs(item.bundle, item.native, callback), item.plan)
        self.assertEqual(callback.call_count, 77)
        self.assertTrue(all(len(call.args) == 2 for call in callback.call_args_list))
        with patch.object(utils, 'worker_diagnostics', wraps=utils.worker_diagnostics) as diagnostics:
            result = inspect(item)
            self.assertEqual(diagnostics.call_count, 6)
        self.assertEqual(item.plan, before)
        self.assertEqual(len(item.reads), 85)
        self.assertEqual(len({row['Path'] for row in item.reads}), 79)
        self.assertEqual(item.helpers.worker_chain.call_count, 6)
        self.assertEqual(item.helpers.worker_evidence_pass.call_count, 6)
        self.assertEqual(item.attrs.require_hostile_options.call_count, 6)
        self.assertEqual(item.header.call_count, 6)
        self.assertEqual(item.checked.call_count, 18)
        self.assertEqual(result['Scope'], 'CURRENT_CM3_O2_LTO_RETAINED_SIX_WORKER_CHAINS_ONLY')
        self.assertEqual((result['WorkerChains'], result['WorkerInvocations'], result['AssemblerInvocations']), (6, 12, 6))
        for field in ('FreshWorkerOptionsRecomputed', 'CompilerReportedExecutionRecomputed', 'SpecsAdaptationRecomputed'):
            self.assertIs(result[field], True)
        self.assertIs(type(result['RequiredCellsSatisfied']), int)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        self.assertEqual(result['UnresolvedAttribution'], [])
        self.assertEqual([row['Group'] for row in result['Results']], list(GROUPS))
        self.assertEqual([row['CommandIndex'] for row in result['Results']], list(STARTS))
        self.assertNotIn('Specs', result['DriverAdapter'])
        self.assertEqual(result['DriverAdapter']['OnlyRemovedBytes'], '-lgcov')
        self.assertIs(result['DriverAdapter']['InstrumentationCounterFlagsAdded'], False)
        for row, plan in zip(result['Results'], item.plan['Plans']):
            proof = row['Worker']
            self.assertEqual(proof['MachineSha256'], plan['Files'][7]['Sha256'])
            self.assertEqual(proof['WpaInputs'], plan['Inputs'])
            self.assertTrue(utils.worker_evidence_pass(proof))
            self.assertIs(proof['Execution']['OsProcessTraceVerified'], False)
        for field in NONCLAIMS: self.assertIs(result[field], False)
        for row in item.bundle['Result']['Lowerings']: row['ActualWorker'] = False; row['Effects'] = None
        self.assertEqual(subject.inputs(item.bundle, item.native, binding), before)
        TRACES.append(dict(Test=self._testMethodName, Result=result, PreflightReads=item.reads))

    def test_inputs_group_order_membership_and_literal_indices(self):
        for label in ('short', 'extra', 'reverse', 'tuple', 'foreign-group', 'wrong-indices', 'bool-index'):
            item = model(); rows = item.bundle['Result']['Lowerings']
            if label == 'short': rows.pop()
            elif label == 'extra': rows.append(copy.deepcopy(rows[0]))
            elif label == 'reverse': rows.reverse()
            elif label == 'tuple': item.bundle['Result']['Lowerings'] = tuple(rows)
            elif label == 'foreign-group': rows[0]['Group'] = 'foreign'
            elif label == 'wrong-indices': rows[0]['CommandIndices'] = [19, 20]
            else: rows[0]['CommandIndices'] = [True, 14]
            self.reject(lambda: subject.inputs(item.bundle, item.native, binding), label)

    def test_inputs_independent_compiler_workers_and_hash_authority(self):
        for role in ('compiler', 'lto1', 'as'):
            for catalog in ('native', 'attribute'):
                item = model()
                path = item.native['CapturedCompiler'] if role == 'compiler' else item.native['ResolvedWorkers'][role]['Path']
                target = item.native if catalog == 'native' else item.bundle['Result']
                target['InputHashes'][path] = '0' * 64
                self.reject(lambda: subject.inputs(item.bundle, item.native, binding), role + '/' + catalog)
        item = model(); item.native['CapturedCompiler'] = str(SYNTHETIC_ROOT / 'foreign/gcc.exe')
        item.native['InputHashes'][item.native['CapturedCompiler']] = '1' * 64
        self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'foreign compiler')
        for role in ('lto1', 'as'):
            item = model(); item.native['ResolvedWorkers'][role]['Sha256'] = '0' * 64
            self.reject(lambda: subject.inputs(item.bundle, item.native, binding), role + '/record hash')

    def test_inputs_ordered_ir_replacements_objects_and_manifest_bindings(self):
        for index in range(6):
            for label in ('missing-ir', 'wrong-ir-hash', 'foreign-ir', 'wrong-object', 'object-hash'):
                item = model(); row = item.bundle['Result']['Lowerings'][index]
                if label == 'missing-ir': row['Inputs'].pop()
                elif label == 'wrong-ir-hash': row['Inputs'][0]['Sha256'] = '0' * 64
                elif label == 'foreign-ir': row['Inputs'][0]['Path'] = str(SYNTHETIC_ROOT / 'foreign.o')
                elif label == 'wrong-object': row['Object'] = str(SYNTHETIC_ROOT / 'foreign-aggregate.o')
                else: row['ObjectSha256'] = '0' * 64
                self.reject(lambda: subject.inputs(item.bundle, item.native, binding), str(index) + '/' + label)
        item = model(); item.bundle['Result']['Lowerings'][0]['Inputs'].reverse()
        self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'IR order')
        item = model(); item.bundle['Result']['Lowerings'][1]['Inputs'] = item.bundle['Result']['Lowerings'][0]['Inputs']
        self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'mutant must replace own IR')
        for relative in ('driver/no-auto-gcov.specs', 'commands/000.stdout',
                'lowered/stress-unprotected/aggregate.o.ltrans0.ltrans.s'):
            item = model(); item.bundle['Artifacts'].pop(relative)
            self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'missing manifest/' + relative)
        for callback in (lambda path, digest: dict(Path=str(SYNTHETIC_ROOT / 'already-watched.o'), Sha256=digest),
                lambda path, digest: dict(Path=path, Sha256='0' * 64),
                lambda path, digest: dict(Path=path, Sha256=digest, Extra=True)):
            item = model()
            self.reject(lambda: subject.inputs(item.bundle, item.native, callback), 'binding substitution')

    def test_inputs_complete_lower_command_and_stream_identity(self):
        for field, value in (('Argv', []), ('Label', 'lower foreign'), ('Cwd', str(SYNTHETIC_ROOT)),
                ('Stdout', 'commands/019.stdout'), ('Stderr', 'commands/019.stderr'),
                ('StdoutSha256', '0' * 64), ('StderrSha256', '0' * 64)):
            item = model(); item.bundle['Result']['Commands'][13][field] = value
            self.reject(lambda: subject.inputs(item.bundle, item.native, binding), field)
        for flag in ('-specs=', '-save-temps=obj', '-flto-partition=one', '-nostdlib', '-o'):
            item = model(); command = item.bundle['Result']['Commands'][13]
            command['Argv'] = [value for value in command['Argv'] if not value.startswith(flag)]
            self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'missing argv/' + flag)
        item = model(); item.bundle['Result']['Commands'][0]['Argv'].append('-v')
        self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'exact dumpspecs argv')
        for value in ((), [True], [''], [1]):
            item = model(); item.bundle['Result']['Compilations'][0]['CompileFlags'] = value
            self.reject(lambda: subject.inputs(item.bundle, item.native, binding), 'flags=' + repr(value))

    def test_all_owned_bytes_preflight_before_any_parser(self):
        reference = model(); paths = sorted({row['Path'] for row in records(reference.plan)})
        for path in paths:
            item = model(); item.raw[Path(path)] += b'changed without reenrollment'
            self.reject(lambda: inspect(item), 'hash/' + path, 'complete raw worker input preflight')
            self.no_parsers(item)
        for value in (bytearray(b'mutable'), None, 'not bytes'):
            item = model(); item.raw[Path(item.plan['Plans'][-1]['Files'][-1]['Path'])] = value
            self.reject(lambda: inspect(item), 'type/' + repr(value), 'complete raw worker input preflight')
            self.no_parsers(item)

    def test_original_specs_stdout_and_exact_adaptation(self):
        for label in ('dump-mismatch', 'adapted-drift', 'missing-token', 'duplicate-token', 'nul'):
            item = model(); original = Path(item.plan['OriginalSpecs']['Path'])
            dump = Path(item.plan['DumpSpecs']['Path']); adapted = Path(item.plan['Specs']['Path'])
            if label == 'dump-mismatch': reenroll(item, dump, item.raw[dump] + b'drift')
            elif label == 'adapted-drift': reenroll(item, adapted, item.raw[adapted] + b'drift')
            else:
                raw = item.raw[original]
                raw = raw.replace(SPEC_TOKEN, b'') if label == 'missing-token' else raw + (SPEC_TOKEN if label == 'duplicate-token' else b'\0')
                reenroll(item, original, raw); reenroll(item, dump, raw)
            self.reject(lambda: inspect(item), label)
            item.helpers.worker_chain.assert_not_called()

    def test_saved_both_stages_require_six_hostile_and_target_flags(self):
        for index in (1, 2):
            for flag in (*HOSTILE, *TARGET):
                item = model(); path = file_at(item, index)
                values = utils.argument_lines(item.raw[path]); values.remove(flag)
                reenroll(item, path, saved(values))
                self.reject(lambda: inspect(item), str(index) + '/missing/' + flag, exception=attributes.Rejected)

    def test_saved_counterflags_target_and_argument_grammar_rejected(self):
        forbidden = ('-fno-instrument-functions', '-finstrument-functions-exclude-file-list=x',
            '-fno-stack-protector', '-fno-profile-arcs', '-fno-test-coverage', '-fno-sanitize=all',
            '-fno-lto', '-O3', '-mcpu=cortex-m55', '-mfloat-abi=hard', '-mfpu=fpv5-d16',
            '-flto-partition=balanced', '-ffat-lto-objects', '-fstack-protector', '-fsanitize=address', '-lgcov')
        for index in (1, 2):
            for flag in forbidden:
                item = model(); path = file_at(item, index)
                reenroll(item, path, item.raw[path] + flag.encode('ascii') + b'\n')
                self.reject(lambda: inspect(item), str(index) + '/' + flag, exception=attributes.Rejected)
            for raw in (b'', b'\0', b'\xff', b' -fwpa\n', b'-fwpa\n\n'):
                item = model(); reenroll(item, file_at(item, index), raw)
                self.reject(lambda: inspect(item), str(index) + '/grammar/' + repr(raw), exception=attributes.Rejected)

    def test_saved_specs_responses_and_complete_partition_machine_chain(self):
        for index in (1, 2):
            for mode in ('missing', 'duplicate', 'foreign'):
                item = model(); path = file_at(item, index); values = utils.argument_lines(item.raw[path])
                spec = '-specs=' + item.plan['Specs']['Path']
                if mode == 'missing': values.remove(spec)
                elif mode == 'duplicate': values.append(spec)
                else: values[values.index(spec)] = '-specs=foreign.specs'
                reenroll(item, path, saved(values))
                self.reject(lambda: inspect(item), str(index) + '/specs/' + mode)
        for index in (3, 4, 5):
            item = model(); reenroll(item, file_at(item, index), b'foreign.o\n')
            self.reject(lambda: inspect(item), 'response/list/' + str(index))
        for label in ('wpa-order', 'wpa-input', 'ltrans-input', 'ltrans-output', 'duplicate-output', 'list-count', 'list-partitions'):
            item = model(); index = 1 if label.startswith('wpa') else 2
            path = file_at(item, index); values = utils.argument_lines(item.raw[path])
            if label == 'wpa-order': values[-2:] = values[-2:][::-1]
            elif label == 'wpa-input': values[-1] = 'foreign.o'
            elif label == 'ltrans-input': values[-1] = 'foreign.o'
            elif label == 'ltrans-output': values[values.index('-o') + 1] = 'foreign.o'
            elif label == 'duplicate-output': values.extend(['-o', 'foreign.o'])
            elif label == 'list-count': reenroll(item, file_at(item, 5), b'not-a-count\n' + str(file_at(item, 6)).encode('ascii') + b'\n')
            else: reenroll(item, file_at(item, 5), item.raw[file_at(item, 5)] + b'extra.o\n')
            if not label.startswith('list-'): reenroll(item, path, saved(values))
            self.reject(lambda: inspect(item), label)

    def test_actual_transcript_grammar_cardinality_and_stage_order(self):
        for label in ('stdout', 'empty', 'nul', 'non-ascii', 'warning', 'error', 'fatal', 'missing-worker',
                      'extra-worker', 'reordered', 'missing-assembler', 'extra-assembler', 'quoted'):
            item = model(); row = item.plan['Plans'][0]
            path = Path(row['Streams']['Stderr']['Path']); raw = item.raw[path]; lines = raw.splitlines()
            if label == 'stdout': reenroll(item, row['Streams']['Stdout']['Path'], b'unexpected output')
            elif label == 'empty': reenroll(item, path, b'')
            elif label == 'nul': reenroll(item, path, raw + b'\0')
            elif label == 'non-ascii': reenroll(item, path, raw + b'\xff')
            elif label in ('warning', 'error', 'fatal'):
                reenroll(item, path, raw + (('fatal error' if label == 'fatal' else label) + ': bad\n').encode('ascii'))
            elif label == 'missing-worker': reenroll(item, path, b'\n'.join([lines[0], *lines[2:]]) + b'\n')
            elif label == 'extra-worker': reenroll(item, path, raw + lines[1] + b'\n')
            elif label == 'reordered': reenroll(item, path, b'\n'.join([lines[0], lines[2], lines[1], lines[3]]) + b'\n')
            elif label == 'missing-assembler': reenroll(item, path, b'\n'.join(lines[:3]) + b'\n')
            elif label == 'extra-assembler': reenroll(item, path, raw + lines[3] + b'\n')
            else: transcript_change(item, 0, lambda args: [*args, '"quoted"'])
            self.reject(lambda: inspect(item), label)

    def test_actual_worker_executable_response_and_assembly_chain(self):
        for stage in (0, 1):
            for label in ('executable', 'response', 'extra-response', 'missing-hostile', 'assembly-output'):
                if label == 'assembly-output' and stage == 0: continue
                item = model()
                def transform(args):
                    if label == 'executable': args[0] = str(SYNTHETIC_ROOT / 'foreign/lto1.exe')
                    elif label == 'response': args[-1] = '@foreign.args'
                    elif label == 'extra-response': args.append('@foreign.args')
                    elif label == 'missing-hostile': args.remove(HOSTILE[0])
                    else: args[args.index('-o') + 1] = 'foreign.s'
                    return args
                transcript_change(item, stage, transform)
                self.reject(lambda: inspect(item), str(stage) + '/' + label)
        for label in ('executable', 'output', 'source', 'response', 'duplicate-output'):
            item = model()
            def transform(args):
                if label == 'executable': args[0] = str(SYNTHETIC_ROOT / 'foreign/as.exe')
                elif label == 'output': args[args.index('-o') + 1] = 'foreign.o'
                elif label == 'source': args[-1] = 'foreign.s'
                elif label == 'response': args.insert(-1, '@unbound.args')
                else: args.insert(-1, '-o')
                return args
            transcript_change(item, 2, transform)
            self.reject(lambda: inspect(item), 'assembler/' + label)

    def test_actual_execution_counterflags_duplicates_stage_and_target_policy(self):
        extra_flags = ('-fno-instrument-functions', '-finstrument-functions-exclude-file-list=x',
            '-fno-stack-protector', '-fno-profile-arcs', '-fno-test-coverage', '-fno-sanitize=all', '-fno-lto',
            '-fstack-protector', '-fsanitize=address', '-fsanitize-coverage=trace-cmp',
            '-O3', '-mcpu=cortex-m55', '-march=armv8-m.main', '-mfloat-abi=hard',
            '-mfpu=fpv5-d16', '-marm', '-flto-partition=balanced', '-ffat-lto-objects')
        for stage, marker in enumerate(('-fwpa', '-fltrans')):
            for flag in (*extra_flags, *HOSTILE, marker, '-fltrans' if stage == 0 else '-fwpa'):
                item = model(); transcript_change(item, stage, lambda args: [*args, flag])
                self.reject(lambda: inspect(item), str(stage) + '/added/' + flag)
            for flag in TARGET[:4]:
                item = model(); transcript_change(item, stage, lambda args: [arg for arg in args if arg != flag])
                self.reject(lambda: inspect(item), str(stage) + '/missing/' + flag)

    def test_actual_assembler_target_required_and_contradictions(self):
        for flag in ('-march=armv7-m', '-mfloat-abi=soft'):
            item = model(); transcript_change(item, 2, lambda args: [arg for arg in args if arg != flag])
            self.reject(lambda: inspect(item), 'assembler/missing/' + flag)
        for flag in ('-march=armv8-m.main', '-mfloat-abi=hard'):
            item = model(); transcript_change(item, 2, lambda args: [args[0], flag, *args[1:]])
            self.reject(lambda: inspect(item), 'assembler/contradiction/' + flag)

    def test_callbacks_and_parser_rejections_propagate_without_verdict_fallback(self):
        for boundary in ('checked', 'stable', 'header'):
            item = model(); error = RuntimeError('synthetic ' + boundary + ' rejection')
            getattr(item, boundary).side_effect = error
            with self.assertRaises(RuntimeError) as raised: inspect(item)
            self.assertIs(raised.exception, error)
            EVENTS.append(dict(Test=self._testMethodName, Case=boundary, Rejection=str(error)))
        item = model(); error = RuntimeError('synthetic read rejection')
        with self.assertRaises(RuntimeError) as raised: inspect(item, read=Mock(side_effect=error))
        self.assertIs(raised.exception, error); self.no_parsers(item)
        EVENTS.append(dict(Test=self._testMethodName, Case='read', Rejection=str(error)))
        item = model(); reenroll(item, file_at(item, 7), b'not even a synthetic ELF header')
        self.reject(lambda: inspect(item), 'header boundary', 'synthetic header boundary')

    def test_fresh_worker_checker_must_return_literal_true_and_own_machine(self):
        for value in (None, False, 0, 1, 'PASS', {}):
            item = model(); item.helpers.worker_evidence_pass = Mock(return_value=value)
            self.reject(lambda: inspect(item), 'checker=' + repr(value), 'fresh worker proof shape')
        for label in ('machine-path', 'machine-hash'):
            item = model()
            def changed(*args):
                machine, proof = utils.worker_chain(*args)
                if label == 'machine-path': machine = SYNTHETIC_ROOT / 'foreign.o'
                else: proof['MachineSha256'] = '0' * 64
                return machine, proof
            item.helpers.worker_chain = Mock(side_effect=changed)
            self.reject(lambda: inspect(item), label, 'fresh chain reaches own machine')

    def test_real_parsers_use_only_closed_synthetic_snapshot_no_files_or_processes(self):
        item = model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no synthetic input filesystem reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no synthetic text reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no filesystem I/O')):
            self.assertIs(inspect(item)['FreshWorkerOptionsRecomputed'], True)


def main(argv=None):
    global INPUTS, subject, attributes, utils, SYNTHETIC_ROOT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    SYNTHETIC_ROOT = output / 'nonexistent-synthetic-inputs'
    INPUTS = {Path(__file__).resolve(): own}
    for path in (LEAF, CONTRACT, ATTRIBUTES, UTILS): INPUTS[path] = path.read_bytes()
    subject = inject('worker_chains_host_subject', LEAF, INPUTS[LEAF])
    attributes = inject('worker_chains_frozen_attributes', ATTRIBUTES, INPUTS[ATTRIBUTES])
    utils = inject('worker_chains_frozen_runner', UTILS, INPUTS[UTILS])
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
            patch.object(attributes, 'inspect_lowered', side_effect=AssertionError('no ELF semantic predicate')), \
            patch.object(utils, 'prepare', side_effect=AssertionError('no admission')), \
            patch.object(utils, 'lower', side_effect=AssertionError('no compilation')), \
            patch.object(utils, 'inspect_lowerings', side_effect=AssertionError('no old lowering facade')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS, CallTraces=TRACES)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_RETAINED_WORKER_CHAINS_REAL_SAVED_BYTE_PARSERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False,
        MockBoundaries=dict(InputReader='SYNTHETIC_OWNED_IMMUTABLE_BYTE_MAP_NO_DISK_INPUTS',
            PathAdmission='ABSOLUTE_SYNTHETIC_PATHS_NO_FILESYSTEM_IDENTITY',
            MachineHeader='SYNTHETIC_MAGIC_ONLY_NO_ELF_PARSER',
            Parsers='UNCHANGED_PINNED_ADAPT_SPECS_HOSTILE_OPTIONS_WORKER_CHAIN_DIAGNOSTICS_AND_SHAPE'),
        FrozenSourcePins={str(path): pin for path, pin in PINS.items()})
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
    return inject('worker_chains_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
