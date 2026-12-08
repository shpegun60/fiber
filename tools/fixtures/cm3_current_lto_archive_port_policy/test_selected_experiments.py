"""Retained synthetic tests: real saved-worker parsers, explicit machine stubs."""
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
LEAF = HERE / 'selected_experiments.py'
CONTRACT = HERE / 'SELECTED_EXPERIMENTS_CONTRACT.md'
PINNED = {
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py', '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
    'attribute_runner': ('tools/fixtures/cm3_lto_attributes/runner.py', '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A')}
GROUPS = ('selected', 'stress-supported', 'stress-raw')
STARTS = (16, 23, 30)
STEMS = ('fiber_port', 'fiber_port_boot', 'fiber_port_exception')
REASON = 'REJECT:CM3-LTO-ATTRIBUTES:protected stress has no compiler dependencies/constructors'
INPUTS, EVENTS, BASELINE = {}, [], {}
subject = utils = policy = attributes = attribute_runner = SYNTHETIC_ROOT = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, filename, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, filename))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(filename), 'exec'), module.__dict__)
    return module


def bind(value, digest):
    return dict(Path=value, Sha256=digest)


def saved(values):
    return ('\n'.join(value.replace('\\', '\\\\') for value in values) + '\n').encode('ascii')


class SyntheticELF:
    """No real ELF structures, parsing, mapping, relocation or instructions."""
    def __init__(self, value, data, group):
        self.path, self.data, self.group, self.final = value, data, group, False


def header_stub(raw):
    if not raw.startswith(b'SYNTHETIC-MACHINE:'): raise ValueError('synthetic header only')
    return dict(SyntheticHeaderOnly=True)


def machine_stub(image, core, disassembly, surface=None):
    names = utils.PUBLIC_FUNCTIONS + utils.LOCAL_FUNCTIONS if image.group == 'selected' else ('ctxrt_attribute_stress',)
    return dict(Status='CM3-LTO-PORT-POLICY-MACHINE-PASS', Scope='CM3_O2_LTO_SUPPORTED_PORT_POLICY_COMPONENT_ONLY',
        ObjectSha256=sha(image.data), DisassemblySha256=sha(disassembly), FinalELF=False,
        FunctionsAudited=len(names), FunctionEvidence=[dict(Name=name, BodySha256=sha(name.encode('ascii')),
            Instructions=1, References=[]) for name in names], CompleteExecutableCensus=True,
        ForbiddenDependenciesAbsent=True, RecognizedForbiddenFormsAbsent=True,
        RecognizedForbiddenForms=['SYNTHETIC-NOT-INSTRUCTION-EVIDENCE'], FullInstructionSemantics=False,
        OriginalTranslationUnitOwnership=False, SourceIRSemantics=False, AttributeOnlyProtection=False,
        GeneralRegistersOnlyEffectProved=False, CPUExecution=False, BoardExecution=False,
        GlobalQualification=False, RequiredCellsSatisfied=0)


def stress_stub(image, core, disassembly, attrs, *, supported):
    """Explicit fake machine inspector; real success predicates still check shape."""
    raw = image.group == 'stress-raw'
    if supported and raw: raise attributes.Rejected(REASON)
    name = 'ctxrt_attribute_stress'
    hooks = ['__cyg_profile_func_enter', '__cyg_profile_func_exit'] if raw else []
    refs = [dict(CompilerHook=True, OriginalHookTransferValidated=True, Target=dict(name=hook)) for hook in hooks]
    effects = dict(ObjectSha256=sha(image.data), Scope='CM3_O2_LTO_CONTEXT_ATTRIBUTE_EFFECT_COMPONENT_ONLY',
        UnresolvedAttribution=[], ProtectedFunctions=1, RequiredCellCount=0,
        AllProtectedBodiesClean=not raw, CompiledAnnotationMutantDetected=raw, StressFamiliesActivated=raw,
        ThreadSectionValidated=False, OrdinaryColdActivityValidated=False, ColdInlineAttributionValidated=True,
        RootEvidence=[dict(Name=name, BodySha256=sha(image.data), InstructionCount=1, References=refs,
            MappedData=[], Symbol=dict(name=name), DirectCompilerEffects=len(refs), AnnotationMutant=raw)],
        StressCounterEvidence=dict(Definition=dict(name='__gcov0.' + name), References=[dict(Synthetic=True)]) if raw else None,
        CompilerImports=hooks + ['__stack_chk_guard', '__stack_chk_fail', '__gcov_init', '__gcov_exit', '__gcov_merge_add',
            '__ubsan_handle_add_overflow', '__ubsan_handle_out_of_bounds', '__sanitizer_cov_trace_pc'] if raw else [],
        **dict.fromkeys(('TransitiveProtection', 'FullABI', 'FullIRSemantics', 'FullInstructionSemantics',
            'FullAttributeEquivalence', 'CPUExecution', 'BoardExecution', 'GlobalQualification'), False))
    result = dict(Status='CM3-LTO-PORT-POLICY-STRESS-EFFECTS-DETECTED' if raw else 'CM3-LTO-PORT-POLICY-STRESS-CLEAN',
        SupportedPolicy=not raw, RequiredCellsSatisfied=0, Effects=effects)
    if raw: result['CleanPredicateRejected'] = True
    else: result['CleanMachine'] = machine_stub(image, core, disassembly)
    return result


def direct_clean_stub(image, core, *, stress):
    if stress is not True or image.group != 'stress-raw': raise AssertionError('unexpected direct synthetic clean role')
    raise attributes.Rejected(REASON)


def model():
    item = NS(root=SYNTHETIC_ROOT / 'owned', raw={}, reads=[], images={})
    artifacts = {}
    def own(relative, raw):
        value = str(item.root / relative); item.raw[Path(value)] = raw; artifacts[relative] = sha(raw)
        return bind(value, sha(raw))
    item.own = own
    native_root = SYNTHETIC_ROOT / 'native'
    hashes = {}
    def native_file(relative, raw):
        value = str(native_root / relative); item.raw[Path(value)] = raw; hashes[value] = sha(raw)
        return bind(value, sha(raw))
    compiler = native_file('tools/arm-none-eabi-gcc.exe', b'compiler identity, never executed')
    tools = {name: native_file('tools/arm-none-eabi-' + name + '.exe', ('synthetic/' + name).encode('ascii'))
             for name in ('objdump', 'readelf', 'nm')}
    workers = {name: native_file('workers/' + name + '.exe', ('synthetic/' + name).encode('ascii')) for name in ('lto1', 'as')}
    plugin = native_file('workers/liblto_plugin.dll', b'plugin identity, never loaded')
    flags = ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto', '-fno-fat-lto-objects',
             '-I' + str(native_root / 'cmsis'), '-include', str(native_root / 'main.h')]
    sources = [dict(Source=str(native_root / ('source/unused%d.c' % index)), SourceSha256='0' * 64,
        Object=str(native_root / ('objects/%02d.o' % index)), CompileFlags=copy.deepcopy(flags)) for index in range(9)]
    for index, stem in enumerate(STEMS, 3):
        source = native_file('source/fiber/port/ARM_CM3/' + stem + '.c', ('synthetic unchanged source/' + stem).encode('ascii'))
        sources[index].update(Source=source['Path'], SourceSha256=source['Sha256'])
    native = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Sources=sources,
        CapturedCompiler=compiler['Path'], InputHashes=hashes, ResolvedWorkers=workers, LTOPlugin=plugin)
    commands = [dict(Argv=['outside-leaf'], Cwd=str(item.root), Exit=0, ExpectedExit=0, Label='outside leaf',
        Seconds=0.01, State='TERMINAL', Status='PASS', TimedOut=False) for _ in range(37)]
    def command(index, argv, label, stdout=b'', stderr=b''):
        row = commands[index]; row.update(Argv=argv, Label=label)
        for role, extension, raw in (('Stdout', 'stdout', stdout), ('Stderr', 'stderr', stderr)):
            relative = 'commands/%03d.%s' % (index, extension)
            record = own(relative, raw); row[role] = relative; row[role + 'Sha256'] = record['Sha256']
    original = b'*link:\n%{fprofile-arcs|fcondition-coverage|fprofile-generate*|coverage:-lgcov}\n*other:\nunchanged\n'
    adapter = attributes.adapt_specs(original)
    specs = own('driver/no-auto-gcov.specs', adapter['Specs']); orig = own('driver/original.specs', original)
    command(0, [compiler['Path'], '-dumpspecs'], 'dump compiler specs', original)
    report = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Commands=commands,
        PositiveSources=copy.deepcopy(sources), InputHashes=copy.deepcopy(hashes), Compilations=[], Lowerings=[],
        DriverAdapter={key: value for key, value in adapter.items() if key != 'Specs'})
    report['DriverAdapter'].update(OriginalPath=orig['Path'], AdaptedPath=specs['Path'])
    seed = NS(source=lambda index: sources[index])
    definitions = {}
    for position, (group, index, start, count) in enumerate(subject.COMPILES):
        stem = STEMS[index - 3] if group == 'selected' else 'stress'
        source = (bind(sources[index]['Source'], sources[index]['SourceSha256']) if group == 'selected'
                  else own('private/' + group + '/stress.c', policy.stress_source(attributes)['Source']))
        obj = own('ir/' + group + '/' + stem + '.o', ('synthetic IR/' + group + '/' + stem).encode('ascii'))
        deps = [own('ir/' + group + '/' + stem + suffix, b'synthetic dependencies, not reparsed')
                for suffix in ('.discovery.d', '.compile.d')]
        actual_flags = utils.flags_for(seed, index, supported=group != 'stress-raw')
        row = dict(Group=group, TemplateIndex=index, Source=source['Path'], SourceSha256=source['Sha256'],
            Object=obj['Path'], ObjectSha256=obj['Sha256'], OriginalCompileFlags=copy.deepcopy(flags), CompileFlags=actual_flags,
            SupportedPolicy=group != 'stress-raw', OriginalSelectedSourceUnchanged=group == 'selected',
            CommandIndices=list(range(start, start + count)), DiscoveryDependencyFile=deps[0]['Path'], CompileDependencyFile=deps[1]['Path'])
        report['Compilations'].append(row)
        command(start, [compiler['Path'], *actual_flags, '-M', '-MF', deps[0]['Path'], '-MT', 'pilot-source-' + str(index), source['Path']],
                'discover ' + group + ' ' + stem)
        command(start + 1, [compiler['Path'], *actual_flags, '-MD', '-MF', deps[1]['Path'], '-MT', 'pilot-source-' + str(index),
                '-c', source['Path'], '-o', obj['Path']], 'compile ' + group + ' ' + stem)
        command(start + 2, [tools['readelf']['Path'], '-hSW', obj['Path']], 'inspect slim ' + stem, b'synthetic unparsed slim query')
        command(start + 3, [tools['nm']['Path'], '--plugin', plugin['Path'], '-u', obj['Path']], 'imports ' + group + ' ' + stem)
        if position < 3:
            names = {name: 'T' for name in (policy.RUNTIME, policy.BOOT, policy.EXCEPTION)[position]}
            if position == 0: names.update({policy.PRIVATE: 'D', policy.STORAGE: 'D'})
            if position == 1: names['fiber_fallback_initial_msp'] = 'W'
            raw = ''.join(name + ' ' + kind + ' 0\n' for name, kind in names.items()).encode('ascii')
            row['IRDefinitions'] = utils.parse_ir_definitions(raw)
            definitions[('runtime', 'boot', 'exception')[position]] = row['IRDefinitions']
            command(start + 4, [tools['nm']['Path'], '--plugin', plugin['Path'], '-P', '-S', '--defined-only', obj['Path']],
                    'definitions ' + group + ' ' + stem, raw)
    report['IRDefinitionSurface'] = policy.inspect_ir_definitions(definitions)
    core = NS(_ELF=SyntheticELF)
    for group, start in zip(GROUPS, STARTS):
        supported = group != 'stress-raw'
        compiles = report['Compilations'][:3] if group == 'selected' else [report['Compilations'][3 if supported else 4]]
        objects = [bind(row['Object'], row['ObjectSha256']) for row in compiles]
        prefix = 'lowered/' + group + '/aggregate.o'; output = str(item.root / prefix)
        machine, intermediate, assembly = (output + suffix for suffix in ('.ltrans0.ltrans.o', '.ltrans0.o', '.ltrans0.ltrans.s'))
        worker_flags = [*flags[:4], *utils.policy_flags(supported)]
        adapter_flags = [] if supported else ['-specs=' + specs['Path']]
        wpa = [*worker_flags, *adapter_flags, '-fwpa', *(row['Path'] for row in objects)]
        ltrans = [*worker_flags, *adapter_flags, '-fltrans', '-o', machine, intermediate]
        for suffix, raw in {'': ('SYNTHETIC-MACHINE:aggregate/' + group).encode('ascii'), '.ltrans_args': saved(wpa),
                '.ltrans0.ltrans_args': saved(ltrans), '.wpa.args.0': saved([row['Path'] for row in objects]),
                '.ltrans0.ltrans.args.0': saved([intermediate]), '.ltrans.out': ('1\n' + intermediate + '\n').encode('ascii'),
                '.ltrans0.o': b'synthetic intermediate IR', '.ltrans0.ltrans.o': ('SYNTHETIC-MACHINE:worker/' + group).encode('ascii'),
                '.ltrans0.ltrans.s': b'synthetic assembly, never assembled', '.res': b'synthetic resolution, not interpreted'}.items():
            own(prefix + suffix, raw)
        wrapper = own(prefix + '.lto_wrapper_args', b'synthetic wrapper, never executed')
        actual = [[workers['lto1']['Path'], *worker_flags, '-fwpa', '@' + output + '.wpa.args.0'],
                  [workers['lto1']['Path'], *worker_flags, '-fltrans', '-o', assembly, '@' + output + '.ltrans0.ltrans.args.0'],
                  [workers['as']['Path'], '-march=armv7-m', '-mfloat-abi=soft', '-o', machine, assembly]]
        diagnostic = ('\n' + '\n'.join(' ' + ' '.join(row) for row in actual) + '\n').encode('ascii')
        lower = [compiler['Path'], *utils.flags_for(seed, 3, supported=supported), *adapter_flags, '-v', '-flto-partition=one',
                 '-save-temps=obj', '-Wl,-plugin-opt=-save-temps', '-nostdlib', '-r', '-flinker-output=nolto-rel',
                 *(row['Path'] for row in objects), '-o', output]
        command(start, lower, 'lower ' + group, stderr=diagnostic)
        row = dict(Group=group, Object=output, ObjectSha256=sha(item.raw[Path(output)]), Inputs=objects,
            SupportedPolicy=supported, CommandIndices=[start, start + 1, start + 2], WrapperArgs=wrapper['Path'],
            OriginalCleanPredicateRejected=not supported)
        for offset, value, role in ((1, output, 'Disassembly'), (2, machine, 'WorkerDisassembly')):
            dump = ('synthetic dump/' + group + '/' + role + '\n').encode('ascii')
            relative = str(Path(value).relative_to(item.root)).replace('\\', '/') + '.dis'
            row[role] = own(relative, dump)
            command(start + offset, [tools['objdump']['Path'], '-drwC', '-z', value],
                    'disassemble ' + ('worker ' if offset == 2 else '') + group, dump)
            item.images[value] = SyntheticELF(value, item.raw[Path(value)], group)
        facade = NS(watch=NS(read=lambda value, digest=None: item.raw[Path(value)]), modules=dict(policy=policy),
            objects=[Path(entry['Object']) for entry in sources], result=dict(ResolvedWorkers=workers),
            api=NS(checked_path=Path), admitted=NS(base=NS(stable_path=lambda value: value)),
            transport=NS(require_elf32le=header_stub))
        row['ActualWorker'] = utils.worker_chain(facade, Path(output), [Path(entry['Path']) for entry in objects],
            diagnostic, supported=supported, specs=None if supported else Path(specs['Path']))
        for value, role, key in ((output, 'Disassembly', 'Effects'), (machine, 'WorkerDisassembly', 'WorkerEffects')):
            row[key] = (machine_stub(item.images[value], core, item.raw[Path(row[role]['Path'])], report['IRDefinitionSurface'])
                        if group == 'selected' else stress_stub(item.images[value], core, item.raw[Path(row[role]['Path'])], attributes, supported=supported))
        report['Lowerings'].append(row)
    for index in range(33, 37): command(index, ['outside-leaf'], 'outside leaf')
    item.bundle = dict(Root=item.root, Result=report, Artifacts=artifacts)
    item.native, item.core = native, core
    item.helpers = NS(**{name: Mock(wraps=getattr(utils, name)) for name in
        ('flags_for', 'parse_ir_definitions', 'worker_chain', 'worker_pass', 'machine_pass', 'stress_pass', 'require_raw_stress_rejected')})
    item.policy = NS(Rejected=policy.Rejected, require_effective_options=Mock(wraps=policy.require_effective_options),
        inspect_ir_definitions=Mock(wraps=policy.inspect_ir_definitions), stress_source=Mock(wraps=policy.stress_source),
        inspect_lowered=Mock(side_effect=machine_stub), inspect_stress=Mock(side_effect=stress_stub))
    item.attrs = NS(Rejected=attributes.Rejected, adapt_specs=Mock(wraps=attributes.adapt_specs),
        stress_sources=Mock(wraps=attributes.stress_sources), inspect_lowered=Mock(side_effect=direct_clean_stub))
    item.header = Mock(side_effect=header_stub)
    refresh(item)
    return item


def refresh(item):
    """Re-enroll coherent synthetic journals after an intentional metadata edit."""
    for index, row in enumerate(item.bundle['Result']['Commands']):
        for role in ('Stdout', 'Stderr'):
            value = item.root / row[role]
            row[role + 'Sha256'] = sha(item.raw[value])
            item.bundle['Artifacts'][row[role]] = row[role + 'Sha256']
        item.own('commands/%03d.json' % index, encoded(row))
    aggregate = item.own('commands.json', encoded(item.bundle['Result']['Commands']))
    item.bundle['Result']['CommandsSha256'] = aggregate['Sha256']
    item.plan = subject.inputs(item.bundle, item.native, bind)


def change(item, value, raw):
    value = Path(value); item.raw[value] = raw
    item.bundle['Artifacts'][value.relative_to(item.root).as_posix()] = sha(raw)


def inspect(item, read=None):
    def reader(value, digest):
        item.reads.append(dict(Path=str(value), Sha256=digest))
        return item.raw[value]
    return subject.inspect(item.plan, read or reader, item.images, item.core, item.helpers, item.policy,
        item.attrs, attribute_runner, checked_path=lambda value: Path(value), stable_path=lambda value: value,
        require_elf32le=item.header)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def no_predicates(self, item):
        item.attrs.adapt_specs.assert_not_called(); item.helpers.worker_chain.assert_not_called()
        item.policy.inspect_lowered.assert_not_called(); item.policy.inspect_stress.assert_not_called()

    def test_pins_and_exact_executed_buffers(self):
        for name, (relative, pin) in PINNED.items():
            module = globals()[name]; raw = INPUTS[ROOT / relative]
            self.assertEqual(sha(raw), pin); self.assertEqual(module.__executed_source_bytes__, raw)
        self.assertEqual(subject.__executed_source_bytes__, INPUTS[LEAF])
        self.assertEqual(subject.GROUPS, GROUPS); self.assertEqual(subject.STARTS, STARTS)
        self.assertEqual(subject.RAW_CLEAN_REASON, REASON)

    def test_positive_all_three_real_worker_chains_and_original_success_predicates(self):
        item = model(); before = copy.deepcopy(item.plan); result = inspect(item)
        self.assertEqual(item.plan, before)
        self.assertEqual((result['MachineCount'], result['WorkerChains'], result['CleanPredicateRejects']), (6, 3, 2))
        self.assertEqual(item.helpers.worker_chain.call_count, 3)
        self.assertEqual(item.helpers.worker_pass.call_count, 3)
        self.assertEqual(item.helpers.machine_pass.call_count, 2)
        self.assertEqual(item.helpers.stress_pass.call_count, 4)
        self.assertEqual(item.helpers.require_raw_stress_rejected.call_count, 2)
        self.assertEqual(item.attrs.inspect_lowered.call_count, 2)
        self.assertEqual(item.policy.inspect_lowered.call_count, 2)
        self.assertEqual(item.policy.inspect_stress.call_count, 6)
        self.assertEqual(len(item.reads), len(item.plan['Files']))
        self.assertEqual(result['RetainedCommandsBound'], 33)
        for key in subject.NONCLAIMS: self.assertIs(result[key], False)
        self.assertIs(type(result['RequiredCellsSatisfied']), int); self.assertEqual(result['NativeCommandsExecuted'], 0)
        raw = result['Results'][2]
        for key in ('RawCleanRejection', 'WorkerRawCleanRejection'):
            self.assertEqual(raw[key], dict(Class='attributes.Rejected', Reason=REASON))
        BASELINE.update(Plan=before, Result=result, InputBytes={str(value): raw.hex() for value, raw in item.raw.items()})

    def test_inputs_detach_and_binding_substitution_rejected(self):
        item = model(); before = copy.deepcopy(item.plan)
        item.bundle['Result']['Lowerings'][0]['Effects']['Status'] = 'changed later'
        self.assertEqual(item.plan, before)
        for callback in (lambda value, digest: bind(value, '0' * 64), lambda value, digest: bind(value + '.foreign', digest),
                         lambda value, digest: dict(Path=value, Sha256=digest, Extra=True)):
            self.reject(lambda: subject.inputs(item.bundle, item.native, callback), 'binding substitution')

    def test_journal_errors_strict_absent_or_empty_list(self):
        for value in (None, False, 0, '', {}, True, ['error'], ()):
            item = model(); item.bundle['Result']['Commands'][16]['JournalErrors'] = value
            self.reject(lambda: refresh(item), 'JournalErrors=' + repr(value), 'literal successful')
        item = model(); item.bundle['Result']['Commands'][16]['JournalErrors'] = []
        refresh(item); self.assertEqual(inspect(item)['WorkerChains'], 3)

    def test_closed_command_schema_seconds_and_literal_terminal_values(self):
        for value in (False, True, -1, float('nan'), float('inf'), '0', None):
            item = model(); item.bundle['Result']['Commands'][16]['Seconds'] = value
            self.reject(lambda: subject.inputs(item.bundle, item.native, bind), 'Seconds=' + repr(value), 'schema')
        for key, value in (('Exit', False), ('ExpectedExit', False), ('TimedOut', 0), ('State', 'RUNNING'),
                           ('Status', 'FAIL'), ('Argv', ()), ('Argv', ['']), ('Error', None), ('FailurePhase', 'error'), ('ClosingErrors', [])):
            item = model(); item.bundle['Result']['Commands'][16][key] = value
            self.reject(lambda: subject.inputs(item.bundle, item.native, bind), key + '=' + repr(value))
        for value in (0, 0.0, 1.25):
            item = model(); item.bundle['Result']['Commands'][16]['Seconds'] = value
            refresh(item); self.assertEqual(inspect(item)['MachineCount'], 6)

    def test_fixed_group_source_record_roles_and_integer_indices(self):
        for kind in ('groups', 'lower-start-bool', 'compile-start-bool', 'template-bool', 'foreign-source', 'foreign-object', 'inputs', 'dump-role', 'worker-role'):
            item = model(); report = item.bundle['Result']; row = report['Lowerings'][0]
            if kind == 'groups': report['Lowerings'].reverse()
            elif kind == 'lower-start-bool': row['CommandIndices'][0] = True
            elif kind == 'compile-start-bool': report['Compilations'][0]['CommandIndices'][0] = True
            elif kind == 'template-bool': report['Compilations'][0]['TemplateIndex'] = True
            elif kind == 'foreign-source': report['Compilations'][0]['Source'] = report['Compilations'][1]['Source']
            elif kind == 'foreign-object': report['Compilations'][0]['Object'] += '.foreign'
            elif kind == 'inputs': row['Inputs'].reverse()
            elif kind == 'dump-role': row['Disassembly'] = copy.deepcopy(row['WorkerDisassembly'])
            elif kind == 'worker-role': row['ActualWorker']['Machine'] = report['Lowerings'][1]['ActualWorker']['Machine']
            self.reject(lambda: subject.inputs(item.bundle, item.native, bind), kind)

    def test_lowering_namespace_contamination_and_duplicate_wrapper(self):
        for suffix in ('extra.dis', 'extra.o', 'aggregate.o.wpa.args.1', 'subdir/extra'):
            item = model(); item.own('lowered/selected/' + suffix, b'contamination')
            self.reject(lambda: subject.inputs(item.bundle, item.native, bind), suffix, 'membership')
        item = model(); value = item.root / (''.join(Path(item.bundle['Result']['Lowerings'][0]['Object']).parts[1:]) + '.lto_wrapper_args')
        item.own(value.relative_to(item.root).as_posix(), b'duplicate owner')
        self.reject(lambda: subject.inputs(item.bundle, item.native, bind), 'duplicate wrapper', 'one owned')

    def test_independent_compiler_worker_source_and_plugin_authority(self):
        for kind in ('compiler', 'worker', 'plugin', 'source', 'flags'):
            item = model(); report = item.bundle['Result']
            if kind == 'compiler': value = item.native['CapturedCompiler']
            elif kind == 'worker': value = item.native['ResolvedWorkers']['lto1']['Path']
            elif kind == 'plugin': value = item.native['LTOPlugin']['Path']
            elif kind == 'source': value = item.native['Sources'][3]['Source']
            else:
                report['PositiveSources'][3]['CompileFlags'].append('-O3'); value = None
            if value: report['InputHashes'][value] = '0' * 64
            self.reject(lambda: subject.inputs(item.bundle, item.native, bind), kind)

    def test_changed_derived_plan_roles_fail_before_reads_or_predicates(self):
        for kind in ('group', 'start', 'input', 'worker', 'dump', 'filehash'):
            item = model(); row = item.plan['Plans'][0]
            if kind == 'group': row['Group'] = 'stress-raw'
            elif kind == 'start': row['Start'] = True
            elif kind == 'input': row['Inputs'].reverse()
            elif kind == 'worker': row['Saved']['.ltrans0.ltrans.o']['Path'] += '.other'
            elif kind == 'dump': row['Dumps'].reverse()
            else: item.plan['Files'][0]['Sha256'] = '0' * 64
            self.reject(lambda: inspect(item), kind, 'unmodified plan')
            self.assertEqual(item.reads, []); self.no_predicates(item)

    def test_entire_catalog_preflight_precedes_every_predicate(self):
        item = model()
        for record in item.plan['Files']:
            item.attrs.adapt_specs.reset_mock(); item.helpers.worker_chain.reset_mock()
            value = Path(record['Path']); original = item.raw[value]
            item.raw[value] = original + b'CHANGED'
            self.reject(lambda: inspect(item), value.name, 'preflight')
            self.no_predicates(item); item.raw[value] = original
        item = model(); self.reject(lambda: inspect(item, Mock(return_value=bytearray(b'bad'))), 'mutable byte reader', 'preflight')

    def test_reader_image_role_class_finality_and_bytes_preflight(self):
        for kind in ('extra', 'missing', 'class', 'final', 'data'):
            item = model(); value = next(iter(item.images))
            if kind == 'extra': item.images['foreign'] = item.images[value]
            elif kind == 'missing': del item.images[value]
            elif kind == 'class': item.images[value] = NS(data=item.images[value].data, final=False)
            elif kind == 'final': item.images[value].final = True
            else: item.images[value].data += b'foreign'
            self.reject(lambda: inspect(item), kind); self.no_predicates(item)

    def test_aggregate_journal_and_duplicate_json_key_joins(self):
        for kind in ('aggregate', 'journal', 'duplicate'):
            item = model()
            if kind == 'aggregate':
                raw = encoded([]); change(item, item.root / 'commands.json', raw)
                item.bundle['Result']['CommandsSha256'] = sha(raw)
            elif kind == 'journal': change(item, item.root / 'commands/016.json', encoded(dict(Foreign=True)))
            else: change(item, item.root / 'commands/016.json', b'{"Exit":0,"Exit":0}')
            item.plan = subject.inputs(item.bundle, item.native, bind)
            self.reject(lambda: inspect(item), kind); self.no_predicates(item)

    def test_specs_original_stdout_and_exact_adapter_failure(self):
        for relative in ('driver/original.specs', 'driver/no-auto-gcov.specs'):
            item = model(); change(item, item.root / relative, b'foreign specs'); refresh(item)
            self.reject(lambda: inspect(item), relative)
        item = model(); item.bundle['Result']['DriverAdapter']['Offset'] += 1; refresh(item)
        self.reject(lambda: inspect(item), 'retained offset', 'retained target')

    def test_exact_driver_compile_lower_and_dump_argv(self):
        for index in (1, 2, 3, 4, 5, 16, 17, 18, 23, 30):
            item = model(); item.bundle['Result']['Commands'][index]['Argv'].append('-foreign'); refresh(item)
            self.reject(lambda: inspect(item), 'argv/%d' % index, 'argv|query|command')
        item = model(); item.bundle['Result']['Compilations'][0]['CompileFlags'].append('-O3'); refresh(item)
        self.reject(lambda: inspect(item), 'compile flags', 'ordered compile policy')

    def test_changed_stress_source_and_definition_stdout_fail_fresh(self):
        item = model(); row = item.bundle['Result']['Compilations'][4]
        raw = b'not the ordinary control'; change(item, row['Source'], raw); row['SourceSha256'] = sha(raw); refresh(item)
        self.reject(lambda: inspect(item), 'raw stress source', 'ordinary stress source')
        item = model(); row = item.bundle['Result']['Compilations'][0]
        change(item, item.root / 'commands/005.stdout', b'foreign T 0\n'); refresh(item)
        self.reject(lambda: inspect(item), 'definition stdout', 'definition stdout/record')

    def test_real_worker_argument_input_partition_specs_and_transcript_failures(self):
        cases = (('selected', '.wpa.args.0', b'foreign.o\n'), ('selected', '.ltrans.out', b'1\nforeign.o\n'),
                 ('stress-raw', '.ltrans_args', None), ('selected', '.ltrans0.ltrans.args.0', b'foreign.o\n'))
        for group, suffix, raw in cases:
            item = model(); value = item.root / ('lowered/' + group + '/aggregate.o' + suffix)
            if raw is None: raw = item.raw[value] + b'-fno-profile-arcs\n'
            change(item, value, raw); refresh(item)
            self.reject(lambda: inspect(item), group + suffix)
        for marker in (b'lto1.exe', b'as.exe', b'-fltrans', b'-fno-instrument-functions'):
            item = model(); value = item.root / 'commands/016.stderr'
            change(item, value, item.raw[value].replace(marker, b'foreign.exe')); refresh(item)
            self.reject(lambda: inspect(item), 'transcript/' + str(marker))

    def test_dump_stream_hash_join_including_raw_stress(self):
        for group, start in zip(GROUPS, STARTS):
            for offset in (1, 2):
                item = model(); value = item.root / ('commands/%03d.stdout' % (start + offset))
                change(item, value, b'a different complete dump'); refresh(item)
                self.reject(lambda: inspect(item), group + '/' + str(offset), 'dump stdout/hash join')
        item = model(); value = Path(item.plan['Plans'][2]['Dumps'][0]['Path']); item.raw[value] += b'drift'
        self.reject(lambda: inspect(item), 'raw saved dump digest drift', 'preflight'); self.no_predicates(item)

    def test_raw_clean_must_reject_exact_class_and_reason_on_both_images(self):
        class OtherRejected(attributes.Rejected): pass
        for error in (attributes.Rejected('unrelated typed rejection'), OtherRejected(REASON),
                      policy.Rejected(REASON), ValueError(REASON), RuntimeError(REASON)):
            item = model(); item.attrs.inspect_lowered.side_effect = error
            self.reject(lambda: inspect(item), type(error).__name__ + ':' + str(error), exception=type(error) if not isinstance(error, attributes.Rejected) else ValueError)
        for failure_at in (1, 2):
            item = model(); calls = []
            def direct(image, core, *, stress):
                calls.append(image.path)
                if len(calls) == failure_at: return dict(FakeCleanPass=True)
                raise attributes.Rejected(REASON)
            item.attrs.inspect_lowered.side_effect = direct
            self.reject(lambda: inspect(item), 'clean accepted image/%d' % failure_at, 'must reject')
        for error in (ValueError('unrelated'), RuntimeError('unrelated')):
            item = model(); original = item.policy.inspect_stress.side_effect
            def changed(image, *args, **kwargs):
                if image.group == 'stress-raw' and kwargs['supported']: raise error
                return original(image, *args, **kwargs)
            item.policy.inspect_stress.side_effect = changed
            self.reject(lambda: inspect(item), 'utils clean unrelated/' + type(error).__name__, exception=type(error))

    def test_raw_families_and_fresh_success_predicates_not_receipt_booleans(self):
        for kind in ('imports', 'counter', 'families', 'objecthash'):
            item = model(); original = item.policy.inspect_stress.side_effect
            def changed(image, *args, **kwargs):
                proof = original(image, *args, **kwargs)
                if image.group == 'stress-raw':
                    effects = proof['Effects']
                    if kind == 'imports': effects['CompilerImports'].remove('__sanitizer_cov_trace_pc')
                    elif kind == 'counter': effects['StressCounterEvidence'] = None
                    elif kind == 'families': effects['StressFamiliesActivated'] = False
                    else: effects['ObjectSha256'] = '0' * 64
                return proof
            item.policy.inspect_stress.side_effect = changed
            self.reject(lambda: inspect(item), kind)
        for name in ('worker_pass', 'machine_pass', 'stress_pass'):
            for value in (False, 1, 'PASS'):
                item = model(); getattr(item.helpers, name).side_effect = None; getattr(item.helpers, name).return_value = value
                self.reject(lambda: inspect(item), name + '/' + repr(value), 'unchanged complete')

    def test_receipt_worker_effect_surface_and_disposition_only_compared_after_inspection(self):
        for kind in ('worker', 'effect', 'worker-effect', 'surface', 'disposition'):
            item = model(); report = item.bundle['Result']; row = report['Lowerings'][0]
            if kind == 'worker': row['ActualWorker']['EffectiveOptionsVerified'] = False
            elif kind == 'effect': row['Effects']['Status'] = 'FAKE-PASS'
            elif kind == 'worker-effect': row['WorkerEffects']['Status'] = 'FAKE-PASS'
            elif kind == 'surface': report['IRDefinitionSurface']['PublicFunctions'] = 1
            else: row['OriginalCleanPredicateRejected'] = True
            refresh(item); self.reject(lambda: inspect(item), kind, 'retained target|retained targets|disposition')
            self.assertGreater(item.policy.inspect_lowered.call_count, 0)

    def test_no_files_processes_admission_or_elf_parsers(self):
        item = model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no disk reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no text reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no filesystem I/O')):
            self.assertEqual(inspect(item)['MachineCount'], 6)


def main(argv=None):
    global INPUTS, subject, utils, policy, attributes, attribute_runner, SYNTHETIC_ROOT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact executed bootstrap required')
    output = Path(args.output_dir).resolve()
    if output.exists() or output.is_relative_to(ROOT): raise ValueError('fresh output outside repo required')
    output.mkdir(parents=True, exist_ok=False)
    SYNTHETIC_ROOT = output / 'nonexistent-synthetic-inputs'
    INPUTS = {Path(__file__).resolve(): own}
    for filename in (LEAF, CONTRACT, HERE / 'CONTRACT.md', ROOT / 'tools/fixtures/cm3_lto_port_policy/CONTRACT.md'):
        INPUTS[filename] = filename.read_bytes()
    for name, (relative, pin) in PINNED.items():
        filename = ROOT / relative; raw = filename.read_bytes()
        if sha(raw) != pin: raise ValueError('frozen helper pin/' + relative)
        INPUTS[filename] = raw
        globals()[name] = inject('selected_experiments_host_' + name, filename, raw)
    subject = inject('selected_experiments_host_subject', LEAF, INPUTS[LEAF])
    intended, copies = {}, []
    def put(relative, raw):
        value = output / relative; value.parent.mkdir(parents=True, exist_ok=True); value.write_bytes(raw)
        intended[relative] = sha(raw)
    for index, (filename, raw) in enumerate(sorted(INPUTS.items())):
        relative = 'sources/%02d-%s' % (index, filename.name); put(relative, raw)
        copies.append(dict(Original=str(filename), Captured=str(output / relative), Sha256=sha(raw)))
    stream = io.StringIO(); original_import = builtins.__import__
    def imports(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell commands')), \
            patch.object(builtins, '__import__', imports), \
            patch.object(utils, 'prepare', side_effect=AssertionError('no admission')), \
            patch.object(utils, 'lower', side_effect=AssertionError('no compiler')), \
            patch.object(policy, 'inspect_lowered', side_effect=AssertionError('real machine inspector forbidden')), \
            patch.object(policy, 'inspect_stress', side_effect=AssertionError('real stress inspector forbidden')), \
            patch.object(attributes, 'inspect_lowered', side_effect=AssertionError('real attributes inspector forbidden')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    put('synthetic-baseline.json', encoded(BASELINE))
    closing = [str(filename) for filename, raw in INPUTS.items() if filename.read_bytes() != raw]
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), CapturedSources=copies, SourceClosureVerified=not closing, ClosingErrors=closing,
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False,
        MockBoundaries=dict(InputReader='SYNTHETIC_IN_MEMORY_BYTES_NO_DISK', Metadata='SYNTHETIC_ADMITTED_RECORDS',
            ReaderImages='SYNTHETIC_CLASS_NO_ELF_PARSER', MachineHeader='SYNTHETIC_PREFIX_ONLY',
            MachineInspectors='EXPLICIT_STUBS_PREDICATE_SHAPES_NOT_MACHINE_EVIDENCE',
            RawCleanInspector='STUB_EXACT_CLASS_REASON_AND_FAILURE_INJECTION',
            RealHelpers='PINNED_RECIPES_SPECS_DEFINITIONS_OPTIONS_WORKER_PARSERS_ALL_SUCCESS_PREDICATES',
            Paths='LEXICAL_ONLY_NO_PHYSICAL_ADMISSION'), FrozenSourcePins=PINNED)
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {value.relative_to(output).as_posix(): value for value in output.rglob('*') if value.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[key].read_bytes()) != digest for key, digest in intended.items()):
        raise ValueError('host output exact membership/hash mismatch')
    if (output / 'results.json').read_bytes() != encoded(report): raise ValueError('host receipt bytes mismatch')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'], Errors=report['Errors'],
        DiagnosticEvents=len(EVENTS), SourceCopies=len(copies), ManifestFiles=len(intended),
        ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    filename = Path(__file__).resolve()
    return inject('selected_experiments_host_exact_bootstrap', filename, filename.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
