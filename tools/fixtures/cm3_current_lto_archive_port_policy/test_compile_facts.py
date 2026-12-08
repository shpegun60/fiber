"""Retained synthetic compile-facts tests; dependency/slim readers are MOCKS."""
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
LEAF = HERE / 'compile_facts.py'
CONTRACT = HERE / 'COMPILE_FACTS_CONTRACT.md'
COMPONENTS = ROOT / 'tools/fixtures/cm0_final_cell/components.py'
ATTRIBUTES = ROOT / 'tools/fixtures/cm3_lto_attributes/attributes.py'
PINS = {
    COMPONENTS: '16490A20B1A75C5DBD2D21A5FED988C5BD82F4DE919350985B33491CE473A5F7',
    ATTRIBUTES: '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0',
}
COMMON = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c')
ROLES = ('engine', 'state', 'panic')
GROUPS = ('positive', 'positive', 'positive', 'mutant-engine', 'mutant-state',
          'mutant-panic', 'stress-protected', 'stress-unprotected')
STARTS = {'Isolation': (0, 3, 6), 'Attributes': (1, 5, 9, 15, 21, 27, 33, 39)}
SOURCE_PATHS8 = COMMON + ('context/context_api_decl.h', 'context/context_runtime_port_abi.h',
                        'context/context_runtime_state.h', 'context/context_panic.h', 'tools/runtime_sources.json')
SLIM_NONCLAIMS = ('Qualification', 'FullCellSatisfied', 'IRContentSemanticsProven',
    'SourceToMachineSemanticProof', 'CompilerExecutionRecomputed', 'CommandLineRecomputed',
    'DependenciesRecomputed', 'LTOCompositionProven', 'ABICompatibilityProven',
    'AttributeEffectsProven', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified')
NOCLAIMS = ('Qualification', 'WholeCellSatisfied', 'FreshCompilerExecuted',
    'WorkerChainsRecomputed', 'MachineEffectsRecomputed', 'IRSemanticsProved',
    'SourceToMachineSemanticProof', 'FullAttributeEquivalence', 'TransitiveProtection',
    'FullABIProof', 'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified',
    'CpuExecution', 'BoardExecution')
INPUTS, EVENTS, TRACES = {}, [], []
subject = components = attributes = SYNTHETIC_ROOT = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def baseline_bytes():
    result = {name: ('/* synthetic ' + name + ' */\n').encode('ascii') for name in (
        *COMMON, 'context/context_api_attributes.h', 'context/context_api_decl.h',
        'context/context_api_types.h', 'context/context_panic.h', 'context/context_port_abi.h',
        'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
        'fiber/fiber_api_attributes.h', 'tools/runtime_sources.json')}
    signatures = ('CtxrtContextV1 *ctxrt_v1_current(void)',
                  'CtxrtContextV1 *fiber_internal_runtime_load_current_context(void)',
                  'void fiber_panic(char code)')
    headers = ('context/context_api_decl.h', 'context/context_runtime_state.h', 'context/context_panic.h')
    for source, header, signature in zip(COMMON, headers, signatures):
        anchor = ('CTXRT_API_ATTR_SENSITIVE\n' + signature).encode('ascii')
        result[header] = anchor + b';\n'
        result[source] = anchor + b'\n{ /* synthetic, never compiled */ }\n'
    result['tools/runtime_sources.json'] = b'{"SyntheticOnly": true}\n'
    return result


def valid_slim(raw, stdout, transport):
    if not raw.startswith(b'MOCK-OBJECT:') or not stdout.startswith(b'MOCK-READELF:'):
        raise ValueError('MOCK slim input marker')
    return dict(SlimIR=True, ObjectSha256=sha(raw), Sections=[dict(MockSection=True)],
        FreshSlimIRValidated=True, MachineFallbackAbsent=True, NonemptyExecutableSections=0,
        NonemptyLTOSections=1, RequiredCellsSatisfied=0, **dict.fromkeys(SLIM_NONCLAIMS, False))


def model():
    """Build metadata and bytes in memory only; no synthetic path exists on disk."""
    m = NS(raw={}, depmap={}, baseline=baseline_bytes(), seed=SYNTHETIC_ROOT / 'seed/source')
    m.cmsis = m.seed.parent / 'cmsis'

    def put(path, raw):
        m.raw[Path(path)] = raw
        return dict(Path=str(path), Sha256=sha(raw))
    m.put = put
    base = {name: put(m.seed / name, raw) for name, raw in m.baseline.items()}
    external = [put(SYNTHETIC_ROOT / 'toolchain/include' / name, b'MOCK tool header ' + name.encode('ascii'))
                for name in ('stdint.h', 'stdint-gcc.h')]
    external += [put(m.cmsis / name, b'MOCK CPU header ' + name.encode('ascii'))
                 for name in ('core_cm3.h', 'cmsis_gcc.h', 'cmsis_version.h', 'mpu_armv7.h')]
    gcc = put(SYNTHETIC_ROOT / 'toolchain/bin/arm-none-eabi-gcc.exe', b'MOCK NEVER EXECUTED gcc')
    readelf = put(Path(gcc['Path']).with_name('arm-none-eabi-readelf.exe'), b'MOCK NEVER EXECUTED readelf')
    forced = put(m.seed / 'tools/fixtures/classic_final_image/main.h', b'MOCK forced fixture header')
    core = ['-std=gnu11', '-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto', '-fno-fat-lto-objects']
    m.native = dict(CapturedCompiler=gcc['Path'], Sources=[],
                    InputHashes={item['Path']: item['Sha256'] for item in (*base.values(), *external, gcc, readelf, forced)})
    for index, source in enumerate(COMMON):
        flags = [*core, '-DROLE=' + str(index), '-I' + str(m.cmsis), '-I', str(m.seed / 'old-include'),
                 '-include', forced['Path']]
        m.native['Sources'].append(dict(Source=str(m.seed / source), CompileFlags=flags,
            ActualCompileDependencies=copy.deepcopy([*base.values(), *external, forced])))
    m.source_roles = {name: copy.deepcopy(base[name]) for name in SOURCE_PATHS8}
    m.bundles = {}
    for experiment, starts in STARTS.items():
        root = SYNTHETIC_ROOT / experiment.lower()
        report = dict(Commands=[{} for _ in range(43)], InputHashes={},
                      **{'IsolatedCommon' if experiment == 'Isolation' else 'Compilations': []})
        bundle = dict(Root=root, Result=report, Artifacts={})
        m.bundles[experiment] = bundle

        def owned(path, raw):
            item = put(path, raw)
            bundle['Artifacts'][Path(path).relative_to(root).as_posix()] = item['Sha256']
            return item

        for ordinal, start in enumerate(starts):
            group = 'isolated' if experiment == 'Isolation' else GROUPS[ordinal]
            index = ordinal if experiment == 'Isolation' or ordinal < 3 else ordinal - 3 if ordinal < 6 else 0
            private = group not in ('isolated', 'positive')
            source_root = root / 'private' / group if private else m.seed
            source_name = 'stress.c' if group.startswith('stress-') else COMMON[index]
            copies = dict(m.baseline)
            if group.startswith('mutant-'):
                copies = attributes.annotation_mutant(ROLES[index], copies)['Sources']
            if group.startswith('stress-'):
                copies['stress.c'] = attributes.stress_sources()['Protected' if group == 'stress-protected' else 'Unprotected']
            admitted = {name: owned(source_root / name, raw) for name, raw in copies.items()} if private else base
            source = admitted[source_name]
            objpath = root / ('isolated-common' if experiment == 'Isolation' else 'ir/' + group) / (Path(source_name).stem + '.o')
            obj = owned(objpath, ('MOCK-OBJECT:' + experiment + '/' + str(ordinal)).encode('ascii'))
            paths = tuple(sorted(Path(item['Path']) for item in (*admitted.values(), *external[:2])))
            deps = [dict(Path=str(path), Sha256=sha(m.raw[path])) for path in paths]
            report['InputHashes'].update({item['Path']: item['Sha256'] for item in deps})
            flags = [*core, '-DROLE=' + str(index), *['-I' + str(source_root / name) for name in ('context', 'fiber')],
                     '-I' + str(source_root)]
            if experiment == 'Attributes': flags += list(attributes.HOSTILE_FLAGS)
            dpaths = [objpath.with_suffix(suffix) for suffix in ('.discovery.d', '.compile.d')]
            target = 'pilot-source-' + str(index)
            for path in dpaths:
                owned(path, (target + ': MOCK INVENTORY LOOKUP ONLY\n').encode('ascii'))
                m.depmap[path] = paths
            argvs = ([gcc['Path'], *flags, '-M', '-MF', str(dpaths[0]), '-MT', target, source['Path']],
                [gcc['Path'], *flags, '-MD', '-MF', str(dpaths[1]), '-MT', target, '-c', source['Path'], '-o', str(objpath)],
                [readelf['Path'], '-hSW', str(objpath)])
            for offset, argv in enumerate(argvs):
                command = dict(Argv=argv)
                for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
                    relative = 'commands/%03d.%s' % (start + offset, suffix)
                    raw = ('MOCK-READELF:' + objpath.name).encode('ascii') if offset == 2 and role == 'Stdout' else b''
                    item = owned(root / relative, raw)
                    command[role] = relative
                    command[role + 'Sha256'] = item['Sha256']
                report['Commands'][start + offset] = command
            row = dict(TemplateIndex=index, Source=source['Path'], SourceSha256=source['Sha256'],
                Object=obj['Path'], ObjectSha256=obj['Sha256'], CompileFlags=flags,
                OriginalCompileFlags=copy.deepcopy(m.native['Sources'][index]['CompileFlags']),
                DiscoveryDependencies=copy.deepcopy(deps), Dependencies=copy.deepcopy(deps),
                CommandIndices=list(range(start, start + (3 if experiment == 'Isolation' else 4))))
            if experiment == 'Attributes': row.update(Group=group, Role=ROLES[index])
            report['IsolatedCommon' if experiment == 'Isolation' else 'Compilations'].append(row)
    m.binding = Mock(side_effect=lambda path, digest: dict(Path=path, Sha256=digest))
    m.plan = make_plan(m)
    m.components = NS(isolated_flags=Mock(wraps=components.isolated_flags),
                      isolated_dependencies=Mock(wraps=components.isolated_dependencies))
    m.attributes = NS(HOSTILE_FLAGS=attributes.HOSTILE_FLAGS,
        annotation_mutant=Mock(wraps=attributes.annotation_mutant), stress_sources=Mock(wraps=attributes.stress_sources))
    m.reader = Mock(side_effect=lambda path, digest: m.raw[path])

    def same(discovered, actual):
        if not discovered or discovered != actual: raise ValueError('MOCK dependency equality callback')
    m.parsers = NS(read_dependencies=Mock(side_effect=lambda path: m.depmap[path]),
                   require_compile_dependencies=Mock(side_effect=same))
    m.slim = NS(NONCLAIMS=SLIM_NONCLAIMS, inspect=Mock(side_effect=valid_slim))
    m.transport = object()
    return m


def make_plan(m):
    return subject.inputs(m.bundles, m.native, m.source_roles, m.binding)


def inspect(m):
    return subject.inspect(m.plan, m.reader, components=m.components, attributes=m.attributes,
                           native=m.parsers, slim_ir=m.slim, transport=m.transport)


def reenroll(m, path, raw):
    """Change bytes and all plan hashes, to test guards beyond preflight hashes."""
    path = str(path)
    m.raw[Path(path)] = raw

    def update(value):
        if type(value) is dict:
            if value.get('Path') == path and 'Sha256' in value: value['Sha256'] = sha(raw)
            for item in value.values(): update(item)
        elif type(value) in (list, tuple):
            for item in value: update(item)
    update(m.plan)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(raised.exception)))

    def untouched(self, m):
        for callback in (m.components.isolated_flags, m.components.isolated_dependencies,
                         m.attributes.annotation_mutant, m.attributes.stress_sources,
                         m.parsers.read_dependencies, m.parsers.require_compile_dependencies, m.slim.inspect):
            callback.assert_not_called()

    def test_fixed_eleven_catalog_and_twenty_two_mock_inventories(self):
        m = model(); before = copy.deepcopy(m.plan); proof = inspect(m)
        self.assertEqual(m.plan, before)
        expected = [('Isolation', 'isolated', i) for i in range(3)] + [
            ('Attributes', group, i if i < 3 else i - 3 if i < 6 else 0) for i, group in enumerate(GROUPS)]
        self.assertEqual([(row['Experiment'], row['Group'], row['TemplateIndex']) for row in m.plan['Plans']], expected)
        self.assertEqual(len(m.plan['BaselineSources']), 12)
        self.assertEqual(set(m.source_roles), set(SOURCE_PATHS8))
        self.assertEqual(m.plan['SeedRoot'], str(m.seed)); self.assertEqual(m.plan['CmsisRoot'], str(m.cmsis))
        self.assertEqual(m.components.isolated_flags.call_count, 11)
        self.assertEqual(m.components.isolated_dependencies.call_count, 22)
        self.assertEqual(m.parsers.read_dependencies.call_count, 22)
        self.assertEqual(m.parsers.require_compile_dependencies.call_count, 11)
        self.assertEqual(m.attributes.annotation_mutant.call_count, 3)
        self.assertEqual(m.attributes.stress_sources.call_count, 2)
        self.assertEqual(m.slim.inspect.call_count, 11)
        self.assertEqual(m.reader.call_count, len(subject.records(m.plan)))
        for row, call in zip(m.plan['Plans'], m.slim.inspect.call_args_list):
            self.assertEqual(call.args[:2], (m.raw[Path(row['Object']['Path'])],
                m.raw[Path(row['Commands'][2]['Streams']['Stdout']['Path'])]))
            self.assertIs(call.args[2], m.transport)
        self.assertEqual([call.args[0] for call in m.parsers.read_dependencies.call_args_list],
                         [Path(item['Path']) for row in m.plan['Plans'] for item in row['DependencyFiles']])
        self.assertEqual([row['PrivateSourcesReproduced'] for row in proof['Results']], [False] * 6 + [True] * 5)
        TRACES.append(dict(Catalog=expected, DependencyReader='MOCK_LOOKUP_NO_GRAMMAR',
            DependencyCalls=22, RealInventoryCalls=22, RealFlagCalls=11, RealMutationCalls=3,
            RealStressCalls=2, SlimCalls=11, SourceRoles=sorted(m.source_roles),
            UniquePreflightInputs=len({item['Path'] for item in subject.records(m.plan)})))

    def test_input_catalog_indices_types_roots_and_templates(self):
        for label in ('missing-experiment', 'extra-experiment', 'short-isolation', 'extra-attribute',
                      'bool-index', 'wrong-index', 'group', 'role', 'indices', 'bool-command-index',
                      'source', 'object', 'template-flags', 'original-source', 'compiler-name'):
            m = model(); iso = m.bundles['Isolation']['Result']['IsolatedCommon']; attrs = m.bundles['Attributes']['Result']['Compilations']
            if label == 'missing-experiment': del m.bundles['Isolation']
            elif label == 'extra-experiment': m.bundles['Extra'] = m.bundles['Isolation']
            elif label == 'short-isolation': iso.pop()
            elif label == 'extra-attribute': attrs.append(copy.deepcopy(attrs[-1]))
            elif label == 'bool-index': iso[0]['TemplateIndex'] = False
            elif label == 'wrong-index': iso[0]['TemplateIndex'] = 1
            elif label == 'group': attrs[3]['Group'] = 'positive'
            elif label == 'role': attrs[3]['Role'] = 'panic'
            elif label == 'indices': attrs[0]['CommandIndices'] = [0, 1, 2, 3]
            elif label == 'bool-command-index': iso[0]['CommandIndices'][0] = False
            elif label == 'source': attrs[3]['Source'] = iso[0]['Source']
            elif label == 'object': iso[0]['Object'] = str(SYNTHETIC_ROOT / 'foreign.o')
            elif label == 'template-flags': attrs[0]['OriginalCompileFlags'].append('-O3')
            elif label == 'original-source': m.native['Sources'][0]['Source'] = str(SYNTHETIC_ROOT / 'other/context/context_core.c')
            else: m.native['CapturedCompiler'] = str(SYNTHETIC_ROOT / 'gcc.exe')
            self.reject(lambda: make_plan(m), label)

    def test_independent_native_hash_source_and_binding_authority(self):
        for label in ('native-hash', 'tool-hash', 'source-role-conflict', 'duplicate-baseline-conflict',
                      'duplicate-external-conflict', 'binding-path', 'binding-hash'):
            m = model()
            if label in ('native-hash', 'tool-hash'):
                path = m.source_roles[COMMON[0]]['Path'] if label == 'native-hash' else m.native['CapturedCompiler']
                m.native['InputHashes'][path] = '0' * 64
                if label == 'tool-hash':
                    m.binding.side_effect = lambda path, digest: dict(Path=path, Sha256=sha(m.raw[Path(path)]))
            elif label == 'source-role-conflict': m.source_roles[COMMON[0]]['Sha256'] = '0' * 64
            elif label.startswith('duplicate-'):
                item = copy.deepcopy(m.native['Sources'][0]['ActualCompileDependencies'][0 if label == 'duplicate-baseline-conflict' else 12])
                item['Sha256'] = '0' * 64; m.native['Sources'][1]['ActualCompileDependencies'].append(item)
            elif label == 'binding-path': m.binding.side_effect = lambda path, digest: dict(Path=path + '.other', Sha256=digest)
            else: m.binding.side_effect = lambda path, digest: dict(Path=path, Sha256='0' * 64)
            self.reject(lambda: make_plan(m), label)

    def test_every_row_source_object_dependency_and_command_manifest_bindings(self):
        for row_index in range(11):
            for label in ('source-hash', 'object-hash', 'missing-object', 'missing-depfile',
                          'dependency-input-hash', 'discovery-record', 'stream-name', 'stream-hash'):
                m = model(); experiment = 'Isolation' if row_index < 3 else 'Attributes'; ordinal = row_index if row_index < 3 else row_index - 3
                bundle = m.bundles[experiment]; rows = bundle['Result']['IsolatedCommon' if experiment == 'Isolation' else 'Compilations']; row = rows[ordinal]
                if label == 'source-hash': row['SourceSha256'] = '0' * 64
                elif label == 'object-hash': row['ObjectSha256'] = '0' * 64
                elif label.startswith('missing-'):
                    path = Path(row['Object']) if label == 'missing-object' else Path(row['Object']).with_suffix('.compile.d')
                    del bundle['Artifacts'][path.relative_to(bundle['Root']).as_posix()]
                elif label == 'dependency-input-hash': bundle['Result']['InputHashes'][row['Dependencies'][0]['Path']] = '0' * 64
                elif label == 'discovery-record': row['DiscoveryDependencies'].pop()
                else:
                    command = bundle['Result']['Commands'][row['CommandIndices'][0]]
                    command['Stdout' if label == 'stream-name' else 'StdoutSha256'] = 'wrong'
                self.reject(lambda: make_plan(m), str(row_index) + '/' + label)

    def test_exact_private_manifest_membership_all_five_groups(self):
        for group in GROUPS[3:]:
            for label in ('missing', 'extra'):
                m = model(); artifacts = m.bundles['Attributes']['Artifacts']; prefix = 'private/' + group + '/'
                if label == 'missing': del artifacts[prefix + 'context/context_api_types.h']
                else: artifacts[prefix + 'extra.h'] = sha(b'extra')
                self.reject(lambda: make_plan(m), group + '/' + label, 'private source-copy membership')

    def test_all_unique_bytes_preflight_before_any_helpers(self):
        sample = model(); paths = sorted({item['Path'] for item in subject.records(sample.plan)})
        for path in paths:
            m = model(); m.raw[Path(path)] += b'corrupt-without-rehash'
            self.reject(lambda: inspect(m), path, 'complete compile input preflight')
            self.untouched(m)
        TRACES.append(dict(EveryUniqueInputHashRejectedBeforeHelpers=len(paths)))

    def test_reader_types_and_conflicting_repeated_path_fail_closed(self):
        for value in (None, False, '', bytearray(b'x'), memoryview(b'x')):
            m = model(); m.reader.return_value = value; m.reader.side_effect = None
            self.reject(lambda: inspect(m), 'read=' + repr(value), 'preflight'); self.untouched(m)
        m = model(); row = copy.deepcopy(m.plan['BaselineSources'][COMMON[0]]); row['Sha256'] = '0' * 64
        m.plan['Plans'][-1]['Dependencies'].append(row)
        self.reject(lambda: inspect(m), 'conflicting repeated hash', 'preflight'); self.untouched(m)

    def test_exact_reconstructed_flags_all_eleven_rows(self):
        for index in range(11):
            for label in ('missing', 'extra', 'reordered'):
                m = model(); flags = m.plan['Plans'][index]['CompileFlags']
                if label == 'missing': flags.pop()
                elif label == 'extra': flags.append('-O3')
                else: flags[0], flags[1] = flags[1], flags[0]
                self.reject(lambda: inspect(m), str(index) + '/' + label, 'flag reconstruction')
        m = model(); m.plan['Plans'][3]['OriginalCompileFlags'].append(attributes.HOSTILE_FLAGS[0])
        self.reject(lambda: inspect(m), 'hostile duplicated in original', 'hostile flags added only once')

    def test_real_flag_helper_rejects_forced_header_and_include_overrides(self):
        for label in ('no-forced', 'twice-forced', 'wrong-forced', '-imacrosx', '-isystemx',
                      '-iquotex', '-idirafterx', '-includeother', 'bare-I'):
            m = model(); flags = m.plan['Plans'][0]['OriginalCompileFlags']; index = flags.index('-include')
            if label == 'no-forced': del flags[index:index + 2]
            elif label == 'twice-forced': flags += flags[index:index + 2]
            elif label == 'wrong-forced': flags[index + 1] += '.other'
            elif label == 'bare-I': flags.append('-I')
            else: flags.append(label)
            self.reject(lambda: inspect(m), label, 'cm0-components:')

    def test_exact_three_argv_per_row_and_empty_success_streams(self):
        for index in range(11):
            for command_index in range(3):
                for label in ('argv', 'stderr'):
                    m = model(); command = m.plan['Plans'][index]['Commands'][command_index]
                    if label == 'argv': command['Command']['Argv'].append('unbound-extra')
                    else: reenroll(m, command['Streams']['Stderr']['Path'], b'warning: synthetic')
                    self.reject(lambda: inspect(m), '%d/%d/%s' % (index, command_index, label),
                                'argv' if label == 'argv' else 'stderr')
                if command_index < 2:
                    m = model(); command = m.plan['Plans'][index]['Commands'][command_index]
                    reenroll(m, command['Streams']['Stdout']['Path'], b'unexpected')
                    self.reject(lambda: inspect(m), '%d/%d/stdout' % (index, command_index), 'compile stdout')

    def test_every_private_copy_compared_after_rehash(self):
        for index in range(6, 11):
            for name in sorted(model().plan['Plans'][index]['PrivateSources']):
                m = model(); path = m.plan['Plans'][index]['PrivateSources'][name]['Path']
                reenroll(m, path, m.raw[Path(path)] + b'/* changed */\n')
                self.reject(lambda: inspect(m), str(index) + '/' + name, 'annotation/stress source bytes')
        for label in ('missing', 'extra'):
            m = model(); copies = m.plan['Plans'][6]['PrivateSources']
            if label == 'missing': del copies['context/context_api_types.h']
            else: copies['extra.h'] = copy.deepcopy(next(iter(copies.values())))
            self.reject(lambda: inspect(m), label, 'fresh exact private source catalog')

    def test_real_annotation_generator_requires_unique_baseline_anchors(self):
        for label in ('missing', 'duplicate'):
            m = model(); path = m.plan['BaselineSources']['context/context_api_decl.h']['Path']; raw = m.raw[Path(path)]
            reenroll(m, path, raw.replace(b'CTXRT_API_ATTR_SENSITIVE', b'OTHER') if label == 'missing' else raw + raw)
            self.reject(lambda: inspect(m), label, 'canonical bundle|unique mutation anchor')

    def test_all_twenty_two_dependency_targets_match_own_mt(self):
        for index in range(11):
            for phase in range(2):
                m = model(); item = m.plan['Plans'][index]['DependencyFiles'][phase]
                reenroll(m, item['Path'], b'pilot-source-8: MOCK NOT PARSED\n')
                self.reject(lambda: inspect(m), '%d/%d' % (index, phase), 'dependency target matches actual -MT')
                self.assertEqual(m.parsers.read_dependencies.call_count, index * 2 + phase)

    def test_mock_inventories_missing_extra_source_order_and_hash(self):
        for label in ('empty', 'duplicate', 'relative', 'unknown', 'missing-source', 'missing-header',
                      'extra-admitted', 'reordered', 'wrong-recorded-hash', 'actual-drift'):
            m = model(); row = m.plan['Plans'][0]; path = Path(row['DependencyFiles'][1 if label == 'actual-drift' else 0]['Path'])
            values = list(m.depmap[path]); source = Path(row['Source']['Path'])
            if label == 'empty': values = []
            elif label == 'duplicate': values.append(values[0])
            elif label == 'relative': values.append(Path('relative.h'))
            elif label == 'unknown': values.append(SYNTHETIC_ROOT / 'unadmitted.h')
            elif label == 'missing-source': values.remove(source)
            elif label in ('missing-header', 'actual-drift'): values.remove(next(value for value in values if value != source))
            elif label == 'extra-admitted':
                extra = m.put(m.seed / 'extra.h', b'MOCK extra admitted header'); m.plan['BaselineSources']['extra.h'] = extra; values.append(Path(extra['Path']))
            elif label == 'reordered': values.reverse()
            else: row['Dependencies'][0]['Sha256'] = '0' * 64
            m.depmap[path] = tuple(values)
            self.reject(lambda: inspect(m), label)

    def test_real_inventory_rejects_cpu_cmsis_and_selected_port_paths(self):
        for label in ('cmsis-core', 'cmsis-compiler', 'selected-port'):
            m = model(); row = m.plan['Plans'][0]; path = Path(row['DependencyFiles'][0]['Path'])
            if label == 'selected-port':
                extra = m.put(m.seed / 'fiber/port/cm3/port.h', b'MOCK selected port header')
                m.plan['BaselineSources']['fiber/port/cm3/port.h'] = extra
                forbidden = Path(extra['Path'])
            else: forbidden = m.cmsis / ('core_cm3.h' if label == 'cmsis-core' else 'cmsis_gcc.h')
            m.depmap[path] += (forbidden,)
            self.reject(lambda: inspect(m), label, 'CPU-independent consumed dependency')

    def test_each_callback_exception_propagates_without_boolean_fallback(self):
        for label in ('read', 'flags', 'inventory', 'mutation', 'stress', 'dependencies', 'equal', 'slim'):
            m = model(); callback = {'read': m.reader, 'flags': m.components.isolated_flags,
                'inventory': m.components.isolated_dependencies, 'mutation': m.attributes.annotation_mutant,
                'stress': m.attributes.stress_sources, 'dependencies': m.parsers.read_dependencies,
                'equal': m.parsers.require_compile_dependencies, 'slim': m.slim.inspect}[label]
            error = RuntimeError('MOCK ' + label + ' refusal'); callback.side_effect = error
            with self.assertRaises(RuntimeError) as raised: inspect(m)
            self.assertIs(raised.exception, error)
            EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(error)))
            if label == 'read': self.untouched(m)

    def test_mock_slim_requires_literal_shape_hash_counts_and_no_credit(self):
        for value in (None, False, 0, 1, 'PASS', [], {}):
            m = model(); m.slim.inspect.side_effect = None; m.slim.inspect.return_value = value
            self.reject(lambda: inspect(m), 'shape=' + repr(value), 'slim-IR structure result')
        cases = {'SlimIR': (False, 1, None), 'ObjectSha256': ('0' * 64, None),
            'Sections': ([], (), None), 'FreshSlimIRValidated': (False, 1, None),
            'MachineFallbackAbsent': (False, 1, None), 'NonemptyExecutableSections': (False, 1, '0'),
            'NonemptyLTOSections': (True, 0, -1, '1'), 'RequiredCellsSatisfied': (False, 1, '0')}
        cases.update({name: (True, 0, None) for name in SLIM_NONCLAIMS})
        for key, values in cases.items():
            for value in (*values, 'MISSING'):
                m = model()
                def wrong(raw, stdout, transport):
                    proof = valid_slim(raw, stdout, transport)
                    if value == 'MISSING': del proof[key]
                    else: proof[key] = value
                    return proof
                m.slim.inspect.side_effect = wrong
                self.reject(lambda: inspect(m), key + '=' + repr(value), 'slim-IR')

    def test_synthetic_inspection_never_opens_files_or_loads_native_tools(self):
        m = model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no input filesystem reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('dependency reader explicitly MOCK')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no input file opens')):
            self.assertEqual(inspect(m)['Compilations'], 11)

    def test_terminal_counts_no_credit_and_detached_source_evidence(self):
        m = model(); proof = inspect(m)
        self.assertEqual(proof['Scope'], 'CURRENT_CM3_O2_LTO_RETAINED_ELEVEN_COMPILE_FACTS_ONLY')
        for key, value in (('Compilations', 11), ('DependencyFiles', 22), ('ReadelfInspections', 11),
                           ('PrivateSourceGroups', 5), ('RequiredCellsSatisfied', 0)):
            self.assertIs(type(proof[key]), int); self.assertEqual(proof[key], value)
        for key in ('FreshDependencyMembershipRecomputed', 'CompileFlagsRecomputed',
                    'PrivateSourceCopiesReproduced', 'SlimIRStructureRecomputed'): self.assertIs(proof[key], True)
        self.assertEqual(proof['UnresolvedAttribution'], [])
        self.assertEqual(tuple(subject.NONCLAIMS), NOCLAIMS)
        for key in NOCLAIMS: self.assertIs(proof[key], False)
        proof['Results'][0]['Source']['Sha256'] = 'changed-report-only'
        self.assertNotEqual(proof['Results'][0]['Source'], m.plan['Plans'][0]['Source'])


def main(argv=None):
    global INPUTS, subject, components, attributes, SYNTHETIC_ROOT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parser')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh output required; failed attempts must be preserved')
    output.mkdir(parents=True, exist_ok=False)
    SYNTHETIC_ROOT = output / 'nonexistent-synthetic-inputs'
    INPUTS = {Path(__file__).resolve(): own}
    for path in (LEAF, CONTRACT, COMPONENTS, ATTRIBUTES): INPUTS[path] = path.read_bytes()
    intended, captured = {}, []

    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    for path, pin in PINS.items():
        if sha(INPUTS[path]) != pin: raise ValueError('frozen helper pin: ' + str(path))
    subject = inject('compile_facts_host_subject', LEAF, INPUTS[LEAF])
    components = inject('compile_facts_host_components', COMPONENTS, INPUTS[COMPONENTS])
    attributes = inject('compile_facts_host_attributes', ATTRIBUTES, INPUTS[ATTRIBUTES])
    put('synthetic-baseline.json', encoded({name: raw.decode('ascii') for name, raw in baseline_bytes().items()}))
    stream = io.StringIO(); original_import = builtins.__import__

    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import), \
            patch.object(components, 'load_helpers', side_effect=AssertionError('no admission/helper loader')), \
            patch.object(attributes, 'inspect_lowered', side_effect=AssertionError('no lowered ELF inspection')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS, CallTraces=TRACES)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    if SYNTHETIC_ROOT.exists(): closing.append('synthetic input paths unexpectedly materialized')
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='SYNTHETIC_COMPILE_FACTS_REAL_FLAG_INVENTORY_GENERATORS_MOCK_DEPENDENCY_AND_SLIM_READERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, CapturedSourcePins={str(path): sha(raw) for path, raw in INPUTS.items()},
        FrozenHelperPins={str(path): pin for path, pin in PINS.items()},
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False,
        RealDependencyGrammarParsed=False, RealELFParsed=False, MockSlimNonclaims=list(SLIM_NONCLAIMS),
        MockBoundaries=dict(InputReader='IN_MEMORY_SYNTHETIC_BYTES_NO_FILESYSTEM_INPUTS',
            PathAdmission='ABSOLUTE_SYNTHETIC_PATHS_NO_PHYSICAL_IDENTITY',
            DependencyReader='MOCK_PREDECLARED_PATH_INVENTORY_LOOKUP_NOT_D_GRAMMAR',
            DependencyEquality='MOCK_NONEMPTY_EXACT_LIST_COMPARISON',
            SlimIR='MOCK_LITERAL_PROOF_FROM_SYNTHETIC_MARKERS_NOT_ELF',
            RealPredicates='PINNED_ISOLATED_FLAGS_ISOLATED_DEPENDENCIES_ANNOTATION_MUTANT_STRESS_SOURCES'),
        **dict.fromkeys(NOCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host output membership/hashes')
    receipt = (output / 'results.json').read_bytes()
    if receipt != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('receipt/manifest byte closure')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing,
        LeafSha256=sha(INPUTS[LEAF]), TestSha256=sha(own), ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('compile_facts_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
