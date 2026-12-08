"""Synthetic retained declaration boundaries; no actual admission/orchestration."""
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
CALLER = HERE / 'declarations_replay.py'
INPUTS, EVENTS = {}, []
subject = abi = components = native = slim = SYNTHETIC = None


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def diagnostic(path, source):
    lines = source.decode('ascii').splitlines(); slot = components.SLOT
    column = lines[4].index(slot) + 1; location = str(path) + ':5:' + str(column)
    suggestion = 'fiber_internal_runtime_require_current_context'; marker = '      | ' + ' ' * (column - 1)
    return ('\n'.join([str(path) + ": In function 'cm0_abi_" + path.stem + "':",
        location + ": error: '" + slot + "' undeclared (first use in this function); did you mean '" + suggestion + "'?",
        '    5 | ' + lines[4], marker + '^' + '~' * (len(slot) - 1), marker + suggestion,
        location + ': note: each undeclared identifier is reported only once for each function it appears in']) + '\n').encode('ascii')


def mock_slim(raw, stdout, transport):
    if not raw.startswith(b'MOCK OBJECT') or not stdout.startswith(b'MOCK READELF'): raise ValueError('mock slim boundary')
    empty = [2] if raw.endswith(b'attributes.c') else []
    return dict(Scope='CURRENT_CM3_DECLARATION_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY',
        SlimIR=True, FreshSlimIRValidated=True, MachineFallbackAbsent=True, ObjectSha256=sha(raw), ReadelfSha256=sha(stdout),
        Sections=[dict(MockOnly=True)], LTOSectionIndices=[1, *empty], EmptyLTOSymbolTableIndices=empty,
        NonemptyExecutableSections=0, NonemptyLTOSections=1,
        RequiredCellsSatisfied=0, **dict.fromkeys(slim.NONCLAIMS, False))


def fixture():
    m = NS(raw={}, depmap={}, root=SYNTHETIC / 'declarations', seed=SYNTHETIC / 'seed/source')
    artifacts = {}; report = dict(Commands=[{} for _ in range(12)], ABIProbes={}, InputHashes={})
    m.bundle = dict(Root=m.root, Result=report, Artifacts=artifacts)

    def put(path, raw):
        path = Path(path); m.raw[path] = raw
        return dict(Path=str(path), Sha256=sha(raw))
    m.put = put

    def owned(path, raw):
        item = put(path, raw); artifacts[Path(path).relative_to(m.root).as_posix()] = item['Sha256']; return item
    m.project = {name: put(m.seed / name, ('MOCK project ' + name).encode('ascii')) for name in (
        *subject.SOURCES8, 'context/context_port_abi.h', 'context/context_api_attributes.h',
        'context/context_api_types.h', 'fiber/fiber_api_attributes.h', 'tools/fixtures/classic_final_image/main.h')}
    m.roles = {name: copy.deepcopy(m.project[name]) for name in subject.SOURCES8}
    m.source_facts = dict(SourcePaths=list(subject.SOURCES8), SourceHashes={name: item['Sha256'] for name, item in m.roles.items()})
    tools = {name: put(SYNTHETIC / 'toolchain/bin' / ('arm-none-eabi-' + name + '.exe'), ('MOCK NEVER EXECUTED ' + name).encode('ascii')) for name in ('gcc', 'readelf')}
    external = [put(SYNTHETIC / 'toolchain/include/stdint.h', b'MOCK tool header'),
                put(m.seed.parent / 'cmsis/core_cm3.h', b'MOCK CPU header intentionally admitted')]
    base_flags = ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-std=gnu11', '-Werror=attributes',
        '-I' + str(m.seed), '-I' + str(m.seed.parent / 'cmsis'), '-include', str(m.seed / 'tools/fixtures/classic_final_image/main.h'),
        '-flto', '-fno-fat-lto-objects']
    native_rows = [dict(Source=m.roles[name]['Path'], SourceSha256=m.roles[name]['Sha256'], CompileFlags=list(base_flags)) for name in subject.SOURCES8[:3]]
    native_rows += [dict(Source=str(m.seed / ('MOCK-provider-' + str(i) + '.c')), SourceSha256='A' * 64, CompileFlags=list(base_flags)) for i in range(3, 9)]
    native_receipt = put(SYNTHETIC / 'native/results.json', encoded(dict(Sources=native_rows, MockOnly=True)))
    m.authority = dict(SourceRoot=str(m.seed), NativeSources=native_rows,
        NativeAuthority=dict(Root=str(SYNTHETIC / 'native'), ReceiptSha256=native_receipt['Sha256']), ToolAuthority=copy.deepcopy(tools))
    provider = dict(SeedDiscoveryDependencySetCompared=False, DeclaredProviderDependenciesBound=True,
        Providers=[dict(MockProvider=i) for i in range(9)], SourceInspection=dict(Sources=[dict(MockPin=i) for i in range(18)]))
    cpp = dict(ForwardDeclarations=8, ReverseDeclarations=4, Declarations=[dict(MockDeclaration=i) for i in range(12)],
        CanonicalHeaders={key: str(m.seed / name) for key, name in (
            ('forward', 'context/context_port_abi.h'), ('reverse', 'context/context_runtime_port_abi.h'))})
    emitted = abi.emit_probes()
    for ordinal, (name, start) in enumerate(zip(subject.PROBES, subject.STARTS)):
        accepted = ordinal < 2; stem = Path(name).stem.replace('_', '-')
        source, obj = m.root / 'abi' / name, m.root / 'abi' / (stem + '.o')
        source_item = owned(source, emitted[name]['Source'].encode('ascii'))
        dpaths = [obj.with_suffix(suffix) for suffix in ('.discovery.d', '.compile.d')]
        flags_before, flags_actual = components.probe_flags(base_flags, emitted[name]['RequiredCFlags'], accepted)
        dependency_items = [source_item, m.project['context/context_port_abi.h'], m.project['context/context_runtime_port_abi.h'], *external]
        dependency_items.sort(key=lambda item: Path(item['Path']))
        for path in dpaths:
            owned(path, b'pilot-source-0: MOCK LOOKUP ONLY NO DEPENDENCY GRAMMAR\n')
            m.depmap[path] = tuple(Path(item['Path']) for item in dependency_items)
        argvs = [[tools['gcc']['Path'], *flags_before, '-M', '-MF', str(dpaths[0]), '-MT', 'pilot-source-0', str(source)],
                 [tools['gcc']['Path'], *flags_actual, '-MD', '-MF', str(dpaths[1]), '-MT', 'pilot-source-0', '-c', str(source), '-o', str(obj)]]
        row = dict(Source=str(source), SourceSha256=source_item['Sha256'], Object=str(obj) if accepted else None,
            Preprocessed=str(obj.with_suffix('.i')) if accepted else None, DiscoveryFlags=flags_before, CompileFlags=flags_actual,
            Dependencies=copy.deepcopy(dependency_items), DiscoveryDependencyFile=str(dpaths[0]), CompileDependencyFile=str(dpaths[1]),
            CommandIndices=[start, start + 1], CompileDependenciesVerified=True)
        if accepted:
            item = owned(obj, b'MOCK OBJECT ' + name.encode('ascii')); owned(obj.with_suffix('.s'), b'MOCK saved assembly')
            preprocessed = owned(obj.with_suffix('.i'), b'MOCK CPP ' + name.encode('ascii'))
            if name == 'attributes.c': cpp['PreprocessedSha256'] = preprocessed['Sha256']
            row['SlimIR'] = dict(Object=str(obj), Sha256=item['Sha256'], SlimIR=True)
            row['Classification'] = dict(AcceptedCompile=True)
            argvs.append([tools['readelf']['Path'], '-hSW', str(obj)])
        else:
            stderr = diagnostic(source, m.raw[source])
            row['Classification'] = components.classify_undeclared(NS(returncode=1, timed_out=False, stdout=b'', stderr=stderr),
                components.SLOT, object_exists=False, source_path=str(source), source_bytes=m.raw[source])
        report['ABIProbes'][name] = row
        for offset, argv in enumerate(argvs):
            index = start + offset; rejected = not accepted and offset == 1
            label = ('discover probe ' if offset == 0 else 'compile probe ' if offset == 1 else 'inspect slim ') + stem
            command = dict(Argv=argv, Label=label, Cwd=str(m.root), State='TERMINAL', Status='EXPECTED-NONZERO' if rejected else 'PASS',
                Exit=1 if rejected else 0, ExpectedExit=1 if rejected else 0, TimedOut=False, JournalErrors=[])
            for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
                data = diagnostic(source, m.raw[source]) if role == 'Stderr' and rejected else b'MOCK READELF output' if role == 'Stdout' and offset == 2 else b''
                relative = 'commands/%03d.%s' % (index, suffix); item = owned(m.root / relative, data)
                command[role] = relative; command[role + 'Sha256'] = item['Sha256']
            report['Commands'][index] = command
        for item in dependency_items: report['InputHashes'][item['Path']] = item['Sha256']
    m.provider, m.cpp = provider, cpp
    report['DeclaredProviders'] = copy.deepcopy(provider); report['PreprocessedAttributes'] = copy.deepcopy(cpp)
    for index, command in enumerate(report['Commands']): owned(m.root / ('commands/%03d.json' % index), encoded(command))
    aggregate = owned(m.root / 'commands.json', encoded(report['Commands'])); report['CommandsSha256'] = aggregate['Sha256']
    owned(m.root / 'results.json', encoded(report)); manifest = put(m.root / 'artifacts.json', encoded(dict(Artifacts=artifacts)))
    commands = subject.command_inputs(m.bundle, lambda path, digest: m.raw[path])
    probes = subject.probe_inputs(m.bundle, commands)
    m.plan = dict(ProjectSources=copy.deepcopy(m.project), NativeDependencies=[*copy.deepcopy(list(m.project.values())), *external],
        Tools=copy.deepcopy(tools), NativeReceipt=native_receipt, Probes=probes,
        BundleFiles=[dict(Path=str(m.root / name), Sha256=manifest['Sha256'] if name == 'artifacts.json' else artifacts[name]) for name in ('results.json', 'artifacts.json', 'commands.json')],
        RecordedProviders=copy.deepcopy(provider), RecordedCPP=copy.deepcopy(cpp))
    m.absence = [dict(Name=row['Name'], Object=row['ExpectedObject'], Absent=True) for row in probes[2:]]
    m.helpers = dict(abi=NS(emit_probes=Mock(wraps=abi.emit_probes), inspect_provider_dependencies=Mock(return_value=copy.deepcopy(provider)),
        inspect_preprocessed_attributes=Mock(return_value=copy.deepcopy(cpp))),
        components=NS(probe_flags=Mock(wraps=components.probe_flags), classify_undeclared=Mock(wraps=components.classify_undeclared)),
        native=NS(read_dependencies=Mock(side_effect=lambda path: m.depmap[path]), require_compile_dependencies=Mock(wraps=native.require_compile_dependencies)),
        slim=NS(NONCLAIMS=slim.NONCLAIMS, inspect=Mock(side_effect=mock_slim)), transport=object())
    m.read = Mock(side_effect=lambda path, digest: m.raw[path])
    return m


def inspect(m): return subject.inspect(m.plan, m.read, m.helpers, m.source_facts, m.roles, m.authority, m.absence)


def reenroll(m, path, raw):
    path = str(path); m.raw[Path(path)] = raw
    def update(value):
        if type(value) is dict:
            if value.get('Path') == path and 'Sha256' in value: value['Sha256'] = sha(raw)
            for item in value.values(): update(item)
        elif type(value) is list:
            for item in value: update(item)
    update(m.plan)


def terminal(m):
    facts = inspect(m); inventory = subject.records(m.plan); tools = {item['Path'] for item in m.plan['Tools'].values()}
    evidence = dict(Authority=copy.deepcopy(m.authority), DeclarationInputs=copy.deepcopy(m.plan), DeclarationFacts=facts,
        SourceFacts=copy.deepcopy(m.source_facts), SourceInputs=copy.deepcopy(m.roles),
        InputCopies=[dict(Original=item['Path'], Captured=str(SYNTHETIC / 'output' / ('%04d' % i)), Sha256=item['Sha256'])
                     for i, item in enumerate(inventory) if item['Path'] not in tools],
        CapturedSourceBuffers=[], ExecutedReaderBuffers=[], NegativeObjectAbsence=copy.deepcopy(m.absence),
        InputHashes={item['Path']: item['Sha256'] for item in inventory},
        InputPhysicalIdentities={item['Path']: [1, i + 1, 1, len(m.raw[Path(item['Path'])])] for i, item in enumerate(inventory)},
        Invocation=dict(Synthetic=True))
    m.expected = copy.deepcopy(evidence); m.report = dict(copy.deepcopy(evidence), **subject.literals())
    return m


def require(m): return subject.require_report(m.report, m.expected, m.authority)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.'):
        with self.assertRaisesRegex((ValueError, KeyError, TypeError, RuntimeError), pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(raised.exception)))

    def untouched(self, m):
        for namespace in m.helpers.values():
            for value in vars(namespace).values() if isinstance(namespace, NS) else ():
                if isinstance(value, Mock): value.assert_not_called()

    def test_real_source_pins_and_positive_mock_scope_counts(self):
        self.assertEqual(sha(INPUTS[HERE / 'sources_replay.py']), subject.BASE_SHA)
        for relative, pin in (*subject.HELPERS.values(), subject.VALIDATOR, subject.SLIM_CONTRACT): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        m = fixture(); facts = inspect(m)
        self.assertEqual([row['Name'] for row in facts['Results']], list(subject.PROBES))
        self.assertEqual(m.helpers['components'].probe_flags.call_count, 5)
        self.assertEqual(m.helpers['components'].classify_undeclared.call_count, 3)
        self.assertEqual(m.helpers['native'].read_dependencies.call_count, 10)
        self.assertEqual(m.helpers['native'].require_compile_dependencies.call_count, 5)
        self.assertEqual(m.helpers['slim'].inspect.call_count, 2)
        self.assertEqual(facts['Results'][1]['SlimIR']['EmptyLTOSymbolTableIndices'], [2])
        self.assertEqual(facts['Results'][1]['SlimIR']['NonemptyLTOSections'], 1)
        self.assertEqual(m.helpers['abi'].emit_probes.call_count, 1)
        self.assertIs(facts['SeedDiscoveryDependencySetCompared'], False)
        for key in subject.NOCLAIMS: self.assertIs(facts[key], False)

    def test_command_roles_terminals_journals_streams_and_json_duplicates(self):
        for label in ('count', 'label', 'bool-exit', 'wrong-negative-status', 'timeout', 'cwd', 'journal', 'stream', 'aggregate', 'duplicate-json'):
            m = fixture(); report = m.bundle['Result']; commands = report['Commands']
            if label == 'count': commands.pop()
            elif label == 'label': commands[0]['Label'] = 'wrong'
            elif label == 'bool-exit': commands[0]['Exit'] = False
            elif label == 'wrong-negative-status': commands[7]['Status'] = 'PASS'
            elif label == 'timeout': commands[1]['TimedOut'] = True
            elif label == 'cwd': commands[0]['Cwd'] += '-foreign'
            elif label == 'stream': commands[0]['Stdout'] = 'commands/999.stdout'
            elif label == 'journal': m.raw[m.root / 'commands/000.json'] = encoded(dict(Wrong=True))
            elif label == 'duplicate-json': m.raw[m.root / 'commands/000.json'] = b'{"Argv": [], "Argv": []}'
            else: m.raw[m.root / 'commands.json'] += b' '
            if label not in ('journal', 'aggregate', 'duplicate-json'):
                raw = encoded(commands); m.raw[m.root / 'commands.json'] = raw
                m.bundle['Artifacts']['commands.json'] = sha(raw); report['CommandsSha256'] = sha(raw)
                for i, command in enumerate(commands): m.raw[m.root / ('commands/%03d.json' % i)] = encoded(command)
            self.reject(lambda: subject.command_inputs(m.bundle, lambda path, digest: m.raw[path]), label)

    def test_exact_probe_catalog_stems_indices_and_stale_output_reject(self):
        for label in ('missing-probe', 'source-hash', 'underscore-output', 'indices-readelf', 'bool-index', 'missing-file', 'stale-object'):
            m = fixture(); report = m.bundle['Result']; row = report['ABIProbes']['slot_read.c']
            if label == 'missing-probe': del report['ABIProbes']['slot_write.c']
            elif label == 'source-hash': row['SourceSha256'] = '0' * 64
            elif label == 'underscore-output': row['CompileDependencyFile'] = str(m.root / 'abi/slot_read.compile.d')
            elif label == 'indices-readelf': report['ABIProbes']['types.c']['CommandIndices'].append(2)
            elif label == 'bool-index': report['ABIProbes']['types.c']['CommandIndices'][0] = False
            elif label == 'missing-file': del m.bundle['Artifacts']['abi/attributes.i']
            else: m.bundle['Artifacts']['abi/slot-read.o'] = sha(b'stale')
            self.reject(lambda: subject.probe_inputs(m.bundle, subject.command_inputs(m.bundle, lambda path, digest: m.raw[path])), label)

    def test_all_enumerated_bytes_preflight_before_helpers(self):
        sample = fixture(); inventory = subject.records(sample.plan)
        for item in inventory:
            m = fixture(); m.raw[Path(item['Path'])] += b'corruption'
            self.reject(lambda: inspect(m), item['Path'], 'preflight'); self.untouched(m)
        m = fixture(); m.read.side_effect = RuntimeError('mock read refusal')
        self.reject(lambda: inspect(m), 'read-exception'); self.untouched(m)

    def test_source_tools_native_receipt_and_metadata_only_provider_joins(self):
        for label in ('source-catalog', 'source-hash', 'source-root', 'native-common', 'tool', 'receipt', 'provider-seed', 'provider-count', 'provider-pins'):
            m = fixture()
            if label == 'source-catalog': m.source_facts['SourcePaths'].reverse()
            elif label == 'source-hash': m.source_facts['SourceHashes'][subject.SOURCES8[0]] = '0' * 64
            elif label == 'source-root': m.authority['SourceRoot'] = str(SYNTHETIC / 'foreign/source')
            elif label == 'native-common': m.authority['NativeSources'][0]['SourceSha256'] = '0' * 64
            elif label == 'tool': m.authority['ToolAuthority']['gcc']['Sha256'] = '0' * 64
            elif label == 'receipt': m.authority['NativeAuthority']['ReceiptSha256'] = '0' * 64
            else:
                proof = m.helpers['abi'].inspect_provider_dependencies.return_value
                if label == 'provider-seed': proof['SeedDiscoveryDependencySetCompared'] = True
                elif label == 'provider-count': proof['Providers'].pop()
                else: proof['SourceInspection']['Sources'].pop()
            self.reject(lambda: inspect(m), label)

    def test_sources_flags_argv_streams_and_target_zero_recomputed(self):
        for index in range(5):
            for label in ('source', 'discovery-flags', 'compile-flags', 'argv', 'stdout', 'success-stderr', 'target'):
                m = fixture(); row = m.plan['Probes'][index]
                if label == 'source': reenroll(m, row['Source']['Path'], m.raw[Path(row['Source']['Path'])] + b'/* wrong */')
                elif label in ('discovery-flags', 'compile-flags'): row['Recorded']['DiscoveryFlags' if label == 'discovery-flags' else 'CompileFlags'].append('-O3')
                elif label == 'argv': row['Commands'][0]['Command']['Argv'][-2] = 'pilot-source-1'
                elif label == 'stdout': reenroll(m, row['Commands'][0]['Files']['Stdout']['Path'], b'unexpected')
                elif label == 'success-stderr': reenroll(m, row['Commands'][0]['Files']['Stderr']['Path'], b'warning: wrong')
                else: reenroll(m, row['DependencyFiles'][0]['Path'], b'pilot-source-1: MOCK')
                self.reject(lambda: inspect(m), str(index) + '/' + label)

    def test_mock_dependencies_complete_both_headers_own_source_and_equal_sets(self):
        for label in ('empty', 'missing-source', 'missing-header', 'unknown', 'duplicate', 'relative', 'compile-drift'):
            m = fixture(); row = m.plan['Probes'][0]; path = Path(row['DependencyFiles'][1 if label == 'compile-drift' else 0]['Path'])
            paths = list(m.depmap[path])
            if label == 'empty': paths = []
            elif label == 'missing-source': paths.remove(Path(row['Source']['Path']))
            elif label in ('missing-header', 'compile-drift'): paths.remove(m.seed / 'context/context_port_abi.h')
            elif label == 'unknown': paths.append(SYNTHETIC / 'foreign.h')
            elif label == 'duplicate': paths.append(paths[0])
            else: paths.append(Path('relative.h'))
            m.depmap[path] = tuple(paths); self.reject(lambda: inspect(m), label)
        m = fixture(); self.assertIs(inspect(m)['SeedDiscoveryDependencySetCompared'], False)
        self.assertIn(m.seed.parent / 'cmsis/core_cm3.h', m.depmap[Path(m.plan['Probes'][0]['DependencyFiles'][0]['Path'])])

    def test_real_negative_classifier_and_independent_absence(self):
        for index in (2, 3, 4):
            for label in ('diagnostic', 'source-location', 'exit', 'timeout', 'absence'):
                m = fixture(); row = m.plan['Probes'][index]; command = row['Commands'][1]
                if label == 'diagnostic': reenroll(m, command['Files']['Stderr']['Path'], b'unrelated compiler failure\n')
                elif label == 'source-location': reenroll(m, command['Files']['Stderr']['Path'], m.raw[Path(command['Files']['Stderr']['Path'])].replace(b':5:', b':6:'))
                elif label == 'exit': command['Command']['Exit'] = 2
                elif label == 'timeout': command['Command']['TimedOut'] = True
                else: m.absence[index - 2]['Absent'] = False
                self.reject(lambda: inspect(m), str(index) + '/' + label)

    def test_actual_tree_absence_boundary_is_explicitly_mocked(self):
        m = fixture(); tree = {name: m.root / name for name in (*m.bundle['Artifacts'], 'artifacts.json')}
        api = NS(files_under=Mock(return_value=tree))
        with patch.object(Path, 'exists', return_value=False), patch.object(Path, 'is_symlink', return_value=False):
            self.assertEqual(subject.require_absence(m.bundle, api), m.absence)
        for label in ('extra-tree', 'missing-tree', 'stale-file', 'stale-symlink'):
            changed = dict(tree)
            if label == 'extra-tree': changed['abi/slot-read.o'] = m.root / 'abi/slot-read.o'
            elif label == 'missing-tree': changed.pop('abi/types.o')
            api.files_under.return_value = changed
            with patch.object(Path, 'exists', return_value=label == 'stale-file'), patch.object(Path, 'is_symlink', return_value=label == 'stale-symlink'):
                self.reject(lambda: subject.require_absence(m.bundle, api), label)

    def test_slim_cpp_and_callbacks_fail_closed(self):
        for label in ('slim-none', 'slim-bool-count', 'slim-credit', 'slim-scope', 'slim-readelf-hash', 'slim-empty-accounting',
                      'cpp-origin', 'cpp-hash', 'cpp-count', 'provider-exception', 'deps-exception'):
            m = fixture()
            if label.startswith('slim-'):
                def wrong(raw, stdout, transport):
                    if label == 'slim-none': return None
                    proof = mock_slim(raw, stdout, transport)
                    if label == 'slim-bool-count': proof['NonemptyExecutableSections'] = False
                    elif label == 'slim-credit': proof['RequiredCellsSatisfied'] = 1
                    elif label == 'slim-scope': proof['Scope'] = 'COMMON_STRICT_OR_FOREIGN_SCOPE'
                    elif label == 'slim-readelf-hash': proof['ReadelfSha256'] = '0' * 64
                    else: proof['EmptyLTOSymbolTableIndices'] = [99]
                    return proof
                m.helpers['slim'].inspect.side_effect = wrong
            elif label.startswith('cpp-'):
                proof = m.helpers['abi'].inspect_preprocessed_attributes.return_value
                if label == 'cpp-origin': proof['CanonicalHeaders']['forward'] = str(SYNTHETIC / 'foreign/context/context_port_abi.h')
                elif label == 'cpp-hash': proof['PreprocessedSha256'] = '0' * 64
                else: proof['Declarations'].pop()
            elif label == 'provider-exception': m.helpers['abi'].inspect_provider_dependencies.side_effect = RuntimeError('mock provider refusal')
            else: m.helpers['native'].read_dependencies.side_effect = RuntimeError('mock inventory refusal')
            self.reject(lambda: inspect(m), label)

    def test_terminal_exact_schema_detached_expected_and_no_credit(self):
        m = terminal(fixture()); self.assertIsNone(require(m))
        for key in m.report:
            for label in ('missing', 'changed'):
                item = terminal(fixture())
                if label == 'missing': del item.report[key]
                else:
                    value = item.report[key]
                    if type(value) is dict: value['Extra'] = True
                    elif type(value) is list: value.append('drift')
                    elif type(value) is bool: item.report[key] = int(value)
                    elif type(value) is int: item.report[key] = True if value == 0 else value + 1
                    elif value is None: item.report[key] = 'error'
                    else: item.report[key] += '-drift'
                self.reject(lambda: require(item), label + '/' + key)
        m = terminal(fixture()); m.report['Extra'] = True; self.reject(lambda: require(m), 'extra-schema')

    def test_terminal_additional_counts_source_and_copy_hash_guards(self):
        for label in ('count', 'provider-credit', 'source-join', 'missing-copy', 'copy-order', 'copy-hash', 'input-hash', 'identity-coverage'):
            m = terminal(fixture())
            if label == 'count': m.report['DeclarationFacts']['DependencyFilesInspected'] = 11
            elif label == 'provider-credit': m.report['DeclarationFacts']['SelectedPolicyProviderABIProven'] = True
            elif label == 'source-join': m.report['SourceFacts']['SourceHashes'][subject.SOURCES8[0]] = '0' * 64
            elif label == 'missing-copy': m.report['InputCopies'].pop()
            elif label == 'copy-order': m.report['InputCopies'].reverse()
            elif label == 'copy-hash': m.report['InputCopies'][0]['Sha256'] = '0' * 64
            elif label == 'input-hash': m.report['InputHashes'][next(iter(m.report['InputHashes']))] = '0' * 64
            else: m.report['InputPhysicalIdentities'].pop(next(iter(m.report['InputPhysicalIdentities'])))
            m.expected = {key: copy.deepcopy(m.report[key]) for key in subject.EVIDENCE}
            self.reject(lambda: require(m), label)

    def test_inspection_uses_no_filesystem_parser_or_native_tools(self):
        m = fixture()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no filesystem inputs')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('dependency parser is MOCK')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no input open')):
            self.assertEqual(inspect(m)['ProbesInspected'], 5)


def main(argv=None):
    global subject, abi, components, native, slim, SYNTHETIC, INPUTS
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False); parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize): raise ValueError('fresh -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parser')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required; preserve previous attempts')
    output.mkdir(parents=True, exist_ok=False); SYNTHETIC = output / 'nonexistent-synthetic-inputs'
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('declarations_replay.py', 'DECLARATIONS_REPLAY_CONTRACT.md', 'sources_replay.py'): INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('declarations_host_caller', CALLER, INPUTS[CALLER]); pins = {HERE / 'sources_replay.py': subject.BASE_SHA}
    for relative, pin in (*subject.HELPERS.values(), subject.VALIDATOR, subject.SLIM_CONTRACT):
        path = subject.ROOT / relative; INPUTS[path] = path.read_bytes(); pins[path] = pin
    intended, captured = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    for path, pin in pins.items():
        if sha(INPUTS[path]) != pin: raise ValueError('real frozen source pin: ' + str(path))
    with patch.object(Path, 'read_bytes', lambda path: INPUTS[path]):
        relative = subject.HELPERS['abi'][0]; path = subject.ROOT / relative
        abi = inject('declarations_host_real_abi', path, INPUTS[path])
    for name in ('components', 'native', 'slim'):
        path = subject.ROOT / subject.HELPERS[name][0]
        globals()[name] = inject('declarations_host_real_' + name, path, INPUTS[path])
    stream = io.StringIO(); original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native commands')), \
            patch('os.system', side_effect=AssertionError('no shell')), patch.object(builtins, '__import__', host_import), \
            patch.object(subject, 'prepare', side_effect=AssertionError('no actual admission')), \
            patch.object(subject, 'run', side_effect=AssertionError('no actual replay')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8')); put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    if SYNTHETIC.exists(): closing.append('synthetic inputs unexpectedly materialized')
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='SYNTHETIC_DECLARATION_BOUNDARIES_REAL_EMITTER_FLAGS_CLASSIFIER_MOCK_PROVIDER_CPP_DEPS_SLIM_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=captured,
        FrozenSourcePins={str(path): pin for path, pin in pins.items()}, CapturedSourcePins={str(path): sha(raw) for path, raw in INPUTS.items()},
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False, FullOrchestrationTested=False,
        RealDependencyGrammarParsed=False, RealELFParsed=False, RealProviderPredicateExecuted=False, RealCPPScannerExecuted=False,
        MockBoundaries=dict(Admission='NOT_CALLED', Inputs='VIRTUAL_IN_MEMORY_BYTES', Dependencies='MOCK_PATH_LOOKUP_NO_D_GRAMMAR',
            ProviderAndCPP='MOCK_FACT_SHAPES_NO_REAL_SOURCE_PINS_OR_CPP_PARSE', Slim='MOCK_PROOF_NO_ELF_PARSE',
            NegativeObjectTree='MOCK_FILES_UNDER_EXISTS_SYMLINK',
            RealPredicates='PINNED_CM3_PROBE_EMITTER_PROBE_FLAGS_EXACT_UNDECLARED_CLASSIFIER_DEPENDENCY_EQUALITY'),
        **dict.fromkeys(subject.NOCLAIMS, False))
    put('results.json', encoded(report)); manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    files = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(files) != set(intended) | {'artifacts.json'} or any(sha(files[name].read_bytes()) != digest for name, digest in intended.items()): raise ValueError('host exact membership/hash closure')
    if (output / 'results.json').read_bytes() != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'], Errors=report['Errors'],
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, CallerSha256=sha(INPUTS[CALLER]), TestSha256=sha(own),
        ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve(); return inject('declarations_host_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
