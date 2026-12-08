"""Synthetic provider boundaries, not actual admission or full orchestration."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
INPUTS, EVENTS, REAL = {}, [], {}
subject = declarations = SYNTHETIC = None
FILESYSTEM = None
FILESYSTEM_SERIAL = 0
LINK_SUPPORT = {}


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def archive_bytes(payloads, *, symbol_prefix='mock_index_'):
    def record(name, data, special=False):
        fields = ((name, 16), ('0', 12), ('0', 6), ('0', 6), ('0' if special else '644', 8), (str(len(data)), 10))
        header = ''.join(value.ljust(width) for value, width in fields).encode('ascii') + b'`\n'
        return header + data + (b'\n' if len(data) & 1 else b'')
    names, long_names, starts = subject.MEMBERS, b'', []
    for name in names:
        starts.append(len(long_names)); long_names += name.encode('ascii') + b'/\n'
    symbols = b''.join((symbol_prefix + str(index)).encode('ascii') + b'\0' for index in range(6))
    index_size = 4 + 24 + len(symbols)
    cursor = 8 + 60 + index_size + (index_size & 1) + len(record('//', long_names, True))
    records, offsets = [], []
    for offset, payload in zip(starts, payloads):
        offsets.append(cursor); raw = record('/' + str(offset), payload); records.append(raw); cursor += len(raw)
    index = struct.pack('>I6I', 6, *offsets) + symbols
    return b'!<arch>\n' + record('/', index, True) + record('//', long_names, True) + b''.join(records)


def strict_mock(raw, stdout, transport):
    if not raw.startswith(b'MOCK OBJECT') or not stdout.startswith(b'MOCK READELF'): raise ValueError('MOCK strict slim boundary')
    return dict(Scope='CURRENT_CM3_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY', FreshSlimIRValidated=True,
        SlimIR=True, MachineFallbackAbsent=True, ObjectSha256=sha(raw), ReadelfSha256=sha(stdout),
        NonemptyExecutableSections=0, NonemptyLTOSections=3, RequiredCellsSatisfied=0,
        **dict.fromkeys(REAL['strict_slim'].NONCLAIMS, False))


def fixture():
    m = NS(raw={}, depmap={}, root=SYNTHETIC / 'policy', seed=SYNTHETIC / 'seed/source', native_root=SYNTHETIC / 'native')
    artifacts = {}; report = dict(Commands=[{} for _ in range(37)], Compilations=[], InputHashes={})
    m.bundle = dict(Root=m.root, Result=report, Artifacts=artifacts, Descriptor=dict(Build=str(m.root)))
    def put(path, raw):
        path = Path(path); m.raw[path] = raw; return dict(Path=str(path), Sha256=sha(raw))
    def owned(path, raw):
        item = put(path, raw); artifacts[Path(path).relative_to(m.root).as_posix()] = item['Sha256']; return item
    m.put, m.owned = put, owned
    sources8 = declarations.SOURCES8
    names = (*sources8, *subject.SELECTED, *subject.HEADERS, *subject.REVERSE_HEADERS,
             'tools/fixtures/classic_final_image/main.h', 'fiber/port/fiber_port_context_cohort_expectation.c',
             'tools/fixtures/classic_final_image/application.c', 'tools/fixtures/classic_final_image/startup.S')
    m.project = {name: put(m.seed / name, ('MOCK project ' + name).encode('ascii')) for name in dict.fromkeys(names)}
    m.roles = {name: copy.deepcopy(m.project[name]) for name in sources8}
    m.source_facts = dict(SourcePaths=list(sources8), SourceHashes={name: item['Sha256'] for name, item in m.roles.items()})
    m.tools = {name: put(m.native_root / 'toolchain/bin' / ('arm-none-eabi-' + name + '.exe'), ('MOCK unexecuted ' + name).encode('ascii'))
               for name in ('gcc', 'readelf', 'nm', 'ar')}
    m.plugin = put(m.native_root / 'toolchain/lib/liblto_plugin.dll', b'MOCK plugin bytes, copied not executed')
    flags = ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-std=gnu11', '-Werror=attributes',
        '-I' + str(m.seed), '-I' + str(m.seed.parent / 'cmsis'), '-include', str(m.seed / 'tools/fixtures/classic_final_image/main.h'),
        '-flto', '-fno-fat-lto-objects']
    native_names = (*sources8[:3], *subject.SELECTED, 'fiber/port/fiber_port_context_cohort_expectation.c',
                    'tools/fixtures/classic_final_image/application.c', 'tools/fixtures/classic_final_image/startup.S')
    native_rows, original_payloads = [], []
    for index, name in enumerate(native_names):
        source = m.project[name]; payload = ('MOCK OBJECT original ' + str(index)).encode('ascii'); original_payloads.append(payload)
        obj = put(m.native_root / 'objects' / ('%02d-' % index + Path(name).stem + '.o'), payload)
        native_rows.append(dict(Source=source['Path'], SourceSha256=source['Sha256'], Object=obj['Path'],
            ObjectSha256=obj['Sha256'], CompileFlags=list(flags)))
    original_archive = put(m.native_root / 'archive/libcm3_context.a', archive_bytes(original_payloads[:6]))
    original_final = str(m.native_root / 'ordinary/image.elf')
    original_argv = [m.tools['gcc']['Path'], *flags, '-v', '-nostdlib', '-Wl,-Map=' + str(m.native_root / 'ordinary/image.map'),
                     *(native_rows[index]['Object'] for index in (8, 7, 6)), original_archive['Path'], '-o', original_final]
    m.native = dict(Sources=native_rows, Archive=original_archive, Links=[dict(Path=original_final)],
        Commands=[dict(Label='link ordinary', Argv=original_argv)], CapturedCompiler=m.tools['gcc']['Path'], InputHashes={})
    m.native['InputHashes'].update({item['Path']: item['Sha256'] for item in (*m.tools.values(), m.plugin)})
    selected_payloads, definitions = [], {}
    for ordinal, (role, relative, count) in enumerate(zip(subject.ROLES, subject.SELECTED, subject.COUNTS)):
        index, start, stem = ordinal + 3, 1 + ordinal * 5, Path(relative).stem
        source = m.project[relative]; payload = ('MOCK OBJECT selected ' + role).encode('ascii'); selected_payloads.append(payload)
        obj = owned(m.root / 'ir/selected' / (stem + '.o'), payload)
        dependencies = [source, *(m.project[name] for name in subject.HEADERS)]
        if ordinal < 2: dependencies += [m.project[name] for name in subject.REVERSE_HEADERS]
        for extra in range(count - len(dependencies)):
            name = 'synthetic/' + role + '-extra-%02d.h' % extra
            m.project[name] = put(m.seed / name, ('MOCK exact dependency ' + name).encode('ascii'))
            dependencies.append(m.project[name])
        dependencies.sort(key=lambda item: Path(item['Path']))
        for item in dependencies:
            report['InputHashes'][item['Path']] = item['Sha256']; m.native['InputHashes'][item['Path']] = item['Sha256']
        dfiles = []
        for suffix in ('.discovery.d', '.compile.d'):
            item = owned(m.root / 'ir/selected' / (stem + suffix), ('pilot-source-' + str(index) + ': MOCK LOOKUP NOT D GRAMMAR\n').encode('ascii'))
            dfiles.append(item); m.depmap[Path(item['Path'])] = tuple(Path(dep['Path']) for dep in dependencies)
        effective = REAL['utils'].flags_for(NS(source=lambda n: native_rows[n]), index, supported=True)
        funcs = (REAL['policy'].RUNTIME, REAL['policy'].BOOT, REAL['policy'].EXCEPTION)[ordinal]
        rows = [dict(Name=name, Kind='W' if name == 'fiber_fallback_initial_msp' else 'T', Value=0, Size=None) for name in funcs]
        if ordinal == 0: rows += [dict(Name=name, Kind='D', Value=0, Size=None) for name in (REAL['policy'].PRIVATE, REAL['policy'].STORAGE)]
        definitions[role] = rows
        nm = b'         U mock_external_import\n'
        imports = dict(Object=obj['Path'], Plugin=m.plugin['Path'], RawNmSha256=sha(nm), Imports=['mock_external_import'])
        row = dict(Group='selected', TemplateIndex=index, CommandIndices=list(range(start, start + 5)),
            Source=source['Path'], SourceSha256=source['Sha256'], Object=obj['Path'], ObjectSha256=obj['Sha256'],
            OriginalCompileFlags=list(flags), CompileFlags=effective, Dependencies=copy.deepcopy(dependencies),
            DiscoveryDependencies=copy.deepcopy(dependencies), DiscoveryDependencyFile=dfiles[0]['Path'], CompileDependencyFile=dfiles[1]['Path'],
            IRDefinitions=rows, IRImports=imports)
        report['Compilations'].append(row)
        target = 'pilot-source-' + str(index)
        argvs = [[m.tools['gcc']['Path'], *effective, '-M', '-MF', dfiles[0]['Path'], '-MT', target, source['Path']],
            [m.tools['gcc']['Path'], *effective, '-MD', '-MF', dfiles[1]['Path'], '-MT', target, '-c', source['Path'], '-o', obj['Path']],
            [m.tools['readelf']['Path'], '-hSW', obj['Path']], [m.tools['nm']['Path'], '--plugin', m.plugin['Path'], '-u', obj['Path']],
            [m.tools['nm']['Path'], '--plugin', m.plugin['Path'], '-P', '-S', '--defined-only', obj['Path']]]
        labels = [prefix + stem for prefix in ('discover selected ', 'compile selected ', 'inspect slim ', 'imports selected ', 'definitions selected ')]
        for offset, (argv, label) in enumerate(zip(argvs, labels)):
            stdout = b'MOCK READELF ' + role.encode('ascii') if offset == 2 else nm if offset == 3 else \
                     ''.join(item['Name'] + ' ' + item['Kind'] + ' 0\n' for item in rows).encode('ascii') if offset == 4 else b''
            report['Commands'][start + offset] = dict(Argv=argv, Label=label, SyntheticStdout=stdout, SyntheticStderr=b'')
    report['IRDefinitionSurface'] = REAL['policy'].inspect_ir_definitions(definitions)
    selected_archive = owned(m.root / 'selected-archive/libcm3_context.a', archive_bytes(original_payloads[:3] + selected_payloads))
    members = []
    for name, payload in zip(subject.MEMBERS, original_payloads[:3] + selected_payloads):
        members.append(dict(Name=name, **owned(m.root / 'selected-archive/members' / name, payload)))
    archive = REAL['payloads'].inspect_replacement(m.raw[Path(original_archive['Path'])], m.raw[Path(selected_archive['Path'])],
        original_payloads[:6], selected_payloads, parse_archive=REAL['archive_parser'].archive_records, checked_archive=REAL['archive_base']._checked_archive)
    report['SelectedArchive'] = dict(Path=selected_archive['Path'], Sha256=selected_archive['Sha256'], Original=original_archive['Path'],
        Members=members, Evidence=archive)
    facade = NS(selected_archive=Path(selected_archive['Path']), result=m.native, objects=[Path(row['Object']) for row in native_rows],
                archive=Path(original_archive['Path']), output=m.root)
    final_argv, final_path, map_path, _, _ = REAL['controls'].final_arguments(facade)
    final = owned(final_path, b'MOCK final ELF HASH ONLY NO SEMANTIC INSPECTION')
    map_raw = ('Archive member included to satisfy reference by file (symbol)\n\n'
        + '\n'.join(selected_archive['Path'] + '(' + name + ') mock-reference.o (mock_symbol_' + str(i) + ')' for i, name in enumerate(subject.MEMBERS))
        + '\n\nDiscarded input sections\n').encode('utf-8')
    link_map = owned(map_path, map_raw)
    explicit = [dict(Path=native_rows[i]['Object'], Sha256=native_rows[i]['ObjectSha256']) for i in (7, 6)]
    tail = [item['Path'] for item in explicit] + [selected_archive['Path'] + '@0x' + format(row['ReplacementDataOffset'], 'x') for row in archive['Members']]
    wpa_values = ['-fwpa', *REAL['policy'].supported_flags(flags), *tail]
    wpa = owned(str(final_path) + '.ltrans_args', ('\n'.join(wpa_values) + '\n').encode('utf-8'))
    response = owned(str(final_path) + '.wpa.args.0', ('\n'.join(tail) + '\n').encode('utf-8'))
    wpa_facts = REAL['workers'].inspect(wpa_values, tail, selected_archive['Path'], m.raw[Path(selected_archive['Path'])], explicit,
        parse_archive=REAL['archive_parser'].archive_records, checked_archive=REAL['archive_base']._checked_archive)
    extraction = REAL['archive_parser'].extraction_rows(map_raw.decode('utf-8'), Path(selected_archive['Path']), list(subject.MEMBERS))
    consumed = [dict(Path=native_rows[i]['Object'], Sha256=native_rows[i]['ObjectSha256']) for i in (8, 7, 6)] + [selected_archive]
    report['FinalLink'] = dict(Path=final['Path'], Sha256=final['Sha256'], Map=link_map['Path'], MapSha256=link_map['Sha256'],
        Argv=final_argv, ConsumedInputs=consumed, ExtractionRows=extraction,
        ActualWorker=dict(WpaArguments=wpa['Path'], WpaResponse=response['Path'], WpaResponseSha256=response['Sha256'], ArchiveInputs=wpa_facts))
    report['Commands'][33] = dict(Label='create selected-policy archive', Argv=[m.tools['ar']['Path'], '--plugin', m.plugin['Path'], 'rcsD',
        selected_archive['Path'], *(item['Path'] for item in members)], SyntheticStdout=b'', SyntheticStderr=b'')
    report['Commands'][34] = dict(Label='link final-supported', Argv=final_argv, SyntheticStdout=b'', SyntheticStderr=b'MOCK retained verbose final transcript\n')
    for index, command in enumerate(report['Commands']):
        stdout, stderr = command.pop('SyntheticStdout', b''), command.pop('SyntheticStderr', b'')
        if not command: command.update(Label='MOCK unused policy command ' + str(index), Argv=['MOCK not executed'])
        command.update(Cwd=str(m.root), State='TERMINAL', Status='PASS', Exit=0, ExpectedExit=0, TimedOut=False, JournalErrors=[])
        for key, suffix, data in (('Stdout', 'stdout', stdout), ('Stderr', 'stderr', stderr)):
            name = 'commands/%03d.%s' % (index, suffix); item = owned(m.root / name, data)
            command[key] = name; command[key + 'Sha256'] = item['Sha256']
        owned(m.root / ('commands/%03d.json' % index), encoded(command))
    aggregate = owned(m.root / 'commands.json', encoded(report['Commands'])); report['CommandsSha256'] = aggregate['Sha256']
    owned(m.root / 'results.json', encoded(report)); manifest = put(m.root / 'artifacts.json', encoded(dict(Artifacts=artifacts)))
    m.bundle['Descriptor']['ArtifactsSha256'] = manifest['Sha256']
    native_receipt = put(m.native_root / 'results.json', encoded(dict(MockNative=True)))
    m.dplan = dict(ProjectSources=copy.deepcopy(m.project), NativeDependencies=copy.deepcopy(list(m.project.values())),
        Tools={key: copy.deepcopy(m.tools[key]) for key in ('gcc', 'readelf')}, NativeReceipt=native_receipt, BundleFiles=[], Probes=[])
    m.read = Mock(side_effect=lambda path, digest: m.raw[path])
    m.admitted_binding = lambda path, digest: dict(Path=path, Sha256=digest) if sha(m.raw[Path(path)]) == digest else (_ for _ in ()).throw(ValueError('MOCK admission hash'))
    m.plan = subject.inputs(m.bundle, m.native, m.dplan, m.tools, m.plugin, m.admitted_binding, m.read, declarations)
    m.authority = dict(SourceRoot=str(m.seed), NativeSources=copy.deepcopy(native_rows), PolicyAuthority=copy.deepcopy(m.bundle['Descriptor']),
                       ProviderTools=copy.deepcopy(m.tools), ProviderPlugin=copy.deepcopy(m.plugin))
    source_pins = dict(RawSourceIdentitiesChecked=True, Sources=[dict(MockPin=i) for i in range(18)])
    m.helpers = {name: REAL[name] for name in ('utils', 'policy', 'controls', 'payloads', 'workers', 'archive_parser', 'archive_base')}
    m.helpers.update(abi=NS(inspect_sources=Mock(return_value=source_pins)),
        native=NS(read_dependencies=Mock(side_effect=lambda path: m.depmap[path]), require_compile_dependencies=Mock(wraps=REAL['native'].require_compile_dependencies)),
        strict_slim=NS(NONCLAIMS=REAL['strict_slim'].NONCLAIMS, inspect=Mock(side_effect=strict_mock)), transport=object())
    return m


def inspect(m): return subject.inspect(m.plan, m.read, m.helpers, declarations, m.source_facts, m.roles, m.authority)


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
    facts = inspect(m); inventory = subject.input_union(m.dplan, m.plan, declarations)
    tools = {item['Path'] for item in m.tools.values()}
    copies = [dict(Original=item['Path'], Captured=str(SYNTHETIC / 'output' / ('%04d' % i)), Sha256=item['Sha256'])
              for i, item in enumerate(inventory) if item['Path'] not in tools]
    m.devidence = dict(DeclarationInputs=copy.deepcopy(m.dplan), SourceFacts=copy.deepcopy(m.source_facts), SourceInputs=copy.deepcopy(m.roles),
        InputHashes={item['Path']: item['Sha256'] for item in inventory},
        InputPhysicalIdentities={item['Path']: [1, i + 1, 1, len(m.raw[Path(item['Path'])])] for i, item in enumerate(inventory)})
    embedded = dict(copy.deepcopy(m.devidence), Status='MOCK DECLARATION VALIDATOR BOUNDARY')
    evidence = dict(Authority=copy.deepcopy(m.authority), DeclarationReplay=embedded, ProviderInputs=copy.deepcopy(m.plan),
        ProviderFacts=facts, ToolAuthority=copy.deepcopy(m.tools), InputCopies=copies, Invocation=dict(Synthetic=True))
    m.expected = copy.deepcopy(evidence); m.report = dict(copy.deepcopy(evidence), **subject.literals())
    def validate(report, expected, authority):
        for key, value in expected.items(): subject.same(report[key], value, 'MOCK independent embedded declaration evidence')
    m.terminal_declarations = NS(records=declarations.records, join_sources=declarations.join_sources, require_report=Mock(side_effect=validate))
    return m


def require(m): return subject.require_report(m.report, m.expected, m.terminal_declarations, m.devidence, m.authority)


def physical(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_nlink, info.st_size


def filesystem_case():
    global FILESYSTEM_SERIAL
    FILESYSTEM_SERIAL += 1
    root = FILESYSTEM / ('%03d' % FILESYSTEM_SERIAL)
    root.mkdir()
    watched = root / 'watched-synthetic-input.json'
    raw = encoded(dict(SyntheticWatchedInput=True, Case=FILESYSTEM_SERIAL))
    watched.write_bytes(raw)
    return NS(root=root, watched=watched, raw=raw, identity=physical(watched), output=root / 'output',
        api=NS(checked_path=lambda path, **kwargs: Path(path)))


@contextlib.contextmanager
def mocked_run(case, *, before_seal=False):
    """Exercise real run/guard only; admission and semantic predicates stay mocked."""
    def read(path, digest):
        subject.need(path == case.watched and digest == sha(case.raw), 'synthetic watched binding')
        raw = path.read_bytes()
        subject.need(raw == case.raw and physical(path) == case.identity, 'synthetic input closure')
        return raw
    def close(): read(case.watched, sha(case.raw))
    binding = dict(Path=str(case.watched), Sha256=sha(case.raw))
    watch = NS(read=read, hashes={case.watched: sha(case.raw)})
    suite = NS(output=case.output, api=case.api, watch=watch,
        admitted=NS(buffers={}, close=close, outer_watch=NS(identities={case.watched: case.identity})))
    graph = NS(executed=[], load=lambda *args: NS(inspect=lambda *args: {}))
    @contextlib.contextmanager
    def reader(*args): yield None, graph
    modules = dict(links=NS(immutable_reader=reader))
    replay = NS(immutable_text=lambda *args, **kwargs: '', require_physical_closure=Mock(),
        Output=Mock(side_effect=AssertionError('frozen output writer must not be used')))
    declaration_api = NS(HELPERS={}, records=lambda plan: [binding], require_absence=lambda *args: {},
        inspect=Mock(return_value={}), literals=lambda: {})
    prepared = (NS(HELPERS={}), replay, (suite, modules, None, None, dict(Result={}), {}, None),
        None, None, {}, dict(Result={}), dict(Tools={}), {})
    predicate = Mock(side_effect=ValueError('synthetic pre-seal failure')) if before_seal else Mock(return_value={})
    with patch.object(subject, 'prepare', return_value=(declaration_api, prepared, dict(Tools={}), {})), \
            patch.object(subject, 'input_union', return_value=[binding]), patch.object(subject, 'inspect', predicate), \
            patch.object(subject, 'require_report'), patch.object(subject, 'require_distinct_outputs'), \
            patch.dict(subject.HELPERS, {}, clear=True):
        yield argparse.Namespace(output_dir=str(case.output))
    replay.Output.assert_not_called()


def failure_cli(case, *, completed=None, before_seal=False):
    original_run = subject.run
    stdout, stderr = io.StringIO(), io.StringIO()
    with mocked_run(case, before_seal=before_seal) as args, \
            patch.object(argparse.ArgumentParser, 'parse_args', return_value=args), \
            patch.object(subject, 'run', side_effect=lambda args: original_run(args, completed=completed)), \
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = subject.main([])
    return code, stdout.getvalue(), stderr.getvalue()


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.'):
        with self.assertRaisesRegex((ValueError, KeyError, TypeError, RuntimeError, UnicodeError, OSError), pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(raised.exception)))

    def test_pins_positive_catalog_real_flags_definitions_archives_and_no_credit(self):
        self.assertEqual(sha(INPUTS[HERE / 'declarations_replay.py']), subject.BASE_SHA)
        for relative, pin in subject.HELPERS.values(): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        m = fixture(); proof = inspect(m)
        self.assertEqual([row['Role'] for row in proof['Results']], list(subject.ROLES))
        self.assertEqual([len(row['CompileDependencies']) for row in proof['Results']], [38, 39, 36])
        self.assertEqual(m.helpers['native'].read_dependencies.call_count, 6)
        self.assertEqual(m.helpers['native'].require_compile_dependencies.call_count, 3)
        self.assertEqual(m.helpers['strict_slim'].inspect.call_count, 3)
        self.assertEqual(proof['IRDefinitionSurface']['PublicFunctions'], 29)
        self.assertEqual(proof['ArchivePayloads']['ChangedMemberIndices'], [3, 4, 5])
        self.assertEqual(len(proof['FinalWpaInputs']['Inputs']), 8)
        for key in subject.NOCLAIMS: self.assertIs(proof[key], False)

    def test_input_catalog_source_manifest_and_independent_dependency_authorities(self):
        for label in ('index', 'boolean-index', 'span', 'boolean-span', 'source', 'object', 'deps-count', 'native-hash',
                      'policy-hash', 'manifest', 'provider-i', 'member-path', 'wpa-path'):
            m = fixture(); report = m.bundle['Result']; row = report['Compilations'][0]
            if label == 'index': row['TemplateIndex'] = 4
            elif label == 'boolean-index': row['TemplateIndex'] = True
            elif label == 'span': row['CommandIndices'].reverse()
            elif label == 'boolean-span': row['CommandIndices'][0] = True
            elif label == 'source': row['SourceSha256'] = '0' * 64
            elif label == 'object': row['Object'] += '-foreign'
            elif label == 'deps-count': row['Dependencies'].pop()
            elif label == 'native-hash': m.native['InputHashes'][row['Dependencies'][0]['Path']] = '0' * 64
            elif label == 'policy-hash': report['InputHashes'][row['Dependencies'][0]['Path']] = '0' * 64
            elif label == 'manifest': del m.bundle['Artifacts']['ir/selected/fiber_port.o']
            elif label == 'provider-i': m.bundle['Artifacts']['ir/selected/fiber_port.i'] = 'A' * 64
            elif label == 'member-path': report['SelectedArchive']['Members'][3]['Path'] += '-foreign'
            else: report['FinalLink']['ActualWorker']['WpaArguments'] += '-foreign'
            self.reject(lambda: subject.inputs(m.bundle, m.native, m.dplan, m.tools, m.plugin, m.admitted_binding, m.read, declarations), label)

    def test_owned_17_commands_journal_streams_and_exact_terminal_types(self):
        for label in ('aggregate', 'journal', 'duplicate-json', 'stream-owner', 'count', 'label', 'cwd', 'bool-exit', 'timeout', 'error'):
            m = fixture(); report = m.bundle['Result']; commands = report['Commands']
            if label == 'aggregate': m.raw[m.root / 'commands.json'] += b' '
            elif label == 'journal': m.raw[m.root / 'commands/001.json'] = encoded(dict(Foreign=True))
            elif label == 'duplicate-json': m.raw[m.root / 'commands/001.json'] = b'{"Argv":[],"Argv":[]}'
            else:
                if label == 'stream-owner': commands[1]['Stdout'] = 'commands/999.stdout'
                elif label == 'count': commands.pop()
                elif label == 'label': commands[1]['Label'] = 'wrong'
                elif label == 'cwd': commands[1]['Cwd'] += '-foreign'
                elif label == 'bool-exit': commands[1]['Exit'] = False
                elif label == 'timeout': commands[1]['TimedOut'] = True
                else: commands[1]['JournalErrors'] = ['error']
                raw = encoded(commands); m.raw[m.root / 'commands.json'] = raw
                m.bundle['Artifacts']['commands.json'] = report['CommandsSha256'] = sha(raw)
                for index, row in enumerate(commands):
                    path = m.root / ('commands/%03d.json' % index); m.raw[path] = encoded(row)
                    m.bundle['Artifacts'][path.relative_to(m.root).as_posix()] = sha(m.raw[path])
            self.reject(lambda: subject.command_inputs(m.bundle, m.read, declarations), label)

    def test_journal_errors_absent_or_exact_empty_list(self):
        for label, value in (('absent', None), ('empty-list', []), ('null', None), ('false', False),
                             ('zero', 0), ('string', ''), ('dict', {}), ('nonempty-list', ['error'])):
            m = fixture(); commands = m.bundle['Result']['Commands']
            if label == 'absent':
                for command in commands: command.pop('JournalErrors')
            else: commands[1]['JournalErrors'] = value
            for index, command in enumerate(commands):
                path = m.root / ('commands/%03d.json' % index)
                m.raw[path] = encoded(command)
                m.bundle['Artifacts'][path.relative_to(m.root).as_posix()] = sha(m.raw[path])
            raw = encoded(commands); m.raw[m.root / 'commands.json'] = raw
            m.bundle['Artifacts']['commands.json'] = m.bundle['Result']['CommandsSha256'] = sha(raw)
            if label in ('absent', 'empty-list'):
                self.assertEqual(len(subject.command_inputs(m.bundle, m.read, declarations)), 17)
            else:
                self.reject(lambda: subject.command_inputs(m.bundle, m.read, declarations), 'journal-errors/' + label)

    def test_owned_output_real_files_nested_members_and_seal(self):
        case = filesystem_case(); output = subject.OwnedOutput(case.output, case.api)
        output.put('nested/deeper/payload.bin', b'synthetic owned payload')
        report = dict(Status='SYNTHETIC-PASS', **dict.fromkeys(subject.PHASES, True))
        output.seal(report); output.verify()
        manifest = json.loads((case.output / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(manifest), {'nested/deeper/payload.bin', 'results.json'})
        self.assertEqual(case.watched.read_bytes(), case.raw)
        custom = filesystem_case()
        other = subject.OwnedOutput(custom.output, custom.api, phases=('CustomPhase',))
        report = dict(Status='SYNTHETIC-PASS', CustomPhase=True)
        other.seal(report); other.revoke(report, ValueError('synthetic custom caller'))
        self.assertIs(report['CustomPhase'], False)
        self.assertFalse(set(subject.PHASES) & set(report))

    def test_owned_output_foreign_hardlink_never_overwrites_watched_input(self):
        for name in ('results.json', 'artifacts.json'):
            case = filesystem_case(); output = subject.OwnedOutput(case.output, case.api)
            report = dict(Status='SYNTHETIC-PASS', **dict.fromkeys(subject.PHASES, True))
            output.seal(report)
            target = case.output / name; target.unlink(); target.hardlink_to(case.watched)
            self.reject(lambda: output.revoke(report, ValueError('synthetic late failure')), 'foreign-hardlink/' + name)
            self.assertEqual(case.watched.read_bytes(), case.raw)
            self.assertEqual(target.read_bytes(), case.raw)
            if name == 'artifacts.json':
                revoked = json.loads((case.output / 'results.json').read_bytes())
                self.assertEqual(revoked['Status'], 'FAIL')
                self.assertTrue(all(revoked[key] is False for key in subject.PHASES))

    def test_owned_output_missing_foreign_metadata_and_root_refuse_recovery(self):
        for label in ('missing-receipt', 'foreign-receipt', 'replaced-root'):
            case = filesystem_case(); output = subject.OwnedOutput(case.output, case.api)
            report = dict(Status='SYNTHETIC-PASS'); output.seal(report)
            if label == 'replaced-root':
                case.output.rename(case.root / 'original-output')
                case.output.mkdir(); (case.output / 'results.json').write_bytes(case.raw)
            else:
                target = case.output / 'results.json'; target.unlink()
                if label == 'foreign-receipt': target.write_bytes(case.raw)
            self.reject(lambda: output.revoke(report, ValueError('synthetic closing failure')), label)
            self.assertEqual(case.watched.read_bytes(), case.raw)
            if label != 'missing-receipt': self.assertEqual((case.output / 'results.json').read_bytes(), case.raw)

    def test_owned_output_handle_checked_before_truncation(self):
        case = filesystem_case(); output = subject.OwnedOutput(case.output, case.api)
        report = dict(Status='SYNTHETIC-PASS'); output.seal(report)
        target = case.output / 'results.json'; original_open = Path.open; swapped = []
        def swap_before_open(path, mode='r', *args, **kwargs):
            if path == target and mode == 'r+b' and not swapped:
                target.unlink(); target.hardlink_to(case.watched); swapped.append(True)
            return original_open(path, mode, *args, **kwargs)
        with patch.object(Path, 'open', swap_before_open):
            self.reject(lambda: output.revoke(report, ValueError('synthetic open-boundary swap')), 'handle-before-truncate')
        self.assertEqual(swapped, [True]); self.assertEqual(case.watched.read_bytes(), case.raw)

    def test_owned_output_rejects_aliases_and_extra_empty_directory(self):
        case = filesystem_case(); output = subject.OwnedOutput(case.output, case.api)
        output.put('payload.bin', b'synthetic payload'); output.verify()
        (case.output / 'unexpected-empty-directory').mkdir()
        self.reject(output.verify, 'extra-empty-directory')
        for kind in ('is_symlink', 'is_junction'):
            original = getattr(Path, kind)
            def alias(path, *args, **kwargs):
                return path == case.output or original(path, *args, **kwargs)
            with patch.object(Path, kind, alias):
                self.reject(lambda: output.revoke({}, ValueError('synthetic alias')), 'mock-alias/' + kind)
        self.assertEqual(case.watched.read_bytes(), case.raw)

    def test_real_run_failure_flow_before_and_after_seal(self):
        early = filesystem_case(); code, stdout, stderr = failure_cli(early, before_seal=True)
        self.assertEqual(code, 1); self.assertEqual(stdout, '')
        self.assertIn('synthetic pre-seal failure', stderr)
        self.assertEqual(json.loads((early.output / 'results.json').read_bytes())['Status'], 'FAIL')
        self.assertEqual(early.watched.read_bytes(), early.raw)
        EVENTS.append(dict(Test=self._testMethodName, Case='real-pre-seal-failure-flow', Rejection=stderr.strip()))
        for name in ('results.json', 'artifacts.json'):
            case = filesystem_case()
            def completed(report):
                target = case.output / name; target.unlink(); target.hardlink_to(case.watched)
            code, stdout, stderr = failure_cli(case, completed=completed)
            self.assertEqual(code, 1); self.assertEqual(stdout, '')
            self.assertIn('ValueError', stderr); self.assertEqual(case.watched.read_bytes(), case.raw)
            if name == 'artifacts.json':
                self.assertEqual(json.loads((case.output / 'results.json').read_bytes())['Status'], 'FAIL')
            EVENTS.append(dict(Test=self._testMethodName, Case='real-callback-hardlink/' + name, Rejection=stderr.strip()))

    def test_complete_provider_byte_preflight_before_any_helpers(self):
        sample = fixture(); unique = {item['Path']: item for item in subject.provider_records(sample.plan)}
        for path in unique:
            m = fixture(); m.raw[Path(path)] += b'corrupt'
            self.reject(lambda: inspect(m), path, 'preflight')
            m.helpers['abi'].inspect_sources.assert_not_called(); m.helpers['native'].read_dependencies.assert_not_called()
            m.helpers['strict_slim'].inspect.assert_not_called()

    def test_source_roots_alias_bytes_tools_plugin_and_ordered_roles(self):
        for label in ('source-root', 'source-hash', 'native-source', 'original-flags', 'source-catalog', 'role', 'tools', 'plugin', 'policy-root', 'pins'):
            m = fixture()
            if label == 'source-root': m.authority['SourceRoot'] += '-foreign'
            elif label == 'source-hash': m.source_facts['SourceHashes'][declarations.SOURCES8[0]] = '0' * 64
            elif label == 'native-source': m.authority['NativeSources'][3]['SourceSha256'] = '0' * 64
            elif label == 'original-flags': m.plan['Plans'][0]['OriginalCompileFlags'].append('-O3')
            elif label == 'source-catalog': m.source_facts['SourcePaths'].reverse()
            elif label == 'role': m.plan['Plans'].reverse()
            elif label == 'tools': m.authority['ProviderTools']['nm']['Sha256'] = '0' * 64
            elif label == 'plugin': m.authority['ProviderPlugin']['Sha256'] = '0' * 64
            elif label == 'policy-root': m.authority['PolicyAuthority']['Build'] += '-foreign'
            else: m.helpers['abi'].inspect_sources.return_value['Sources'].pop()
            self.reject(lambda: inspect(m), label)

    def test_exact_flags_producer_argv_and_clean_streams(self):
        for ordinal in range(3):
            for label in ('flags', 'argv', 'stdout', 'stderr', 'imports-hash'):
                m = fixture(); row = m.plan['Plans'][ordinal]
                if label == 'flags': row['CompileFlags'].append('-O3')
                elif label == 'argv': row['Commands'][1]['Command']['Argv'].append('-Dforeign=1')
                elif label == 'stdout': reenroll(m, row['Commands'][0]['Files']['Stdout']['Path'], b'unexpected')
                elif label == 'stderr': reenroll(m, row['Commands'][4]['Files']['Stderr']['Path'], b'warning')
                else: row['IRImports']['RawNmSha256'] = '0' * 64
                self.reject(lambda: inspect(m), str(ordinal) + '/' + label)
        for flag in ('-mcpu=cortex-m4', '-O3', '-fsanitize=address', '-fno-lto'):
            self.reject(lambda: REAL['policy'].supported_flags(fixture().plan['Plans'][0]['OriginalCompileFlags'] + [flag]), flag)

    def test_all_six_targets_full_dependency_inventories_and_required_alias_headers(self):
        for ordinal in range(3):
            for side in range(2):
                m = fixture(); row = m.plan['Plans'][ordinal]
                reenroll(m, row['DependencyFiles'][side]['Path'], b'pilot-source-0: MOCK WRONG TARGET')
                self.reject(lambda: inspect(m), str(ordinal) + '/' + str(side) + '/target')
            for label in ('empty', 'duplicate', 'relative', 'unknown', 'missing-source', 'missing-alias', 'compile-drift'):
                m = fixture(); row = m.plan['Plans'][ordinal]; side = 1 if label == 'compile-drift' else 0
                path = Path(row['DependencyFiles'][side]['Path']); paths = list(m.depmap[path])
                if label == 'empty': paths = []
                elif label == 'duplicate': paths[-1] = paths[0]
                elif label == 'relative': paths[-1] = Path('relative.h')
                elif label == 'unknown': paths[-1] = SYNTHETIC / 'foreign.h'
                else:
                    remove = Path(row['Source']['Path']) if label == 'missing-source' else m.seed / 'fiber/fiber_api_types.h'
                    paths.remove(remove)
                m.depmap[path] = tuple(paths); self.reject(lambda: inspect(m), str(ordinal) + '/' + label)
        m = fixture(); row = m.plan['Plans'][2]
        for item in row['Dependencies']: self.assertNotIn(Path(item['Path']).name, ('context_runtime_port_abi.h', 'fiber_runtime_port_abi.h'))
        inspect(m)

    def test_strict_slim_callback_schema_hash_scope_and_nonclaims(self):
        for label in ('none', 'scope', 'bool-count', 'empty-lto', 'credit', 'hash', 'fallback', 'semantic', 'exception'):
            m = fixture()
            def altered(raw, stdout, transport):
                if label == 'exception': raise RuntimeError('mock strict refusal')
                if label == 'none': return None
                proof = strict_mock(raw, stdout, transport)
                if label == 'scope': proof['Scope'] = 'CURRENT_CM3_DECLARATION_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY'
                elif label == 'bool-count': proof['NonemptyExecutableSections'] = False
                elif label == 'empty-lto': proof['NonemptyLTOSections'] = 0
                elif label == 'credit': proof['RequiredCellsSatisfied'] = 1
                elif label == 'hash': proof['ObjectSha256'] = '0' * 64
                elif label == 'fallback': proof['MachineFallbackAbsent'] = False
                else: proof['IRContentSemanticsProven'] = True
                return proof
            m.helpers['strict_slim'].inspect.side_effect = altered
            self.reject(lambda: inspect(m), label)

    def test_real_definition_parser_surface_and_weak_boot(self):
        for label in ('malformed', 'missing', 'duplicate', 'wrong-kind', 'nonzero', 'size', 'boot-not-weak', 'foreign-cohort'):
            m = fixture(); row = m.plan['Plans'][1 if label == 'boot-not-weak' else 0]
            rows = row['IRDefinitions']
            if label == 'missing': rows.pop()
            elif label == 'duplicate': rows.append(copy.deepcopy(rows[0]))
            elif label == 'wrong-kind': rows[0]['Kind'] = 'D'
            elif label == 'nonzero': rows[0]['Value'] = 4
            elif label == 'size': rows[0]['Size'] = 4
            elif label == 'boot-not-weak': rows[0]['Kind'] = 'T'
            elif label == 'foreign-cohort': rows[-1]['Name'] += '_foreign'
            raw = b'not nm syntax\n' if label == 'malformed' else ''.join(item['Name'] + ' ' + item['Kind'] + ' ' + format(item['Value'], 'x')
                + ('' if item['Size'] is None else ' ' + format(item['Size'], 'x')) + '\n' for item in rows).encode('ascii')
            reenroll(m, row['Commands'][4]['Files']['Stdout']['Path'], raw)
            self.reject(lambda: inspect(m), label)

    def test_real_raw_archive_and_saved_wpa_reject_payload_index_and_rescue_drift(self):
        for label in ('archive-byte', 'old-payload', 'selected-payload', 'member-copy', 'index', 'response-order', 'response-offset', 'wpa-rescue'):
            m = fixture()
            if label == 'archive-byte': reenroll(m, m.plan['SelectedArchive']['Path'], m.raw[Path(m.plan['SelectedArchive']['Path'])] + b'bad')
            elif label == 'old-payload': reenroll(m, m.plan['NativeObjects'][3]['Path'], b'MOCK OBJECT wrong old payload')
            elif label == 'selected-payload': reenroll(m, m.plan['Plans'][0]['Object']['Path'], b'MOCK OBJECT wrong selected payload')
            elif label == 'member-copy': reenroll(m, m.plan['SelectedMembers'][3]['Path'], b'MOCK OBJECT wrong member copy')
            elif label == 'index':
                values = [m.raw[Path(item['Path'])] for item in m.plan['SelectedMembers']]
                reenroll(m, m.plan['SelectedArchive']['Path'], archive_bytes(values, symbol_prefix='changed_index_'))
            elif label.startswith('response-'):
                path = m.plan['WpaResponse']['Path']; values = REAL['utils'].argument_lines(m.raw[Path(path)])
                if label == 'response-order': values[2], values[3] = values[3], values[2]
                else: values[-1] += '0'
                reenroll(m, path, ('\n'.join(values) + '\n').encode('utf-8'))
            else:
                path = m.plan['WpaArguments']['Path']; values = REAL['utils'].argument_lines(m.raw[Path(path)])
                values.insert(0, str(SYNTHETIC / 'rescue.o')); reenroll(m, path, ('\n'.join(values) + '\n').encode('utf-8'))
            self.reject(lambda: inspect(m), label)

    def test_final_input_recipe_archive_producer_and_map_joins(self):
        for label in ('final-argv', 'final-journal', 'consumed-hash', 'archive-argv', 'archive-stream', 'final-stream', 'map', 'recorded-wpa', 'recorded-surface'):
            m = fixture()
            if label == 'final-argv': m.plan['FinalArgv'].append('-Dforeign')
            elif label == 'final-journal': m.plan['Commands']['34']['Command']['Argv'].append('-Dforeign')
            elif label == 'consumed-hash': m.plan['FinalConsumedInputs'][0]['Sha256'] = '0' * 64
            elif label == 'archive-argv': m.plan['Commands']['33']['Command']['Argv'][3] = 'rcs'
            elif label == 'archive-stream': reenroll(m, m.plan['Commands']['33']['Files']['Stdout']['Path'], b'noise')
            elif label == 'final-stream': reenroll(m, m.plan['Commands']['34']['Files']['Stderr']['Path'], b'')
            elif label == 'map': reenroll(m, m.plan['LinkMap']['Path'], b'foreign map')
            elif label == 'recorded-wpa': m.plan['RecordedWpa']['Inputs'][-1]['Sha256'] = '0' * 64
            else: m.plan['RecordedSurface']['PublicFunctions'] = 30
            self.reject(lambda: inspect(m), label)

    def test_union_conflicts_case_aliases_and_physical_output_aliases(self):
        m = fixture(); inventory = subject.input_union(m.dplan, m.plan, declarations)
        self.assertEqual(len({row['Path'] for row in inventory}), len(inventory))
        self.assertIn(m.plugin, inventory)
        for label in ('hash-conflict', 'case-alias'):
            m = fixture(); row = copy.deepcopy(m.plan['Plugin'])
            if label == 'hash-conflict': row['Sha256'] = '0' * 64
            else: row['Path'] = row['Path'].upper()
            m.dplan['NativeDependencies'].append(row)
            self.reject(lambda: subject.input_union(m.dplan, m.plan, declarations), label)
        m = fixture(); identities = {}; serial = [0]
        def stat(path):
            if str(path) not in identities: serial[0] += 1; identities[str(path)] = serial[0]
            return NS(st_dev=1, st_ino=identities[str(path)])
        with patch.object(Path, 'stat', stat): subject.require_distinct_outputs(m.plan, lambda path: Path(path))
        for label in ('physical', 'path', 'checked-alias'):
            m = fixture()
            if label == 'path': m.plan['Plans'][1]['Object'] = copy.deepcopy(m.plan['Plans'][0]['Object'])
            with patch.object(Path, 'stat', return_value=NS(st_dev=1, st_ino=1)):
                self.reject(lambda: subject.require_distinct_outputs(m.plan, lambda path: Path(path + '-alias') if label == 'checked-alias' else Path(path)), label)

    def test_terminal_schema_types_detached_expected_and_no_credit(self):
        m = terminal(fixture()); self.assertIsNone(require(m))
        for key in m.report:
            for mode in ('missing', 'changed'):
                item = terminal(fixture())
                if mode == 'missing': del item.report[key]
                else:
                    value = item.report[key]
                    if type(value) is dict: value['Extra'] = True
                    elif type(value) is list: value.append('drift')
                    elif type(value) is bool: item.report[key] = int(value)
                    elif type(value) is int: item.report[key] = True if value == 0 else value + 1
                    elif value is None: item.report[key] = 'error'
                    else: item.report[key] += '-drift'
                self.reject(lambda: require(item), mode + '/' + key)
        m = terminal(fixture()); m.report['Extra'] = True; self.reject(lambda: require(m), 'unknown-terminal-key')

    def test_terminal_counts_source_roles_copy_union_and_hash_closure(self):
        for label in ('fact-count', 'fact-credit', 'fact-role', 'fact-object', 'fact-inventory', 'source-join', 'tools',
                      'missing-copy', 'copy-order', 'copy-hash', 'hash-closure', 'missing-embedded-evidence'):
            m = terminal(fixture())
            if label == 'fact-count': m.report['ProviderFacts']['ProviderDependencyFilesInspected'] = 7
            elif label == 'fact-credit': m.report['ProviderFacts']['ImplementationSignaturesProven'] = True
            elif label == 'fact-role': m.report['ProviderFacts']['Results'].reverse()
            elif label == 'fact-object': m.report['ProviderFacts']['Results'][0]['Object']['Sha256'] = '0' * 64
            elif label == 'fact-inventory': m.report['ProviderFacts']['Results'][0]['CompileDependencies'].pop()
            elif label == 'source-join': m.report['ProviderInputs']['NativeSources'][0]['SourceSha256'] = '0' * 64
            elif label == 'tools': m.report['ToolAuthority']['nm']['Sha256'] = '0' * 64
            elif label == 'missing-copy': m.report['InputCopies'].pop()
            elif label == 'copy-order': m.report['InputCopies'].reverse()
            elif label == 'copy-hash': m.report['InputCopies'][0]['Sha256'] = '0' * 64
            elif label == 'hash-closure': m.report['DeclarationReplay']['InputHashes'].pop(m.plan['Plugin']['Path'])
            else: m.report['DeclarationReplay']['SourceFacts'] = {}
            m.expected = {key: copy.deepcopy(m.report[key]) for key in subject.EVIDENCE}
            self.reject(lambda: require(m), label)

    def test_pure_boundaries_no_filesystem_input_or_native_tools(self):
        m = fixture()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('virtual input only')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('MOCK dependency reader')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no file opens')):
            self.assertEqual(inspect(m)['ProvidersInspected'], 3)


def main(argv=None):
    global INPUTS, subject, declarations, SYNTHETIC, REAL, FILESYSTEM
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False); parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize): raise ValueError('fresh -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh output required, preserve previous attempts')
    output.mkdir(parents=True, exist_ok=False); SYNTHETIC = output / 'nonexistent-synthetic-inputs'
    FILESYSTEM = output / 'synthetic-filesystem-cases'; FILESYSTEM.mkdir()
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('providers_replay.py', 'PROVIDERS_REPLAY_CONTRACT.md', 'declarations_replay.py', 'DECLARATIONS_REPLAY_CONTRACT.md'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('providers_host_caller', HERE / 'providers_replay.py', INPUTS[HERE / 'providers_replay.py'])
    declarations = inject('providers_host_declarations', HERE / 'declarations_replay.py', INPUTS[HERE / 'declarations_replay.py'])
    pins = {HERE / 'declarations_replay.py': subject.BASE_SHA}
    for relative, pin in (*declarations.HELPERS.values(), declarations.SLIM_CONTRACT, *subject.HELPERS.values()):
        path = subject.ROOT / relative; INPUTS[path] = path.read_bytes(); pins[path] = pin
    intended, captured = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    for path, pin in pins.items():
        if sha(INPUTS[path]) != pin: raise ValueError('real frozen source pin/' + str(path))
    for name, (relative, _) in subject.HELPERS.items(): REAL[name] = inject('providers_host_real_' + name, subject.ROOT / relative, INPUTS[subject.ROOT / relative])
    relative = declarations.HELPERS['native'][0]
    REAL['native'] = inject('providers_host_real_native', subject.ROOT / relative, INPUTS[subject.ROOT / relative])
    stream = io.StringIO(); original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native commands')), patch('os.system', side_effect=AssertionError('no shell')), \
            patch.object(builtins, '__import__', host_import), patch.object(subject, 'prepare', side_effect=AssertionError('no actual admission')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    for path in FILESYSTEM.rglob('*'):
        if path.is_file(): intended[path.relative_to(output).as_posix()] = sha(path.read_bytes())
    put('unittest.log', stream.getvalue().encode('utf-8')); put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = [str(path) + ': source drift' for path, raw in INPUTS.items() if path.read_bytes() != raw]
    if SYNTHETIC.exists(): closing.append('virtual inputs unexpectedly materialized')
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='SYNTHETIC_SELECTED_PROVIDER_BOUNDARIES_REAL_FLAGS_DEFINITIONS_SYNTHETIC_GNU_ARCHIVES_MOCK_DEPS_SLIM_SOURCE_DECLARATIONS',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, FrozenSourcePins={str(path): pin for path, pin in pins.items()},
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False, FullOrchestrationTested=False,
        RealOutputGuardTested=True, MockedRunFailureFlowTested=True,
        RealDependencyGrammarParsed=False, RealELFParsed=False, ActualArchiveInspected=False,
        RealPredicates='PINNED_FLAGS_NM_DEFINITIONS_POLICY_SURFACE_SYNTHETIC_GNU32_ARCHIVE_PAYLOADS_WPA_FINAL_RECIPE_MAP',
        MockBoundaries=dict(Admission='NOT_CALLED', Inputs='IN_MEMORY_EXCEPT_GENERATED_FILESYSTEM_ATTACK_FIXTURES', Dependencies='MOCK_LOOKUP_NO_D_GRAMMAR',
            Slim='MOCK_STRICT_PROOF_NO_ELF', SourcePins='MOCK_18_PIN_SHAPE', EmbeddedDeclarationValidator='MOCK_DETACHED_BOUNDARY',
            PhysicalOutputs='MOCK_PROVIDER_IDENTITIES_REAL_OUTPUT_GUARD_FIXTURES', Archives='SYNTHETIC_GNU_BYTES_NOT_ACTUAL_OBJECTS_OR_CAPTURE',
            RunFailureFlow='REAL_RUN_AND_OUTPUT_WITH_MOCK_ADMISSION_PREDICATES', Aliases='REAL_HARDLINKS_MOCK_SYMLINK_JUNCTION_FLAGS'),
        **dict.fromkeys(subject.NOCLAIMS, False))
    put('results.json', encoded(report)); manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    files = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(files) != set(intended) | {'artifacts.json'} or any(sha(files[name].read_bytes()) != digest for name, digest in intended.items()): raise ValueError('host exact membership/hash closure')
    if (output / 'results.json').read_bytes() != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'], Errors=report['Errors'],
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, CallerSha256=sha(INPUTS[HERE / 'providers_replay.py']),
        TestSha256=sha(own), ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve(); return inject('providers_host_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
