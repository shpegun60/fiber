"""In-memory synthetic final-worker tests; no CLI, admission or evidence publication."""
import ast
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import ntpath
from pathlib import Path
import struct
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEAF = HERE / 'final_worker_facts.py'
CONTRACT = HERE / 'FINAL_WORKER_FACTS_CONTRACT.md'
PINS = {
    'controls': ('tools/fixtures/cm3_current_lto_archive_port_policy/controls.py', '33C28C5FD30F3AA383C22987F58D26E8559370A278C080ACD60FEAE3FBF98CAD'),
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'workers': ('tools/fixtures/cm3_current_lto_archive_port_policy/workers.py', '3B9EBA8C77B0D4E177D3DE5F4CD924177999759027F90A985FBAD47E27342599'),
    'archive_parser': ('tools/fixtures/cm3_lto_archive/probe.py', 'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'archive_base': ('tools/fixtures/cm3_current_lto_archive_links/archive.py', 'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'transport': ('tools/fixtures/cm3_lto_transport/probe.py', 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'),
}
subject = None
HELPERS, INPUTS, EVENTS, BASELINE = {}, {}, [], {}
SYNTHETIC_ROOT = Path(r'C:\synthetic-final-worker')


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def bind(value, digest): return dict(Path=str(value), Sha256=digest)


def inject(name, filename, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, filename))
    module.__dict__['__executed_source_bytes__'] = raw; sys.modules[name] = module
    exec(compile(raw, str(filename), 'exec'), module.__dict__)
    return module


def initialize(source_buffers, *, synthetic_root=None):
    """Load exact supplied buffers only; the parent authenticates live files and retains evidence."""
    global subject, INPUTS, SYNTHETIC_ROOT
    required = {Path(__file__).resolve(), LEAF, CONTRACT, *(ROOT / value[0] for value in PINS.values())}
    INPUTS = {Path(name): raw for name, raw in source_buffers.items()}
    if not required <= set(INPUTS) or any(type(raw) is not bytes for raw in INPUTS.values()):
        raise ValueError('complete immutable source buffers required')
    if synthetic_root is not None: SYNTHETIC_ROOT = Path(synthetic_root)
    for name, (relative, digest) in PINS.items():
        filename = ROOT / relative; raw = INPUTS[filename]
        if sha(raw) != digest: raise ValueError('frozen helper pin/' + name)
        HELPERS[name] = inject('final_worker_host_' + name, filename, raw)
    subject = inject('final_worker_host_leaf', LEAF, INPUTS[LEAF])


def archive_bytes(payloads):
    """Generate regular GNU32 bytes; the original parsers independently decode them."""
    names = subject.MEMBERS
    long_names = b''.join((name + '/\n').encode('ascii') for name in names)
    name_offsets, at = [], 0
    for name in names: name_offsets.append(at); at += len(name) + 2
    symbols = b''.join(('synthetic_symbol_%d\0' % index).encode('ascii') for index in range(6))
    index_size = 4 + 24 + len(symbols)
    if index_size % 2: symbols += b'\0'; index_size += 1
    first = 8 + 60 + index_size + 60 + len(long_names) + len(long_names) % 2
    offsets, at = [], first
    for raw in payloads: offsets.append(at); at += 60 + len(raw) + len(raw) % 2
    index = struct.pack('>I6I', 6, *offsets) + symbols
    def record(name, raw, *, special=False):
        mode = '' if special else '100644'
        header = ('%-16s%-12s%-6s%-6s%-8s%-10s`\n' % (name, '0', '0', '0', mode, len(raw))).encode('ascii')
        if len(header) != 60: raise ValueError('synthetic GNU header width')
        return header + raw + (b'\n' if len(raw) % 2 else b'')
    return b'!<arch>\n' + record('/', index, special=True) + record('//', long_names, special=True) + b''.join(
        record('/' + str(offset), raw) for offset, raw in zip(name_offsets, payloads))


def machine_header(kind=1):
    return struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01' + b'\0' * 9,
        kind, 40, 1, 0, 0, 52, 0, 52, 0, 0, 40, 1, 0) + b'\0' * 40


def saved(values): return ('\n'.join(values) + '\n').encode('ascii')


def snapshot_facade(item):
    """Synthetic authority and I/O only; all parser/function arguments are original modules."""
    native, report = item.native, item.bundle['Result']
    canonical = {ntpath.normcase(str(name)): name for name in item.raw}
    def stable(value):
        name = canonical.get(ntpath.normcase(ntpath.normpath(str(value))))
        if name is None: raise ValueError('synthetic snapshot has no such path')
        return name
    def read(value, digest=None):
        raw = item.raw[Path(value)]
        if digest is not None and sha(raw) != digest: raise ValueError('synthetic snapshot digest')
        return raw
    return NS(watch=NS(read=read), modules={name: HELPERS[name] for name in
        ('utils', 'policy', 'workers', 'archive_parser', 'archive_base')}, api=NS(checked_path=stable),
        admitted=NS(base=NS(stable_path=stable)), result=dict(Commands=native['Commands'], Links=native['Links'],
            ResolvedWorkers=native['ResolvedWorkers']), objects=[Path(row['Object']) for row in native['Sources']],
        sources=native['Sources'], archive=Path(native['Archive']['Path']),
        selected_archive=Path(report['SelectedArchive']['Path']), selected_archive_hash=report['SelectedArchive']['Sha256'],
        output=item.root, transport=HELPERS['transport'])


def replan(item):
    item.plan = subject.inputs(item.bundle, item.native, bind)
    return item.plan


def refresh(item):
    """Rebind synthetic aggregate/journal bytes after intentional command or stream edits."""
    row = item.bundle['Result']['Commands'][34]
    for role in ('Stdout', 'Stderr'):
        name = row[role]; row[role + 'Sha256'] = sha(item.raw[item.root / name])
        item.bundle['Artifacts'][name] = row[role + 'Sha256']
    item.own('commands/034.json', encoded(row))
    aggregate = item.own('commands.json', encoded(item.bundle['Result']['Commands']))
    item.bundle['Result']['CommandsSha256'] = aggregate['Sha256']
    return replan(item)


def replace_owned(item, filename, raw):
    filename = Path(filename); item.raw[filename] = raw
    item.bundle['Artifacts'][filename.relative_to(item.root).as_posix()] = sha(raw)


def inspect(item, *, helpers=None, reader=None):
    return subject.inspect(item.plan, reader or item.read, **(helpers or item.helpers))


def fixture(root=None, native_root=None, *, native=None, raw=None, selected_objects=None, tools=None):
    """Exportable synthetic constructor; provided binding hashes require matching supplied bytes."""
    if subject is None: raise ValueError('initialize supplied source buffers before fixture construction')
    item = NS(root=Path(root) if root is not None else SYNTHETIC_ROOT / 'selected',
        native_root=Path(native_root) if native_root is not None else SYNTHETIC_ROOT / 'native',
        raw={Path(name): value for name, value in (raw or {}).items()}, reads=[], helpers=dict(HELPERS))
    artifacts = {}
    def put(filename, data):
        filename = Path(filename); item.raw[filename] = data; return bind(filename, sha(data))
    def own(name, data):
        entry = put(item.root / name, data); artifacts[name] = entry['Sha256']; return entry
    item.own = own
    supplied = native is not None
    item.native = copy.deepcopy(native) if supplied else dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        InputHashes={}, Sources=[dict(Object=str(item.native_root / ('objects/%02d.o' % index))) for index in range(9)])
    n = item.native
    for index, row in enumerate(n['Sources']):
        filename = Path(row['Object'])
        if filename not in item.raw:
            if supplied: raise ValueError('supplied Native object bytes required/' + str(filename))
            put(filename, ('synthetic original IR/%d' % index).encode('ascii'))
        digest = sha(item.raw[filename])
        if 'ObjectSha256' in row and row['ObjectSha256'] != digest: raise ValueError('supplied Native object hash')
        row['ObjectSha256'] = digest; n['InputHashes'][str(filename)] = digest
    configured_tools = copy.deepcopy(tools or {})
    defaults = dict(gcc=item.native_root / 'tools/arm-none-eabi-gcc.exe',
        lto1=item.native_root / 'workers/lto1.exe', **{'as': item.native_root / 'workers/as.exe'})
    native_tools = dict(gcc=n.get('CapturedCompiler'))
    native_tools.update({key: value['Path'] for key, value in n.get('ResolvedWorkers', {}).items() if key in ('lto1', 'as')})
    bound_tools = {}
    for name in ('gcc', 'lto1', 'as'):
        provided = configured_tools.get(name); filename = Path(provided['Path'] if isinstance(provided, dict)
            else provided or native_tools.get(name) or defaults[name])
        if filename not in item.raw:
            if provided is not None or native_tools.get(name): raise ValueError('supplied tool bytes required/' + name)
            put(filename, ('synthetic tool/' + name).encode('ascii'))
        entry = bind(filename, sha(item.raw[filename]))
        if isinstance(provided, dict) and entry != provided: raise ValueError('supplied tool hash/' + name)
        bound_tools[name] = entry; n['InputHashes'][str(filename)] = entry['Sha256']
    n['CapturedCompiler'] = bound_tools['gcc']['Path']
    n['ResolvedWorkers'] = {name: bound_tools[name] for name in ('lto1', 'as')}
    original_name = Path(n.get('Archive', {}).get('Path', item.native_root / 'archive/libcontext.a'))
    if original_name not in item.raw: put(original_name, archive_bytes([item.raw[Path(row['Object'])] for row in n['Sources'][:6]]))
    original = bind(original_name, sha(item.raw[original_name])); n['Archive'] = original
    n['InputHashes'][str(original_name)] = original['Sha256']
    replacement, compilations = [], []
    for index, stem in enumerate(subject.STEMS):
        filename = item.root / 'ir/selected' / (stem + '.o')
        if selected_objects is not None:
            entry = selected_objects[index]
            if entry['Path'] != str(filename) or filename not in item.raw or sha(item.raw[filename]) != entry['Sha256']:
                raise ValueError('supplied selected object bytes/path/hash')
        elif filename not in item.raw: put(filename, ('synthetic selected IR/%d' % index).encode('ascii'))
        entry = own(filename.relative_to(item.root).as_posix(), item.raw[filename]); replacement.append(entry)
        compilations.append(dict(Group='selected', TemplateIndex=index + 3, Object=str(filename), ObjectSha256=entry['Sha256']))
    payloads = [item.raw[Path(row['Object'])] for row in n['Sources'][:3]] + [item.raw[Path(row['Path'])] for row in replacement]
    archive = own('selected-archive/libcm3_context.a', archive_bytes(payloads))
    members = [dict(Name=name, **own('selected-archive/members/' + name, data)) for name, data in zip(subject.MEMBERS, payloads)]
    archive_facts = HELPERS['archive_parser'].archive_records(item.raw[Path(archive['Path'])])
    output, link_map = item.root / 'final-supported/image.elf', item.root / 'final-supported/image.map'
    base_flags = ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto']
    ordinary_final = item.native_root / 'ordinary/image.elf'
    ordinary = [n['CapturedCompiler'], *base_flags, '-v', '-flto-partition=one', '-save-temps=obj',
        '-Wl,-plugin-opt=-save-temps', '-Wl,-Map=' + str(ordinary_final.with_suffix('.map')), '-o', str(ordinary_final),
        *(n['Sources'][index]['Object'] for index in (8, 7, 6)), original['Path']]
    n['Commands'], n['Links'] = [dict(Label='link ordinary', Argv=ordinary)], [dict(Path=str(ordinary_final))]
    item.bundle = dict(Root=item.root, Artifacts=artifacts, Result=dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        InputHashes=copy.deepcopy(n['InputHashes']), SelectedArchive=dict(**archive, Original=original['Path'], Members=members),
        Compilations=compilations))
    facade = snapshot_facade(item)
    argv, actual_output, actual_map, consumed, _ = HELPERS['controls'].final_arguments(facade)
    if actual_output != output or actual_map != link_map: raise ValueError('synthetic final recipe outputs')
    tail = [n['Sources'][index]['Object'] for index in (7, 6)] + [archive['Path'] + '@0x' + format(row['DataOffset'], 'x')
        for row in archive_facts['Members']]
    worker_flags = [*base_flags, *HELPERS['policy'].COUNTER_FLAGS]
    intermediate, machine, assembly = (str(output) + suffix for suffix in ('.ltrans0.o', '.ltrans0.ltrans.o', '.ltrans0.ltrans.s'))
    wpa = [*worker_flags, '-fwpa', *tail]
    ltrans = [*worker_flags, '-fltrans', '-o', machine, intermediate]
    files = {'.ltrans_args': saved(wpa), '.ltrans0.ltrans_args': saved(ltrans), '.wpa.args.0': saved(tail),
        '.ltrans0.ltrans.args.0': saved([intermediate]), '.ltrans.out': ('1\n' + intermediate + '\n').encode('ascii'),
        '.ltrans0.o': b'opaque synthetic intermediate IR', '.ltrans0.ltrans.o': machine_header(),
        '.ltrans0.ltrans.s': b'synthetic assembly; never executed', '.res': b'opaque resolution; not interpreted'}
    for suffix, data in files.items(): own('final-supported/image.elf' + suffix, data)
    final_file = own('final-supported/image.elf', machine_header(2))
    map_file = own('final-supported/image.map', b'opaque link map; no extraction claim')
    wrapper = own('final-supported/image.elf.lto_wrapper_args', b'opaque wrapper; not interpreted')
    own('final-supported/image.elf.wpa.gcno', b'opaque optional gcno; not interpreted')
    lines = [[bound_tools['lto1']['Path'], *worker_flags, '-fwpa', '@' + str(output) + '.wpa.args.0'],
        [bound_tools['lto1']['Path'], *worker_flags, '-fltrans', '-o', assembly, '@' + str(output) + '.ltrans0.ltrans.args.0'],
        [bound_tools['as']['Path'], '-march=armv7-m', '-mfloat-abi=soft', '-o', machine, assembly]]
    diagnostics = ('\n' + '\n'.join(' ' + ' '.join(row) for row in lines) + '\n').encode('ascii')
    commands = [dict(Argv=['not-inspected'], Label='outside leaf') for _ in range(37)]
    final_command = dict(Argv=argv, Cwd=str(item.root), Exit=0, ExpectedExit=0, Label='link final-supported',
        Seconds=0.01, State='TERMINAL', Status='PASS', TimedOut=False)
    for role, suffix, data in (('Stdout', 'stdout', b''), ('Stderr', 'stderr', diagnostics)):
        name = 'commands/034.' + suffix; entry = own(name, data)
        final_command[role], final_command[role + 'Sha256'] = name, entry['Sha256']
    commands[34] = final_command
    expected = HELPERS['controls'].final_worker_chain(snapshot_facade(item), output, diagnostics)
    item.bundle['Result'].update(Commands=commands, FinalLink=dict(**final_file, Map=str(link_map), MapSha256=map_file['Sha256'],
        WrapperArgs=wrapper['Path'], ActualWorker=expected, Argv=copy.deepcopy(argv), OriginalFinalStageArgv=copy.deepcopy(ordinary),
        ConsumedInputs=[bind(value, sha(item.raw[Path(value)])) for value in consumed], CommandIndices=[34, 35, 36]))
    def read(filename, digest): item.reads.append(bind(filename, digest)); return item.raw[Path(filename)]
    item.read = read
    refresh(item)
    item.facts = inspect(item); item.joined = subject.join(item.plan, item.facts)
    return item


def spies():
    result = dict(HELPERS)
    for name, functions in dict(controls=('final_arguments', 'final_worker_chain'),
        utils=('argument_lines', 'worker_diagnostics', 'worker_pass'), policy=('require_effective_options',),
        workers=('inspect',), archive_parser=('archive_records',), archive_base=('_checked_archive',),
        transport=('require_elf32le',)).items():
        result[name] = NS(**{function: Mock(wraps=getattr(HELPERS[name], function)) for function in functions})
    return result


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=(ValueError, KeyError, TypeError, IndexError)):
        with self.assertRaisesRegex(exception, pattern) as rejected: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=type(rejected.exception).__name__ + ': ' + str(rejected.exception)))

    def test_all_original_parsers_positive_complete_snapshot_and_explicit_nonclaims(self):
        item = fixture(); observed = spies(); item.reads.clear()
        before = encoded(item.plan); facts = inspect(item, helpers=observed)
        self.assertEqual(before, encoded(item.plan)); self.assertEqual(facts, item.facts)
        self.assertEqual(item.reads, subject.records(item.plan))
        for name, function in (('controls', 'final_arguments'), ('controls', 'final_worker_chain'), ('utils', 'worker_diagnostics'),
            ('utils', 'worker_pass'), ('workers', 'inspect'), ('archive_parser', 'archive_records'),
            ('archive_base', '_checked_archive'), ('transport', 'require_elf32le')):
            self.assertEqual(getattr(observed[name], function).call_count, 1, name + '/' + function)
        self.assertEqual(observed['policy'].require_effective_options.call_count, 4)
        for name, value in subject.COUNTS.items(): self.assertIs(type(facts[name]), int); self.assertEqual(facts[name], value)
        for name in subject.NONCLAIMS: self.assertIs(facts[name], False)
        inputs = facts['ActualWorker']['ArchiveInputs']['Inputs']
        self.assertEqual([row['Path'] for row in inputs[:2]], [item.native['Sources'][index]['Object'] for index in (7, 6)])
        raw_archive = item.raw[Path(item.plan['Archive']['Path'])]
        table = facts['ActualWorker']['ArchiveInputs']['ArchiveFacts']['Members']
        self.assertEqual(len(table), 6)
        for row, member in zip(inputs[2:], table):
            self.assertEqual(row['DataOffset'], member['DataOffset'])
            self.assertEqual(sha(raw_archive[member['DataOffset']:member['DataOffset'] + member['Size']]), row['Sha256'])
        self.assertEqual(facts['ActualWorker']['MachineHeader']['Type'], 'REL')
        self.assertFalse(facts['ActualWorker']['Execution']['OsProcessTraceVerified'])
        BASELINE.update(Plan=copy.deepcopy(item.plan), Facts=copy.deepcopy(facts), Join=copy.deepcopy(item.joined),
            InputBindings=subject.records(item.plan), RawBuffers={str(name): value.hex() for name, value in item.raw.items()})

    def test_exportable_fixture_reuses_supplied_native_selected_objects_and_tool_bytes(self):
        baseline = fixture()
        item = fixture(root=baseline.root, native_root=baseline.native_root, native=baseline.native, raw=baseline.raw,
            selected_objects=baseline.plan['SelectedObjects'], tools=dict(gcc=baseline.plan['Compiler'], **baseline.plan['Workers']))
        self.assertEqual(item.plan, baseline.plan); self.assertEqual(item.facts, baseline.facts)
        self.assertEqual(item.native['Sources'], baseline.native['Sources'])

    def test_frozen_pins_pure_api_and_no_process_or_filesystem_calls(self):
        for name, (relative, digest) in PINS.items(): self.assertEqual(sha(INPUTS[ROOT / relative]), digest, name)
        tree = ast.parse(INPUTS[LEAF]); definitions = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertTrue({'inputs', 'records', 'inspect', 'join'} <= definitions)
        self.assertFalse({'prepare', 'run', 'main', 'bootstrap'} & definitions)
        forbidden = {'read_bytes', 'read_text', 'write_bytes', 'write_text', 'open', 'stat', 'lstat', 'resolve', 'exists', 'mkdir', 'Popen', 'system'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute): self.assertNotIn(node.func.attr, forbidden)
        item = fixture()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no disk reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no disk text')), \
                patch.object(Path, 'resolve', side_effect=AssertionError('no filesystem resolution')), \
                patch.object(Path, 'stat', side_effect=AssertionError('no physical identities')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no open')):
            self.assertEqual(inspect(item), item.facts); self.assertEqual(subject.join(item.plan, item.facts), item.joined)

    def test_every_catalog_byte_preflight_precedes_all_original_parser_calls(self):
        item = fixture()
        for record in subject.records(item.plan):
            for bad in (b'wrong digest', bytearray(b'not immutable')):
                observed = spies()
                def reader(filename, digest): return bad if str(filename) == record['Path'] else item.raw[filename]
                self.reject(lambda: inspect(item, helpers=observed, reader=reader), record['Path'] + '/' + type(bad).__name__,
                    pattern='complete immutable byte preflight')
                observed['controls'].final_arguments.assert_not_called(); observed['controls'].final_worker_chain.assert_not_called()
                observed['workers'].inspect.assert_not_called(); observed['transport'].require_elf32le.assert_not_called()

    def test_plan_tampering_rejects_before_snapshot_reads(self):
        item = fixture()
        for label in ('missing-file', 'file-order', 'file-hash', 'extra-field', 'explicit-order', 'member-order',
            'compiler', 'workers', 'command-index', 'saved-role', 'final-role', 'target'):
            plan = copy.deepcopy(item.plan)
            if label == 'missing-file': plan['Files'].pop()
            elif label == 'file-order': plan['Files'].reverse()
            elif label == 'file-hash': plan['Files'][0]['Sha256'] = '0' * 64
            elif label == 'extra-field': plan['Foreign'] = True
            elif label == 'explicit-order': plan['ExplicitIR'].reverse()
            elif label == 'member-order': plan['Members'].reverse()
            elif label == 'compiler': plan['Compiler']['Sha256'] = '0' * 64
            elif label == 'workers': plan['Workers']['as'] = plan['Workers']['lto1']
            elif label == 'command-index': plan['CommandIndex'] = 33
            elif label == 'saved-role': plan['Saved']['.wpa.args.0'] = plan['Saved']['.ltrans0.ltrans.args.0']
            elif label == 'final-role': plan['Final']['Path'] += '.foreign'
            else: plan['RecordedActualWorker']['MachineSha256'] = '0' * 64
            read = Mock(side_effect=AssertionError('no read before canonical plan'))
            self.reject(lambda: subject.inspect(plan, read, **HELPERS), label)
            read.assert_not_called()
        self.reject(lambda: subject.inputs(item.bundle, item.native, lambda p, h: bind(p, '0' * 64)), 'binding callback substitution')

    def test_command_schema_literal_journal_errors_exit_duration_and_ownership(self):
        item = fixture(); original = copy.deepcopy(item.bundle['Result']['Commands'][34])
        for value in (None, False, 0, '', {}, ['error']):
            item.bundle['Result']['Commands'][34] = dict(original, JournalErrors=value)
            self.reject(lambda: replan(item), 'JournalErrors/' + repr(value))
        for key, values in (('Seconds', (True, None, '', -1, float('inf'), float('nan'))),
            ('Exit', (False, 1, '0')), ('ExpectedExit', (False, 1, '0')), ('TimedOut', (0, True)),
            ('Cwd', (str(item.root / 'foreign'),)), ('Label', ('link foreign',)), ('State', ('RUNNING',)), ('Status', ('FAIL',))):
            for value in values:
                item.bundle['Result']['Commands'][34] = dict(original, **{key: value})
                self.reject(lambda: replan(item), key + '/' + repr(value))
        for label in ('missing-key', 'extra-key', 'null-argv', 'wrong-stream', 'stream-digest'):
            row = copy.deepcopy(original); item.bundle['Result']['Commands'][34] = row
            if label == 'missing-key': del row['Seconds']
            elif label == 'extra-key': row['Foreign'] = 0
            elif label == 'null-argv': row['Argv'].append('bad\0arg')
            elif label == 'wrong-stream': row['Stderr'] = 'commands/033.stderr'
            else: row['StderrSha256'] = '0' * 64
            self.reject(lambda: replan(item), label)
        for variant in ('absent', 'empty'):
            row = copy.deepcopy(original)
            if variant == 'empty': row['JournalErrors'] = []
            item.bundle['Result']['Commands'][34] = row; refresh(item)
            self.assertEqual(inspect(item), item.facts)

    def test_independent_tool_native_object_and_manifest_roles_reject_drift(self):
        for label in ('native-tool-hash', 'selected-tool-hash', 'worker-alias', 'object-alias', 'relative-object',
            'case-alias', 'missing-saved', 'member-name', 'selected-index', 'final-inputs', 'final-span'):
            item = fixture(); n, report = item.native, item.bundle['Result']
            if label == 'native-tool-hash': n['InputHashes'][n['ResolvedWorkers']['lto1']['Path']] = '0' * 64
            elif label == 'selected-tool-hash': report['InputHashes'][n['CapturedCompiler']] = '0' * 64
            elif label == 'worker-alias': n['ResolvedWorkers']['as'] = n['ResolvedWorkers']['lto1']
            elif label == 'object-alias': n['Sources'][6] = copy.deepcopy(n['Sources'][7])
            elif label == 'relative-object': n['Sources'][6]['Object'] = 'relative.o'
            elif label == 'case-alias': n['Sources'][6]['Object'] = n['Sources'][7]['Object'].upper()
            elif label == 'missing-saved': del item.bundle['Artifacts']['final-supported/image.elf.res']
            elif label == 'member-name': report['SelectedArchive']['Members'][0]['Name'] = 'foreign.o'
            elif label == 'selected-index': report['Compilations'][0]['TemplateIndex'] = True
            elif label == 'final-inputs': report['FinalLink']['ConsumedInputs'].reverse()
            else: report['FinalLink']['CommandIndices'][0] = True
            self.reject(lambda: replan(item), label)

    def test_raw_aggregate_journal_and_stream_integrity(self):
        for label in ('aggregate-record', 'journal-record', 'duplicate-json-key', 'nonfinite-json', 'stdout', 'empty-stderr'):
            item = fixture(); report = item.bundle['Result']
            if label.startswith('aggregate'):
                rows = copy.deepcopy(report['Commands']); rows[34]['Label'] = 'foreign'
                entry = item.own('commands.json', encoded(rows)); report['CommandsSha256'] = entry['Sha256']
            elif label == 'journal-record': item.own('commands/034.json', encoded(dict(report['Commands'][34], Label='foreign')))
            elif label == 'duplicate-json-key': item.own('commands/034.json', b'{"Argv":[],"Argv":[]}')
            elif label == 'nonfinite-json': item.own('commands/034.json', b'{"Seconds":NaN}')
            else:
                key = 'Stdout' if label == 'stdout' else 'Stderr'
                replace_owned(item, item.root / report['Commands'][34][key], b'nonempty' if key == 'Stdout' else b'')
                refresh(item)
            replan(item); observed = spies()
            self.reject(lambda: inspect(item, helpers=observed), label)
            observed['controls'].final_worker_chain.assert_not_called()

    def test_original_final_recipe_rejects_direct_rescue_and_foreign_gcc(self):
        for label in ('direct-rescue', 'foreign-gcc', 'original-v-count', 'original-raw-option'):
            item = fixture(); report = item.bundle['Result']; row = report['Commands'][34]
            if label == 'direct-rescue': row['Argv'].append(item.plan['SelectedObjects'][0]['Path'])
            elif label == 'foreign-gcc':
                foreign = str(item.native_root / 'foreign/gcc.exe')
                row['Argv'][0] = foreign; item.native['Commands'][0]['Argv'][0] = foreign
                report['FinalLink']['OriginalFinalStageArgv'][0] = foreign
            elif label == 'original-v-count': item.native['Commands'][0]['Argv'].append('-v')
            else: item.native['Commands'][0]['Argv'].append(HELPERS['policy'].RAW_FLAGS[0])
            report['FinalLink']['Argv'] = copy.deepcopy(row['Argv'])
            def check():
                refresh(item)
                inspect(item)
            self.reject(check, label, exception=ValueError)

    def test_saved_responses_stages_partition_options_and_own_ltrans_chain(self):
        cases = ('explicit-order', 'member-offset', 'member-path', 'extra-wpa-input', 'wpa-stage', 'ltrans-input',
            'ltrans-output', 'ltrans-response', 'partition-extra', 'partition-nonnumeric', 'specs', 'foreign-target', 'missing-counter', 'argument-nul')
        for label in cases:
            item = fixture(); saved_files = item.plan['Saved']; suffix = '.ltrans_args'
            values = HELPERS['utils'].argument_lines(item.raw[Path(saved_files[suffix]['Path'])])
            if label == 'explicit-order':
                suffix = '.wpa.args.0'; values = HELPERS['utils'].argument_lines(item.raw[Path(saved_files[suffix]['Path'])]); values[:2] = reversed(values[:2])
            elif label == 'member-offset': values[-1] = values[-1].split('@0x')[0] + '@0x1'
            elif label == 'member-path': values[-1] = values[-1].replace('libcm3_context.a', 'foreign.a')
            elif label == 'extra-wpa-input': values.insert(0, item.native['Sources'][8]['Object'])
            elif label == 'wpa-stage': values[values.index('-fwpa')] = '-fltrans'
            elif label in ('ltrans-input', 'ltrans-output'):
                suffix = '.ltrans0.ltrans_args'; values = HELPERS['utils'].argument_lines(item.raw[Path(saved_files[suffix]['Path'])])
                values[-1 if label == 'ltrans-input' else values.index('-o') + 1] += '.foreign'
            elif label == 'ltrans-response': suffix = '.ltrans0.ltrans.args.0'; values = [saved_files['.ltrans0.o']['Path'], item.native['Sources'][6]['Object']]
            elif label.startswith('partition'):
                suffix = '.ltrans.out'; values = ['not-a-priority' if label == 'partition-nonnumeric' else '2', saved_files['.ltrans0.o']['Path']]
                if label == 'partition-extra': values.append('extra')
            elif label == 'specs': values.insert(0, '-specs=foreign.specs')
            elif label == 'foreign-target': values.append('-mcpu=cortex-m4')
            elif label == 'missing-counter': values.remove(HELPERS['policy'].COUNTER_FLAGS[0])
            else: values.append('bad\0arg')
            replace_owned(item, Path(saved_files[suffix]['Path']), saved(values)); replan(item)
            self.reject(lambda: inspect(item), label, exception=ValueError)

    def test_numeric_ltrans_priority_is_not_a_partition_count(self):
        for priority in ('0', '2', '1901'):
            item = fixture(); saved_files = item.plan['Saved']
            replace_owned(item, Path(saved_files['.ltrans.out']['Path']), saved([priority, saved_files['.ltrans0.o']['Path']]))
            replan(item)
            self.assertEqual(inspect(item), item.facts)

    def test_compiler_reported_diagnostics_tool_response_stage_and_assembler_mutations(self):
        for label in ('warning', 'foreign-worker', 'wrong-stage', 'wrong-response', 'wrong-assembly', 'extra-assembler', 'assembler-response', 'foreign-fpu'):
            item = fixture(); name = item.plan['Streams']['Stderr']['Path']; text = item.raw[Path(name)].decode('ascii')
            if label == 'warning': text += 'warning: synthetic\n'
            elif label == 'foreign-worker': text = text.replace(item.plan['Workers']['lto1']['Path'], str(item.native_root / 'foreign/lto1.exe'))
            elif label == 'wrong-stage': text = text.replace('-fwpa', '-fltrans', 1)
            elif label == 'wrong-response': text = text.replace('@' + item.plan['Saved']['.wpa.args.0']['Path'], '@foreign.args', 1)
            elif label == 'wrong-assembly': text = text.replace('-o ' + item.plan['Saved']['.ltrans0.ltrans.s']['Path'], '-o foreign.s', 1)
            elif label == 'extra-assembler': text += text.splitlines()[-1] + '\n'
            elif label == 'assembler-response': text = text.rstrip() + ' @foreign.args\n'
            else: text = text.replace('-fwpa', '-mfpu=fpv4-sp-d16 -fwpa', 1)
            replace_owned(item, Path(name), text.encode('ascii')); refresh(item)
            self.reject(lambda: inspect(item), label, exception=ValueError)

    def test_archive_raw_index_offset_member_copy_and_payload_hash_substitutions(self):
        for label in ('magic', 'index-target', 'member-header', 'member-copy', 'selected-payload'):
            item = fixture()
            if label in ('magic', 'index-target', 'member-header'):
                archive = item.plan['Archive']; data = bytearray(item.raw[Path(archive['Path'])])
                if label == 'magic': data[0] = 0
                elif label == 'index-target': struct.pack_into('>I', data, 72, 8)
                else:
                    member = item.facts['ActualWorker']['ArchiveInputs']['ArchiveFacts']['Members'][0]
                    data[member['HeaderOffset'] + 58] = 0
                replace_owned(item, Path(archive['Path']), bytes(data))
                digest = sha(bytes(data)); item.bundle['Result']['SelectedArchive']['Sha256'] = digest
                item.bundle['Result']['FinalLink']['ConsumedInputs'][-1]['Sha256'] = digest
            elif label == 'member-copy':
                entry = item.plan['Members'][0]; replace_owned(item, Path(entry['Path']), b'substituted member copy')
                item.bundle['Result']['SelectedArchive']['Members'][0]['Sha256'] = sha(b'substituted member copy')
            else:
                entry = item.plan['SelectedObjects'][0]; replace_owned(item, Path(entry['Path']), b'substituted selected IR')
                item.bundle['Result']['Compilations'][0]['ObjectSha256'] = sha(b'substituted selected IR')
            replan(item); self.reject(lambda: inspect(item), label, exception=ValueError)

    def test_machine_header_extent_kind_and_hash_are_not_receipt_verdicts(self):
        for label in ('short-header', 'exec-kind', 'foreign-machine', 'section-extent', 'machine-body-hash', 'intermediate-hash', 'recorded-header'):
            item = fixture(); suffix = '.ltrans0.ltrans.o'
            data = bytearray(item.raw[Path(item.plan['Saved'][suffix]['Path'])])
            if label == 'short-header': data = bytearray(b'not ELF')
            elif label == 'exec-kind': struct.pack_into('<H', data, 16, 2)
            elif label == 'foreign-machine': struct.pack_into('<H', data, 18, 3)
            elif label == 'section-extent': struct.pack_into('<I', data, 32, len(data) + 40)
            elif label == 'machine-body-hash': data += b'changed opaque bytes'
            elif label == 'intermediate-hash':
                suffix = '.ltrans0.o'; data = bytearray(b'changed opaque intermediate')
            else: item.bundle['Result']['FinalLink']['ActualWorker']['MachineHeader']['SectionCount'] = 999
            if label != 'recorded-header': replace_owned(item, Path(item.plan['Saved'][suffix]['Path']), bytes(data))
            replan(item); self.reject(lambda: inspect(item), label, exception=ValueError)
        item = fixture(); item.bundle['Result']['Status'] = 'FAIL'; item.native['Status'] = 'FAIL'
        item.bundle['Result']['FinalLink']['GlobalSupportedCounterPolicy'] = False
        replan(item); self.assertEqual(inspect(item), item.facts)

    def test_literal_facts_counts_phases_nonclaims_and_recorded_target_mutations(self):
        item = fixture()
        for name in (*subject.COUNTS, *subject.PHASES, *subject.NONCLAIMS, 'Scope', 'Foreign'):
            facts = copy.deepcopy(item.facts)
            facts[name] = True if name in subject.NONCLAIMS else False if name in subject.PHASES or name in subject.COUNTS else 'foreign'
            self.reject(lambda: subject.join(item.plan, facts), 'facts/' + name)
        for label in ('machine-path', 'machine-hash', 'response-hash', 'worker-identity', 'worker-stage', 'assembler-identity', 'transcript-hash', 'explicit-order', 'member-offset'):
            proof = copy.deepcopy(item.facts['ActualWorker'])
            if label == 'machine-path': proof['Machine'] += '.foreign'
            elif label == 'machine-hash': proof['MachineSha256'] = '0' * 64
            elif label == 'response-hash': proof['Execution']['WorkerInvocations'][0]['ResponseSha256'] = '0' * 64
            elif label == 'worker-identity': proof['Execution']['WorkerInvocations'][0]['ExecutableSha256'] = '0' * 64
            elif label == 'worker-stage': proof['Execution']['WorkerInvocations'][0]['Stage'] = '-fltrans'
            elif label == 'assembler-identity': proof['Execution']['Assembler']['ExecutableSha256'] = '0' * 64
            elif label == 'transcript-hash': proof['Execution']['TranscriptSha256'] = '0' * 64
            elif label == 'explicit-order': proof['ArchiveInputs']['Inputs'][:2] = reversed(proof['ArchiveInputs']['Inputs'][:2])
            else: proof['ArchiveInputs']['Inputs'][2]['DataOffset'] += 1
            bundle = copy.deepcopy(item.bundle); bundle['Result']['FinalLink']['ActualWorker'] = copy.deepcopy(proof)
            plan = subject.inputs(bundle, item.native, bind); facts = dict(item.facts, ActualWorker=proof)
            self.reject(lambda: subject.join(plan, facts), 'coherent recorded target/' + label)

    def test_recorded_worker_policy_and_execution_flags_cannot_replace_fresh_results(self):
        for label in ('supported', 'effective', 'driver-specs', 'wpa-effective', 'reported-execution', 'os-trace'):
            item = fixture(); proof = item.bundle['Result']['FinalLink']['ActualWorker']
            if label == 'supported': proof['SupportedPolicy'] = 0
            elif label == 'effective': proof['EffectiveOptionsVerified'] = 0
            elif label == 'driver-specs': proof['DriverSpecs'] = dict(Path='foreign.specs')
            elif label == 'wpa-effective': proof['WpaOptions']['EffectiveOptionsVerified'] = 0
            elif label == 'reported-execution': proof['Execution']['CompilerReportedWorkerExecutionVerified'] = 0
            else: proof['Execution']['OsProcessTraceVerified'] = True
            replan(item); self.reject(lambda: inspect(item), label, exception=ValueError)


def run_tests(source_buffers, *, synthetic_root=None):
    """Controlled in-memory entry point; returns evidence bytes but never writes or launches anything."""
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B harness required')
    source_buffers = {Path(name): raw for name, raw in source_buffers.items()}
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or source_buffers.get(Path(__file__).resolve()) != own:
        raise ValueError('exact supplied test bootstrap buffer required')
    EVENTS.clear(); BASELINE.clear(); stream = io.StringIO()
    initialize(source_buffers, synthetic_root=synthetic_root)
    original_import = builtins.__import__
    def imports(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no external ELF package')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native/process launch')), \
            patch('os.system', side_effect=AssertionError('no shell launch')), \
            patch.object(builtins, '__import__', imports):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    report = dict(Status='PASS' if result.wasSuccessful() else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), Scope='SYNTHETIC_FINAL_WORKER_ORIGINAL_PARSERS_AND_PURE_JOINS_ONLY',
        SourcePins={str(name): sha(raw) for name, raw in INPUTS.items()}, FrozenHelperPins=PINS,
        SuppliedBuffersPinned=True, PhysicalSourceClosureVerified=False, OutputArtifactsPublished=False,
        ActualCaptureInspected=False, FullOrchestrationTested=False, OriginalFinalRecipeParserExecuted=True,
        OriginalWorkerParsersExecuted=True, OriginalArchiveParsersExecuted=True, OriginalMachineHeaderParserExecuted=True,
        MachineInstructionsParsed=False, PhysicalIdentitiesTested=False,
        MockBoundaries=dict(Authority='SYNTHETIC_NATIVE_AND_SELECTED_METADATA', IO='IN_MEMORY_SNAPSHOT_BYTES_ONLY',
            Archive='GENERATED_REGULAR_GNU32_ARCHIVE_WITH_OPAQUE_PAYLOADS',
            Machine='GENERATED_ARM32_HEADER_AND_NULL_SECTION_NO_MACHINE_EFFECTS',
            RetainedTarget='SEEDED_WITH_ORIGINAL_CHAIN_THEN_SEPARATELY_REINSPECTED'),
        Invocation=dict(Interpreter=sys.executable, OriginalArgv=list(sys.orig_argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, Qualification=False)
    return NS(Report=report, Results=encoded(report), Log=stream.getvalue().encode('utf-8'),
        Diagnostics=encoded(dict(Events=EVENTS)), Fixture=encoded(BASELINE), SourceBuffers=dict(INPUTS))
