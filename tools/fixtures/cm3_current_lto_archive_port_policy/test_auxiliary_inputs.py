"""In-memory auxiliary authentication tests; no admission, CLI or evidence output.

The original collector predicates and selected terminal-shape validator are real.
Invented dumps, diagnostics, identities and ELF bytes do not prove a census or
link-rejection cause. The source snapshots are supplied by the enclosing host.
"""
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
LEAF = HERE / 'auxiliary_inputs.py'
CONTRACT = HERE / 'AUXILIARY_INPUTS_CONTRACT.md'
PINS = {
    'census': ('original_census.py', '008329C92089B05239E0ADBC8C90B5C87098F6879CE4859D3F1CEBC84F3E1FE8'),
    'census_model': ('test_original_census.py', '14A8ACF1100DC376B40FF024540A1826E9999E48FCE9BF367248896154A21311'),
    'selected': ('selected_link_controls.py', 'E2C3BCA8A0C1C11B3488D1D9D955AE92A9F48732EC31EE0B4673939F004C8E84'),
    'selected_model': ('test_selected_link_controls.py', '052D6862F62CC76127634466B8268D7B08E5858DB5EE5FFFA33EC0250E24E5BF'),
}
INPUTS, HELPERS, EVENTS, BASELINE = {}, {}, [], {}
subject = None
SYNTHETIC_ROOT = Path(r'C:\synthetic-auxiliary-inputs')


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def bind(name, digest): return dict(Path=str(name), Sha256=digest)


def inject(name, filename, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, filename))
    module.__dict__['__executed_source_bytes__'] = raw
    sys.modules[name] = module
    exec(compile(raw, str(filename), 'exec'), module.__dict__)
    return module


def snapshot_read(filename):
    name = Path(filename)
    if name not in INPUTS: raise AssertionError('unsupplied source read: ' + str(name))
    return INPUTS[name]


def initialize(source_buffers, *, synthetic_root=None):
    """Compile exact supplied buffers; never admit a physical file or retained capture."""
    global INPUTS, subject, SYNTHETIC_ROOT
    INPUTS = {Path(name): raw for name, raw in source_buffers.items()}
    required = {Path(__file__).resolve(), LEAF, CONTRACT, *(HERE / row[0] for row in PINS.values())}
    if not required <= set(INPUTS) or any(type(raw) is not bytes for raw in INPUTS.values()):
        raise ValueError('complete immutable source buffers required')
    if synthetic_root is not None: SYNTHETIC_ROOT = Path(synthetic_root)
    HELPERS.clear()
    for name, (relative, digest) in PINS.items():
        filename = HERE / relative
        if sha(INPUTS[filename]) != digest: raise ValueError('frozen helper/model pin/' + name)
    census = inject('auxiliary_host_census', HERE / PINS['census'][0], INPUTS[HERE / PINS['census'][0]])
    for name in ('policy', 'utils', 'collector', 'checked', 'archive'):
        relative, digest = census.HELPERS[name]
        filename = ROOT / relative
        if filename not in INPUTS or sha(INPUTS[filename]) != digest:
            raise ValueError('census model helper pin/' + name)
    relative, digest = census.COLLECTOR_CONTRACT
    if ROOT / relative not in INPUTS or sha(INPUTS[ROOT / relative]) != digest:
        raise ValueError('collector contract source pin')
    with patch.object(Path, 'read_bytes', snapshot_read):
        model = inject('auxiliary_host_census_model', HERE / PINS['census_model'][0], INPUTS[HERE / PINS['census_model'][0]])
    model.BASE = SYNTHETIC_ROOT / 'original-census-model'
    HELPERS.update(census_model=model, census=model.c, collector=model.collector)
    HELPERS['selected'] = inject('auxiliary_host_selected', HERE / PINS['selected'][0], INPUTS[HERE / PINS['selected'][0]])
    selected_model = inject('auxiliary_host_selected_model', HERE / PINS['selected_model'][0], INPUTS[HERE / PINS['selected_model'][0]])
    selected_model.subject, selected_model.INPUTS = HELPERS['selected'], INPUTS
    HELPERS['selected_model'] = selected_model
    subject = inject('auxiliary_host_leaf', LEAF, INPUTS[LEAF])


def seal(item, role):
    """Rebind invented bytes after a deliberate mutation, not physical evidence."""
    group = item.bundles[role]; root = group['Root']
    item.raw[str(root / 'results.json')] = encoded(group['Result'])
    artifacts = {Path(name).relative_to(root).as_posix(): sha(raw) for name, raw in item.raw.items()
                 if Path(name).is_relative_to(root) and Path(name) != root / 'artifacts.json'}
    group['Artifacts'] = artifacts
    item.raw[str(root / 'artifacts.json')] = encoded(dict(Artifacts=artifacts))
    group['ReceiptSha256'] = artifacts['results.json']
    group['ManifestSha256'] = sha(item.raw[str(root / 'artifacts.json')])
    group['Descriptor'] = dict(Build=str(root), ReceiptSha256=group['ReceiptSha256'], ArtifactsSha256=group['ManifestSha256'])


def replan(item):
    c = HELPERS['census']; corpus = item.corpus
    corpus.authority['Collector'] = copy.deepcopy(item.bundles['Collector']['Descriptor'])
    item.census_plan = c.inputs(corpus.groups, corpus.policy, corpus.plan['SelectedFinal'], corpus.project,
                               str(corpus.seed / 'source'), item.bundles['Collector'])
    item.plan = subject.inputs(item.bundles['Collector'], item.bundles['LinkControls'], item.census_plan,
                               corpus.authority, bind, census=c)
    return item.plan


def refresh(item, role):
    group = item.bundles[role]; report, root = group['Result'], group['Root']
    for index, command in enumerate(report['Commands']):
        for key in ('Stdout', 'Stderr'):
            command[key + 'Sha256'] = sha(item.raw[str(root / command[key])])
        item.raw[str(root / ('commands/%03d.json' % index))] = encoded(command)
    if role == 'LinkControls':
        data = encoded(report['Commands'])
        item.raw[str(root / 'commands.json')] = data
        report['CommandsSha256'] = sha(data)
    seal(item, role)
    return replan(item)


def fixture():
    """Original census Corpus plus a shape-valid, deliberately nonsemantic link model."""
    with patch.object(Path, 'read_bytes', snapshot_read): corpus = HELPERS['census_model'].Corpus()
    raw, selected = corpus.raw, HELPERS['selected']
    root = SYNTHETIC_ROOT / 'selected-link-controls-model'
    archive = copy.deepcopy(corpus.plan['OriginalArchive'])
    members = [dict(Name=name, Ordinal=index, **copy.deepcopy(row), HeaderOffset=100 + index * 100,
                    DataOffset=160 + index * 100) for index, (name, row) in enumerate(zip(selected.MEMBERS, corpus.plan['OriginalObjects']))]
    inputs = [bind(row['Object'], row['ObjectSha256']) for row in corpus.groups['Native']['Result']['Sources'][8:5:-1]] + [archive]
    final = copy.deepcopy(corpus.plan['SelectedFinal']); link_map = final['Path'] + '.map'
    argv = [str(SYNTHETIC_ROOT / 'tools/gcc.exe'), '-v', *(row['Path'] for row in inputs),
            '-Wl,-Map=' + link_map, '-o', final['Path']]
    route = dict(OriginalArgv=argv, DiagnosticArgv=[value for value in argv if value != '-v'],
                 DiagnosticDelta=copy.deepcopy(selected.DELTA), Inputs=inputs, CapturedFinal=final)
    terminal_item = NS(route=route, authority=dict(Archive=archive, Members=members), out=root,
                       before=NS(offsets=[]), bundle=corpus.policy)
    report, _ = HELPERS['selected_model'].terminal(terminal_item)
    report['NativeAuthority'] = copy.deepcopy(corpus.captures['Native'])
    report['PolicyAuthority'] = copy.deepcopy(corpus.policy['Descriptor'])
    for index, command in enumerate(report['Commands']):
        command['Seconds'] = 0.125
        raw[str(root / command['Stdout'])] = b''
        raw[str(root / command['Stderr'])] = b'invented rejection' if command['Exit'] else b''
    for row in report['Compilations']: raw[row['Object']] = Path(row['Object']).parent.name.encode('ascii')
    positive = report['PositiveAuthority']
    raw[positive['Path']], raw[positive['Map']['Path']] = b'invented positive, not ELF', b'map'
    for row in report['CapturedSources']: raw[row['Captured']] = INPUTS[HERE / PINS['selected'][0]]
    external = str(SYNTHETIC_ROOT / 'unread-external/never-enrolled.h')
    report['InputHashes'][external] = sha(b'external metadata only; deliberately no raw bytes')
    report['InputPhysicalIdentities'][external] = [1, 99, 1, 17]
    report['ClosingFilesVerified'] = len(report['InputHashes'])
    group = dict(Root=root, Result=report)
    item = NS(corpus=corpus, raw=raw, bundles=dict(Collector=corpus.collector, LinkControls=group),
              reads=[], external=external)
    def read(name, digest=None):
        name = str(name); item.reads.append((name, digest)); data = item.raw[name]
        if digest is not None and sha(data) != digest: raise ValueError('synthetic immutable reader drift')
        return data
    item.read = read
    item.inspect = lambda: subject.inspect(item.plan, item.read, census=HELPERS['census'],
                                          collector=HELPERS['collector'], selected=selected)
    refresh(item, 'LinkControls')
    return item


def raw_owned(item, role, relative, data):
    """Change owned bytes and hashes without silently changing their declared meaning."""
    group = item.bundles[role]; root = group['Root']
    item.raw[str(root / relative)] = data
    if relative == 'artifacts.json':
        group['ManifestSha256'] = sha(data)
        group['Descriptor']['ArtifactsSha256'] = sha(data)
    else:
        group['Artifacts'][relative] = sha(data)
        if relative == 'results.json':
            group['ReceiptSha256'] = sha(data); group['Descriptor']['ReceiptSha256'] = sha(data)
        item.raw[str(root / 'artifacts.json')] = encoded(dict(Artifacts=group['Artifacts']))
        group['ManifestSha256'] = sha(item.raw[str(root / 'artifacts.json')])
        group['Descriptor']['ArtifactsSha256'] = group['ManifestSha256']
    return replan(item)


class Tests(unittest.TestCase):
    def reject(self, operation, label):
        with self.subTest(case=label):
            with self.assertRaises((ValueError, KeyError, TypeError, UnicodeError)) as caught: operation()
            EVENTS.append(dict(Case=label, Error=type(caught.exception).__name__, Message=str(caught.exception)))

    def test_full_real_collector_and_selected_shape(self):
        item = fixture(); census, selected = HELPERS['census'], HELPERS['selected']
        collector_facts, validator = census.collector_facts, selected.require_report
        with patch.object(census, 'collector_facts', wraps=collector_facts) as proof, \
             patch.object(census, 'inspect', side_effect=AssertionError('census.inspect forbidden')), \
             patch.object(census, 'prepare', side_effect=AssertionError('new census admission forbidden')), \
             patch.object(selected, 'require_report', wraps=validator) as shape, \
             patch.object(selected, 'prepare', side_effect=AssertionError('new selected admission forbidden')):
            facts = item.inspect()
        self.assertEqual(proof.call_count, 1); self.assertEqual(shape.call_count, 1)
        rows = subject.records(item.plan, census=census)
        self.assertEqual(item.reads, [(row['Path'], row['Sha256']) for row in rows])
        for name, value in subject.COUNTS.items():
            self.assertIs(type(facts[name]), int); self.assertEqual(facts[name], value)
        self.assertEqual(facts['AuxiliaryJournalsAuthenticated'], 32)
        self.assertEqual(facts['Collector']['CopiedInputs'], 6)
        self.assertEqual(len(item.plan['Journals']), 32)
        self.assertEqual(len(item.plan['NegativeFinals']), 5)
        self.assertTrue(all(facts[name] is False for name in subject.NONCLAIMS))
        joined = subject.join(item.plan, facts, census=census)
        self.assertIs(joined['AuxiliaryCorpusAuthenticated'], True)
        self.assertEqual(joined['JournalsAuthenticated'], 32)
        BASELINE.update(Plan=item.plan, Facts=facts, Join=joined)

    def test_no_transitive_external_hash_catalog_or_aliasing(self):
        item = fixture(); rows = subject.records(item.plan, census=HELPERS['census'])
        paths = {row['Path'] for row in rows}
        self.assertNotIn(item.external, paths); self.assertNotIn(item.external, item.raw)
        expected = {row['Path'] for row in HELPERS['census'].records(item.census_plan)}
        for group in item.bundles.values():
            expected.add(str(group['Root'] / 'artifacts.json'))
            expected.update(str(group['Root'] / name) for name in group['Artifacts'])
        self.assertEqual(paths, expected)
        old = encoded(item.plan)
        item.bundles['LinkControls']['Result']['InputHashes'][item.external] = sha(b'changed metadata')
        self.assertEqual(encoded(item.plan), old)
        rows[0]['Sha256'] = '0' * 64
        self.assertEqual(encoded(item.plan), old)

    def test_every_own_output_is_included_and_hashed(self):
        item = fixture(); group = item.bundles['LinkControls']
        name = str(group['Root'] / 'additional/opaque.bin'); item.raw[name] = b'opaque retained output'
        seal(item, 'LinkControls'); replan(item)
        self.assertIn(bind(name, sha(item.raw[name])), subject.records(item.plan, census=HELPERS['census']))
        item.inspect(); item.raw[name] += b'drift'
        self.reject(item.inspect, 'extra owned output byte drift')

    def test_detached_derived_plan_rejected(self):
        for name in ('Bundles', 'Journals', 'NegativeFinals', 'Files'):
            item = fixture(); item.plan[name] = {} if name == 'Bundles' else []
            self.reject(lambda: subject.records(item.plan, census=HELPERS['census']), 'detached/' + name)
        item = fixture(); item.plan['Unexpected'] = None
        self.reject(lambda: subject.records(item.plan, census=HELPERS['census']), 'unknown plan field')
        item = fixture(); item.plan['Authority']['Unexpected'] = None
        self.reject(lambda: subject.records(item.plan, census=HELPERS['census']), 'unknown authority role')

    def test_path_hash_owner_and_binding_substitutions(self):
        for name in ('../foreign.bin', '/absolute.bin', 'commands//alias', 'commands/./alias',
                     'commands\\alias', 'C:/foreign', 'NUL.bin', 'trailing.', 'trailing ', 'bad@name'):
            item = fixture(); item.bundles['LinkControls']['Artifacts'][name] = sha(b'foreign')
            self.reject(lambda: replan(item), 'artifact member/' + name)
        for digest in ('0' * 63, 'z' * 64, 'a' * 64, False, None):
            item = fixture(); item.bundles['LinkControls']['Artifacts']['commands.json'] = digest
            self.reject(lambda: replan(item), 'artifact digest/' + repr(digest))
        item = fixture(); group = item.bundles['LinkControls']
        group['Artifacts']['COMMANDS.JSON'] = group['Artifacts']['commands.json']
        self.reject(lambda: replan(item), 'case alias')
        item = fixture()
        self.reject(lambda: subject.inputs(item.bundles['Collector'], item.bundles['LinkControls'], item.census_plan,
            item.corpus.authority, lambda p, h: bind(p, '0' * 64), census=HELPERS['census']), 'foreign binder digest')
        item = fixture(); item.bundles['LinkControls']['Descriptor']['ReceiptSha256'] = '0' * 64
        self.reject(lambda: replan(item), 'descriptor receipt not in manifest')

    def test_wrong_counts_roots_stream_roles_and_failed_outputs(self):
        for role in subject.ROLES:
            item = fixture(); item.bundles[role]['Result']['Commands'].pop()
            self.reject(lambda: replan(item), role + '/command count')
            for key, value in (('Cwd', str(SYNTHETIC_ROOT)), ('Stdout', 'commands/001.stdout'), ('StderrSha256', '0' * 64)):
                item = fixture(); item.bundles[role]['Result']['Commands'][0][key] = value
                self.reject(lambda: replan(item), role + '/' + key)
        item = fixture(); item.census_plan['CollectorRoot'] = str(SYNTHETIC_ROOT / 'foreign')
        self.reject(lambda: subject.inputs(item.bundles['Collector'], item.bundles['LinkControls'], item.census_plan,
            item.corpus.authority, bind, census=HELPERS['census']), 'foreign census collector')
        for name in HELPERS['selected'].CONTROLS:
            for filename in ('image.elf', 'IMAGE.ELF'):
                item = fixture(); root = item.bundles['LinkControls']['Root']
                item.raw[str(root / 'links' / name / filename)] = b'not a failed final'
                seal(item, 'LinkControls')
                self.reject(lambda: replan(item), 'cataloged negative final/' + name + '/' + filename)

    def test_all_bytes_independently_checked_even_with_untrusted_read(self):
        item = fixture()
        for row in subject.records(item.plan, census=HELPERS['census']):
            def dishonest_read(name, digest):
                data = item.raw[str(name)]
                return data + b'!' if str(name) == row['Path'] else data
            self.reject(lambda: subject.inspect(item.plan, dishonest_read, census=HELPERS['census'],
                collector=HELPERS['collector'], selected=HELPERS['selected']), 'raw digest/' + row['Path'])
        for value in (bytearray(b'bytes'), 'text', None):
            self.reject(lambda: subject.inspect(item.plan, lambda *args: value, census=HELPERS['census'],
                collector=HELPERS['collector'], selected=HELPERS['selected']), 'reader type/' + type(value).__name__)

    def test_raw_receipts_manifests_and_journals_must_equal_projection(self):
        for role in subject.ROLES:
            item = fixture(); report = copy.deepcopy(item.bundles[role]['Result']); report['UnknownRawField'] = 1
            raw_owned(item, role, 'results.json', encoded(report))
            self.reject(item.inspect, role + '/raw receipt mismatch')
            item = fixture(); raw_owned(item, role, 'artifacts.json', encoded(dict(Artifacts={}, Extra=1)))
            self.reject(item.inspect, role + '/raw manifest mismatch')
            item = fixture(); raw_owned(item, role, 'commands/000.json', b'{}\n')
            self.reject(item.inspect, role + '/individual journal mismatch')
            item = fixture(); raw_owned(item, role, 'commands/000.json', b'{"Argv": [], "Argv": []}\n')
            self.reject(item.inspect, role + '/duplicate journal key')
        item = fixture()
        item.bundles['LinkControls']['Result']['CommandsSha256'] = sha(b'[]\n')
        raw_owned(item, 'LinkControls', 'commands.json', b'[]\n')
        seal(item, 'LinkControls'); replan(item)
        self.reject(item.inspect, 'selected aggregate must equal all commands')

    def test_real_collector_source_copy_tool_command_and_invocation_checks(self):
        mutations = (
            ('tool', lambda r: r['Tool'].update(Sha256='0' * 64)),
            ('input hash', lambda r: r['InputHashes'].update({next(iter(r['InputHashes'])): '0' * 64})),
            ('physical tuple', lambda r: r['InputPhysicalIdentities'].__setitem__(next(iter(r['InputPhysicalIdentities'])), [1, 2, True, 4])),
            ('copied role', lambda r: r['InputCopies'][0].update(Original=str(SYNTHETIC_ROOT / 'foreign.py'))),
            ('argv', lambda r: r['Commands'][0]['Argv'].__setitem__(0, str(SYNTHETIC_ROOT / 'foreign-objdump.exe'))),
            ('exit', lambda r: r['Commands'][0].update(Exit=1)),
            ('timeout', lambda r: r['Commands'][0].update(TimedOut=True)),
            ('invocation', lambda r: r['Invocation']['Arguments'].update(native_receipt_sha256='0' * 64)),
            ('count bool', lambda r: r.update(InspectionCommandsExecuted=True)),
            ('qualification', lambda r: r.update(Qualification=True)),
        )
        for label, mutate in mutations:
            item = fixture(); mutate(item.bundles['Collector']['Result']); refresh(item, 'Collector')
            self.reject(item.inspect, 'real collector/' + label)
        item = fixture(); copy_row = item.bundles['Collector']['Result']['InputCopies'][0]
        raw_owned(item, 'Collector', Path(copy_row['Captured']).relative_to(item.bundles['Collector']['Root']).as_posix(), b'foreign captured bytes')
        self.reject(item.inspect, 'real collector retained source-copy digest')

    def test_real_collector_zero_elision_header_and_stderr_checks(self):
        for key, data in (('Stdout', b'...\n'), ('Stdout', b'foreign:     file format elf32-littlearm\n'), ('Stderr', b'warning')):
            item = fixture(); group = item.bundles['Collector']; command = group['Result']['Commands'][0]
            item.raw[str(group['Root'] / command[key])] = data; refresh(item, 'Collector')
            self.reject(item.inspect, 'real collector dump/' + key + '/' + repr(data))

    def test_real_selected_literal_phase_and_nonclaim_validation(self):
        selected = HELPERS['selected']
        for key in selected.LITERALS:
            item = fixture(); report = item.bundles['LinkControls']['Result']
            value = report[key]; report[key] = True if type(value) is int else 'not the required literal'
            def check():
                refresh(item, 'LinkControls'); item.inspect()
            self.reject(check, 'real selected literal/' + key)
        for key in (*selected.PHASES, *selected.NONCLAIMS):
            item = fixture(); report = item.bundles['LinkControls']['Result']; report[key] = not report[key]
            refresh(item, 'LinkControls')
            self.reject(item.inspect, 'real selected bounded flag/' + key)

    def test_selected_commands_closed_schema_argv_and_duration(self):
        for key, value in (('Unexpected', None), ('Argv', []), ('Argv', ['tool', 'bad\0argument']),
                           ('Argv', ['tool', 1]), ('Seconds', True), ('Seconds', -1), ('Seconds', '0.1'),
                           ('State', 'RUNNING'), ('Exit', True), ('ExpectedExit', 7)):
            item = fixture(); item.bundles['LinkControls']['Result']['Commands'][1][key] = value
            refresh(item, 'LinkControls'); self.reject(item.inspect, 'selected journal/' + key + '/' + repr(value))
        for value in (float('nan'), float('inf'), float('-inf')):
            command = copy.deepcopy(fixture().bundles['LinkControls']['Result']['Commands'][0]); command['Seconds'] = value
            self.reject(lambda: subject.selected_command(command), 'nonfinite duration/' + repr(value))

    def test_selected_journal_errors_absent_or_literal_empty_list(self):
        item = fixture(); item.inspect()
        for command in item.bundles['LinkControls']['Result']['Commands']: command['JournalErrors'] = []
        refresh(item, 'LinkControls'); item.inspect()
        for value in (None, False, 0, '', {}, ['failed']):
            item = fixture(); item.bundles['LinkControls']['Result']['Commands'][0]['JournalErrors'] = value
            refresh(item, 'LinkControls'); self.reject(item.inspect, 'JournalErrors/' + repr(value))

    def test_selected_shape_is_not_raw_diagnostic_classification(self):
        item = fixture(); group = item.bundles['LinkControls']
        for command in group['Result']['Commands']:
            if command['Exit']:
                item.raw[str(group['Root'] / command['Stderr'])] = b'not a real compiler diagnostic; no cause established\n'
        refresh(item, 'LinkControls'); facts = item.inspect()
        self.assertIs(facts['DiagnosticCausesRecomputed'], False)
        self.assertIs(facts['FreshLinkControlsReplayed'], False)
        self.assertIs(facts['ControlCompileFactsRecomputed'], False)
        self.assertIs(facts['CensusMachineEffectsRecomputed'], False)

    def test_terminal_join_counts_flags_unknown_fields_and_own_negatives(self):
        item = fixture(); facts = item.inspect()
        for key in subject.COUNTS:
            for value in (True, facts[key] + 1):
                bad = copy.deepcopy(facts); bad[key] = value
                self.reject(lambda: subject.join(item.plan, bad, census=HELPERS['census']), 'join count/' + key + '/' + repr(value))
        for key in (*subject.PHASES, *subject.NONCLAIMS):
            bad = copy.deepcopy(facts); bad[key] = not bad[key]
            self.reject(lambda: subject.join(item.plan, bad, census=HELPERS['census']), 'join phase/nonclaim/' + key)
        for key in ('Scope', 'Collector', 'NegativeFinals'):
            bad = copy.deepcopy(facts); del bad[key]
            self.reject(lambda: subject.join(item.plan, bad, census=HELPERS['census']), 'join missing/' + key)
        bad = copy.deepcopy(facts); bad['Unexpected'] = False
        self.reject(lambda: subject.join(item.plan, bad, census=HELPERS['census']), 'join unknown field')
        bad = copy.deepcopy(facts); bad['NegativeFinals'][0] = str(SYNTHETIC_ROOT / 'foreign.elf')
        self.reject(lambda: subject.join(item.plan, bad, census=HELPERS['census']), 'join foreign failed final')
        for key in ('InputFiles', 'CopiedInputs', 'InspectionCommandsExecuted', 'CollectorLaunchCwdBound', 'CollectorInterpreterBytesAuthenticated'):
            bad = copy.deepcopy(facts); bad['Collector'][key] = True
            self.reject(lambda: subject.join(item.plan, bad, census=HELPERS['census']), 'join original collector/' + key)


def run_tests(source_buffers, *, synthetic_root=None):
    """Return stdout-ready buffers only; the caller must not treat them as sealed files."""
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('run with isolated unoptimized -I -S -B')
    supplied = {Path(name): raw for name, raw in source_buffers.items()}
    if globals().get('__executed_source_bytes__') != supplied.get(Path(__file__).resolve()):
        raise ValueError('test must execute its exact supplied source buffer')
    EVENTS.clear(); BASELINE.clear()
    stream = io.StringIO(); real_import = builtins.__import__
    def guarded_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('real ELF library forbidden')
        return real_import(name, *args, **kwargs)
    def forbidden(*args, **kwargs): raise AssertionError('physical I/O or process execution forbidden')
    with contextlib.ExitStack() as stack:
        for name in ('write_bytes', 'write_text', 'mkdir', 'open', 'read_text'):
            stack.enter_context(patch.object(Path, name, forbidden))
        stack.enter_context(patch.object(Path, 'read_bytes', snapshot_read))
        stack.enter_context(patch('subprocess.Popen', forbidden)); stack.enter_context(patch('os.system', forbidden))
        stack.enter_context(patch.object(builtins, '__import__', guarded_import))
        initialize(supplied, synthetic_root=synthetic_root)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    report = dict(Status='PASS' if result.wasSuccessful() else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), RejectionDiagnostics=len(EVENTS),
        PhysicalSourceClosureVerified=False, OutputsPublished=False, ActualCaptureInspected=False,
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, Qualification=False,
        Boundaries=dict(Inputs='SYNTHETIC_CENSUS_CORPUS_AND_SELECTED_TERMINAL_MODEL',
            Collector='ORIGINAL_COLLECTOR_FACTS_AND_DUMP_PREDICATES',
            Selected='ORIGINAL_TERMINAL_SHAPE_VALIDATOR_NOT_RAW_DIAGNOSTIC_CLASSIFICATION',
            ELF='SYNTHETIC_MODEL_BYTES_NO_ELF_CENSUS', Admission='NONE',
            PhysicalIdentities='INVENTED_NOT_OS_STAT', Absence='CATALOG_ONLY_NOT_PHYSICAL_FILESYSTEM',
            SourceBuffers='EXACT_SUPPLIED_BYTES_NOT_LIVE_FILE_CLOSURE', Output='MEMORY_ONLY_UNSEALED'))
    return NS(Report=report, Results=encoded(report), Log=stream.getvalue().encode('utf-8'),
              Diagnostics=encoded(EVENTS), Fixture=encoded(BASELINE), SourceBuffers=dict(INPUTS))
