"""Retained pure-host metadata tests; no admission, grammar, compiler or ELF."""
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
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
OUTPUT = None
INPUTS = {}
EVENTS = []
subject = None
PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
AUTHORITY = ('CaptureGroups', 'CurrentInventory', 'CurrentCaptureProducer',
             'SourceInventorySha256', 'PositiveSources', 'ScopeBacklog')
PHASES = ('HistoricalExperimentRecordsAdmitted', 'ManagedCommandsAuthenticated',
    'SourceFactsRecomputed', 'ExperimentSourceJoinValidated', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Experiments', 'SourceFacts', 'SourceInputs', 'SourceCopies',
    'CapturedSourceBuffers', 'ExecutedValidators', 'ExecutedPredicates',
    'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation', 'InputHashes', 'InputPhysicalIdentities')
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied',
    'CompilerExperimentsComposed', 'SelectedFinalImageInspected', 'SelectedFinalEffectsProven',
    'FreshGeneratedEffectsRecomputed', 'FreshNegativeControlsExecuted', 'ThreadPlacementProven',
    'CpuFreeSelectedFinalProven', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FullABIProof', 'FullSemanticABIProof', 'CanonicalProtocolValidated',
    'FreshFinalCanonicalRootsRecomputed', 'RuntimeProviderBindingsValidated', 'SlotIsolationValidated',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def put_buffer(item, relative, raw):
    item.buffers[item.root / relative] = raw
    item.artifacts[relative] = sha(raw)


def sync_commands(item):
    for index, command in enumerate(item.report['Commands']):
        put_buffer(item, 'commands/%03d.json' % index, encoded(command))
    raw = encoded(item.report['Commands'])
    put_buffer(item, 'commands.json', raw)
    item.report['CommandsSha256'] = sha(raw)


def model(name='Isolation'):
    item = SimpleNamespace(name=name, root=Path('C:/synthetic-retained-' + name), artifacts={}, buffers={})
    item.compiler = dict(Path='C:\\synthetic-seed\\toolchain\\bin\\gcc.exe', Sha256=sha(b'synthetic compiler identity'))
    item.buffers[Path(item.compiler['Path'])] = b'synthetic compiler identity'
    item.roles = {}
    for path in PATHS:
        raw = ('synthetic source ' + path).encode('ascii')
        actual = Path('C:/synthetic-seed/source') / path
        item.roles[path] = dict(Path=str(actual), Sha256=sha(raw))
        item.buffers[actual] = raw
    flags = [['-O2', '-flto', '-fno-fat-lto-objects', '-DROLE=%d' % index] for index in range(9)]
    positive = [dict(Source=item.roles[PATHS[index]]['Path'] if index < 3 else 'C:\\synthetic\\unit%d.c' % index,
                     SourceSha256='A' * 64, CompileFlags=copy.deepcopy(flags[index])) for index in range(9)]
    item.policy = dict(CaptureGroups=dict(Native=dict(Root='C:\\synthetic-native', Rank=1, Trusted=True)),
        CurrentInventory=dict(Count=1, Rows=[dict(Name='synthetic', Enabled=True)]),
        CurrentCaptureProducer=dict(Version=1, Verified=True), SourceInventorySha256='A' * 64,
        PositiveSources=positive, ScopeBacklog=[dict(Name='synthetic backlog', Count=0, Satisfied=False)])
    item.facts = dict(SourcePaths=list(PATHS), SourceHashes={path: row['Sha256'] for path, row in item.roles.items()},
        Ownership=dict(Status='PASS', Checked=[dict(Name='synthetic function', Index=1, Checked=True)]),
        SourceAnnotations=dict(ProtectedDefinitions=14, Records=[dict(Name='annotation-%02d' % index,
            Index=index, Protected=True) for index in range(28)]))
    count = 13 if name == 'Isolation' else 45
    commands = []
    for index in range(count):
        command = dict(State='TERMINAL', Status='PASS', Exit=0, ExpectedExit=0, TimedOut=False,
            JournalErrors=[], Cwd=str(item.root), Argv=[item.compiler['Path'], 'synthetic-unused'])
        for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            relative = 'commands/%03d.%s' % (index, suffix)
            raw = ('synthetic ' + role + ' ' + str(index)).encode('ascii')
            put_buffer(item, relative, raw)
            command[role], command[role + 'Sha256'] = relative, sha(raw)
        commands.append(command)
    item.rows = []
    starts = (0, 3, 6) if name == 'Isolation' else (1, 5, 9, 15, 21, 27, 33, 39)
    templates = (0, 1, 2) if name == 'Isolation' else (0, 1, 2, 0, 1, 2, 0, 0)
    for ordinal, (start, index) in enumerate(zip(starts, templates)):
        source = Path(item.roles[PATHS[index]]['Path']) if ordinal < 3 else item.root / ('mutant-%d.c' % ordinal)
        if ordinal >= 3: put_buffer(item, source.name, ('synthetic mutant %d' % ordinal).encode('ascii'))
        obj = item.root / ('compiled/unit%d.o' % ordinal)
        put_buffer(item, obj.relative_to(item.root).as_posix(), ('synthetic object %d' % ordinal).encode('ascii'))
        discovery, actual = obj.with_suffix('.discovery.d'), obj.with_suffix('.compile.d')
        for path in (discovery, actual): put_buffer(item, path.relative_to(item.root).as_posix(), b'synthetic dependency file')
        dependencies = [dict(Path=str(source), Sha256=sha(item.buffers[source]))]
        dependencies.extend(copy.deepcopy(item.roles[path]) for path in PATHS[3:7])
        row = dict(TemplateIndex=index, Source=str(source), SourceSha256=sha(item.buffers[source]),
            Object=str(obj), ObjectSha256=sha(item.buffers[obj]), OriginalCompileFlags=copy.deepcopy(flags[index]),
            CompileFlags=copy.deepcopy(flags[index]), CommandIndices=list(range(start, start + (3 if name == 'Isolation' else 4))),
            Dependencies=dependencies, DiscoveryDependencies=copy.deepcopy(dependencies))
        if name == 'Isolation':
            row.update(DiscoveryFlags=copy.deepcopy(flags[index]), DiscoveryDependencyFile=str(discovery),
                       CompileDependencyFile=str(actual))
        target = 'pilot-source-' + str(index)
        commands[start]['Argv'] = [item.compiler['Path'], *flags[index], '-M', '-MF', str(discovery), '-MT', target, str(source)]
        commands[start + 1]['Argv'] = [item.compiler['Path'], *flags[index], '-MD', '-MF', str(actual), '-MT', target,
                                      '-c', str(source), '-o', str(obj)]
        item.rows.append(row)
    item.report = copy.deepcopy(item.policy)
    item.report.update(Commands=commands, SourceOwnership=copy.deepcopy(item.facts['Ownership']),
        SourceAnnotations=copy.deepcopy(item.facts['SourceAnnotations']))
    item.report['IsolatedCommon' if name == 'Isolation' else 'Compilations'] = item.rows
    # Dependency files are manifest-owned outputs, not enrolled input hashes.
    item.report['InputHashes'] = {str(path): sha(raw) for path, raw in item.buffers.items() if path.suffix != '.d'}
    sync_commands(item)
    def read(path, digest):
        raw = item.buffers[path]
        if sha(raw) != digest: raise ValueError('synthetic immutable-reader hash mismatch')
        return raw
    item.watch = SimpleNamespace(read=Mock(side_effect=read))
    item.bundle = dict(Root=item.root, Result=item.report, Artifacts=item.artifacts)
    return item


def join(item):
    return subject.join_sources(item.report, item.policy, item.facts, item.roles, item.name,
        root=item.root, artifacts=item.artifacts, compiler=item.compiler)


def compiled(item):
    return subject.compile_bindings(item.report, item.root, item.artifacts, item.name, item.compiler)


def report_model():
    experiments = []
    for name in ('Isolation', 'Attributes'):
        item = model(name)
        experiments.append(dict(Name=name, Join=join(item), HistoricalRecordsValidated=True,
            Authority=dict(Build=str(item.root)), Commands=subject.command_bindings(item.bundle, item.watch, 13 if name == 'Isolation' else 45)))
    report = dict(Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=subject.SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Experiments=experiments, SourceFacts=item.facts, SourceInputs=item.roles, SourceCopies=[],
        CapturedSourceBuffers=[], ExecutedValidators=[], ExecutedPredicates=[],
        PolicyAuthority=dict(Build='synthetic-selected-policy'), OriginalNativeAuthority=dict(Root='synthetic-native'),
        Invocation=dict(Interpreter='synthetic-python', Argv=['synthetic'], Arguments={}),
        InputHashes={'synthetic-input': 'A' * 64}, InputPhysicalIdentities={'synthetic-input': [1, 2, 1, 3]}, ClosingFilesVerified=1)
    report.update(dict.fromkeys(PHASES, True))
    report.update(dict.fromkeys(NOCLAIMS, False))
    return report, copy.deepcopy({field: report[field] for field in EVIDENCE})


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def test_exact_source_pins_and_fixed_catalogs(self):
        self.assertEqual(subject.__executed_source_bytes__, INPUTS[HERE / 'experiments_replay.py'])
        self.assertEqual(sha(INPUTS[HERE / 'sources_replay.py']), subject.BASE_SHA)
        self.assertEqual(subject.SOURCE_PATHS, PATHS)
        self.assertEqual(subject.AUTHORITY_FIELDS, AUTHORITY)
        self.assertEqual(subject.PHASES, PHASES)
        self.assertEqual(subject.EVIDENCE, EVIDENCE)
        self.assertEqual(subject.NOCLAIMS, NOCLAIMS)
        self.assertEqual(subject.COMMAND_COUNTS, dict(Isolation=13, Attributes=45))
        for relative, digest in subject.VALIDATORS.values(): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), digest)

    def test_join_positive_all_compilations_fixed_sources_and_no_selected_final_credit(self):
        for name, count in (('Isolation', 3), ('Attributes', 8)):
            item = model(name)
            before = copy.deepcopy((item.report, item.policy, item.facts, item.roles))
            result = join(item)
            self.assertEqual(len(result['Compilations']), count)
            self.assertEqual(result['Compiler'], item.compiler)
            self.assertEqual([row['Name'] for row in result['CommonSourceInputs']], list(PATHS[:3]))
            self.assertIs(result['OwnershipEqualsFreshPredicates'], True)
            self.assertIs(result['AnnotationsEqualsFreshPredicates'], name == 'Attributes')
            self.assertIs(result['SelectedFinalEffectsProven'], False)
            self.assertEqual((item.report, item.policy, item.facts, item.roles), before)
            item.roles = dict(reversed(list(item.roles.items())))
            self.assertEqual(join(item), result)
            self.assertNotIn(item.roles[PATHS[7]]['Path'], {row['Path'] for row in item.rows[0]['Dependencies']})

    def test_join_full_authority_matrix_and_type_exact_nested_records(self):
        for name in ('Isolation', 'Attributes'):
            for field in AUTHORITY:
                for label in ('none', 'extra', 'nested-type', 'missing'):
                    item = model(name)
                    if label == 'missing': del item.report[field]
                    elif label == 'none': item.report[field] = None
                    elif label == 'extra':
                        value = item.report[field]
                        if type(value) is dict: value['Unknown'] = True
                        elif type(value) is list: value.append(dict(Unknown=True))
                        else: item.report[field] += '-drift'
                    elif field == 'CaptureGroups': item.report[field]['Native']['Rank'] = True
                    elif field == 'CurrentInventory': item.report[field]['Count'] = True
                    elif field == 'CurrentCaptureProducer': item.report[field]['Verified'] = 1
                    elif field == 'ScopeBacklog': item.report[field][0]['Satisfied'] = 0
                    elif field == 'PositiveSources': item.report[field][0]['CompileFlags'] = tuple(item.report[field][0]['CompileFlags'])
                    else: item.report[field] = True
                    # JSON intentionally treats tuple/list alike; mutate an actual JSON field instead.
                    if field == 'PositiveSources' and label == 'nested-type': item.report[field][0]['SourceSha256'] = True
                    self.reject(lambda: join(item), name + '/' + field + '/' + label,
                                exception=(ValueError, KeyError) if label == 'missing' else ValueError)

    def test_join_complete_ownership_annotation_and_source_fact_drift(self):
        for name in ('Isolation', 'Attributes'):
            for label in ('owner-flag', 'owner-extra', 'owner-body', 'catalog', 'role-missing', 'role-extra', 'fact-hash'):
                item = model(name)
                if label == 'owner-flag': item.report['SourceOwnership']['Checked'][0]['Checked'] = 1
                elif label == 'owner-extra': item.report['SourceOwnership']['Unknown'] = True
                elif label == 'owner-body': item.report['SourceOwnership']['Checked'][0]['Name'] = 'other body'
                elif label == 'catalog': item.facts['SourcePaths'].reverse()
                elif label == 'role-missing': item.roles.pop(PATHS[-1])
                elif label == 'role-extra': item.roles['foreign.c'] = dict(Path='foreign', Sha256='A' * 64)
                else: item.facts['SourceHashes'][PATHS[0]] = '0' * 64
                self.reject(lambda: join(item), name + '/' + label)
        for label in ('count-float', 'record-missing', 'record-flag', 'record-extra', 'record-order'):
            item = model('Attributes')
            annotations = item.report['SourceAnnotations']
            if label == 'count-float': annotations['ProtectedDefinitions'] = 14.0
            elif label == 'record-missing': annotations['Records'].pop()
            elif label == 'record-flag': annotations['Records'][0]['Protected'] = 1
            elif label == 'record-extra': annotations['Records'][0]['Unknown'] = True
            else: annotations['Records'].reverse()
            self.reject(lambda: join(item), label)

    def test_compile_every_retained_row_identity_template_and_actual_command_edges(self):
        for name, size in (('Isolation', 3), ('Attributes', 8)):
            for ordinal in range(size):
                for label in ('template-bool', 'index-bool', 'original-flags', 'source-hash', 'object-hash',
                              'discovery-source', 'compile-object', 'dependency-hash'):
                    item = model(name)
                    row = item.rows[ordinal]
                    start = row['CommandIndices'][0]
                    if label == 'template-bool': row['TemplateIndex'] = True
                    elif label == 'index-bool': row['CommandIndices'][0] = bool(start)
                    elif label == 'original-flags': row['OriginalCompileFlags'].append('-DOTHER')
                    elif label == 'source-hash': row['SourceSha256'] = '0' * 64
                    elif label == 'object-hash': row['ObjectSha256'] = '0' * 64
                    elif label == 'discovery-source': item.report['Commands'][start]['Argv'][-1] = 'C:\\foreign.c'
                    elif label == 'compile-object': item.report['Commands'][start + 1]['Argv'][-1] = 'C:\\foreign.o'
                    else: row['Dependencies'][0]['Sha256'] = True
                    self.reject(lambda: compiled(item), name + '/%d/' % ordinal + label)

    def test_compile_manifest_compiler_dependency_and_argv_closure_guards(self):
        labels = ('row-count', 'foreign-object', 'manifest-object', 'missing-depfile', 'compiler-hash',
            'compiler-path', 'flags-type', 'flags-empty-item', 'command-indices', 'discovery-policy',
            'discovery-file', 'compile-file', 'dependency-empty', 'dependency-tuple', 'dependency-extra',
            'dependency-duplicate', 'dependency-unenrolled', 'object-unenrolled', 'source-unenrolled',
            'argv-c', 'argv-output-duplicate', 'argv-mf', 'argv-target', 'argv-compiler')
        for label in labels:
            item = model()
            row = item.rows[0]
            argv = item.report['Commands'][1]['Argv']
            if label == 'row-count': item.rows.pop()
            elif label == 'foreign-object': row['Object'] = 'C:\\foreign\\unit.o'; item.report['InputHashes'][row['Object']] = row['ObjectSha256']
            elif label == 'manifest-object': item.artifacts['compiled/unit0.o'] = '0' * 64
            elif label == 'missing-depfile': item.artifacts.pop('compiled/unit0.discovery.d')
            elif label == 'compiler-hash': item.compiler['Sha256'] = '0' * 64
            elif label == 'compiler-path': item.compiler['Path'] = 'C:\\foreign\\gcc.exe'
            elif label == 'flags-type': row['CompileFlags'] = tuple(row['CompileFlags'])
            elif label == 'flags-empty-item': row['CompileFlags'].append('')
            elif label == 'command-indices': row['CommandIndices'].reverse()
            elif label == 'discovery-policy': row['DiscoveryFlags'].append('-DOTHER')
            elif label == 'discovery-file': row['DiscoveryDependencyFile'] = 'C:\\foreign.d'
            elif label == 'compile-file': row['CompileDependencyFile'] = 'C:\\foreign.d'
            elif label == 'dependency-empty': row['Dependencies'] = []; row['DiscoveryDependencies'] = []
            elif label == 'dependency-tuple': row['Dependencies'] = tuple(row['Dependencies'])
            elif label == 'dependency-extra': row['Dependencies'][0]['Unknown'] = True; row['DiscoveryDependencies'] = copy.deepcopy(row['Dependencies'])
            elif label == 'dependency-duplicate': row['Dependencies'].append(copy.deepcopy(row['Dependencies'][0])); row['DiscoveryDependencies'] = copy.deepcopy(row['Dependencies'])
            elif label == 'dependency-unenrolled': item.report['InputHashes'].pop(row['Dependencies'][1]['Path'])
            elif label == 'object-unenrolled': item.report['InputHashes'].pop(row['Object'])
            elif label == 'source-unenrolled': item.report['InputHashes'].pop(row['Source'])
            elif label == 'argv-c': argv[argv.index('-c')] = '-S'
            elif label == 'argv-output-duplicate': argv.extend(['-o', row['Object']])
            elif label == 'argv-mf': argv[argv.index('-MF') + 1] = 'C:\\foreign.d'
            elif label == 'argv-target': argv[argv.index('-MT') + 1] = 'pilot-source-2'
            else: argv[0] = 'C:\\foreign\\gcc.exe'
            self.reject(lambda: compiled(item), label)
        for path in PATHS[3:7]:
            item = model()
            for row in item.rows:
                row['Dependencies'] = [entry for entry in row['Dependencies'] if entry['Path'] != item.roles[path]['Path']]
                row['DiscoveryDependencies'] = copy.deepcopy(row['Dependencies'])
            self.reject(lambda: join(item), 'annotated union/' + path)

    def test_command_bindings_exact_complete_streams_journals_and_detached_records(self):
        for name, count in (('Isolation', 13), ('Attributes', 45)):
            item = model(name)
            proof = subject.command_bindings(item.bundle, item.watch, count)
            self.assertEqual(proof['Count'], count)
            self.assertEqual(len(proof['Journals']), count)
            self.assertEqual(item.watch.read.call_count, 1 + count * 3)
            for index, row in enumerate(proof['Journals']):
                self.assertEqual(row['Index'], index)
                self.assertEqual(set(row['Files']), {'Journal', 'Stdout', 'Stderr'})
                self.assertEqual(row['Command'], item.report['Commands'][index])
            proof['Journals'][0]['Command']['Argv'].append('receipt-only')
            self.assertNotIn('receipt-only', item.report['Commands'][0]['Argv'])

    def test_command_count_terminal_cwd_argv_and_stream_path_hash_guards(self):
        for count in (True, False, 13.0, '13', 12, 14):
            item = model()
            self.reject(lambda: subject.command_bindings(item.bundle, item.watch, count), 'count=' + repr(count))
            item.watch.read.assert_not_called()
        changes = [('State', 'RUNNING'), ('Status', 'FAIL'), ('Exit', True), ('Exit', False), ('Exit', 0.0),
            ('Exit', 1), ('ExpectedExit', False), ('ExpectedExit', 0.0), ('ExpectedExit', 1),
            ('TimedOut', 0), ('TimedOut', True), ('JournalErrors', ['late']), ('Cwd', 'C:\\foreign'),
            ('Argv', []), ('Argv', ('gcc',)), ('Argv', ['gcc', '']), ('Argv', ['gcc', True]),
            ('Stdout', 'commands/001.stdout'), ('Stderr', '../foreign.stderr'),
            ('StdoutSha256', '0' * 64), ('StderrSha256', '0' * 64)]
        for field, value in changes:
            item = model()
            item.report['Commands'][0][field] = value
            sync_commands(item)
            self.reject(lambda: subject.command_bindings(item.bundle, item.watch, 13), field + '=' + repr(value))
        item = model()
        item.report['Commands'] = tuple(item.report['Commands'])
        self.reject(lambda: subject.command_bindings(item.bundle, item.watch, 13), 'commands tuple')

    def test_command_aggregate_journal_stream_drift_and_duplicate_json_keys(self):
        for label in ('aggregate-receipt-hash', 'aggregate-record', 'journal-record', 'stdout-bytes',
                      'stderr-bytes', 'aggregate-duplicate', 'journal-duplicate', 'nested-duplicate'):
            item = model()
            if label == 'aggregate-receipt-hash': item.report['CommandsSha256'] = '0' * 64
            elif label == 'aggregate-record':
                rows = copy.deepcopy(item.report['Commands']); rows[0]['Exit'] = 1
                put_buffer(item, 'commands.json', encoded(rows)); item.report['CommandsSha256'] = item.artifacts['commands.json']
            elif label == 'journal-record':
                row = copy.deepcopy(item.report['Commands'][0]); row['Exit'] = 1
                put_buffer(item, 'commands/000.json', encoded(row))
            elif label.endswith('-bytes'): item.buffers[item.root / ('commands/000.' + label.split('-')[0])] += b'drift'
            else:
                relative = 'commands.json' if label == 'aggregate-duplicate' else 'commands/000.json'
                raw = b'[{"Exit":0,"Exit":0}]' if label == 'aggregate-duplicate' else b'{"Exit":0,"Exit":0}'
                if label == 'nested-duplicate': raw = b'{"Nested":{"Exit":0,"Exit":0}}'
                put_buffer(item, relative, raw)
                if relative == 'commands.json': item.report['CommandsSha256'] = item.artifacts[relative]
            self.reject(lambda: subject.command_bindings(item.bundle, item.watch, 13), label,
                        pattern='duplicate managed-command JSON key' if 'duplicate' in label else '.')

    def test_report_literal_schema_counts_no_claims_and_detached_evidence(self):
        baseline, expected = report_model()
        subject.require_report(baseline, expected)
        changes = [('Status', 'PASS'), ('Scope', 'ALL_CELLS'), ('Profile', 'CM55'), ('Mode', 'O3'),
            ('Linkage', 'direct'), ('Error', 'hidden'), ('PrimaryError', 'hidden'), ('ClosingErrors', ['late']),
            ('RuntimeSourceExecution', 'LIVE_DISK')]
        for field in PHASES: changes.extend((field, value) for value in (False, 1, None))
        for field in NOCLAIMS: changes.extend((field, value) for value in (True, 0, None))
        for field, count in (('RequiredCellsSatisfied', 0), ('NativeCommandsExecuted', 0),
                ('ExperimentsAdmitted', 2), ('RetainedCommandsAuthenticated', 58), ('ClosingFilesVerified', 1)):
            changes.extend((field, value) for value in (True, False, float(count), str(count), count + 1, None))
        for field, value in changes:
            report = copy.deepcopy(baseline); report[field] = value
            self.reject(lambda: subject.require_report(report, expected), field + '=' + repr(value))
        for field in baseline:
            report = copy.deepcopy(baseline); del report[field]
            self.reject(lambda: subject.require_report(report, expected), 'missing/' + field)
        report = copy.deepcopy(baseline); report['ExtraExperimentCredit'] = True
        self.reject(lambda: subject.require_report(report, expected), 'unknown field')
        for field in EVIDENCE:
            report = copy.deepcopy(baseline); report[field] = None
            self.reject(lambda: subject.require_report(report, expected), 'detached/' + field)
        for label in ('order', 'count', 'journals', 'identity-membership'):
            report = copy.deepcopy(baseline)
            if label == 'order': report['Experiments'].reverse()
            elif label == 'count': report['Experiments'][0]['Commands']['Count'] = 12
            elif label == 'journals': report['Experiments'][1]['Commands']['Journals'].pop()
            else: report['InputPhysicalIdentities'].clear()
            detached = copy.deepcopy({field: report[field] for field in EVIDENCE})
            self.reject(lambda: subject.require_report(report, detached), label)

    def test_bootstrap_injects_exact_bytes_before_mocked_main_without_admission(self):
        raw = INPUTS[HERE / 'experiments_replay.py']
        module = SimpleNamespace()
        module.main = Mock(side_effect=lambda: module.__dict__['__executed_source_bytes__'])
        with patch.object(Path, 'read_bytes', return_value=raw), patch.object(subject, 'load', return_value=module) as load:
            self.assertIs(subject.bootstrap(), raw)
        load.assert_called_once_with('compiler_experiment_exact_bootstrap', HERE / 'experiments_replay.py', raw)
        module.main.assert_called_once_with()

    def test_bootstrap_compiles_captured_a_not_later_disk_b_without_admission(self):
        raw_a = INPUTS[HERE / 'experiments_replay.py'] + b"\nMARKER = 'A'\ndef main(argv=None):\n    return MARKER, __executed_source_bytes__\n"
        current, seen = [raw_a], []
        real_compile = builtins.compile
        def compiling(raw, filename, mode, **kwargs):
            seen.append(raw); current[0] = raw_a.replace(b"MARKER = 'A'", b"MARKER = 'B'")
            return real_compile(raw, filename, mode, **kwargs)
        with patch.dict(sys.modules), patch.object(Path, 'read_bytes', lambda path: current[0]), \
                patch.object(builtins, 'compile', compiling):
            self.assertEqual(subject.bootstrap(), ('A', raw_a))
        self.assertEqual(seen, [raw_a])


def main(argv=None):
    global OUTPUT, INPUTS, subject
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap bytes required')
    OUTPUT = Path(args.output_dir).resolve()
    if OUTPUT.exists(): raise ValueError('fresh host output required')
    OUTPUT.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('experiments_replay.py', 'EXPERIMENTS_REPLAY_CONTRACT.md', 'sources_replay.py'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('compiler_experiment_host_subject', HERE / 'experiments_replay.py', INPUTS[HERE / 'experiments_replay.py'])
    for relative, _ in subject.VALIDATORS.values():
        path = subject.ROOT / relative
        if {'cm33f_secure_transfer_reference', 'm55_secure_closed_parity'}.intersection(path.parts): raise ValueError('protected source')
        INPUTS[path] = path.read_bytes()
    intended, captured = {}, []
    def put(name, raw):
        path = OUTPUT / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(OUTPUT / name), Sha256=sha(raw)))
    stream = io.StringIO()
    real_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no real ELF parser')
        return real_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import), \
            patch.object(subject, 'prepare', side_effect=AssertionError('no actual admission')), \
            patch.object(subject, 'run', side_effect=AssertionError('no replay execution')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_RETAINED_EXPERIMENT_HELPERS_ONLY', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False, SourcePredicateGrammarExecuted=False)
    report.update(dict.fromkeys(NOCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (OUTPUT / 'artifacts.json').write_bytes(manifest)
    actual = files_under(OUTPUT)
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    receipt = (OUTPUT / 'results.json').read_bytes()
    if receipt != encoded(report) or (OUTPUT / 'artifacts.json').read_bytes() != manifest: raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(OUTPUT)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('experiment_helpers_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
