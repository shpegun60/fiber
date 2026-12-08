"""Authenticate retained compiler experiments and join exact common-source facts."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-COMPILER-EXPERIMENT-ADMISSION-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_RETAINED_COMPILER_EXPERIMENT_ADMISSION_ONLY'
BASE_SHA = '5089AF8DDF15CCDBA69BE12EF327F05BBBFAD3C2BACC83C3D0326B6FDFE17F53'
VALIDATORS = {
    'Isolation': ('tools/fixtures/cm3_current_lto_archive_isolation/controls.py',
        '08DBC3BEDD162B56B5479AAFEC5635E2610F6E6E9AD2C956E3C646D63F436368'),
    'Attributes': ('tools/fixtures/cm3_current_lto_archive_attributes/controls.py',
        '19EDE6CC96DC133AA212512EE6E3E953C63A34D43707B78DF487E49551526E35'),
}
COMMAND_COUNTS = dict(Isolation=13, Attributes=45)
SOURCE_PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
AUTHORITY_FIELDS = ('CaptureGroups', 'CurrentInventory', 'CurrentCaptureProducer',
                    'SourceInventorySha256', 'PositiveSources', 'ScopeBacklog')
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied',
    'CompilerExperimentsComposed', 'SelectedFinalImageInspected', 'SelectedFinalEffectsProven',
    'FreshGeneratedEffectsRecomputed', 'FreshNegativeControlsExecuted',
    'ThreadPlacementProven', 'CpuFreeSelectedFinalProven', 'SourceToMachineSemanticProof',
    'OriginalTranslationUnitOwnership', 'FullABIProof', 'FullSemanticABIProof',
    'CanonicalProtocolValidated', 'FreshFinalCanonicalRootsRecomputed',
    'RuntimeProviderBindingsValidated', 'SlotIsolationValidated',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('HistoricalExperimentRecordsAdmitted', 'ManagedCommandsAuthenticated',
    'SourceFactsRecomputed', 'ExperimentSourceJoinValidated',
    'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Experiments', 'SourceFacts', 'SourceInputs', 'SourceCopies',
    'CapturedSourceBuffers', 'ExecutedValidators', 'ExecutedPredicates',
    'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation',
    'InputHashes', 'InputPhysicalIdentities')


def need(value, message):
    if not value:
        raise ValueError('cm3-compiler-experiment-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, message):
    need(encoded(actual) == encoded(expected), message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate managed-command JSON key')
        result[key] = value
    return result


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def command_bindings(bundle, watch, count):
    """Bind the aggregate, every journal and both complete byte streams."""
    root, report, artifacts = (bundle[name] for name in ('Root', 'Result', 'Artifacts'))
    commands = report['Commands']
    need(type(count) is int and type(commands) is list and len(commands) == count,
         'exact retained command count')
    aggregate = watch.read(root / 'commands.json', artifacts['commands.json'])
    need(sha(aggregate) == report['CommandsSha256'], 'aggregate manifest/receipt hash')
    same(json.loads(aggregate, object_pairs_hook=unique_object), commands,
         'complete aggregate equals retained command records')
    rows = []
    for index, command in enumerate(commands):
        need(command['State'] == 'TERMINAL' and command['Status'] == 'PASS'
             and type(command['Exit']) is int and command['Exit'] == 0
             and type(command['ExpectedExit']) is int and command['ExpectedExit'] == 0
             and command['TimedOut'] is False and not command.get('JournalErrors'),
             'literal successful terminal command')
        journal = 'commands/%03d.json' % index
        files = {'Journal': dict(Path=str(root / journal), Sha256=artifacts[journal])}
        raw = watch.read(root / journal, artifacts[journal])
        same(json.loads(raw, object_pairs_hook=unique_object), command,
             'own terminal journal equals command/%d' % index)
        for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            name = 'commands/%03d.%s' % (index, suffix)
            need(command[role] == name and artifacts[name] == command[role + 'Sha256'],
                 'own complete command stream binding/%d/%s' % (index, role))
            watch.read(root / name, artifacts[name])
            files[role] = dict(Path=str(root / name), Sha256=artifacts[name])
        need(command['Cwd'] == str(root) and type(command['Argv']) is list and command['Argv']
             and all(type(value) is str and value for value in command['Argv']),
             'retained command owns experiment cwd and literal argv')
        rows.append(dict(Index=index, Command=copy.deepcopy(command), Files=files))
    return dict(Aggregate=dict(Path=str(root / 'commands.json'), Sha256=sha(aggregate)),
                Count=count, Journals=rows)


def compile_bindings(report, root, artifacts, name, compiler):
    """Authenticate every retained compile row against its own managed commands."""
    rows = report['IsolatedCommon'] if name == 'Isolation' else report['Compilations']
    need(type(rows) is list and len(rows) == (3 if name == 'Isolation' else 8),
         'all retained compilation rows')
    hashes = report['InputHashes']
    need(type(compiler) is dict and set(compiler) == {'Path', 'Sha256'}
         and hashes.get(compiler['Path']) == compiler['Sha256'], 'independently admitted native compiler')

    def artifact(path, digest=None):
        target = Path(path)
        need(target.is_relative_to(root), 'compiled output belongs to experiment root')
        relative = target.relative_to(root).as_posix()
        need(relative in artifacts and (digest is None or artifacts[relative] == digest),
             'compiled output exact manifest binding')
        return dict(Path=str(target), Sha256=artifacts[relative])

    proofs = []
    starts = (0, 3, 6) if name == 'Isolation' else (1, 5, 9, 15, 21, 27, 33, 39)
    for row, start in zip(rows, starts):
        index, source, obj = row['TemplateIndex'], row['Source'], row['Object']
        need(type(index) is int and 0 <= index < 3, 'literal admitted compile template')
        need(row['CommandIndices'] == list(range(start, start + (3 if name == 'Isolation' else 4)))
             and all(type(value) is int for value in row['CommandIndices']), 'exact own compilation command indices')
        same(row['OriginalCompileFlags'], report['PositiveSources'][index]['CompileFlags'],
             'compile template is original admitted native flags')
        need(hashes.get(source) == row['SourceSha256'] and hashes.get(obj) == row['ObjectSha256'],
             'compiled source/object identity belongs to input closure')
        object_binding = artifact(obj, row['ObjectSha256'])
        discovery, actual = (str(Path(obj).with_suffix(suffix)) for suffix in ('.discovery.d', '.compile.d'))
        dependency_files = [artifact(discovery), artifact(actual)]
        flags = row['CompileFlags']
        need(type(flags) is list and all(type(value) is str and value for value in flags),
             'literal complete compilation flags')
        target = 'pilot-source-' + str(index)
        discovery_argv = [compiler['Path'], *flags, '-M', '-MF', discovery, '-MT', target, source]
        compile_argv = [compiler['Path'], *flags, '-MD', '-MF', actual, '-MT', target,
                        '-c', source, '-o', obj]
        same(report['Commands'][start]['Argv'], discovery_argv, 'exact actual discovery argv')
        same(report['Commands'][start + 1]['Argv'], compile_argv, 'exact actual compile argv')
        if name == 'Isolation':
            same(row['DiscoveryFlags'], flags, 'same discovery and compilation policy')
            need(row['DiscoveryDependencyFile'] == discovery and row['CompileDependencyFile'] == actual,
                 'recorded dependency files are actual command outputs')
        dependencies = row['Dependencies']
        same(row['DiscoveryDependencies'], dependencies, 'same discovery and actual dependency records')
        need(type(dependencies) is list and dependencies
             and all(type(item) is dict and set(item) == {'Path', 'Sha256'}
                     and hashes.get(item['Path']) == item['Sha256'] for item in dependencies),
             'every dependency hash belongs to authenticated input closure')
        need(len({item['Path'] for item in dependencies}) == len(dependencies)
             and dict(Path=source, Sha256=row['SourceSha256']) in dependencies,
             'distinct dependencies include actual source')
        proofs.append(dict(Source=dict(Path=source, Sha256=row['SourceSha256']), Object=object_binding,
            TemplateIndex=index, CommandIndices=copy.deepcopy(row['CommandIndices']),
            DiscoveryArgv=discovery_argv, CompileArgv=compile_argv,
            DependencyFiles=dependency_files, Dependencies=copy.deepcopy(dependencies)))
    return proofs


def join_sources(report, policy, facts, roles, name, *, root, artifacts, compiler):
    """Join retained experiments to fresh source predicates, not to final code."""
    need(name in COMMAND_COUNTS, 'known compiler experiment')
    need(type(roles) is dict and set(roles) == set(SOURCE_PATHS), 'exact eight source roles')
    same(facts['SourcePaths'], list(SOURCE_PATHS), 'fixed fresh source-fact catalog')
    for field in AUTHORITY_FIELDS:
        same(report[field], policy[field], 'same independently admitted authority/' + field)
    compilations = compile_bindings(report, root, artifacts, name, compiler)
    same(report['SourceOwnership'], facts['Ownership'], 'fresh complete ownership predicates')
    if name == 'Attributes':
        same(report['SourceAnnotations'], facts['SourceAnnotations'], 'fresh complete annotation predicates')
    common = report['IsolatedCommon'] if name == 'Isolation' else report['Compilations'][:3]
    need(type(common) is list and len(common) == 3, 'three positive common compilations')
    source_rows, covered = [], set()
    for index, (row, path) in enumerate(zip(common, SOURCE_PATHS[:3])):
        need(type(row['TemplateIndex']) is int and row['TemplateIndex'] == index,
             'exact common compilation index')
        same(dict(Path=row['Source'], Sha256=row['SourceSha256']), roles[path],
             'actual compiled source path/hash matches fresh role/' + path)
        need(row['SourceSha256'] == facts['SourceHashes'][path], 'fresh source-fact hash/' + path)
        dependencies = row['Dependencies']
        need(type(dependencies) is list and dependencies, 'nonempty actual dependency closure')
        dependency_map = {item['Path']: item['Sha256'] for item in dependencies}
        need(len(dependency_map) == len(dependencies), 'distinct actual dependency paths')
        for dependency_name, binding in roles.items():
            if binding['Path'] in dependency_map:
                need(dependency_map[binding['Path']] == binding['Sha256'],
                     'actual dependency source/header hash/' + dependency_name)
                covered.add(dependency_name)
        need(dependency_map.get(row['Source']) == row['SourceSha256'],
             'actual source is in compiler dependency closure')
        source_rows.append(dict(Name=path, Path=row['Source'], Sha256=row['SourceSha256'],
            Object=row['Object'], ObjectSha256=row['ObjectSha256'],
            Dependencies=copy.deepcopy(dependencies)))
    need(set(SOURCE_PATHS[:7]) <= covered, 'all annotated source/header inputs participate in compilation')
    return dict(Name=name, Compiler=copy.deepcopy(compiler), Compilations=compilations,
        CommonSourceInputs=source_rows,
        OwnershipEqualsFreshPredicates=True, AnnotationsEqualsFreshPredicates=(name == 'Attributes'),
        CaptureAndInventoryAuthorityMatched=True, SelectedFinalEffectsProven=False)


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and own and Path(__file__).read_bytes() == own,
         'live bootstrap equals exact executed source buffer')
    path = HERE / 'sources_replay.py'
    raw = path.read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged authenticated-source admission constructor')
    base = load('compiler_experiment_source_admission', path, raw)
    base.__dict__['__executed_source_bytes__'] = raw
    _, replay, state, leaf, helpers, roles = base.prepare(args)
    suite, _, _, _, policy, _, _ = state
    admitted, api = suite.admitted, suite.admitted.replay_api
    sources = {Path(__file__).resolve(): own,
        HERE / 'EXPERIMENTS_REPLAY_CONTRACT.md': (HERE / 'EXPERIMENTS_REPLAY_CONTRACT.md').read_bytes()}
    for relative, pin in VALIDATORS.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed and enrolled experiment bytes')
        need(path not in admitted.buffers or admitted.buffers[path] == raw, 'cannot replace admitted source')
        admitted.buffers[path] = raw
    validators = {name: load('compiler_experiment_' + name, ROOT / relative, sources[ROOT / relative])
                  for name, (relative, _) in VALIDATORS.items()}
    bundles = {}
    admission = api.Admission(admitted.outer_watch)
    roots = [policy['Root']]
    for name in VALIDATORS:
        prefix = name.lower()
        descriptor = dict(Build=str(api.checked_path(getattr(args, prefix + '_build'), directory=True)),
            ReceiptSha256=api.digest(getattr(args, prefix + '_receipt_sha256')),
            ArtifactsSha256=api.digest(getattr(args, prefix + '_artifacts_sha256')))
        bundle = admission.bundle(descriptor)
        validators[name].require_report(bundle['Result'])
        replay.require_physical_closure(bundle['Result'], suite.watch)
        root = bundle['Root']
        need(not root.is_relative_to(suite.output) and not suite.output.is_relative_to(root),
             'output disjoint from compiler experiment')
        need(all(not root.is_relative_to(other) and not other.is_relative_to(root) for other in roots),
             'distinct nonoverlapping experiment and selected-policy roots')
        roots.append(root)
        bundles[name] = bundle
    for path, digest in tuple(admitted.outer_watch.hashes.items()):
        suite.watch.read(path, digest)
    admitted.close()
    return base, replay, state, leaf, helpers, roles, validators, bundles


def require_report(report, expected):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    literals.update(dict.fromkeys(NOCLAIMS, False))
    literals.update(dict.fromkeys(PHASES, True))
    need(type(report) is dict and set(report) == set(literals) | set(EVIDENCE) | {'ClosingFilesVerified'},
         'exact terminal experiment-admission schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal field/' + name)
    for name in EVIDENCE:
        same(report[name], expected[name], 'independently detached experiment evidence/' + name)
    need(type(report['Experiments']) is list and [row['Name'] for row in report['Experiments']]
         == list(VALIDATORS), 'both ordered retained experiments')
    for row in report['Experiments']:
        need(row['Commands']['Count'] == COMMAND_COUNTS[row['Name']]
             and len(row['Commands']['Journals']) == COMMAND_COUNTS[row['Name']],
             'complete per-experiment command bindings')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities)
         and type(report['ClosingFilesVerified']) is int and report['ClosingFilesVerified'] == len(hashes),
         'complete input hash and physical closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, replay, state, leaf, helpers, roles, validators, bundles = prepare(args)
    suite, _, _, _, policy, captures, _ = state
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, Invocation=invoked,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copied = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copied.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        buffers, source_copies = {}, []
        for name, row in roles.items():
            raw = suite.watch.read(Path(row['Path']), row['Sha256'])
            buffers[name] = raw
            captured = 'source-inputs/' + name
            output.put(captured, raw)
            source_copies.append(dict(Name=name, Original=row['Path'],
                Captured=str(output.path / captured), Sha256=sha(raw)))
        facts = leaf.inspect(buffers, helpers)
        experiments = []
        for name, bundle in bundles.items():
            retained = bundle['Result']
            validators[name].require_report(retained)
            compiler = dict(Path=str(suite.tools['gcc']), Sha256=suite.watch.hashes[suite.tools['gcc']])
            joined = join_sources(retained, policy['Result'], facts, roles, name,
                root=bundle['Root'], artifacts=bundle['Artifacts'], compiler=compiler)
            commands = command_bindings(bundle, suite.watch, COMMAND_COUNTS[name])
            for relative in ('results.json', 'artifacts.json', 'commands.json'):
                pin = bundle['Descriptor']['ArtifactsSha256'] if relative == 'artifacts.json' else bundle['Artifacts'][relative]
                output.put('experiments/' + name + '/' + relative,
                           suite.watch.read(bundle['Root'] / relative, pin))
            experiments.append(dict(Name=name, Authority=copy.deepcopy(bundle['Descriptor']),
                Join=joined, Commands=commands, HistoricalRecordsValidated=True))
        evidence = dict(Experiments=experiments, SourceFacts=facts, SourceInputs=copy.deepcopy(roles),
            SourceCopies=source_copies, CapturedSourceBuffers=copied,
            ExecutedValidators=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                                for name, (relative, pin) in VALIDATORS.items()],
            ExecutedPredicates=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                                for name, (relative, pin) in base.HELPERS.items()],
            PolicyAuthority=copy.deepcopy(policy['Descriptor']),
            OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                     if key != 'Result'}, Invocation=copy.deepcopy(invoked))
        suite.admitted.close()
        for bundle in (policy, *bundles.values()):
            replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete joined hash/physical catalog')
        evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        expected = copy.deepcopy(evidence)
        report.update(evidence, Status=PASS, ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58,
            ClosingFilesVerified=len(hashes), **dict.fromkeys(PHASES, True))
        require_report(report, expected)
        output.seal(report)
        suite.admitted.close()
        output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no verdict authority')
            suite.admitted.close()
            output.verify()
        require_report(report, expected)
    except BaseException as error:
        report.update(dict.fromkeys(PHASES, False))
        output.revoke(report, error)
        raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
                 'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
                 'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256',
                 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256',
                 'isolation-build', 'isolation-receipt-sha256', 'isolation-artifacts-sha256',
                 'attributes-build', 'attributes-receipt-sha256', 'attributes-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('experiment replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('experiment replay cannot execute shell commands')):
            run(args, completed=lambda report: print(json.dumps(dict(Status=report['Status'],
                ExperimentsAdmitted=report['ExperimentsAdmitted'],
                RetainedCommandsAuthenticated=report['RetainedCommandsAuthenticated'],
                RequiredCellsSatisfied=report['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    module = load('compiler_experiment_exact_bootstrap', path, raw)
    module.__dict__['__executed_source_bytes__'] = raw
    return module.main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
