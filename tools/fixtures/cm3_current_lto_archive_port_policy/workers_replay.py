"""Fresh retained WPA/LTRANS/assembler-chain parsing without compilation."""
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
BASE_SHA = 'F9DB6E53DD6DEE760701CAC652247F0035543115659A36902B7A9AC2C1985377'
LEAF_SHA = '8676C261DCFFF35BC3E6858899068C4B214716C3DC5FBB04124661F74DBE7C9A'
PASS = 'CURRENT-CM3-RETAINED-WORKER-CHAINS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_RETAINED_COMPILER_REPORTED_WORKER_CHAINS_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied',
    'CompilerExperimentsComposed', 'DependenciesRecomputed', 'SlimIRRecomputed',
    'MachineEffectsRecomputed', 'SelectedFinalImageInspected', 'FreshCompilerExecuted',
    'FreshNegativeControlsExecuted', 'OsProcessTraceVerified', 'FullAttributeEquivalence',
    'TransitiveProtection', 'SourceToMachineSemanticProof', 'FullABIProof',
    'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('WorkerChainsRecomputed', 'WorkerOptionsRecomputed', 'SpecsAdaptationRecomputed',
          'SourceFactsRecomputed', 'InputClosureVerified', 'OutputSealVerified')


def need(value, message):
    if not value:
        raise ValueError('cm3-retained-workers-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and Path(__file__).read_bytes() == own, 'exact executed caller bytes')
    path = HERE / 'lowerings_replay.py'; raw = path.read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged lowering admission constructor')
    inherited = load('workers_lowering_admission', path, raw)
    base, prepared, _, _ = inherited.prepare(args)
    _, _, state, _, _, _, _, bundles = prepared
    suite, _, _, positive, _, captures, _ = state
    sources = {Path(__file__).resolve(): own}
    for name in ('WORKERS_REPLAY_CONTRACT.md', 'WORKER_CHAINS_CONTRACT.md', 'worker_chains.py'):
        sources[HERE / name] = (HERE / name).read_bytes()
    need(sha(sources[HERE / 'worker_chains.py']) == LEAF_SHA, 'exact retained worker predicate')
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled worker source')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no source replacement')
        suite.admitted.buffers[path] = raw
    leaf = load('workers_chain_predicate', HERE / 'worker_chains.py', sources[HERE / 'worker_chains.py'])
    plan = leaf.inputs(bundles['Attributes'], captures['Native']['Result'], positive.binding)
    need(plan['Workers'] == {name: captures['Native']['Result']['ResolvedWorkers'][name]
                            for name in ('lto1', 'as')}, 'independent native worker catalog')
    suite.admitted.close()
    return inherited, base, prepared, leaf, plan


def copy_inputs(plan, read, output):
    records = [plan[key] for key in ('Specs', 'OriginalSpecs', 'DumpSpecs')]
    for row in plan['Plans']: records += row['Inputs'] + row['Files'] + list(row['Streams'].values())
    unique = {}
    for item in records:
        need(item['Path'] not in unique or unique[item['Path']] == item['Sha256'], 'unique copied worker binding')
        unique[item['Path']] = item['Sha256']
    copies = []
    for index, (path, digest) in enumerate(sorted(unique.items())):
        name = 'worker-inputs/%03d-%s' % (index, Path(path).name)
        raw = read(Path(path), digest); need(sha(raw) == digest, 'actual copied worker bytes')
        output.put(name, raw)
        copies.append(dict(Original=path, Captured=str(output.path / name), Sha256=digest))
    return copies


def require_report(report, expected, base, admission_expected, leaf):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        WorkerChainsInspected=6, CompilerReportedWorkerInvocations=12, AssemblerInvocations=6,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    literals.update(dict.fromkeys(NOCLAIMS, False)); literals.update(dict.fromkeys(PHASES, True))
    evidence = ('ExperimentAdmission', 'WorkerChains', 'WorkerInputs', 'WorkerInputCopies',
                'ExecutedReaderBuffers', 'Invocation')
    need(type(report) is dict and set(report) == set(literals) | set(evidence), 'exact terminal schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal/' + name)
    for name in evidence:
        need(encoded(report[name]) == encoded(expected[name]), 'independent actual evidence/' + name)
    base.require_report(report['ExperimentAdmission'], admission_expected)
    proof = report['WorkerChains']
    need(proof['FreshWorkerOptionsRecomputed'] is True and proof['CompilerReportedExecutionRecomputed'] is True
         and proof['SpecsAdaptationRecomputed'] is True and type(proof['WorkerChains']) is int
         and proof['WorkerChains'] == 6 and type(proof['WorkerInvocations']) is int and proof['WorkerInvocations'] == 12
         and type(proof['AssemblerInvocations']) is int and proof['AssemblerInvocations'] == 6
         and type(proof['RequiredCellsSatisfied']) is int and proof['RequiredCellsSatisfied'] == 0
         and proof['UnresolvedAttribution'] == [] and all(proof[key] is False for key in leaf.NONCLAIMS)
         and [row['Group'] for row in proof['Results']] == list(leaf.GROUPS), 'bounded fresh worker result')
    hashes = report['ExperimentAdmission']['InputHashes']
    need(len(report['WorkerInputCopies']) == len({row['Original'] for row in report['WorkerInputCopies']}),
         'distinct original worker copies')
    for row in report['WorkerInputCopies']:
        need(hashes.get(row['Original']) == row['Sha256'], 'copied worker source belongs to closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    inherited, base, prepared, leaf, plan = prepare(args)
    source_api, replay, state, source_leaf, source_helpers, source_roles, validators, bundles = prepared
    suite, modules, _, _, policy, captures, _ = state
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=invoked)
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        captured_sources = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name); output.put(name, raw)
            captured_sources.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        buffers, source_copies = {}, []
        for name, binding in source_roles.items():
            raw = suite.watch.read(Path(binding['Path']), binding['Sha256']); buffers[name] = raw
            captured = 'source-inputs/' + name; output.put(captured, raw)
            source_copies.append(dict(Name=name, Original=binding['Path'], Captured=str(output.path / captured), Sha256=sha(raw)))
        facts = source_leaf.inspect(buffers, source_helpers)
        experiments = []
        for name, bundle in bundles.items():
            retained = bundle['Result']; validators[name].require_report(retained)
            compiler = dict(Path=str(suite.tools['gcc']), Sha256=suite.watch.hashes[suite.tools['gcc']])
            joined = base.join_sources(retained, policy['Result'], facts, source_roles, name,
                root=bundle['Root'], artifacts=bundle['Artifacts'], compiler=compiler)
            commands = base.command_bindings(bundle, suite.watch, base.COMMAND_COUNTS[name])
            for relative in ('results.json', 'artifacts.json', 'commands.json'):
                digest = bundle['Descriptor']['ArtifactsSha256'] if relative == 'artifacts.json' else bundle['Artifacts'][relative]
                output.put('experiments/' + name + '/' + relative, suite.watch.read(bundle['Root'] / relative, digest))
            experiments.append(dict(Name=name, Authority=copy.deepcopy(bundle['Descriptor']), Join=joined,
                Commands=commands, HistoricalRecordsValidated=True))
        copies = copy_inputs(plan, suite.watch.read, output)
        paths = sorted({Path(row['Original']) for row in copies}
                       | {Path(row['Path']) for row in plan['Workers'].values()})
        with modules['links'].immutable_reader(suite, paths) as (_, graph):
            helpers = {name: graph.load('workers_frozen_' + name, ROOT / relative)
                       for name, (relative, _) in inherited.HELPERS.items()}
            chains = leaf.inspect(plan, suite.watch.read, helpers['utils'], helpers['attributes'],
                checked_path=suite.api.checked_path, stable_path=suite.admitted.base.stable,
                require_elf32le=suite.transport.require_elf32le)
            readers = copy.deepcopy(graph.executed)
        admission_evidence = dict(Experiments=experiments, SourceFacts=facts, SourceInputs=copy.deepcopy(source_roles),
            SourceCopies=source_copies, CapturedSourceBuffers=captured_sources,
            ExecutedValidators=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                                for name, (relative, pin) in base.VALIDATORS.items()],
            ExecutedPredicates=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                                for name, (relative, pin) in source_api.HELPERS.items()],
            PolicyAuthority=copy.deepcopy(policy['Descriptor']),
            OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items() if key != 'Result'},
            Invocation=copy.deepcopy(invoked))
        suite.admitted.close()
        for bundle in (policy, *bundles.values()): replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete actual input closure')
        admission_evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        admission_expected = copy.deepcopy(admission_evidence)
        admission = dict(admission_evidence, Status=base.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
            Scope=base.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
            NativeCommandsExecuted=0, ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58,
            ClosingFilesVerified=len(hashes), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
            **dict.fromkeys(base.NOCLAIMS, False), **dict.fromkeys(base.PHASES, True))
        evidence = dict(ExperimentAdmission=admission, WorkerChains=chains, WorkerInputs=copy.deepcopy(plan),
            WorkerInputCopies=copies, ExecutedReaderBuffers=readers, Invocation=copy.deepcopy(invoked))
        expected = copy.deepcopy(evidence)
        report.update(evidence, Status=PASS, WorkerChainsInspected=6, CompilerReportedWorkerInvocations=12,
            AssemblerInvocations=6, **dict.fromkeys(PHASES, True))
        require_report(report, expected, base, admission_expected, leaf)
        output.seal(report); suite.admitted.close(); output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'callback has no verdict authority')
            suite.admitted.close(); output.verify()
        require_report(report, expected, base, admission_expected, leaf)
    except BaseException as error:
        report.update(dict.fromkeys(PHASES, False)); output.revoke(report, error)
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
        with patch('subprocess.Popen', side_effect=AssertionError('worker replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('worker replay cannot execute shell commands')):
            run(args, completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                WorkerChainsInspected=row['WorkerChainsInspected'],
                CompilerReportedWorkerInvocations=row['CompilerReportedWorkerInvocations'],
                RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    return load('workers_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
