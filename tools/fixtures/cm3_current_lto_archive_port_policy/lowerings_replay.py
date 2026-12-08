"""Freshly inspect retained common hostile-LTO machines, without compiling."""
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
BASE_SHA = '0F12E6E8917EFC34BC954B9E060395ACFC728FC303A5BB89C2F17E1D24192053'
LEAF_SHA = 'C64ACB654E3DDD14B509AE1448B94A8F9CA0D4831D7B2B3C0FCF1B1B50E0094E'
PASS = 'CURRENT-CM3-RETAINED-COMMON-LOWERING-EFFECTS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_RETAINED_TWELVE_COMMON_MACHINE_EFFECTS_ONLY'
HELPERS = {
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py',
        '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
    'utils': ('tools/fixtures/cm3_lto_attributes/runner.py',
        '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A'),
}
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'CompilerExperimentsComposed',
    'WorkerExecutionRecomputed', 'WorkerOptionsRecomputed', 'DependenciesRecomputed', 'HostileFlagsRecomputed',
    'SelectedFinalImageInspected', 'FreshCompilerExecuted', 'FreshNegativeControlsExecuted',
    'FullAttributeEquivalence', 'TransitiveProtection', 'SourceToMachineSemanticProof', 'FullABIProof',
    'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('RetainedMachineEffectsRecomputed', 'RetainedCleanPredicatesReexecuted',
    'SourceFactsRecomputed', 'InputClosureVerified', 'OutputSealVerified')


def need(value, message):
    if not value:
        raise ValueError('cm3-common-lowerings-replay: ' + message)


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
    need(type(own) is bytes and own and Path(__file__).read_bytes() == own, 'exact executed caller bytes')
    raw = (HERE / 'experiments_replay.py').read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged retained experiment admission')
    base = load('lowerings_experiment_admission', HERE / 'experiments_replay.py', raw)
    prepared = base.prepare(args)
    _, _, state, _, _, _, _, bundles = prepared
    suite, _, _, positive, _, _, _ = state
    sources = {Path(__file__).resolve(): own}
    for name in ('LOWERINGS_REPLAY_CONTRACT.md', 'LOWERING_EFFECTS_CONTRACT.md', 'lowering_effects.py'):
        sources[HERE / name] = (HERE / name).read_bytes()
    need(sha(sources[HERE / 'lowering_effects.py']) == LEAF_SHA, 'exact retained machine effect predicate')
    for relative, pin in HELPERS.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled lowering source')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no admitted source replacement')
        suite.admitted.buffers[path] = raw
    leaf = load('lowerings_machine_effects', HERE / 'lowering_effects.py', sources[HERE / 'lowering_effects.py'])
    plans = leaf.inputs(bundles['Attributes'], positive.binding)
    rows = [row[role] for row in plans for role in ('Object', 'Worker')]
    need(len(rows) == len({row['Path'].casefold() for row in rows}) == 12, 'twelve distinct actual retained machines')
    identities = set()
    for row in rows:
        path = Path(row['Path'])
        need(path in suite.admitted.outer_watch.hashes, 'retained machine independently admitted')
        suite.watch.read(path, row['Sha256'])
        info = path.stat(); identities.add((info.st_dev, info.st_ino))
    need(len(identities) == 12, 'twelve distinct physical retained machines')
    suite.admitted.close()
    return base, prepared, leaf, plans


def require_report(report, expected, base, admission_expected, leaf):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        MachineImagesInspected=12, CleanPredicateRejects=8, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    literals.update(dict.fromkeys(NOCLAIMS, False)); literals.update(dict.fromkeys(PHASES, True))
    evidence = ('ExperimentAdmission', 'LoweringEffects', 'LoweringInputs', 'MachineCopies',
                'ExecutedReaderBuffers', 'Invocation')
    need(type(report) is dict and set(report) == set(literals) | set(evidence), 'exact terminal lowering schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal field/' + name)
    for name in evidence:
        need(encoded(report[name]) == encoded(expected[name]), 'independent actual lowering evidence/' + name)
    base.require_report(report['ExperimentAdmission'], admission_expected)
    effects = report['LoweringEffects']
    need(effects['FreshEffectsRecomputed'] is True and type(effects['MachineCount']) is int
         and effects['MachineCount'] == 12 and type(effects['CleanPredicateRejects']) is int
         and effects['CleanPredicateRejects'] == 8 and effects['UnresolvedAttribution'] == []
         and type(effects['RequiredCellsSatisfied']) is int and effects['RequiredCellsSatisfied'] == 0
         and [row['Group'] for row in effects['Results']] == list(leaf.GROUPS)
         and all(effects[name] is False for name in leaf.NONCLAIMS), 'bounded fresh twelve-machine effect result')
    plans = report['LoweringInputs']
    expected_copies = [(row['Group'], role, row[role]) for row in plans for role in ('Object', 'Worker')]
    copies = report['MachineCopies']
    need(len(copies) == len(expected_copies) == 12, 'twelve actual copied effect inputs')
    hashes = report['ExperimentAdmission']['InputHashes']
    for copied, (group, role, binding) in zip(copies, expected_copies):
        need(copied['Group'] == group and copied['Role'] == role
             and copied['Original'] == binding['Path'] and copied['Sha256'] == binding['Sha256']
             and hashes.get(binding['Path']) == binding['Sha256'], 'actual effect role/copy/hash join')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, prepared, leaf, plans = prepare(args)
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
        machine_copies, paths = [], []
        for row in plans:
            for role in ('Object', 'Worker'):
                binding = row[role]; path = Path(binding['Path']); paths.append(path)
                captured = 'machines/' + row['Group'] + '-' + role + '.o'
                output.put(captured, suite.watch.read(path, binding['Sha256']))
                machine_copies.append(dict(Group=row['Group'], Role=role, Original=str(path),
                    Captured=str(output.path / captured), Sha256=binding['Sha256']))
        with modules['links'].immutable_reader(suite, paths) as (core, graph):
            helpers = {name: graph.load('lowering_effect_' + name, ROOT / relative)
                       for name, (relative, _) in HELPERS.items()}
            images = {str(path): core._ELF(path, 'ET_REL') for path in paths}
            effects = leaf.inspect(plans, images, core, helpers['attributes'], helpers['utils'])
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
        need(set(hashes) == set(identities), 'complete actual lowering input closure')
        admission_evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        admission_expected = copy.deepcopy(admission_evidence)
        admission = dict(admission_evidence, Status=base.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
            Scope=base.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
            NativeCommandsExecuted=0, ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58,
            ClosingFilesVerified=len(hashes), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
            **dict.fromkeys(base.NOCLAIMS, False), **dict.fromkeys(base.PHASES, True))
        evidence = dict(ExperimentAdmission=admission, LoweringEffects=effects, LoweringInputs=copy.deepcopy(plans),
            MachineCopies=machine_copies, ExecutedReaderBuffers=readers, Invocation=copy.deepcopy(invoked))
        expected = copy.deepcopy(evidence)
        report.update(evidence, Status=PASS, MachineImagesInspected=12, CleanPredicateRejects=8, **dict.fromkeys(PHASES, True))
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
        with patch('subprocess.Popen', side_effect=AssertionError('lowering replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('lowering replay cannot execute shell commands')):
            run(args, completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                MachineImagesInspected=row['MachineImagesInspected'], CleanPredicateRejects=row['CleanPredicateRejects'],
                RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    return load('lowerings_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
