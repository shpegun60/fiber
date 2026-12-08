"""Fresh retained dependency, compile-flag, source-copy and slim-IR replay."""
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
LEAF_PINS = {
    'compile_facts.py': 'E34CA4ABBC571658D947591134FB8089FABF4C0A8607DD4206F058910B69467E',
    'slim_ir.py': '35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3',
}
HELPERS = {
    'components': ('tools/fixtures/cm0_final_cell/components.py',
        '16490A20B1A75C5DBD2D21A5FED988C5BD82F4DE919350985B33491CE473A5F7'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py',
        '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
    'native': ('tools/fixtures/classic_final_image/run.py',
        'FBCBA0C4FF480E139ADE401ECFA90822E9EA01A6AB554CEF157036EC9DE7F014'),
    'transport': ('tools/fixtures/cm3_lto_transport/probe.py',
        'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'),
}
PASS = 'CURRENT-CM3-RETAINED-COMPILE-FACTS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_RETAINED_ELEVEN_COMPILE_FACTS_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied',
    'CompilerExperimentsComposed', 'WorkerChainsRecomputed', 'MachineEffectsRecomputed',
    'SelectedFinalImageInspected', 'FreshCompilerExecuted', 'FreshNegativeControlsExecuted',
    'IRSemanticsProved', 'SourceToMachineSemanticProof', 'FullAttributeEquivalence',
    'TransitiveProtection', 'FullABIProof', 'FinalReferenceParity',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('DependencyMembershipRecomputed', 'CompileFlagsRecomputed', 'PrivateSourcesReproduced',
          'SlimIRStructureRecomputed', 'SourceFactsRecomputed', 'InputClosureVerified', 'OutputSealVerified')


def need(value, message):
    if not value:
        raise ValueError('cm3-retained-compiles-replay: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and Path(__file__).read_bytes() == own, 'exact executed caller bytes')
    path = HERE / 'experiments_replay.py'; raw = path.read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged common experiment admission constructor')
    base = load('compiles_experiment_admission', path, raw)
    prepared = base.prepare(args)
    _, _, state, _, _, source_roles, _, bundles = prepared
    suite, _, _, positive, _, captures, _ = state
    sources = {Path(__file__).resolve(): own}
    for name in ('COMPILES_REPLAY_CONTRACT.md', 'COMPILE_FACTS_CONTRACT.md', 'SLIM_IR_CONTRACT.md',
                 'compile_facts.py', 'slim_ir.py'):
        sources[HERE / name] = (HERE / name).read_bytes()
    for name, pin in LEAF_PINS.items():
        need(sha(sources[HERE / name]) == pin, 'exact retained compile predicate/' + name)
    for relative, pin in HELPERS.values():
        path = ROOT / relative; sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled compile source')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no admitted source replacement')
        suite.admitted.buffers[path] = raw
    leaf = load('compiles_fact_predicate', HERE / 'compile_facts.py', sources[HERE / 'compile_facts.py'])
    slim = load('compiles_slim_predicate', HERE / 'slim_ir.py', sources[HERE / 'slim_ir.py'])
    plan = leaf.inputs(bundles, captures['Native']['Result'], source_roles, positive.binding)
    need(plan['Tools'] == {name: dict(Path=str(suite.tools[name]), Sha256=suite.watch.hashes[suite.tools[name]])
                          for name in ('gcc', 'readelf')}, 'independent admitted compiler/readelf identities')
    suite.admitted.close()
    return base, prepared, leaf, slim, plan


def copy_inputs(plan, leaf, read, output):
    excluded = {item['Path'] for item in plan['Tools'].values()}
    unique = {}
    for item in leaf.records(plan):
        need(item['Path'] not in unique or unique[item['Path']] == item['Sha256'], 'unique compile input binding')
        unique[item['Path']] = item['Sha256']
    copies = []
    for index, (path, digest) in enumerate(sorted(unique.items())):
        if path in excluded: continue
        name = 'compile-inputs/%03d-%s' % (index, Path(path).name)
        raw = read(Path(path), digest); need(sha(raw) == digest, 'actual copied compile input bytes')
        output.put(name, raw)
        copies.append(dict(Original=path, Captured=str(output.path / name), Sha256=digest))
    return copies


def require_report(report, expected, base, admission_expected, leaf):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        CompilationsInspected=11, DependencyFilesInspected=22, ReadelfInspections=11,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    literals.update(dict.fromkeys(NOCLAIMS, False)); literals.update(dict.fromkeys(PHASES, True))
    evidence = ('ExperimentAdmission', 'CompileFacts', 'CompileInputs', 'CompileInputCopies',
                'ExecutedReaderBuffers', 'Invocation')
    need(type(report) is dict and set(report) == set(literals) | set(evidence), 'exact terminal compile schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal/' + name)
    for name in evidence:
        need(encoded(report[name]) == encoded(expected[name]), 'independent actual compile evidence/' + name)
    base.require_report(report['ExperimentAdmission'], admission_expected)
    proof = report['CompileFacts']
    for name, value in (('Compilations', 11), ('DependencyFiles', 22), ('ReadelfInspections', 11),
                        ('PrivateSourceGroups', 5), ('RequiredCellsSatisfied', 0)):
        need(type(proof[name]) is int and proof[name] == value, 'fresh literal compile count/' + name)
    need(all(proof[key] is True for key in ('FreshDependencyMembershipRecomputed', 'CompileFlagsRecomputed',
            'PrivateSourceCopiesReproduced', 'SlimIRStructureRecomputed'))
         and proof['UnresolvedAttribution'] == [] and all(proof[key] is False for key in leaf.NONCLAIMS),
         'bounded fresh compile result')
    catalog = [('Isolation', 'isolated')] * 3 + [('Attributes', name) for name in leaf.GROUPS]
    need([(row['Experiment'], row['Group']) for row in proof['Results']] == catalog,
         'eleven fixed compile results')
    hashes = report['ExperimentAdmission']['InputHashes']
    copies = report['CompileInputCopies']
    need(len(copies) == len({row['Original'] for row in copies}), 'distinct original compile copies')
    for row in copies:
        need(hashes.get(row['Original']) == row['Sha256'], 'copied compile input belongs to closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, prepared, leaf, slim, plan = prepare(args)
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
        copies = copy_inputs(plan, leaf, suite.watch.read, output)
        paths = set()
        for item in leaf.records(plan):
            path = Path(item['Path'])
            if path in suite.admitted.buffers:
                need(sha(suite.admitted.buffers[path]) == item['Sha256'], 'same already-enrolled compile source')
            else: paths.add(path)
        with modules['links'].immutable_reader(suite, sorted(paths)) as (_, graph), \
                patch.object(Path, 'read_text', replay.immutable_text):
            helpers = {name: graph.load('compiles_frozen_' + name, ROOT / relative)
                       for name, (relative, _) in HELPERS.items()}
            compiled = leaf.inspect(plan, suite.watch.read, slim_ir=slim, **helpers)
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
        need(set(hashes) == set(identities), 'complete actual compile input closure')
        admission_evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        admission_expected = copy.deepcopy(admission_evidence)
        admission = dict(admission_evidence, Status=base.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
            Scope=base.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
            NativeCommandsExecuted=0, ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58,
            ClosingFilesVerified=len(hashes), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
            **dict.fromkeys(base.NOCLAIMS, False), **dict.fromkeys(base.PHASES, True))
        evidence = dict(ExperimentAdmission=admission, CompileFacts=compiled, CompileInputs=copy.deepcopy(plan),
            CompileInputCopies=copies, ExecutedReaderBuffers=readers, Invocation=copy.deepcopy(invoked))
        expected = copy.deepcopy(evidence)
        report.update(evidence, Status=PASS, CompilationsInspected=11, DependencyFilesInspected=22,
            ReadelfInspections=11, **dict.fromkeys(PHASES, True))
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
        with patch('subprocess.Popen', side_effect=AssertionError('compile replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('compile replay cannot execute shell commands')):
            run(args, completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                CompilationsInspected=row['CompilationsInspected'], DependencyFilesInspected=row['DependencyFilesInspected'],
                RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    return load('compiles_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
