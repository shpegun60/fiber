"""Admit exact captured common sources, then recompute textual predicates."""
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
PASS = 'CURRENT-CM3-AUTHENTICATED-SOURCE-PREDICATES-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_AUTHENTICATED_SOURCE_PREDICATES_ONLY'
BASE_SHA = '98D11A148C252BE53BCD93C09310BC159A8BCB283C1445A5BFB532A47D64B1A5'
LEAF_SHA = 'B3749FC21EEF831D2D461207A6BB927EE36862FDC4434ADB7729775D5A037AB5'
HELPERS = {
    'ownership': ('tools/fixtures/cm0_final_cell/ownership.py',
        'F9971A707BC30FFA7AF0B816570ED476B2965F24369BC7A747C18784E5B0A552'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py',
        '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
}
SOURCE_PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'CpuFreeCommonValidated',
    'GeneratedEffectsValidated', 'AttributeEffectsProven', 'ThreadPlacementProven',
    'ActualProviderProof', 'OriginalTranslationUnitOwnership', 'SelectedFinalImageInspected',
    'RuntimeProviderBindingsValidated', 'SlotIsolationValidated', 'SourceToMachineSemanticProof',
    'FullABIProof', 'FullSemanticABIProof', 'WholeCellSatisfied', 'CompilerExperimentsComposed',
    'NegativeControlsReused', 'CanonicalProtocolValidated', 'FreshFinalCanonicalRootsRecomputed',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('ActualSourceRolesBound', 'TextualCommonSourcePredicatesValidated',
    'SourceAnnotationsValidated', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('SourceFacts', 'SourceInputs', 'SourceCopies', 'CapturedSourceBuffers',
    'ExecutedPredicateBuffers', 'PolicyAuthority', 'OriginalNativeAuthority',
    'Invocation', 'InputHashes', 'InputPhysicalIdentities')


def need(value, message):
    if not value:
        raise ValueError('cm3-authenticated-source-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def executed_source():
    raw = globals().get('__executed_source_bytes__')
    need(type(raw) is bytes and raw and Path(__file__).read_bytes() == raw,
         'live bootstrap equals exact executed source buffer')
    return raw


def source_roles(suite, captures, leaf, *, binding):
    """Derive all paths from the admitted Seed; no source-root override."""
    need(type(leaf.SOURCE_PATHS) is tuple and leaf.SOURCE_PATHS == SOURCE_PATHS,
         'fixed independent source-role catalog')
    root, artifacts = suite.base / 'source', suite.bundle['Artifacts']
    roles = {name: binding(str(root / name), artifacts['source/' + name]) for name in SOURCE_PATHS}
    native = captures['Native']['Result']['Sources']
    need(type(native) is list and len(native) == 9, 'complete actual native source providers')
    for index, name in enumerate(SOURCE_PATHS[:3]):
        need(roles[name] == dict(Path=native[index]['Source'], Sha256=native[index]['SourceSha256']),
             'source role is actual consumed common source/' + name)
    need(len({row['Path'].casefold() for row in roles.values()}) == 8, 'eight distinct source paths')
    return roles


def prepare(args):
    own = executed_source()
    path = HERE / 'bindings_replay.py'
    raw = path.read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged capture/policy admission source')
    base = load('source_predicate_binding_admission', path, raw)
    base.__dict__['__executed_source_bytes__'] = raw
    replay, state, _, _, _ = base.prepare(args)
    suite, modules, policy, positive, bundle, captures, _ = state
    raw = (HERE / 'final_sources.py').read_bytes()
    need(sha(raw) == LEAF_SHA, 'exact source-predicate adapter')
    sources = {Path(__file__).resolve(): own, HERE / 'final_sources.py': raw,
        HERE / 'FINAL_SOURCES_CONTRACT.md': (HERE / 'FINAL_SOURCES_CONTRACT.md').read_bytes(),
        HERE / 'SOURCES_REPLAY_CONTRACT.md': (HERE / 'SOURCES_REPLAY_CONTRACT.md').read_bytes()}
    for relative, pin in HELPERS.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed and enrolled source-predicate bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw,
             'cannot replace admitted source buffer')
        suite.admitted.buffers[path] = raw
    leaf = load('admitted_source_predicate_leaf', HERE / 'final_sources.py', sources[HERE / 'final_sources.py'])
    helpers = {name: load('admitted_source_predicate_' + name, ROOT / row[0], sources[ROOT / row[0]])
               for name, row in HELPERS.items()}
    roles = source_roles(suite, captures, leaf, binding=positive.binding)
    identities = set()
    for row in roles.values():
        path = Path(row['Path'])
        need(path in suite.admitted.outer_watch.hashes, 'source is independently Seed-owned')
        suite.watch.read(path, row['Sha256'])
        info = path.stat()
        identities.add((info.st_dev, info.st_ino))
    need(len(identities) == 8, 'eight distinct physical source/header/manifest inputs')
    suite.admitted.close()
    return base, replay, state, leaf, helpers, roles


def require_report(report, leaf, expected):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, SourceFilesInspected=8)
    literals.update(dict.fromkeys(NOCLAIMS, False))
    literals.update(dict.fromkeys(PHASES, True))
    need(type(report) is dict and set(report) == set(literals) | set(EVIDENCE) | {'ClosingFilesVerified'},
         'exact terminal source receipt schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal source field/' + name)
    for field in EVIDENCE:
        need(encoded(report[field]) == encoded(expected[field]),
             'exact independently detached source evidence/' + field)
    roles, facts = report['SourceInputs'], report['SourceFacts']
    need(type(roles) is dict and set(roles) == set(SOURCE_PATHS) and facts['SourcePaths'] == list(SOURCE_PATHS)
         and facts['Scope'] == leaf.SCOPE and facts['Status'] == 'PASS' and facts['SourceFactsOnly'] is True,
         'complete fixed actual source facts')
    need(facts['TextualCommonSourcePredicatesValidated'] is True and facts['SourceAnnotationsValidated'] is True
         and type(facts['RequiredCellsSatisfied']) is int and facts['RequiredCellsSatisfied'] == 0
         and all(facts[name] is False for name in leaf.NONCLAIMS), 'source-only leaf boundaries')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities)
         and type(report['ClosingFilesVerified']) is int and report['ClosingFilesVerified'] == len(hashes),
         'complete input hash/physical source closure')
    copies = report['SourceCopies']
    need(type(copies) is list and [row['Name'] for row in copies] == list(SOURCE_PATHS)
         and len({row['Original'] for row in copies}) == len({row['Captured'] for row in copies}) == 8,
         'complete distinct eight source copies')
    for row in copies:
        need(roles[row['Name']] == dict(Path=row['Original'], Sha256=row['Sha256'])
             and facts['SourceHashes'][row['Name']] == row['Sha256'] == hashes.get(row['Original']),
             'actual source copy/hash belongs to fixed role')
    executed = report['ExecutedPredicateBuffers']
    need(type(executed) is list and [row['Name'] for row in executed] == list(HELPERS),
         'both actual predicate source buffers')
    for row in executed:
        relative, pin = HELPERS[row['Name']]
        need(row['Path'] == str(ROOT / relative) and row['Sha256'] == pin == hashes.get(row['Path']),
             'executed predicate bytes match pins and actual input closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    _, replay, state, leaf, helpers, roles = prepare(args)
    suite, modules, policy, positive, bundle, captures, _ = state
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, Invocation=invoked, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
        OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                 if key != 'Result'})
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        buffers, source_copies = {}, []
        for name, row in roles.items():
            raw = suite.watch.read(Path(row['Path']), row['Sha256'])
            buffers[name] = raw
            captured = 'source-inputs/' + name
            output.put(captured, raw)
            source_copies.append(dict(Name=name, Original=row['Path'],
                Captured=str(output.path / captured), Sha256=sha(raw)))
        facts = leaf.inspect(buffers, helpers)
        executed = [dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                    for name, (relative, pin) in HELPERS.items()]
        expected = dict(SourceFacts=copy.deepcopy(facts), SourceInputs=copy.deepcopy(roles),
            SourceCopies=copy.deepcopy(source_copies), CapturedSourceBuffers=copy.deepcopy(copies),
            ExecutedPredicateBuffers=copy.deepcopy(executed), Invocation=copy.deepcopy(invoked),
            PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
            OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                     if key != 'Result'})
        suite.admitted.close()
        replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete source predicate hash/physical bindings')
        report.update(Status=PASS, SourceFilesInspected=8, SourceFacts=facts, SourceInputs=copy.deepcopy(roles),
            SourceCopies=source_copies, CapturedSourceBuffers=copies, ExecutedPredicateBuffers=executed,
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())},
            ClosingFilesVerified=len(hashes), **dict.fromkeys(PHASES, True))
        expected['InputHashes'] = {str(path): digest for path, digest in sorted(hashes.items())}
        expected['InputPhysicalIdentities'] = {str(path): list(value) for path, value in sorted(identities.items())}
        require_report(report, leaf, expected)
        output.seal(report)
        suite.admitted.close()
        output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no source-verdict authority')
            suite.admitted.close()
            output.verify()
        require_report(report, leaf, expected)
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
                 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('source replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('source replay cannot execute shell commands')):
            def completed(report):
                print(json.dumps(dict(Status=report['Status'], SourceFilesInspected=report['SourceFilesInspected'],
                    RequiredCellsSatisfied=report['RequiredCellsSatisfied']), sort_keys=True), flush=True)
            run(args, completed=completed)
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    module = load('source_predicate_bootstrapped_runtime', path, raw)
    module.__dict__['__executed_source_bytes__'] = raw
    return module.main()


if __name__ == '__main__':
    sys.exit(bootstrap())
