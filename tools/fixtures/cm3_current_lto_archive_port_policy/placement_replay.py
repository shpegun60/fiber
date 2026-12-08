"""Join fresh source annotations to actual selected-final Thread placements."""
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
PASS = 'CURRENT-CM3-SELECTED-FINAL-THREAD-PLACEMENT-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_SOURCE_THREAD_PLACEMENT_ONLY'
BASE_SHA = '08FAF95AD6F59C49F33295525024D9ACD67F733674198727CBF4AC4564D7A440'
SOURCE_ADMISSION_SHA = '5089AF8DDF15CCDBA69BE12EF327F05BBBFAD3C2BACC83C3D0326B6FDFE17F53'
SOURCE_LEAF_SHA = 'B3749FC21EEF831D2D461207A6BB927EE36862FDC4434ADB7729775D5A037AB5'
THREAD_LEAF_SHA = '2B18978385BE841B4ACEB73BF3F8522A718866455B525C005B9A92E87368E277'
SOURCE_HELPERS = {
    'ownership': ('tools/fixtures/cm0_final_cell/ownership.py',
        'F9971A707BC30FFA7AF0B816570ED476B2965F24369BC7A747C18784E5B0A552'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py',
        '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
}
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied',
    'CpuFreeCommonCompilationReused', 'CompilerExperimentsComposed', 'AttributeEffectsProven',
    'CompleteHandlerBodiesValidated', 'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof',
    'FullABIProof', 'FullSemanticABIProof', 'TypedABIProof', 'OriginalTranslationUnitOwnership',
    'SourceToMachineSemanticProof', 'OrdinaryTwinInspected', 'LoadTwinEqualityProven',
    'ReferenceSlotIsolationProven', 'ReferenceBindingsInspected', 'NegativeControlsReused',
    'FreshNegativeControlsExecuted', 'ArchiveExtractionQualified', 'FinalReferenceParity',
    'FullInstructionSemantics', 'OtherGeneratedBodiesProven', 'HostedCIQualified',
    'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('OwnFinalInputsBound', 'FreshBindingsRecomputed', 'SlotIsolationValidated',
    'SameFinalBindingOriginsValidated', 'CanonicalProtocolValidated', 'ExactAttributeTransferValidated',
    'SourceFactsRecomputed', 'ThreadPlacementJoined', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Replay', 'Bindings', 'RootBindingJoin', 'Isolation', 'ThreadPlacement',
    'SourceFacts', 'SourceInputs', 'SourceCopies', 'AttributeProducers', 'AttributeOriginals',
    'SlotInputs', 'BinaryInputs', 'CapturedSourceBuffers', 'ExecutedReaderBuffers',
    'ExecutedSourcePredicates', 'InputHashes', 'InputPhysicalIdentities',
    'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-thread-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and own and Path(__file__).read_bytes() == own,
         'live bootstrap equals exact executed source buffer')
    raw = (HERE / 'isolation_replay.py').read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged same-final isolation admission')
    base = load('placement_isolation_admission', HERE / 'isolation_replay.py', raw)
    base.__dict__['__executed_source_bytes__'] = raw
    prepared = base.prepare(args)
    _, _, state, _, _, _, _, _ = prepared
    suite, _, _, positive, _, captures, binary_roles = state
    sources = {Path(__file__).resolve(): own,
        HERE / 'PLACEMENT_REPLAY_CONTRACT.md': (HERE / 'PLACEMENT_REPLAY_CONTRACT.md').read_bytes(),
        HERE / 'FINAL_THREAD_PLACEMENT_CONTRACT.md': (HERE / 'FINAL_THREAD_PLACEMENT_CONTRACT.md').read_bytes()}
    for name, pin in (('sources_replay.py', SOURCE_ADMISSION_SHA), ('final_sources.py', SOURCE_LEAF_SHA),
                      ('final_thread_placement.py', THREAD_LEAF_SHA)):
        path = HERE / name
        raw = path.read_bytes()
        need(sha(raw) == pin, 'exact source/Thread helper/' + name)
        sources[path] = raw
    for relative, pin in SOURCE_HELPERS.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled placement source bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw,
             'cannot replace admitted source buffer')
        suite.admitted.buffers[path] = raw
    source_api = load('placement_source_roles', HERE / 'sources_replay.py', sources[HERE / 'sources_replay.py'])
    source_leaf = load('placement_source_predicates', HERE / 'final_sources.py', sources[HERE / 'final_sources.py'])
    thread_leaf = load('placement_thread_join', HERE / 'final_thread_placement.py', sources[HERE / 'final_thread_placement.py'])
    helpers = {name: load('placement_source_' + name, ROOT / relative, sources[ROOT / relative])
               for name, (relative, _) in SOURCE_HELPERS.items()}
    roles = source_api.source_roles(suite, captures, source_leaf, binding=positive.binding)
    combined = [row for side in binary_roles.values() for row in side.values()]
    combined.extend(prepared[4].values())
    combined.extend(prepared[7].values())
    combined.extend(roles.values())
    need(len(combined) == len({row['Path'].casefold() for row in combined}) == 26,
         'twenty-six distinct actual binary/source reader roles')
    identities = set()
    for row in combined:
        path = Path(row['Path'])
        need(path in suite.admitted.outer_watch.hashes, 'actual source role independently Seed-owned')
        suite.watch.read(path, row['Sha256'])
        info = path.stat()
        identities.add((info.st_dev, info.st_ino))
    need(len(identities) == 26, 'twenty-six distinct physical binary/source readers')
    suite.admitted.close()
    return base, prepared, source_leaf, thread_leaf, helpers, roles


def require_report(report, expected, thread_leaf, binding_validator, slot_validator):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        ReadFiles=26, ReadBinaryFiles=18, ReadSourceFiles=8, ReadProducerFiles=6,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    literals.update(dict.fromkeys(NOCLAIMS, False))
    literals.update(dict.fromkeys(PHASES, True))
    need(type(report) is dict and set(report) == set(literals) | set(EVIDENCE) | {'ClosingFilesVerified'},
         'exact terminal Thread-placement schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal field/' + name)
    for name in EVIDENCE:
        need(encoded(report[name]) == encoded(expected[name]), 'independently detached placement evidence/' + name)
    binding, slot = report['Bindings']['BindingProof'], report['Isolation']['SlotProof']
    need(binding_validator.require_proof(binding, emit_relocs=True) is binding, 'unchanged actual binding validator')
    need(slot_validator.require_slot_result(slot) is None, 'unchanged actual slot validator')
    actual = thread_leaf.inspect(report['SourceFacts'], binding, slot)
    need(encoded(actual) == encoded(report['ThreadPlacement']) and actual['ThreadPlacementJoined'] is True,
         'fresh terminal three-origin annotation/placement join')
    need(type(actual['Origins']) is list and len(actual['Origins']) == 3
         and type(actual['SourceAnnotationAnchors']) is list and len(actual['SourceAnnotationAnchors']) == 6,
         'three origins and six declaration/definition anchors')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities)
         and type(report['ClosingFilesVerified']) is int and report['ClosingFilesVerified'] == len(hashes),
         'complete placement input hash/physical closure')
    need(len(report['BinaryInputs']) == 18 and len(report['SourceCopies']) == 8,
         'complete actual binary and source copies')
    copies = report['BinaryInputs'] + report['SourceCopies']
    need(len({row['Original'] for row in copies}) == len({row['Captured'] for row in copies}) == 26,
         'twenty-six distinct original/captured role copies')
    binary_roles = dict(expected['Roles'], AttributeOriginals=report['AttributeOriginals'],
                        SlotInputs=report['SlotInputs'])
    for row in report['BinaryInputs']:
        need(binary_roles[row['Group']][row['Role']] == dict(Path=row['Original'], Sha256=row['Sha256'])
             and hashes.get(row['Original']) == row['Sha256'], 'actual binary role/copy/hash binding')
    for row in report['SourceCopies']:
        need(report['SourceInputs'][row['Name']] == dict(Path=row['Original'], Sha256=row['Sha256'])
             and hashes.get(row['Original']) == row['Sha256']
             and report['SourceFacts']['SourceHashes'][row['Name']] == row['Sha256'],
             'actual source copy/role/predicate identity')
    native = expected['Roles']['Native']
    for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('LinkMapSha256', 'LinkMap')):
        need(actual[field] == binding[field] == slot[field] == native[role]['Sha256'],
             'same actual Thread image/' + role)


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, prepared, source_leaf, thread_leaf, source_helpers, source_roles = prepare(args)
    binding_api, replay, state, binding_leaf, originals, producers, slot_leaf, slot_inputs = prepared
    suite, modules, policy, positive, bundle, captures, roles = state
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        Invocation=invoked, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        buffers, source_copies = {}, []
        for name, row in source_roles.items():
            raw = suite.watch.read(Path(row['Path']), row['Sha256'])
            buffers[name] = raw
            captured = 'source-inputs/' + name
            output.put(captured, raw)
            source_copies.append(dict(Name=name, Original=row['Path'],
                Captured=str(output.path / captured), Sha256=row['Sha256']))
        facts = source_leaf.inspect(buffers, source_helpers)
        binary_copies, paths = [], []
        for group, rows in list(roles.items()) + [('AttributeOriginals', originals), ('SlotInputs', slot_inputs)]:
            for role, row in rows.items():
                path = Path(row['Path'])
                paths.append(path)
                name = 'binary-inputs/' + group + '-' + role + path.suffix
                output.put(name, suite.watch.read(path, row['Sha256']))
                binary_copies.append(dict(Group=group, Role=role, Original=str(path),
                    Captured=str(output.path / name), Sha256=row['Sha256']))
        for producer in producers:
            for kind, row in producer['Files'].items():
                output.put('producer-inputs/' + producer['Role'] + '-' + kind,
                    suite.watch.read(Path(row['Path']), row['Sha256']))
        master, ledger = suite.admitted.master, suite.admitted.policy
        output.put('ledgers/MasterLedger.md', master)
        output.put('ledgers/PolicyLedger.md', ledger)
        with modules['links'].immutable_reader(suite, paths) as (core, graph), \
                patch.object(Path, 'read_text', replay.immutable_text):
            root_helpers = {name: graph.load('placement_root_' + name, ROOT / row[0])
                            for name, row in replay.HELPERS.items()}
            binding_helpers = {name: graph.load('placement_binding_' + name, ROOT / row[0])
                               for name, row in binding_api.HELPERS.items()}
            slot_helpers = {name: graph.load('placement_slot_' + name, ROOT / row[0])
                            for name, row in base.HELPERS.items()}
            roots = positive.inspect(core, lambda path: Path(path).read_bytes(), bundle['Result'],
                captures, root_helpers, master, ledger, require_policy=policy.require_report)
            native = {role: Path(row['Path']) for role, row in roles['Native'].items()}
            image = core.FinalImage(native['Machine'], native['Final'], native['Disassembly'],
                provider_objects={str(native['Machine']): native['Machine'], str(native['Startup']): native['Startup']},
                link_map=native['LinkMap'], float_abi='soft')
            original_elfs = dict(Machine=core._ELF(Path(originals['OriginalMachine']['Path']), 'ET_REL'),
                                 Final=core._ELF(Path(originals['OriginalFinal']['Path']), 'ET_EXEC'))
            texts = {role: Path(originals[role + 'Attributes']['Path']).read_bytes() for role in ('Machine', 'Final')}
            bindings = binding_leaf.inspect(image, core, original_elfs, texts, binding_helpers)
            joined = binding_leaf.join_origins(roots['TransportRoots']['Native'], bindings['BindingProof'])
            source, assembly = (Path(slot_inputs[role]['Path']).read_bytes()
                                for role in ('PortSource', 'GeneratedAssembly'))
            isolation = slot_leaf.inspect(source, assembly, image, core, bindings['BindingProof'], slot_helpers)
            placement = thread_leaf.inspect(facts, bindings['BindingProof'], isolation['SlotProof'])
            evidence = dict(Replay=roots, Bindings=bindings, RootBindingJoin=joined, Isolation=isolation,
                ThreadPlacement=placement, SourceFacts=facts, SourceInputs=copy.deepcopy(source_roles),
                SourceCopies=source_copies, AttributeProducers=copy.deepcopy(producers),
                AttributeOriginals=copy.deepcopy(originals), SlotInputs=copy.deepcopy(slot_inputs),
                BinaryInputs=binary_copies, CapturedSourceBuffers=copies,
                ExecutedReaderBuffers=copy.deepcopy(graph.executed),
                ExecutedSourcePredicates=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                    for name, (relative, pin) in SOURCE_HELPERS.items()], Invocation=copy.deepcopy(invoked),
                PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
                OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                         if key != 'Result'})
        suite.admitted.close()
        replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete Thread-placement hash/physical bindings')
        evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        expected = copy.deepcopy(evidence)
        expected['Roles'] = copy.deepcopy(roles)
        report.update(evidence, Status=PASS, ReadFiles=26, ReadBinaryFiles=18, ReadSourceFiles=8,
            ReadProducerFiles=6, ClosingFilesVerified=len(hashes), **dict.fromkeys(PHASES, True))
        validators = binding_helpers['binding_validator'], slot_helpers['slot_validator']
        require_report(report, expected, thread_leaf, *validators)
        output.seal(report)
        suite.admitted.close()
        output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no verdict authority')
            suite.admitted.close()
            output.verify()
        require_report(report, expected, thread_leaf, *validators)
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
        with patch('subprocess.Popen', side_effect=AssertionError('placement replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('placement replay cannot execute shell commands')):
            run(args, completed=lambda report: print(json.dumps(dict(Status=report['Status'],
                ThreadPlacementJoined=report['ThreadPlacementJoined'],
                RequiredCellsSatisfied=report['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    module = load('placement_exact_bootstrap', path, raw)
    module.__dict__['__executed_source_bytes__'] = raw
    return module.main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
