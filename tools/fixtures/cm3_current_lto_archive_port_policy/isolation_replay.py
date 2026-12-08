"""Recompute slot isolation on the same selected final; never launch a tool."""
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
PASS = 'CURRENT-CM3-SELECTED-FINAL-SLOT-ISOLATION-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_SECTION_MEDIATED_SLOT_ONLY'
BASE_SHA = '98D11A148C252BE53BCD93C09310BC159A8BCB283C1445A5BFB532A47D64B1A5'
LEAF_SHA = 'DF1A20EF8BCD2D205DDC005DE110B020DF68A342E0B8AF89E5FFCC340A05906A'
HELPERS = {
    'archive_slot': ('tools/fixtures/cm3_current_lto_archive_isolation/slot.py',
        '22643A59A99E870C9E4133A84A10EC96070CC8D86C0DBCBCDACB5D5C8CD5D7E4'),
    'slot_core': ('tools/fixtures/cm3_lto_isolation/slot.py',
        '669F294A622B076984E36F6FA9C73235BD0D3F778AA4A36F496051D49DE822B3'),
    'slot_validator': ('tools/fixtures/cm3_current_lto_archive_isolation/controls.py',
        '08DBC3BEDD162B56B5479AAFEC5635E2610F6E6E9AD2C956E3C646D63F436368'),
}
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'CommonSourceOwnershipValidated',
    'CpuFreeCommonCompilationReused', 'AttributeEffectsProven', 'CompleteHandlerBodiesValidated',
    'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof', 'FullABIProof', 'TypedABIProof',
    'FullSemanticABIProof', 'OriginalTranslationUnitOwnership', 'SourceToMachineSemanticProof',
    'OrdinaryTwinInspected', 'LoadTwinEqualityProven', 'ReferenceSlotIsolationProven',
    'ReferenceBindingsInspected', 'NegativeControlsReused', 'ArchiveExtractionQualified',
    'FinalReferenceParity', 'FullInstructionSemantics', 'OtherGeneratedBodiesProven',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('OwnFinalInputsBound', 'FreshBindingsRecomputed', 'SlotIsolationValidated',
    'SameFinalBindingOriginsValidated', 'CanonicalProtocolValidated', 'ExactAttributeTransferValidated',
    'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Replay', 'Bindings', 'RootBindingJoin', 'Isolation', 'AttributeProducers',
    'AttributeOriginals', 'SlotInputs', 'BinaryInputs', 'CapturedSourceBuffers',
    'ExecutedReaderBuffers', 'InputHashes', 'InputPhysicalIdentities',
    'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-isolation-replay: ' + message)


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


def prepare(args):
    own = executed_source()
    path = HERE / 'bindings_replay.py'
    raw = path.read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged binding admission source')
    base = load('selected_isolation_binding_enclosure', path, raw)
    base.__dict__['__executed_source_bytes__'] = raw
    replay, state, binding_leaf, originals, producers = base.prepare(args)
    suite, modules, policy, positive, bundle, captures, roles = state
    raw = (HERE / 'final_isolation.py').read_bytes()
    need(sha(raw) == LEAF_SHA, 'exact selected isolation leaf')
    sources = {Path(__file__).resolve(): own, HERE / 'final_isolation.py': raw,
        HERE / 'FINAL_ISOLATION_CONTRACT.md': (HERE / 'FINAL_ISOLATION_CONTRACT.md').read_bytes()}
    for relative, pin in HELPERS.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed and enrolled isolation bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw,
             'cannot replace admitted isolation source')
        suite.admitted.buffers[path] = raw
    leaf = load('selected_isolation_leaf', HERE / 'final_isolation.py', sources[HERE / 'final_isolation.py'])
    slot_inputs = leaf.role_bindings(bundle, captures, binding=positive.binding, require_policy=policy.require_report)
    paths = [Path(row['Path']) for side in roles.values() for row in side.values()]
    paths.extend(Path(row['Path']) for row in originals.values())
    paths.extend(Path(row['Path']) for row in slot_inputs.values())
    need(len(paths) == len(set(paths)) == 18, 'eighteen distinct actual reader roles')
    identities = set()
    for path in paths:
        need(path in suite.admitted.outer_watch.hashes, 'independently admitted isolation role')
        info = path.stat()
        identities.add((info.st_dev, info.st_ino))
    for row in slot_inputs.values():
        suite.watch.read(Path(row['Path']), row['Sha256'])
    need(len(identities) == 18, 'eighteen distinct physical reader files')
    suite.admitted.close()
    return base, replay, state, binding_leaf, originals, producers, leaf, slot_inputs


def require_report(report, binding_leaf, leaf, binding_validator, slot_validator, expected):
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, TransportControlsExecuted=0,
        CanonicalControlsExecuted=0, ReadFiles=18, ReadProducerFiles=6)
    literals.update(dict.fromkeys(PHASES, True))
    literals.update(dict.fromkeys(NOCLAIMS, False))
    need(type(report) is dict and set(report) == set(literals) | set(EVIDENCE) | {'ClosingFilesVerified'},
         'exact terminal isolation receipt schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal field/' + name)
    for field in EVIDENCE:
        need(encoded(report[field]) == encoded(expected[field]),
             'exact independently detached actual isolation evidence/' + field)
    root, binding, isolation = report['Replay'], report['Bindings'], report['Isolation']
    proof = binding['BindingProof']
    need(binding_validator.require_proof(proof, emit_relocs=True) is proof, 'unchanged own binding proof')
    need(slot_validator.require_slot_result(isolation['SlotProof']) is None, 'unchanged own slot proof')
    need(encoded(binding_leaf.join_origins(root['TransportRoots']['Native'], proof))
         == encoded(report['RootBindingJoin']), 'fresh root/binding join at terminal')
    need(encoded(leaf.join_origins(isolation['SlotProof'], proof))
         == encoded(isolation['BindingOriginJoin']), 'fresh isolation/binding join at terminal')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities)
         and type(report['ClosingFilesVerified']) is int and report['ClosingFilesVerified'] == len(hashes),
         'complete isolation input hash/physical closure')
    inputs = report['BinaryInputs']
    need(type(inputs) is list and len(inputs) == 18
         and len({row['Original'] for row in inputs}) == len({row['Captured'] for row in inputs}) == 18,
         'eighteen complete distinct role copies')
    roles = dict(expected['Roles'], AttributeOriginals=report['AttributeOriginals'], SlotInputs=report['SlotInputs'])
    for row in inputs:
        need(roles[row['Group']][row['Role']] == dict(Path=row['Original'], Sha256=row['Sha256'])
             and hashes.get(row['Original']) == row['Sha256'], 'actual admitted isolation copy role')
    native, slot = roles['Native'], isolation['SlotProof']
    for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('LinkMapSha256', 'LinkMap')):
        need(proof[field] == slot[field] == native[role]['Sha256'], 'same selected image/' + role)
    need(slot['SourceSha256'] == roles['SlotInputs']['PortSource']['Sha256']
         and slot['AssemblySha256'] == roles['SlotInputs']['GeneratedAssembly']['Sha256'],
         'actual role-bound slot source and generated assembly')
    need(root.get('OwnFinalInputsBound') is True and root['CanonicalJoin']['ClosedBodies'] == 6
         and isolation.get('SlotIsolationValidated') is True
         and isolation.get('SameFinalBindingOriginsValidated') is True, 'complete bounded proof phases')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, replay, state, binding_leaf, originals, producers, leaf, slot_inputs = prepare(args)
    suite, modules, policy, positive, bundle, captures, roles = state
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        Invocation=invoked, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        PolicyAuthority=copy.deepcopy(bundle['Descriptor']), AttributeProducers=copy.deepcopy(producers),
        OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                 if key != 'Result'})
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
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
            root_helpers = {name: graph.load('selected_slot_root_' + name, ROOT / row[0])
                            for name, row in replay.HELPERS.items()}
            binding_helpers = {name: graph.load('selected_slot_binding_' + name, ROOT / row[0])
                               for name, row in base.HELPERS.items()}
            slot_helpers = {name: graph.load('selected_slot_' + name, ROOT / row[0])
                            for name, row in HELPERS.items()}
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
            isolation = leaf.inspect(source, assembly, image, core, bindings['BindingProof'], slot_helpers)
            report.update(Replay=roots, Bindings=bindings, RootBindingJoin=joined, Isolation=isolation,
                ExecutedReaderBuffers=copy.deepcopy(graph.executed), CapturedSourceBuffers=copies,
                BinaryInputs=binary_copies, AttributeOriginals=copy.deepcopy(originals), SlotInputs=copy.deepcopy(slot_inputs))
            expected = dict(Replay=copy.deepcopy(roots), Bindings=copy.deepcopy(bindings),
                RootBindingJoin=copy.deepcopy(joined), Isolation=copy.deepcopy(isolation),
                AttributeProducers=copy.deepcopy(producers), AttributeOriginals=copy.deepcopy(originals),
                SlotInputs=copy.deepcopy(slot_inputs), Roles=copy.deepcopy(roles),
                BinaryInputs=copy.deepcopy(binary_copies), CapturedSourceBuffers=copy.deepcopy(copies),
                ExecutedReaderBuffers=copy.deepcopy(graph.executed), Invocation=copy.deepcopy(invoked),
                PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
                OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                         if key != 'Result'})
        suite.admitted.close()
        replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete isolation hash/physical bindings')
        report.update(Status=PASS, ReadFiles=18, ReadProducerFiles=6,
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())},
            ClosingFilesVerified=len(hashes), **dict.fromkeys(PHASES, True))
        expected['InputHashes'] = {str(path): digest for path, digest in sorted(hashes.items())}
        expected['InputPhysicalIdentities'] = {str(path): list(value) for path, value in sorted(identities.items())}
        validators = (binding_helpers['binding_validator'], slot_helpers['slot_validator'])
        require_report(report, binding_leaf, leaf, *validators, expected)
        output.seal(report)
        suite.admitted.close()
        output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no verdict authority')
            suite.admitted.close()
            output.verify()
        require_report(report, binding_leaf, leaf, *validators, expected)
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
        with patch('subprocess.Popen', side_effect=AssertionError('slot replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('slot replay cannot execute shell commands')):
            def completed(report):
                print(json.dumps(dict(Status=report['Status'], SlotIsolationValidated=report['SlotIsolationValidated'],
                    RequiredCellsSatisfied=report['RequiredCellsSatisfied']), sort_keys=True), flush=True)
            run(args, completed=completed)
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    module = load('selected_isolation_bootstrapped_runtime', path, raw)
    module.__dict__['__executed_source_bytes__'] = raw
    return module.main()


if __name__ == '__main__':
    sys.exit(bootstrap())
