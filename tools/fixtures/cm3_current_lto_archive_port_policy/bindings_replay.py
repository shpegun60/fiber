"""Recompute actual selected-policy final bindings without native processes."""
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
PASS = 'CURRENT-CM3-SELECTED-FINAL-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_NATIVE_RUNTIME_BINDINGS_ONLY'
REPLAY_SHA = 'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3'
LEAF_SHA = 'DB305BB2679A6FCEDF94C94EEAB994DD30F417BA4353DDFCDF388E677DBD67E4'
HELPERS = {
    'archive_bindings': ('tools/fixtures/cm3_current_lto_archive_bindings/bindings.py',
        '29334DFE7B355DB589B89C07958149317F1C2B161D66FFDD38F4535184160B5A'),
    'link_audit': ('tools/fixtures/cm3_lto_link_contract/audit.py',
        '9D6B4E1694A8C0A2D7F2E1C7B6D108B58B103131DD7C19D45CD08238E4CED759'),
    'original_bindings': ('tools/fixtures/cm3_lto_runtime_bindings/bindings.py',
        'A8C994427DDE61619AB789D62E198B24DEC0B05EF8D1EE8E1C28BE86536E4C3B'),
    'binding_validator': ('tools/fixtures/cm3_current_lto_archive_bindings/witness.py',
        'AA810863DC668E99023EF9468E9E9B0DA464DB478E27C64E6021746DD84006B1'),
}
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'FullABIProof', 'TypedABIProof',
    'FullSemanticABIProof', 'OriginalTranslationUnitOwnership', 'SourceToMachineSemanticProof',
    'OrdinaryTwinInspected', 'LoadTwinEqualityProven', 'ReferenceBindingsInspected',
    'NegativeControlsReused', 'ArchiveExtractionQualified', 'FinalReferenceParity',
    'FullInstructionSemantics', 'OtherGeneratedBodiesProven', 'HostedCIQualified',
    'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-binding-replay: ' + message)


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


def original_ownership(group, rows):
    root, artifacts = group['Root'], group['Artifacts']
    need(type(rows) is dict and len(rows) == 4, 'four derived original attribute providers')
    for role, row in rows.items():
        path = Path(row['Path'])
        need(path.is_relative_to(root / 'emit-relocs')
             and artifacts.get(path.relative_to(root).as_posix()) == row['Sha256'],
             'original attribute provider is capture-owned/' + role)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate producer journal key')
        result[key] = value
    return result


def producer_bindings(group, rows, watch):
    proofs = []
    for role, index in (('MachineAttributes', 60), ('FinalAttributes', 63)):
        files = {}
        data = {}
        for kind, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr')):
            name = 'command-%04d.%s' % (index, suffix)
            path = group['Root'] / name
            digest = group['Artifacts'][name]
            files[kind] = dict(Path=str(path), Sha256=digest)
            data[kind] = watch.read(path, digest)
        command = group['Result']['Commands'][index]
        need(encoded(json.loads(data['Journal'], object_pairs_hook=unique_object)) == encoded(command),
             'recorded producer journal equals captured actual command')
        text = watch.read(Path(rows[role]['Path']), rows[role]['Sha256'])
        need(data['Stdout'] == text and data['Stderr'] == b'',
             'attribute text equals complete actual readelf stdout with empty stderr')
        proofs.append(dict(Role=role, CommandIndex=index, Command=copy.deepcopy(command), Files=files,
            Attribute=copy.deepcopy(rows[role]), JournalEqualsCommand=True,
            StdoutEqualsAttributeBytes=True, EmptyStderr=True))
    return proofs


def prepare(args):
    own = executed_source()
    path = HERE / 'final_replay.py'
    raw = path.read_bytes()
    need(sha(raw) == REPLAY_SHA, 'unchanged positive admission source')
    replay = load('selected_binding_positive_enclosure', path, raw)
    replay.__dict__['__executed_source_bytes__'] = raw
    state = replay.prepare(args)
    suite, modules, policy, positive, bundle, captures, roles = state
    source = (HERE / 'final_bindings.py').read_bytes()
    need(sha(source) == LEAF_SHA, 'exact selected binding leaf')
    sources = {Path(__file__).resolve(): own, HERE / 'final_bindings.py': source,
               HERE / 'FINAL_BINDINGS_CONTRACT.md': (HERE / 'FINAL_BINDINGS_CONTRACT.md').read_bytes()}
    for relative, pin in HELPERS.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed and enrolled binding bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw,
             'cannot replace admitted source')
        suite.admitted.buffers[path] = raw
    leaf = load('selected_binding_leaf', HERE / 'final_bindings.py', source)
    originals = leaf.original_roles(captures['Native'], binding=positive.binding)
    original_ownership(suite.admitted.groups['Native'], originals)
    producers = producer_bindings(suite.admitted.groups['Native'], originals, suite.watch)
    paths = [Path(row['Path']) for side in roles.values() for row in side.values()]
    paths.extend(Path(row['Path']) for row in originals.values())
    need(len(paths) == len(set(paths)) == 16, 'sixteen distinct actual reader roles')
    identities = set()
    for path in paths:
        need(path in suite.admitted.outer_watch.hashes, 'independently admitted reader role')
        info = path.stat()
        identities.add((info.st_dev, info.st_ino))
    need(len(identities) == 16, 'sixteen distinct physical reader files')
    suite.admitted.close()
    return replay, state, leaf, originals, producers


def require_report(report, validator, leaf, expected):
    need(type(report) is dict and report.get('Status') == PASS, 'literal own binding verdict')
    literals = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, TransportControlsExecuted=0,
        CanonicalControlsExecuted=0, ReadFiles=16, ReadProducerFiles=6)
    phases = ('OwnFinalInputsBound', 'FreshBindingsRecomputed', 'RuntimeProviderBindingsValidated',
                 'FinalLinkContractValidated', 'ExactAttributeTransferValidated', 'CanonicalProtocolValidated',
              'SameFinalOriginJoinValidated', 'InputClosureVerified', 'OutputSealVerified')
    literals.update(dict.fromkeys(phases, True))
    literals.update(dict.fromkeys(NOCLAIMS, False))
    evidence = ('Replay', 'Bindings', 'RootBindingJoin', 'AttributeProducers', 'AttributeOriginals',
        'BinaryInputs', 'CapturedSourceBuffers', 'ExecutedReaderBuffers', 'InputHashes',
        'InputPhysicalIdentities', 'PolicyAuthority', 'OriginalNativeAuthority', 'Invocation')
    need(set(report) == set(literals) | set(evidence) | {'ClosingFilesVerified'}, 'exact terminal receipt schema')
    for name, value in literals.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal field/' + name)
    positive = report.get('Replay')
    need(type(positive) is dict and positive.get('OwnFinalInputsBound') is True
         and positive.get('ReadFiles') == 12 and positive['CanonicalJoin'].get('ClosedBodies') == 6,
         'actual same-final six-root positive join')
    for field in evidence:
        need(field in report and field in expected and encoded(report[field]) == encoded(expected[field]),
             'exact independently retained replay evidence/' + field)
    binding = report.get('Bindings')
    need(type(binding) is dict and binding.get('RuntimeProviderBindingsValidated') is True
         and binding.get('ExactAttributeTransferValidated') is True,
         'actual own final binding and attribute proof')
    proof = binding.get('BindingProof')
    need(validator.require_proof(proof, emit_relocs=True) is proof, 'exact complete unchanged binding proof')
    joined = report.get('RootBindingJoin')
    need(type(joined) is dict and joined.get('SharedBindingOriginsValidated') is True
         and type(joined.get('SharedOriginCount')) is int and joined['SharedOriginCount'] == 5,
         'exact five-origin same-final composition')
    need(encoded(leaf.join_origins(positive['TransportRoots']['Native'], proof)) == encoded(joined),
         'fresh terminal origin join equals retained join')
    producers = report.get('AttributeProducers')
    need(type(producers) is list and [(row.get('Role'), row.get('CommandIndex')) for row in producers]
         == [('MachineAttributes', 60), ('FinalAttributes', 63)]
         and all(row.get('JournalEqualsCommand') is True and row.get('StdoutEqualsAttributeBytes') is True
                 and row.get('EmptyStderr') is True for row in producers), 'two actual readelf-output bindings')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and set(hashes) == set(identities)
         and type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] == len(hashes),
         'all input hashes have physical identity closure')
    inputs = report['BinaryInputs']
    need(type(inputs) is list and len(inputs) == 16
         and len({row['Original'] for row in inputs}) == len({row['Captured'] for row in inputs}) == 16,
         'complete distinct sixteen-role binary copy evidence')
    roles = expected['Roles']
    native = roles['Native']
    for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'),
                        ('StartupSha256', 'Startup'), ('LinkMapSha256', 'LinkMap')):
        need(proof[field] == native[role]['Sha256'], 'proof bound to selected role/' + role)
    transfers = binding.get('AttributeTransfers')
    need(type(transfers) is dict and set(transfers) == {'Machine', 'Final'}, 'two complete attribute transfers')
    originals = report['AttributeOriginals']
    for role in ('Machine', 'Final'):
        transfer = transfers[role]
        need(transfer['Selected']['ElfSha256'] == native[role]['Sha256']
             and transfer['Original']['ElfSha256'] == originals['Original' + role]['Sha256']
             and transfer['OriginalReadelfSha256'] == originals[role + 'Attributes']['Sha256']
             and transfer['Selected']['Sha256'] == transfer['Original']['Sha256']
             and encoded(transfer['Selected']['Header']) == encoded(transfer['Original']['Header'])
             and transfer['AttributeBytesIdentical'] is True and transfer['OnlyAttributeTextTransferred'] is True
             and transfer['OtherReadelfFieldsTrusted'] is False, 'exact role-bound attribute transfer/' + role)
    for row in inputs:
        group = originals if row['Group'] == 'AttributeOriginals' else roles[row['Group']]
        need(group[row['Role']] == dict(Path=row['Original'], Sha256=row['Sha256'])
             and hashes.get(row['Original']) == row['Sha256'], 'binary copy belongs to actual admitted role')
    producer_files = [row for producer in producers for row in producer['Files'].values()]
    need(len(producer_files) == len({row['Path'] for row in producer_files}) == 6,
         'complete six producer files')
    for row in producer_files:
        need(hashes.get(row['Path']) == row['Sha256'], 'producer file belongs to actual input closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    replay, (suite, modules, policy, positive, bundle, captures, roles), leaf, originals, producers = prepare(args)
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=leaf.SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        Invocation=invoked, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
        AttributeProducers=copy.deepcopy(producers),
        OriginalNativeAuthority={key: value for key, value in captures['Native'].items() if key != 'Result'})
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        binary_copies, paths = [], []
        for group, rows in list(roles.items()) + [('AttributeOriginals', originals)]:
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
            root_helpers = {name: graph.load('selected_binding_root_' + name, ROOT / row[0])
                            for name, row in replay.HELPERS.items()}
            binding_helpers = {name: graph.load('selected_binding_' + name, ROOT / row[0])
                               for name, row in HELPERS.items()}
            root_proof = positive.inspect(core, lambda path: Path(path).read_bytes(), bundle['Result'],
                captures, root_helpers, master, ledger, require_policy=policy.require_report)
            native = {role: Path(row['Path']) for role, row in roles['Native'].items()}
            image = core.FinalImage(native['Machine'], native['Final'], native['Disassembly'],
                provider_objects={str(native['Machine']): native['Machine'], str(native['Startup']): native['Startup']},
                link_map=native['LinkMap'], float_abi='soft')
            original_elfs = dict(Machine=core._ELF(Path(originals['OriginalMachine']['Path']), 'ET_REL'),
                                 Final=core._ELF(Path(originals['OriginalFinal']['Path']), 'ET_EXEC'))
            texts = {role: Path(originals[role + 'Attributes']['Path']).read_bytes() for role in ('Machine', 'Final')}
            bindings = leaf.inspect(image, core, original_elfs, texts, binding_helpers)
            joined = leaf.join_origins(root_proof['TransportRoots']['Native'], bindings['BindingProof'])
            expected = dict(Replay=copy.deepcopy(root_proof), Bindings=copy.deepcopy(bindings),
                RootBindingJoin=copy.deepcopy(joined), AttributeProducers=copy.deepcopy(producers),
                AttributeOriginals=copy.deepcopy(originals), Roles=copy.deepcopy(roles),
                BinaryInputs=copy.deepcopy(binary_copies), CapturedSourceBuffers=copy.deepcopy(copies),
                ExecutedReaderBuffers=copy.deepcopy(graph.executed), Invocation=copy.deepcopy(invoked),
                PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
                OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items()
                                         if key != 'Result'})
            report.update(Replay=root_proof, Bindings=bindings, RootBindingJoin=joined,
                ExecutedReaderBuffers=copy.deepcopy(graph.executed))
        suite.admitted.close()
        replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete hash/physical input bindings')
        report.update(Status=PASS, OwnFinalInputsBound=True, FreshBindingsRecomputed=True,
            RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True,
            ExactAttributeTransferValidated=True, CanonicalProtocolValidated=True,
            SameFinalOriginJoinValidated=True, InputClosureVerified=True, OutputSealVerified=True,
            ReadFiles=16, ReadProducerFiles=6,
            CapturedSourceBuffers=copies, BinaryInputs=binary_copies, AttributeOriginals=originals,
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())},
            ClosingFilesVerified=len(hashes))
        expected['InputHashes'] = {str(path): digest for path, digest in sorted(hashes.items())}
        expected['InputPhysicalIdentities'] = {str(path): list(value) for path, value in sorted(identities.items())}
        require_report(report, binding_helpers['binding_validator'], leaf, expected)
        output.seal(report)
        suite.admitted.close()
        output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no verdict authority')
            suite.admitted.close()
            output.verify()
        require_report(report, binding_helpers['binding_validator'], leaf, expected)
    except BaseException as error:
        report.update(FreshBindingsRecomputed=False, RuntimeProviderBindingsValidated=False,
            FinalLinkContractValidated=False, ExactAttributeTransferValidated=False, SameFinalOriginJoinValidated=False)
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
        with patch('subprocess.Popen', side_effect=AssertionError('binding replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('binding replay cannot execute shell commands')):
            def completed(report):
                print(json.dumps(dict(Status=report['Status'], FreshBindingsRecomputed=report['FreshBindingsRecomputed'],
                    RequiredCellsSatisfied=report['RequiredCellsSatisfied']), sort_keys=True), flush=True)
            run(args, completed=completed)
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    name = 'selected_binding_bootstrapped_runtime'
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module.main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
