"""Replay an admitted selected-policy final without executing native tools."""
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
PASS = 'CURRENT-CM3-ARCHIVE-SELECTED-FINAL-REPLAY-PASS-NOT-QUALIFIED'
POLICY_SHA = '33C28C5FD30F3AA383C22987F58D26E8559370A278C080ACD60FEAE3FBF98CAD'
LEAF_SHA = '15AC0BAF7F66954F201CEE9E58F5F2440DC3E094DAA3D4DDE4E49E928825129F'
LEAF_CONTRACT_SHA = '72D66B543691F146B542312F695B3334D1BD5E84634EB485987B39264169AC20'
HELPERS = {
    'native_roots': ('tools/fixtures/cm3_lto_roots/native.py',
        'D4BA0378FA50E11A570D40180149794B16EB0807E36DC902C19840E32D1AF05D'),
    'reference_roots': ('tools/fixtures/cm3_reference_lto_roots/reference.py',
        '3E53C4C0C5030B973A599FBDD0CB0B7FDECC625DEFD8C204A8C9691C5F6A616D'),
    'native_protocol': ('tools/fixtures/cm3_lto_protocol/protocol.py',
        'BA3B630BB1FEA67C81D2EE18C84F6D2A47DE9802E8763F52EE55DB34CD65F419'),
    'reference_protocol': ('tools/fixtures/cm3_reference_lto_protocol/protocol.py',
        '200B277D03DF4236FE887907F732BC2A26898D8C15C1544D917B3DC3CF6BF798'),
    'decoder': ('tools/fixtures/cm55_tfm_parity/elf.py',
        '394BA0549C2325BC5BB988EB1A6EBA89263CAF3E351189582931C59A64D5752D'),
    'checker': ('tools/fixtures/cm3_freeze_parity/check.py',
        'F0D9CD4F48912FB6E5455AA365BF73FFCF356BAFAD922B3A73ACA992A616A11A'),
    'join': ('tools/fixtures/cm3_lto_join/join.py',
        'F4EF2402495FF90C6D781762EC2B85A458F7DA702F14B2C6A1581D9E09343CE3'),
    'archive_join': ('tools/fixtures/cm3_lto_archive_join/witness.py',
        'FFD12847C2362F4145F5F1693A7AAFD9FEAC0D30FAA2CC1AF8FF35F179753C4E'),
}
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'FinalReferenceParity',
    'FullABIProof', 'FullInstructionSemantics', 'OriginalTranslationUnitOwnership',
    'UnchangedOtherSixGeneratedBodies', 'CpuExecution', 'BoardExecution',
    'HostedCIQualified', 'GlobalFreezeQualified', 'NegativeControlsReused')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-selected-final-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def require_physical_closure(report, watch):
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict
         and set(hashes) == set(identities), 'complete policy hash/physical catalog')
    need(type(report.get('ClosingFilesVerified')) is int
         and report['ClosingFilesVerified'] == len(hashes), 'exact policy input count')
    for name, digest in hashes.items():
        path = Path(name)
        raw = watch.read(path, digest)
        info = path.stat()
        identity = identities[name]
        need(type(identity) is list and len(identity) == 4
             and all(type(value) is int for value in identity)
             and identity == [info.st_dev, info.st_ino, info.st_nlink, info.st_size],
             'recorded policy physical identity: ' + name)
        need(sha(raw) == digest, 'actual policy input hash: ' + name)


def capture_descriptors(admitted):
    return {side: dict(Root=str(group['Root']), Result=group['Result'],
        ReceiptSha256=group['ReceiptSha256'], ManifestSha256=group['ManifestSha256'])
        for side, group in admitted.groups.items()}


def executed_source():
    raw = globals().get('__executed_source_bytes__')
    need(type(raw) is bytes and raw, 'runtime compiled from explicitly supplied source bytes')
    need(Path(__file__).read_bytes() == raw, 'live runtime source equals executed buffer before admission')
    return raw


def enroll_executed_source(watch, raw):
    need(type(raw) is bytes and raw, 'nonempty executed source buffer')
    path = Path(__file__).resolve()
    need(watch.read(path, sha(raw)) == raw, 'executed runtime bytes survive admission')
    return path, raw


def require_native_output_ownership(bundle, rows):
    root, report, artifacts = (bundle[name] for name in ('Root', 'Result', 'Artifacts'))
    directory = root / 'final-supported'
    names = dict(Machine='image.elf.ltrans0.ltrans.o', Final='image.elf',
        Disassembly='image.elf.dis', LinkMap='image.map',
        MachineDisassembly='image.elf.ltrans0.ltrans.o.dis')
    need(type(rows) is dict and set(rows) == set(names), 'exact generated native roles')
    for role, name in names.items():
        relative = 'final-supported/' + name
        need(rows[role] == dict(Path=str(directory / name), Sha256=artifacts.get(relative)),
             'native role owned by policy artifact tree: ' + role)
    final = report['FinalLink']
    argv = final['Argv']
    need(argv.count('-o') == 1 and argv[-2:] == ['-o', rows['Final']['Path']]
         and [value for value in argv if value.startswith('-Wl,-Map=')]
            == ['-Wl,-Map=' + rows['LinkMap']['Path']], 'recorded final/map outputs own native roles')
    need(report['Commands'][34]['Argv'] == argv, 'actual link command owns final output')
    assembler = final['ActualWorker']['Execution']['Assembler']['Argv']
    need(assembler.count('-o') == 1
         and assembler[-3:] == ['-o', rows['Machine']['Path'],
             str(directory / 'image.elf.ltrans0.ltrans.s')], 'actual assembler owns native machine')
    for index, role in ((35, 'Final'), (36, 'Machine')):
        need(report['Commands'][index]['Argv'][1:] == ['-drwC', '-z', rows[role]['Path']],
             'actual disassembler consumes owned role: ' + role)


def immutable_text(path, encoding=None, errors=None, newline=None):
    need(encoding in (None, 'utf-8', 'ascii') and errors in (None, 'strict')
         and newline is None, 'strict immutable reader text decoding')
    # The enclosing scope replaces read_bytes with its admitted snapshot reader.
    return Path(path).read_bytes().decode(encoding or 'utf-8', errors or 'strict')


def require_report(report):
    need(type(report) is dict and report.get('Status') == PASS, 'literal positive replay verdict')
    for name in ('OwnFinalInputsBound', 'FreshFinalCanonicalRootsRecomputed',
                 'CanonicalProtocolValidated', 'InputClosureVerified', 'OutputSealVerified'):
        need(report.get(name) is True, 'complete phase: ' + name)
    for name in ('RequiredCellsSatisfied', 'NativeCommandsExecuted',
                 'TransportControlsExecuted', 'CanonicalControlsExecuted'):
        need(type(report.get(name)) is int and report[name] == 0, 'no inherited credit: ' + name)
    need(all(report.get(name) is False for name in NOCLAIMS), 'no stronger claims')
    need(report.get('Error') is None and report.get('PrimaryError') is None
         and report.get('ClosingErrors') == [], 'no failure during opening or closing')
    replay = report.get('Replay')
    need(type(replay) is dict and replay.get('OwnFinalInputsBound') is True
         and replay.get('ReadFiles') == 12 and type(replay.get('CanonicalJoin')) is dict
         and replay['CanonicalJoin'].get('ClosedBodies') == 6, 'own actual six-root join')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and set(hashes) == set(identities)
         and report.get('ClosingFilesVerified') == len(hashes), 'complete final input closure')


class Output:
    """Seal exact intended bytes; a late failure cannot retain a PASS receipt."""
    def __init__(self, path, api):
        self.path, self.api = api.checked_path(path, fresh=True), api
        self.expected = {}
        self.path.mkdir(parents=True, exist_ok=False)
        info = self.path.stat()
        self.identity = info.st_dev, info.st_ino

    def put(self, name, raw):
        need(type(name) is str and name and '\\' not in name and ':' not in name
             and all(part and part not in ('.', '..') for part in name.split('/')),
             'canonical relative artifact name')
        need(type(raw) is bytes and name not in self.expected, 'unique intended artifact bytes')
        target = self.path / name
        need(target.is_relative_to(self.path) and not target.exists(), 'fresh contained artifact')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        self.expected[name] = sha(raw)
        need(target.read_bytes() == raw, 'intended artifact byte equality')

    def verify(self):
        info = self.path.stat()
        need((info.st_dev, info.st_ino) == self.identity, 'original output directory identity')
        actual = self.api.files_under(self.path)
        need(set(actual) == set(self.expected), 'exact declared artifact membership')
        need({name: sha(path.read_bytes()) for name, path in actual.items()} == self.expected,
             'complete intended output hashes')

    def seal(self, report):
        self.put('results.json', encoded(report))
        self.put('artifacts.json', encoded(dict(Artifacts=dict(self.expected))))
        self.verify()

    def revoke(self, report, error):
        report.update(Status='FAIL', Error=type(error).__name__ + ': ' + str(error),
            PrimaryError=report.get('PrimaryError') or type(error).__name__ + ': ' + str(error),
            InputClosureVerified=False, OutputSealVerified=False,
            CanonicalProtocolValidated=False, FreshFinalCanonicalRootsRecomputed=False)
        for name in ('results.json', 'artifacts.json'):
            self.expected.pop(name, None)
        raw = encoded(report)
        (self.path / 'results.json').write_bytes(raw)
        self.expected['results.json'] = sha(raw)
        # Preserve all unexpected/changed files as diagnostics, never bless them as PASS.
        observed = {name: sha(path.read_bytes()) for name, path in self.api.files_under(self.path).items()
                    if name != 'artifacts.json'}
        (self.path / 'artifacts.json').write_bytes(encoded(dict(Artifacts=observed)))


def prepare(args):
    need(not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site
         and sys.dont_write_bytecode, 'fresh unoptimized -I -S -B interpreter')
    need(not any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules),
         'fresh parser state')
    own_source = executed_source()
    path = HERE / 'controls.py'
    raw = path.read_bytes()
    need(sha(raw) == POLICY_SHA, 'pinned actual policy validator')
    policy = load('current_selected_final_policy', path, raw)
    suite, modules = policy.prepare(args)
    admitted, api = suite.admitted, suite.admitted.replay_api
    own_path, own_source = enroll_executed_source(suite.watch, own_source)
    sources = {own_path: own_source,
               HERE / 'FINAL_WITNESS_CONTRACT.md': (HERE / 'FINAL_WITNESS_CONTRACT.md').read_bytes(),
               HERE / 'final.py': (HERE / 'final.py').read_bytes(),
               HERE / 'FINAL_REPLAY_CONTRACT.md': (HERE / 'FINAL_REPLAY_CONTRACT.md').read_bytes()}
    need(sha(sources[HERE / 'final.py']) == LEAF_SHA
         and sha(sources[HERE / 'FINAL_REPLAY_CONTRACT.md']) == LEAF_CONTRACT_SHA,
         'reviewed positive leaf source and contract')
    for relative, pin in HELPERS.values():
        path = ROOT / relative
        raw = suite.watch.read(path, pin)
        need(path not in admitted.buffers or admitted.buffers[path] == raw, 'unchanged executed helper')
        sources[path] = raw
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'enrolled bootstrap source buffer')
        need(path not in admitted.buffers or admitted.buffers[path] == raw, 'same captured bootstrap')
        admitted.buffers[path] = raw
    leaf = load('current_selected_final_leaf', HERE / 'final.py', sources[HERE / 'final.py'])
    descriptor = dict(Build=str(api.checked_path(args.policy_build, directory=True)),
        ReceiptSha256=args.policy_receipt_sha256, ArtifactsSha256=args.policy_artifacts_sha256)
    bundle = api.Admission(admitted.outer_watch).bundle(descriptor)
    policy.require_report(bundle['Result'])
    require_physical_closure(bundle['Result'], suite.watch)
    policy.need(bundle['Result']['CurrentInventory'] == suite.report['CurrentInventory'],
                'same independently admitted inventory')
    # Admission above enrolls the modern physical watch directly. Mirror every
    # newly enrolled file through the unchanged combined legacy/physical API.
    for path, digest in tuple(admitted.outer_watch.hashes.items()):
        suite.watch.read(path, digest)
    captures = capture_descriptors(admitted)
    roles = leaf.role_bindings(bundle['Result'], captures, require_policy=policy.require_report)
    require_native_output_ownership(bundle, {role: row for role, row in roles['Native'].items()
                                           if role != 'Startup'})
    paths = [Path(row['Path']) for side in roles.values() for row in side.values()]
    for path in paths:
        need(path in admitted.outer_watch.hashes, 'binary role independently admitted')
    need(not suite.output.is_relative_to(bundle['Root']) and not bundle['Root'].is_relative_to(suite.output),
         'output disjoint from policy evidence')
    admitted.close()
    return suite, modules, policy, leaf, bundle, captures, roles


def run(args, *, completed=None):
    suite, modules, policy, leaf, bundle, captures, roles = prepare(args)
    output = Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[],
        Scope=leaf.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        NativeCommandsExecuted=0, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        RequiredCellsSatisfied=0, InputClosureVerified=False, OutputSealVerified=False,
        PolicyAuthority=copy.deepcopy(bundle['Descriptor']))
    report['RuntimeSourceExecution'] = 'COMPILE_EXACT_INJECTED_BUFFER'
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        paths = []
        for side, rows in roles.items():
            for role, row in rows.items():
                path = Path(row['Path'])
                paths.append(path)
                output.put('binary-inputs/' + side + '-' + role + path.suffix,
                           suite.watch.read(path, row['Sha256']))
        master = suite.admitted.master
        ledger = suite.admitted.policy
        output.put('ledgers/MasterLedger.md', master)
        output.put('ledgers/PolicyLedger.md', ledger)
        with modules['links'].immutable_reader(suite, paths) as (core, graph), \
                patch.object(Path, 'read_text', immutable_text):
            helpers = {name: graph.load('current_selected_final_' + name, ROOT / row[0])
                       for name, row in HELPERS.items()}
            replay = leaf.inspect(core, lambda name: Path(name).read_bytes(), bundle['Result'],
                captures, helpers, master, ledger, require_policy=policy.require_report)
            report['ExecutedReaderBuffers'] = copy.deepcopy(graph.executed)
        report.update(Replay=replay, CapturedSourceBuffers=copies, OwnFinalInputsBound=True,
            FreshFinalCanonicalRootsRecomputed=True, CanonicalProtocolValidated=True)
        suite.admitted.close()
        require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes = suite.watch.hashes
        identities = suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'all input hashes have physical identity closure')
        report.update(Status=PASS, InputClosureVerified=True, OutputSealVerified=True,
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())},
            ClosingFilesVerified=len(hashes))
        require_report(report)
        output.seal(report)
        suite.admitted.close()
        output.verify()
        require_report(report)
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no verdict authority')
            suite.admitted.close()
            output.verify()
            require_report(report)
    except BaseException as error:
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
        with patch('subprocess.Popen', side_effect=AssertionError('final replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('final replay cannot execute shell commands')):
            def completed(report):
                print(json.dumps({name: report[name] for name in ('Status', 'Scope',
                    'CanonicalProtocolValidated', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
            run(args, completed=completed)
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    # The outer CLI only loads bytes. All admission/replay logic is defined by
    # this exact compiled buffer; a later source read cannot replace its identity.
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    name = 'current_selected_final_bootstrapped_runtime'
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module.main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
