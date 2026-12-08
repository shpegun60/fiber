"""Fresh fixed negative controls for the actual selected-policy CM3 final."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import sys
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-SELECTED-FINAL-CONTROLS-PASS-NOT-QUALIFIED'
REPLAY_SHA = 'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3'
SOURCES = {
    'native_mutations': ('tools/fixtures/cm3_lto_roots/mutations.py',
        '32BDE6CA67B12EEC9975D24D6628C5576EA29F33121CD60310F1F010CF272353'),
    'reference_mutations': ('tools/fixtures/cm3_reference_lto_roots/mutations.py',
        'E20E55734138E5F9AE76019D3C3EF1260EE708FDF222DC72E5C8B5552E02029C'),
    'native_control': ('tools/fixtures/cm3_lto_protocol/witness.py',
        '39E1994A74DB225CD3BB2010AE07C49FD1DB2EE2006BCAD2FC59BD3092E6CF51'),
    'reference_control': ('tools/fixtures/cm3_reference_lto_protocol/witness.py',
        'B3968C5C51BCB7DFF13425B6656715DB4FA9674C18503AA04FDE7EA0A0F89D5F'),
    'native_envelope': ('tools/fixtures/cm3_lto_roots/witness.py',
        '5BFA66061B9BFAC9B7C6AF872AB831E69613DDDA03C0FA40E439E36273963713'),
    'reference_envelope': ('tools/fixtures/cm3_reference_lto_roots/witness.py',
        '3B9168D52F7AA63339264A8E7B655DF94FF1AC644FF08D20E4B617CED5699B54'),
}
TRANSPORT = ('Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup')
CANONICAL = (*TRANSPORT, 'MachineDisassembly')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-final-controls: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def invocation(args):
    return dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))


def load(name, path, raw):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def executed_source():
    raw = globals().get('__executed_source_bytes__')
    need(type(raw) is bytes and raw and Path(__file__).read_bytes() == raw,
         'live runtime equals the exact injected executed source buffer')
    return raw


def strict_text(path, encoding=None, errors=None, newline=None):
    need(encoding in (None, 'utf-8', 'ascii') and errors in (None, 'strict')
         and newline is None, 'strict snapshot text decoding')
    return Path(path).read_bytes().decode(encoding or 'utf-8', errors or 'strict')


class PrivateArtifacts:
    """Predetermined mutation outputs, closed against reader-recorded hashes."""
    def __init__(self, output, declared, raw_read):
        self.output, self.raw_read = output, raw_read
        self.declared = set(declared)
        need(len(self.declared) == len(declared), 'distinct private paths')
        self.identities = {}
        self.mutable_identities = {}
        for path in self.declared:
            need(path.is_absolute() and path == path.resolve() and path.is_relative_to(output.path)
                 and not path.exists(), 'fresh canonical contained private path')

    def declare(self, path):
        path = Path(path)
        need(path in self.declared and path.is_absolute() and path == path.resolve(),
             'predetermined canonical private output')

    def read_mutable(self, path):
        path = Path(path)
        self.declare(path)
        before = path.stat()
        identity = before.st_dev, before.st_ino, before.st_nlink, before.st_size
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and (path not in self.mutable_identities or self.mutable_identities[path] == identity[:3]),
             'private physical identity from first mutable access')
        data = self.raw_read(path)
        after = path.stat()
        need(stat.S_ISREG(after.st_mode)
             and identity == (after.st_dev, after.st_ino, after.st_nlink, after.st_size),
             'private physical identity changed while reading')
        self.mutable_identities[path] = identity[:3]
        name = path.relative_to(self.output.path).as_posix()
        need(name not in self.output.expected or sha(data) == self.output.expected[name],
             'private immutable-reader file hash')
        return data

    def read(self, path, digest, physical=None):
        path = Path(path)
        self.declare(path)
        name = path.relative_to(self.output.path).as_posix()
        need(name not in self.output.expected or self.output.expected[name] == digest,
             'private artifact cannot change after admission')
        data = self.read_mutable(path)
        need(sha(data) == digest, 'private immutable-reader file hash')
        info = path.stat()
        identity = info.st_dev, info.st_ino, info.st_nlink, info.st_size
        need(identity[:3] == self.mutable_identities[path] and identity[3] == len(data)
             and (path not in self.identities or self.identities[path] == identity),
             'private physical identity')
        if physical is not None:
            need(type(physical) is dict and set(physical) == {'Device', 'FileId', 'Links'}
                 and all(type(value) is int for value in physical.values())
                 and physical == dict(Device=identity[0], FileId=identity[1], Links=identity[2]),
                 'frozen reader physical identity equals enclosing admission')
        self.output.expected[name] = digest
        self.identities[path] = identity
        return data

    def verify(self):
        need(set(self.identities) == self.declared, 'complete predetermined private artifact set')
        for path in self.declared:
            self.read(path, self.output.expected[path.relative_to(self.output.path).as_posix()])


def private_paths(output, roles, catalogs):
    paths = []
    for side in ('Native', 'Reference'):
        cases = catalogs[side].CASES
        need(type(cases) is tuple and len(cases) == 16
             and len({name for name, reason in cases}) == 16, 'fixed sixteen-case catalog')
        for name, reason in cases:
            need(type(name) is str and '/' not in name and '\\' not in name
                 and name not in ('', '.', '..') and type(reason) is str and reason,
                 'canonical fixed case name and reason')
            for role in TRANSPORT:
                paths.append(output / 'controls' / side / 'mutants' / name /
                             (role + Path(roles[side][role]['Path']).suffix))
        for role in CANONICAL:
            paths.append(output / 'controls' / side / 'protocol-mutants/coherent-svc-immediate' /
                         (role + Path(roles[side][role]['Path']).suffix))
    need(len(paths) == 172 and len(set(paths)) == 172, 'exact 172 distinct private paths')
    return paths


def bind_edits(record, originals, files):
    need(type(record.get('Edits')) is list and record['Edits'], 'actual edits required')
    changed, mentioned = set(), set()
    expected = dict(originals)
    for edit in record['Edits']:
        role = edit.get('Role')
        need(role in expected, 'edit names an actual input role')
        mentioned.add(role)
        before = expected[role]
        if 'FileOffset' in edit:
            offset = edit['FileOffset']
            need(type(offset) is int and offset >= 0 and type(edit.get('Before')) is str
                 and type(edit.get('After')) is str, 'bounded explicit byte edit')
            old, new = bytes.fromhex(edit['Before']), bytes.fromhex(edit['After'])
            need(old and new and old != new and offset + len(old) <= len(before)
                 and before[offset:offset + len(old)] == old, 'actual original field bytes')
            expected[role] = before[:offset] + new + before[offset + len(old):]
        else:
            need(edit.get('BeforeSha256') == sha(before) and edit.get('AfterSha256') == sha(files[role])
                 and before != files[role], 'actual complete-file hash edit')
            expected[role] = files[role]
    for role, data in files.items():
        need(expected[role] == data, 'private bytes equal declared edits/' + role)
        if data != originals[role]:
            changed.add(role)
    need(changed and changed == mentioned, 'no decorative edits or undeclared changed roles')


def bind_controls(side, records, names, roles, private, original_bytes, *, canonical=False):
    need(type(records) is list and len(records) == len(names), 'exact control count')
    for record, (name, expected) in zip(records, names):
        need(type(record) is dict and record.get('Name') == name and record.get('Expected') == expected
             and record.get('Status') == 'PASS' and record.get('Error') is None
             and record.get('ImmutableInputBuffersConsumed') is True
             and type(record.get('ClosingFilesVerified')) is int
             and record['ClosingFilesVerified'] == len(roles), 'complete expected control verdict')
        rejection = record.get('Rejection')
        need(type(rejection) is str and re.search('REJECT:' + expected + ':', rejection),
             'actual intended rejection reason')
        if canonical:
            need(record.get('TransportPreservationAccepted') is True
                 and record.get('TwinComparisonExecuted') is False
                 and record.get('SourceAuthorityPreserved') is False,
                 'coherent drift preserves transport, not canonical authority')
            prefix = 'Native/fiber_port_start_first_context/' if side == 'Native' else 'Reference/prvPortStartFirstTask/'
            need(rejection.startswith('REJECT:CM3-CLOSED-ROOTS:' + prefix), 'exact canonical SVC rejection')
        elif name in ('coherent-slot-in-bss', 'coherent-callee-entry'):
            need(record.get('ImmutableOriginControlCoherenceChecked') is True,
                 'intended origin control coherence checked inside immutable reader')
        rows = record.get('Files')
        need(type(rows) is list and [row.get('Role') for row in rows] == list(roles),
             'complete ordered private file roles')
        directory = private.output.path / 'controls' / side
        directory /= 'protocol-mutants' if canonical else 'mutants'
        directory /= name
        files = {}
        for row in rows:
            role = row['Role']
            path = directory / (role + Path(original_bytes[role][0]).suffix)
            need(row.get('Path') == str(path), 'control cannot substitute another private case')
            physical = row.get('PhysicalIdentity')
            if side == 'Reference' and not canonical:
                need(type(physical) is dict, 'reference reader physical identity required')
            files[role] = private.read(path, row.get('Sha256'), physical)
        bind_edits(record, {role: original_bytes[role][1] for role in roles}, files)


def require_report(report, replay):
    need(report.get('Status') == PASS and report.get('FreshNegativeControlsExecuted') is True
         and report.get('OwnFinalInputsBound') is True and report.get('CanonicalProtocolValidated') is True
         and report.get('InputClosureVerified') is True and report.get('OutputSealVerified') is True,
         'all actual positive and negative phases')
    for name, count in (('TransportControlsExecuted', 32), ('CanonicalControlsExecuted', 2),
                        ('PrivateFilesVerified', 172), ('RequiredCellsSatisfied', 0), ('NativeCommandsExecuted', 0)):
        need(type(report.get(name)) is int and report[name] == count, 'literal fresh count/' + name)
    need(all(report.get(name) is False for name in replay.NOCLAIMS), 'no inherited or stronger claims')
    need(report.get('Error') is None and report.get('PrimaryError') is None
         and report.get('ClosingErrors') == [], 'no opening or closing errors')
    positive = report.get('Replay')
    need(type(positive) is dict and positive.get('OwnFinalInputsBound') is True
         and positive.get('ReadFiles') == 12 and positive['CanonicalJoin'].get('ClosedBodies') == 6,
         'fresh positive own-final canonical join')
    controls = report.get('Controls')
    need(type(controls) is dict and set(controls) == {'Native', 'Reference'}
         and all(type(controls[side].get('Transport')) is list and len(controls[side]['Transport']) == 16
                 and type(controls[side].get('Canonical')) is list and len(controls[side]['Canonical']) == 1
                 for side in controls), 'both fresh complete control groups')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and set(hashes) == set(identities)
         and type(report.get('ClosingFilesVerified')) is int
         and report['ClosingFilesVerified'] == len(hashes), 'complete input identity closure')


def prepare(args):
    own = executed_source()
    path = HERE / 'final_replay.py'
    raw = path.read_bytes()
    need(sha(raw) == REPLAY_SHA, 'unchanged reviewed positive replay enclosure')
    replay = load('selected_final_controls_positive_enclosure', path, raw)
    replay.__dict__['__executed_source_bytes__'] = raw
    state = replay.prepare(args)
    suite = state[0]
    sources = {Path(__file__).resolve(): own, HERE / 'FINAL_CONTROLS_CONTRACT.md':
               (HERE / 'FINAL_CONTROLS_CONTRACT.md').read_bytes()}
    for relative, digest in SOURCES.values():
        path = ROOT / relative
        sources[path] = suite.watch.read(path, digest)
    for path, source in sources.items():
        need(suite.watch.read(path, sha(source)) == source, 'same executed/admitted control source bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == source,
             'cannot replace enrolled source')
        suite.admitted.buffers[path] = source
    suite.admitted.close()
    return replay, state


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = invocation(args)
    replay, (suite, modules, policy, leaf, bundle, captures, roles) = prepare(args)
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Profile='CM3',
        Mode='O2-lto', Linkage='archive', Scope='SELECTED_FINAL_FRESH_32_TRANSPORT_AND_2_CANONICAL_CONTROLS_ONLY',
        NativeCommandsExecuted=0, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        RequiredCellsSatisfied=0, PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
        Invocation=invoked,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    report.update(dict.fromkeys(replay.NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        paths = [Path(row['Path']) for side in roles.values() for row in side.values()]
        binaries = {path: suite.watch.read(path) for path in paths}
        for side, rows in roles.items():
            for role, row in rows.items():
                path = Path(row['Path'])
                output.put('binary-inputs/' + side + '-' + role + path.suffix, binaries[path])
        master, ledger = suite.admitted.master, suite.admitted.policy
        output.put('ledgers/MasterLedger.md', master)
        output.put('ledgers/PolicyLedger.md', ledger)
        raw_read = Path.read_bytes
        with modules['links'].immutable_reader(suite, paths) as (core, graph):
            helpers = {name: graph.load('selected_controls_' + name, ROOT / row[0])
                       for name, row in replay.HELPERS.items()}
            controls = {name: graph.load('selected_controls_' + name, ROOT / row[0])
                        for name, row in SOURCES.items() if not name.endswith('_envelope')}
            catalogs = {side: controls[side.lower() + '_mutations'] for side in ('Native', 'Reference')}
            private = PrivateArtifacts(output, private_paths(output.path, roles, catalogs), raw_read)
            snapshot_read = Path.read_bytes
            def control_read(path):
                path = Path(path)
                if path in private.declared:
                    return private.read_mutable(path)
                return snapshot_read(path)
            with patch.object(Path, 'read_bytes', control_read), patch.object(Path, 'read_text', strict_text):
                positive = leaf.inspect(core, lambda path: Path(path).read_bytes(), bundle['Result'],
                    captures, helpers, master, ledger, require_policy=policy.require_report)
                report.update(Replay=positive, Controls={})
                for side in ('Native', 'Reference'):
                    side_roles = {role: Path(row['Path']) for role, row in roles[side].items()}
                    adapter, protocol = helpers[side.lower() + '_roots'], helpers[side.lower() + '_protocol']
                    factory = adapter.NativeCM3LTOImage if side == 'Native' else adapter.ReferenceCM3LTOImage
                    image = factory(core, side_roles['Machine'], side_roles['Final'], side_roles['Disassembly'],
                        provider_objects={str(side_roles['Machine']): side_roles['Machine'],
                                          str(side_roles['Startup']): side_roles['Startup']}, link_map=side_roles['LinkMap'])
                    need([image.function(name) for name in adapter.ROOTS] == positive['TransportRoots'][side],
                         'control basis is this exact recomputed positive final')
                    originals = {role: (side_roles[role], binaries[side_roles[role]]) for role in CANONICAL}
                    cases = catalogs[side].run_cases(core, adapter, image,
                        {role: side_roles[role] for role in TRANSPORT}, output.path / 'controls' / side)
                    report['Controls'][side] = dict(Transport=cases, Canonical=[])
                    bind_controls(side, cases, catalogs[side].CASES, TRANSPORT, private, originals)
                    facade = SimpleNamespace(output=output.path / 'controls' / side, watch=private,
                        report={}, declare=private.declare, declare_output=private.declare)
                    controls[side.lower() + '_control'].witness_type()._constant_control(facade, core, adapter,
                        helpers['decoder'], helpers['checker'], protocol, side_roles, binaries, image)
                    canonical = facade.report['ProtocolControls']
                    report['Controls'][side]['Canonical'] = canonical
                    bind_controls(side, canonical, [('coherent-svc-immediate', 'CM3-CLOSED-ROOTS')],
                        CANONICAL, private, originals, canonical=True)
                report['ExecutedReaderBuffers'] = copy.deepcopy(graph.executed)
        private.verify()
        suite.admitted.close()
        replay.require_physical_closure(bundle['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'all inputs have physical identity closure')
        report.update(Status=PASS, OwnFinalInputsBound=True, FreshNegativeControlsExecuted=True,
            CanonicalProtocolValidated=True, InputClosureVerified=True, OutputSealVerified=True,
            TransportControlsExecuted=32, CanonicalControlsExecuted=2, PrivateFilesVerified=172,
            CapturedSourceBuffers=copies,
            PrivatePhysicalIdentities={str(path): list(value) for path, value in sorted(private.identities.items())},
            PrivateInitialIdentities={str(path): list(value) for path, value in sorted(private.mutable_identities.items())},
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())},
            ClosingFilesVerified=len(hashes))
        require_report(report, replay)
        output.seal(report)
        suite.admitted.close()
        private.verify()
        output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion has no verdict authority')
            suite.admitted.close()
            private.verify()
            output.verify()
        require_report(report, replay)
    except BaseException as error:
        report.update(FreshNegativeControlsExecuted=False, TransportControlsExecuted=0, CanonicalControlsExecuted=0)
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
        with patch('subprocess.Popen', side_effect=AssertionError('control replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('control replay cannot execute shell commands')):
            def completed(report):
                print(json.dumps({name: report[name] for name in ('Status', 'TransportControlsExecuted',
                    'CanonicalControlsExecuted', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
            run(args, completed=completed)
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    name = 'selected_final_controls_bootstrapped_runtime'
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module.main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
