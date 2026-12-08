"""Synthetic selected-final role/reader tests, not ELF or parity evidence."""
import argparse
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUTPUT = None
SUBJECT_BYTES = (HERE / 'final.py').read_bytes()
spec = importlib.util.spec_from_file_location('selected_final_subject', HERE / 'final.py')
S = importlib.util.module_from_spec(spec)
exec(compile(SUBJECT_BYTES, str(HERE / 'final.py'), 'exec'), S.__dict__)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def captured_sources():
    return {'final.py': SUBJECT_BYTES, 'test_final.py': Path(__file__).resolve().read_bytes(),
        'FINAL_REPLAY_CONTRACT.md': (HERE / 'FINAL_REPLAY_CONTRACT.md').read_bytes()}


def fixture():
    buffers = {}
    def item(path):
        raw = ('SYNTHETIC NOT AN ELF: ' + path).encode('ascii')
        buffers[path] = raw
        return dict(Path=path, Sha256=sha(raw))
    ns = [dict(Object='C:\\native\\objects\\%02d.o' % i, ObjectSha256=sha(str(i).encode('ascii')))
        for i in range(9)]
    rs = [dict(Object='C:\\reference\\objects\\%02d.o' % i, ObjectSha256=sha(('ref' + str(i)).encode('ascii')))
        for i in range(4)]
    for row in (ns[8], rs[3]):
        row['ObjectSha256'] = item(row['Object'])['Sha256']
    native = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Sources=ns)
    link = dict(Kind='emit-relocs', Path='C:\\reference\\emit-relocs\\image.elf',
        Map='C:\\reference\\emit-relocs\\image.map', Machine='C:\\reference\\emit-relocs\\image.elf.ltrans0.ltrans.o')
    for name in ('Path', 'Map', 'Machine'):
        link[('Sha256' if name == 'Path' else name + 'Sha256')] = item(link[name])['Sha256']
    link['EntireDirectoryArtifacts'] = {name: item('C:\\reference\\emit-relocs\\' + name)['Sha256']
        for name in ('image.elf.dis', 'image.elf.ltrans0.ltrans.o.dis')}
    reference = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Sources=rs, Links=[link],
        ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878')
    captures = {side: dict(Root='C:\\' + side.lower(), Result=result,
        ReceiptSha256=sha((side + 'receipt').encode('ascii')), ManifestSha256=sha((side + 'manifest').encode('ascii')))
        for side, result in (('Native', native), ('Reference', reference))}
    final = {role: item('C:\\selected\\' + name) for role, name in
        (('Machine', 'image.elf.ltrans0.ltrans.o'), ('Final', 'image.elf'), ('LinkMap', 'image.map'),
         ('Disassembly', 'image.elf.dis'), ('MachineDisassembly', 'image.elf.ltrans0.ltrans.o.dis'))}
    policy = dict(Status='SYNTHETIC-POLICY-ACCEPTED', PositiveSources=copy.deepcopy(ns),
        CaptureGroups={side: dict(Build=group['Root'], ReceiptSha256=group['ReceiptSha256'],
            ArtifactsSha256=group['ManifestSha256'], CommandsReconstructed=66 if side == 'Native' else 41)
            for side, group in captures.items()},
        FinalLink=dict(Path=final['Final']['Path'], Sha256=final['Final']['Sha256'],
            Map=final['LinkMap']['Path'], MapSha256=final['LinkMap']['Sha256'],
            Disassembly=final['Disassembly'], WorkerDisassembly=final['MachineDisassembly'],
            ActualWorker=dict(Machine=final['Machine']['Path'], MachineSha256=final['Machine']['Sha256'])))
    return policy, captures, buffers


def require_policy(value):
    if value.get('Status') != 'SYNTHETIC-POLICY-ACCEPTED':
        raise S.Rejected('synthetic policy rejected')


class Tests(unittest.TestCase):
    def note(self, name, value):
        (OUTPUT / (name + '.json')).write_bytes(encoded(value))

    def test_exact_roles_and_no_caller_override(self):
        policy, captures, buffers = fixture()
        before = copy.deepcopy((policy, captures, buffers))
        rows = S.role_bindings(policy, captures, require_policy=require_policy)
        self.assertEqual(set(rows), set(S.SIDES))
        self.assertTrue(all(tuple(row) == S.ROLES for row in rows.values()))
        self.assertEqual(rows['Native']['Final']['Path'], 'C:\\selected\\image.elf')
        self.assertEqual(rows['Reference']['Startup']['Path'], captures['Reference']['Result']['Sources'][3]['Object'])
        self.assertEqual((policy, captures, buffers), before)
        with patch.object(Path, 'read_bytes', return_value=b'POST-IMPORT-CHANGED-SOURCE'):
            self.assertEqual(captured_sources()['final.py'], SUBJECT_BYTES)
        self.note('role-bindings', rows)

    def test_reject_capture_pin_provider_and_report_drift(self):
        bad = []
        for mode in ('failed', 'authority', 'sources', 'profile', 'pin', 'duplicate-link', 'reference-path', 'extra-side'):
            policy, captures, _ = fixture()
            if mode == 'failed': policy['Status'] = 'FAIL'
            if mode == 'authority': captures['Native']['ReceiptSha256'] = 'A' * 64
            if mode == 'sources': policy['PositiveSources'][0]['ObjectSha256'] = 'A' * 64
            if mode == 'profile': captures['Reference']['Result']['Profile'] = 'CM4'
            if mode == 'pin': captures['Reference']['Result']['ReferenceCommit'] = 'B' * 40
            if mode == 'duplicate-link': captures['Reference']['Result']['Links'] *= 2
            if mode == 'reference-path': captures['Reference']['Result']['Links'][0]['Machine'] = 'C:\\old\\machine.o'
            if mode == 'extra-side': captures['Injected'] = {}
            with self.subTest(mode=mode), self.assertRaises(S.Rejected):
                S.role_bindings(policy, captures, require_policy=require_policy)
            bad.append(mode)
        for verdict in (False, True, 0, 'PASS'):
            policy, captures, _ = fixture()
            with self.subTest(verdict=verdict), self.assertRaisesRegex(S.Rejected, 'policy validator'):
                S.role_bindings(policy, captures, require_policy=lambda report: verdict)
        self.note('rejected-authorities', bad)

    def test_lexical_alias_and_digest_rejection(self):
        for path in ('relative.o', 'C:/other.o', 'C:\\a\\..\\b.o', 'C:\\a\\b.o.', 'C:\\a\\b.o ', 'C:\\a\\\\b.o'):
            with self.subTest(path=path), self.assertRaises(S.Rejected):
                S.binding(path, 'A' * 64)
        for value in (True, None, 'a' * 64, 'A' * 63):
            with self.subTest(digest=value), self.assertRaises(S.Rejected):
                S.binding('C:\\a.o', value)

    def inspect_fixture(self, mode=None):
        policy, captures, buffers = fixture()
        calls, reads = [], []
        core, checker, frozen_join = object(), object(), object()
        images, decoders, views = {}, {}, {}
        roots = dict(Native=('SVC_Handler', 'PendSV_Handler', 'fiber_port_start_first_context'),
            Reference=('prvPortStartFirstTask', 'vPortSVCHandler', 'xPortPendSVHandler'))
        expected = {side: dict(Machine=directory + '\\image.elf.ltrans0.ltrans.o',
            Final=directory + '\\image.elf', Disassembly=directory + '\\image.elf.dis',
            LinkMap=directory + '\\image.map', MachineDisassembly=directory + '\\image.elf.ltrans0.ltrans.o.dis',
            Startup=captures[side]['Result']['Sources'][8 if side == 'Native' else 3]['Object'])
            for side, directory in (('Native', 'C:\\selected'), ('Reference', 'C:\\reference\\emit-relocs'))}
        class Image:
            def __init__(image, side, reader, machine, final, disassembly, *, provider_objects, link_map):
                self.assertIs(reader, core, 'OWNERSHIP: core reader')
                actual = dict(Machine=str(machine), Final=str(final), Disassembly=str(disassembly),
                    LinkMap=str(link_map))
                self.assertEqual(actual, {key: expected[side][key] for key in actual}, 'OWNERSHIP: adapter roles')
                self.assertEqual(provider_objects, {expected[side][role]: Path(expected[side][role])
                    for role in ('Machine', 'Startup')}, 'OWNERSHIP: own provider objects')
                image.side, image.seen = side, []
                images[side] = image
                calls.append(dict(Side=side, Machine=str(machine), Final=str(final), Disassembly=str(disassembly),
                    Providers=list(provider_objects), LinkMap=str(link_map)))
            def function(image, name):
                self.assertIn(name, roots[image.side], 'OWNERSHIP: root membership')
                image.seen.append(name)
                return dict(Name=name, GeneratedMachineBoundRootPreservation=mode != 'bad-root',
                    CanonicalProtocolValidated=False)
        class NativeImage(Image):
            def __init__(image, core, machine, final, disassembly, *, provider_objects, link_map):
                super().__init__('Native', core, machine, final, disassembly,
                    provider_objects=provider_objects, link_map=link_map)
        class ReferenceImage(Image):
            def __init__(image, core, machine, final, disassembly, *, provider_objects, link_map):
                super().__init__('Reference', core, machine, final, disassembly,
                    provider_objects=provider_objects, link_map=link_map)
        def decode(machine, disassembly):
            sides = [side for side in S.SIDES if str(machine) == expected[side]['Machine']]
            self.assertEqual(len(sides), 1, 'OWNERSHIP: decoder machine')
            side = sides[0]
            self.assertEqual(str(disassembly), expected[side]['MachineDisassembly'], 'OWNERSHIP: decoder dump')
            decoded = SimpleNamespace(side=side)
            decoders[side] = decoded
            calls.append(dict(Decoder=side, Machine=str(machine), Disassembly=str(disassembly)))
            return decoded
        def view(side, decoded, image):
            self.assertIs(decoded, decoders[side], 'OWNERSHIP: view decoder')
            self.assertIs(image, images[side], 'OWNERSHIP: view image')
            value = SimpleNamespace(side=side)
            views[side] = value
            calls.append(dict(View=side))
            return value
        def join(native, reference, actual_checker, master, ledger, actual_join):
            self.assertIs(native, views['Native'], 'OWNERSHIP: native join view')
            self.assertIs(reference, views['Reference'], 'OWNERSHIP: reference join view')
            self.assertIs(actual_checker, checker, 'OWNERSHIP: checker')
            self.assertIs(actual_join, frozen_join, 'OWNERSHIP: frozen join')
            self.assertEqual((master, ledger), ('MASTER', 'POLICY'), 'OWNERSHIP: ledger order')
            self.assertEqual({side: tuple(image.seen) for side, image in images.items()}, roots,
                'OWNERSHIP: all own roots')
            calls.append(dict(Join=True, Master=master, Policy=ledger))
            return dict(CanonicalProtocolValidated=mode != 'bad-join', ClosedBodies=6, RequiredCellsSatisfied=0)
        helpers = dict(native_roots=SimpleNamespace(NativeCM3LTOImage=NativeImage, ROOTS=roots['Native']),
            reference_roots=SimpleNamespace(ReferenceCM3LTOImage=ReferenceImage, ROOTS=roots['Reference']),
            native_protocol=SimpleNamespace(NativeProtocolView=lambda decoded, image: view('Native', decoded, image)),
            reference_protocol=SimpleNamespace(ReferenceProtocolView=lambda decoded, image: view('Reference', decoded, image)),
            decoder=SimpleNamespace(Object=decode), checker=checker, join=frozen_join,
            archive_join=SimpleNamespace(check_archive_pair=join))
        def read(path):
            reads.append(path)
            return b'CHANGED' if mode == 'closing-drift' and len(reads) > 12 else buffers[path]
        if mode == 'opening-drift':
            buffers['C:\\selected\\image.elf'] = b'CHANGED'
        policy_checks = []
        def validate(report):
            policy_checks.append(report)
            require_policy(report)
            if mode == 'closing-policy-false' and len(policy_checks) == 2:
                return False
        with patch('subprocess.Popen', side_effect=AssertionError('no tools')), \
                patch('os.system', side_effect=AssertionError('no shell')), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('use immutable read callback')):
            result = S.inspect(core, read, policy, captures, helpers, b'MASTER', b'POLICY', require_policy=validate)
        self.assertEqual(len(policy_checks), 2, 'OWNERSHIP: opening and closing policy validation')
        return result, calls, reads

    def test_process_free_recompute_and_no_inherited_controls(self):
        result, calls, reads = self.inspect_fixture()
        self.assertEqual(len(reads), 24)
        self.assertEqual(reads[:12], reads[12:])
        self.assertEqual(len(calls), 7)
        self.assertEqual(result['ReadFiles'], 12)
        self.assertEqual(result['TransportControlsExecuted'], 0)
        self.assertEqual(result['CanonicalControlsExecuted'], 0)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        self.assertTrue(all(result[name] is False for name in S.NONCLAIMS))
        self.assertTrue(result['FreshFinalCanonicalRootsRecomputed'])
        self.note('synthetic-recompute', dict(Result=result, Calls=calls, Reads=reads))
        mutations = (
            ('wrong-factory', "factory = adapter.NativeCM3LTOImage if side == 'Native' else adapter.ReferenceCM3LTOImage",
                'factory = adapter.NativeCM3LTOImage', AttributeError, 'NativeCM3LTOImage'),
            ('decoder-dump', "Object(paths['Machine'], paths['MachineDisassembly'])",
                "Object(paths['Machine'], paths['Disassembly'])", AssertionError, 'OWNERSHIP: decoder dump'),
            ('provider-object', "str(paths['Startup']): paths['Startup']",
                "str(paths['Final']): paths['Final']", AssertionError, 'OWNERSHIP: own provider objects'),
            ('link-map', "link_map=paths['LinkMap']", "link_map=paths['Final']", AssertionError, 'OWNERSHIP: adapter roles'),
            ('join-side', "check_archive_pair(views['Native'], views['Reference']",
                "check_archive_pair(views['Native'], views['Native']", AssertionError, 'OWNERSHIP: reference join view'),
            ('ledger-order', "master_ledger.decode('ascii'), policy_ledger.decode('ascii')",
                "policy_ledger.decode('ascii'), master_ledger.decode('ascii')", AssertionError, 'OWNERSHIP: ledger order'),
        )
        rejected = []
        for name, old, new, error, diagnostic in mutations:
            raw = SUBJECT_BYTES.decode('ascii')
            self.assertEqual(raw.count(old), 1, 'unique ownership mutation anchor: ' + name)
            mutant = importlib.util.module_from_spec(spec)
            exec(compile(raw.replace(old, new), str(HERE / 'final.py'), 'exec'), mutant.__dict__)
            with self.subTest(mutation=name), patch.dict(globals(), S=mutant), self.assertRaisesRegex(error, diagnostic):
                self.inspect_fixture()
            rejected.append(name)
        self.note('rejected-ownership-mutations', rejected)

    def test_reject_actual_inspector_or_opening_closing_drift(self):
        for mode in ('opening-drift', 'closing-drift', 'bad-root', 'bad-join', 'closing-policy-false'):
            with self.subTest(mode=mode), self.assertRaises(S.Rejected):
                self.inspect_fixture(mode)

    def test_missing_helper_or_aliased_roles(self):
        policy, captures, _ = fixture()
        policy['FinalLink']['Disassembly'] = copy.deepcopy(policy['FinalLink']['WorkerDisassembly'])
        with self.assertRaises(S.Rejected):
            S.role_bindings(policy, captures, require_policy=require_policy)
        with self.assertRaises(S.Rejected):
            S.inspect(None, lambda path: b'', {}, {}, {}, b'', b'', require_policy=require_policy)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if not args.output_dir.is_absolute() or output.exists() or output.is_relative_to(ROOT):
        parser.error('fresh external retained output directory required')
    output.mkdir(parents=True)
    global OUTPUT
    OUTPUT = output
    source = captured_sources()
    for name, raw in source.items():
        (output / name).write_bytes(raw)
    log = io.StringIO()
    result = unittest.TextTestRunner(stream=log, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    (output / 'tests.log').write_text(log.getvalue(), encoding='ascii', newline='\n')
    closed = all((HERE / name).read_bytes() == raw and (output / name).read_bytes() == raw for name, raw in source.items())
    report = dict(Status='PASS' if result.wasSuccessful() and result.testsRun == 6 and closed else 'FAIL',
        Tests=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), SourceClosureVerified=closed,
        CompilerInvocations=0, ActualELFTested=False, ActualCaptureRead=False, Qualification=False,
        RequiredCellsSatisfied=0, SourceHashes={name: sha(raw) for name, raw in source.items()})
    (output / 'results.json').write_bytes(encoded(report))
    files = {p.name: dict(Size=p.stat().st_size, Sha256=sha(p.read_bytes())) for p in output.iterdir() if p.is_file()}
    (output / 'manifest.json').write_bytes(encoded(dict(Files=files)))
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report['Status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
