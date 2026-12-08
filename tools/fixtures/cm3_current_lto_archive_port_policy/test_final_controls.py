"""Bounded synthetic helper tests, not ELF, capture, CPU or hardware evidence."""
import argparse
import ast
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
SOURCE = (HERE / 'final_controls.py').read_bytes()
REPLAY_SOURCE = (HERE / 'final_replay.py').read_bytes()
SELF_SOURCE = Path(__file__).read_bytes()
OUTPUT = None
INPUTS = {}
EVENTS = []


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


subject = inject('selected_final_controls_host', HERE / 'final_controls.py', SOURCE)
replay = inject('selected_final_controls_host_replay', HERE / 'final_replay.py', REPLAY_SOURCE)


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def checked_path(path, *, fresh):
    result = Path(path).resolve()
    if fresh and result.exists():
        raise ValueError('output must be fresh')
    return result


API = SimpleNamespace(checked_path=checked_path, files_under=files_under)
SUFFIXES = dict(Machine='.bin', Final='.bin', Disassembly='.txt', LinkMap='.map',
                Startup='.bin', MachineDisassembly='.txt')


def catalogs():
    # Read only the literal catalogs, never execute frozen readers or ELF code.
    result = {}
    for side in ('Native', 'Reference'):
        relative, _ = subject.SOURCES[side.lower() + '_mutations']
        tree = ast.parse(INPUTS[subject.ROOT / relative])
        values = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == 'CASES' for target in node.targets)]
        if len(values) != 1:
            raise ValueError('one literal frozen CASES assignment required')
        result[side] = SimpleNamespace(CASES=values[0])
    return result


def role_rows(root):
    return {side: {role: dict(Path=str(root / side / (role + SUFFIXES[role])))
                   for role in subject.CANONICAL} for side in ('Native', 'Reference')}


def physical(info):
    return dict(Device=info.st_dev, FileId=info.st_ino, Links=info.st_nlink)


def stat_tuple(info):
    return info.st_dev, info.st_ino, info.st_nlink, info.st_size


def changed_stat(info, **changes):
    return SimpleNamespace(**dict(dict(st_dev=info.st_dev, st_ino=info.st_ino,
        st_nlink=info.st_nlink, st_size=info.st_size, st_mode=info.st_mode), **changes))


@contextlib.contextmanager
def mock_stat(path, value):
    real_stat = Path.stat
    def selected(actual, *args, **kwargs):
        if actual == path:
            return value() if callable(value) else value
        return real_stat(actual, *args, **kwargs)
    with patch.object(Path, 'stat', selected):
        yield


class Tests(unittest.TestCase):
    def output(self, suffix):
        return replay.Output(OUTPUT / 'cases' / (self._testMethodName + '-' + suffix), API)

    def reject(self, pattern, action, label=None, exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised:
            action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label or pattern,
                           Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def private(self, suffix, names=('one.bin',)):
        output = self.output(suffix)
        paths = [output.path / 'private' / name for name in names]
        private = subject.PrivateArtifacts(output, paths, Path.read_bytes)
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'synthetic original')
        return output, private, paths

    def report(self):
        report = dict(Status=subject.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
            OwnFinalInputsBound=True, FreshNegativeControlsExecuted=True,
            CanonicalProtocolValidated=True, InputClosureVerified=True, OutputSealVerified=True,
            TransportControlsExecuted=32, CanonicalControlsExecuted=2, PrivateFilesVerified=172,
            RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
            Replay=dict(OwnFinalInputsBound=True, ReadFiles=12, CanonicalJoin=dict(ClosedBodies=6)),
            Controls={side: dict(Transport=[{} for _ in range(16)], Canonical=[{}])
                      for side in ('Native', 'Reference')},
            InputHashes={'synthetic': 'A' * 64},
            InputPhysicalIdentities={'synthetic': [1, 2, 1, 3]}, ClosingFilesVerified=1)
        report.update(dict.fromkeys(replay.NOCLAIMS, False))
        return report

    def binding(self, suffix, side='Native', canonical=False):
        output = self.output(suffix)
        roles = subject.CANONICAL if canonical else subject.TRANSPORT
        name, reason = ('coherent-svc-immediate', 'CM3-CLOSED-ROOTS') if canonical else catalogs()[side].CASES[0]
        directory = output.path / 'controls' / side / ('protocol-mutants' if canonical else 'mutants') / name
        originals = {role: (output.path / 'synthetic-basis' / (role + SUFFIXES[role]),
                           ('synthetic ' + role).encode('ascii')) for role in roles}
        paths = [directory / (role + SUFFIXES[role]) for role in roles]
        private = subject.PrivateArtifacts(output, paths, Path.read_bytes)
        directory.mkdir(parents=True)
        rows = []
        for role, path in zip(roles, paths):
            raw = originals[role][1]
            if role == 'Machine':
                raw = b'S' + raw[1:]
            path.write_bytes(raw)
            row = dict(Role=role, Path=str(path), Sha256=sha(raw))
            if side == 'Reference' and not canonical:
                row['PhysicalIdentity'] = physical(path.stat())
            rows.append(row)
        prefix = 'Native/fiber_port_start_first_context/' if side == 'Native' else 'Reference/prvPortStartFirstTask/'
        record = dict(Name=name, Expected=reason, Status='PASS', Error=None,
            ImmutableInputBuffersConsumed=True, ClosingFilesVerified=len(roles), Files=rows,
            Edits=[dict(Role='Machine', FileOffset=0, Before='73', After='53')],
            Rejection='REJECT:' + reason + ':' + (prefix if canonical else 'synthetic rejection'))
        if canonical:
            record.update(TransportPreservationAccepted=True, TwinComparisonExecuted=False,
                          SourceAuthorityPreserved=False)
        def check():
            subject.bind_controls(side, [record], [(name, reason)], roles, private, originals,
                                  canonical=canonical)
        return output, private, record, check

    def prepared(self, *, corrupt=None, conflict=None):
        buffers = {path: raw for path, raw in INPUTS.items()}
        if corrupt is not None:
            buffers[corrupt] += b'\n# synthetic source drift\n'
        def read(path, digest):
            raw = buffers[path]
            if sha(raw) != digest:
                raise ValueError('host pin mismatch: ' + path.name)
            return raw
        admitted = SimpleNamespace(buffers={}, close=Mock())
        if conflict is not None:
            admitted.buffers[conflict] = b'already enrolled other source'
        suite = SimpleNamespace(watch=SimpleNamespace(read=read), admitted=admitted)
        state = (suite, 'unused-modules', 'unused-policy', 'unused-leaf',
                 'unused-bundle', 'unused-captures', 'unused-roles')
        positive = SimpleNamespace(prepare=Mock(return_value=state))
        return positive, state

    def test_current_source_and_all_pins(self):
        self.assertEqual(subject.executed_source(), SOURCE)
        self.assertEqual(sha(REPLAY_SOURCE), subject.REPLAY_SHA)
        self.assertEqual(subject.__dict__['__executed_source_bytes__'], SOURCE)
        self.assertEqual(replay.__dict__['__executed_source_bytes__'], REPLAY_SOURCE)
        pins = list(subject.SOURCES.values()) + list(replay.HELPERS.values()) + [
            ('tools/fixtures/cm3_current_lto_archive_port_policy/controls.py', replay.POLICY_SHA),
            ('tools/fixtures/cm3_current_lto_archive_port_policy/final.py', replay.LEAF_SHA),
            ('tools/fixtures/cm3_current_lto_archive_port_policy/FINAL_REPLAY_CONTRACT.md', replay.LEAF_CONTRACT_SHA)]
        for relative, digest in pins:
            with self.subTest(source=relative):
                self.assertEqual(sha(INPUTS[subject.ROOT / relative]), digest)
        self.assertEqual(subject.sha(b'abc'), sha(b'abc'))
        self.assertEqual(subject.encoded(dict(z=1, a='ascii')), encoded(dict(a='ascii', z=1)))
        self.reject('Out of range', lambda: subject.encoded(dict(value=float('nan'))))

    def test_prepare_rejects_changed_replay_before_loading(self):
        with patch.object(subject, 'executed_source', return_value=SOURCE), \
                patch.object(Path, 'read_bytes', return_value=REPLAY_SOURCE + b'\n# drift\n'), \
                patch.object(subject, 'load') as load:
            self.reject('unchanged reviewed positive replay', lambda: subject.prepare(object()))
            load.assert_not_called()

    def test_prepare_enrolls_exact_source_buffers(self):
        positive, state = self.prepared()
        args = object()
        with patch.object(subject, 'load', return_value=positive) as load:
            self.assertEqual(subject.prepare(args), (positive, state))
        load.assert_called_once_with('selected_final_controls_positive_enclosure', HERE / 'final_replay.py', REPLAY_SOURCE)
        positive.prepare.assert_called_once_with(args)
        self.assertEqual(positive.__dict__['__executed_source_bytes__'], REPLAY_SOURCE)
        state[0].admitted.close.assert_called_once_with()
        enrolled = state[0].admitted.buffers
        expected = {HERE / 'final_controls.py', HERE / 'FINAL_CONTROLS_CONTRACT.md'}
        expected.update(subject.ROOT / relative for relative, _ in subject.SOURCES.values())
        self.assertEqual(set(enrolled), expected)
        for path, raw in enrolled.items():
            self.assertEqual(raw, INPUTS[path])

    def test_prepare_rejects_each_source_pin_and_enrollment_conflict(self):
        for relative, _ in subject.SOURCES.values():
            with self.subTest(source=relative):
                positive, state = self.prepared(corrupt=subject.ROOT / relative)
                with patch.object(subject, 'load', return_value=positive):
                    self.reject('host pin mismatch', lambda: subject.prepare(object()), relative)
                state[0].admitted.close.assert_not_called()
        positive, state = self.prepared(conflict=HERE / 'final_controls.py')
        with patch.object(subject, 'load', return_value=positive):
            self.reject('cannot replace enrolled source', lambda: subject.prepare(object()))
        state[0].admitted.close.assert_not_called()

    def test_invocation_detaches_namespace_nested_arguments_and_sys_argv(self):
        args = argparse.Namespace(output_dir='original-output', inputs=['one', 'two'],
            options=dict(filters=[dict(roles=['Machine'])]))
        original = copy.deepcopy(vars(args))
        argv = ['final_controls.py', '--output-dir', 'original-output']
        with patch.object(sys, 'argv', argv):
            snapshot = subject.invocation(args)
            expected = dict(Interpreter=sys.executable, Argv=list(argv), Arguments=original)
            self.assertEqual(snapshot, expected)
            self.assertIsNot(snapshot['Arguments'], vars(args))
            self.assertIsNot(snapshot['Argv'], argv)
            args.output_dir = 'later-output'
            args.inputs[0] = 'later-input'
            args.options['filters'][0]['roles'].append('Final')
            args.options['new'] = ['later-setting']
            args.new_attribute = 'later-attribute'
            del args.output_dir
            argv[0] = 'different-driver.py'
            argv.append('--later-argument')
            self.assertEqual(snapshot, expected)
            EVENTS.append(dict(Test=self._testMethodName, DetachedInvocation=copy.deepcopy(snapshot)))

    def test_invocation_snapshot_mutation_cannot_modify_caller(self):
        args = argparse.Namespace(options=dict(rows=[dict(names=['original'])]))
        argv = ['final_controls.py', 'original']
        original = copy.deepcopy(vars(args))
        with patch.object(sys, 'argv', argv):
            snapshot = subject.invocation(args)
            snapshot['Arguments']['options']['rows'][0]['names'].append('receipt-only-change')
            snapshot['Arguments']['new'] = 'receipt-only-setting'
            snapshot['Argv'][0] = 'receipt-only-program'
            self.assertEqual(vars(args), original)
            self.assertEqual(argv, ['final_controls.py', 'original'])
            self.assertNotEqual(subject.invocation(args), snapshot)

    def test_run_report_uses_invocation_helper_before_any_capture_work(self):
        args = argparse.Namespace(output_dir='synthetic-not-opened')
        snapshot = dict(Interpreter='synthetic-interpreter', Argv=['synthetic'],
                        Arguments=dict(output_dir=args.output_dir))
        stopped = RuntimeError('host stop before any capture or binary work')
        output = SimpleNamespace(put=Mock(side_effect=stopped), revoke=Mock())
        positive = SimpleNamespace(NOCLAIMS=replay.NOCLAIMS, Output=Mock(return_value=output))
        suite = SimpleNamespace(output='synthetic-not-opened', api=API,
            admitted=SimpleNamespace(buffers={Path('synthetic-source.py'): b'not executable'}))
        state = (suite, None, None, None, dict(Descriptor={}), None, None)
        with patch.object(subject, 'prepare', return_value=(positive, state)) as prepare, \
                patch.object(subject, 'invocation', return_value=snapshot) as invocation:
            self.reject('host stop before any capture or binary work', lambda: subject.run(args),
                        exception=RuntimeError)
        invocation.assert_called_once_with(args)
        detached = invocation.call_args.args[0]
        self.assertIsNot(detached, args)
        prepare.assert_called_once_with(detached)
        self.assertIs(prepare.call_args.args[0], detached)
        output.revoke.assert_called_once()
        report, error = output.revoke.call_args.args
        self.assertIs(error, stopped)
        self.assertIs(report['Invocation'], snapshot)

    def test_private_fresh_canonical_contained_distinct_paths(self):
        output = self.output('paths')
        valid = output.path / 'private' / 'one.bin'
        existing = output.path / 'existing.bin'
        existing.write_bytes(b'kept diagnostic')
        for label, paths, message in (
                ('duplicate', [valid, valid], 'distinct private paths'),
                ('relative', [Path('not-absolute.bin')], 'fresh canonical contained'),
                ('outside', [output.path.parent / 'outside.bin'], 'fresh canonical contained'),
                ('traversal', [output.path / 'private' / '..' / 'one.bin'], 'fresh canonical contained'),
                ('existing', [existing], 'fresh canonical contained')):
            with self.subTest(case=label):
                self.reject(message, lambda: subject.PrivateArtifacts(output, paths, Path.read_bytes), label)

    def test_private_membership_rejected_before_read(self):
        output, private, paths = self.private('membership')
        with patch.object(private, 'raw_read') as read:
            for path in (output.path / 'unknown.bin', paths[0].parent / '..' / 'private' / paths[0].name):
                self.reject('predetermined canonical private', lambda: private.read(path, 'A' * 64), str(path))
            read.assert_not_called()

    def test_private_hashes_and_complete_set(self):
        output, private, paths = self.private('hashes', ('one.bin', 'two.bin'))
        self.reject('private immutable-reader file hash', lambda: private.read(paths[0], '0' * 64))
        self.assertEqual(output.expected, {})
        self.assertEqual(private.identities, {})
        digest = sha(paths[0].read_bytes())
        self.assertEqual(private.read(paths[0], digest), b'synthetic original')
        self.assertEqual(private.read(str(paths[0]), digest), b'synthetic original')
        self.reject('complete predetermined private artifact set', private.verify)
        private.read(paths[1], sha(paths[1].read_bytes()))
        private.verify()
        output.verify()
        self.assertEqual(len(private.identities), 2)

    def test_private_late_bytes_and_rehash_cannot_replace_admission(self):
        output, private, paths = self.private('drift')
        path = paths[0]
        private.read(path, sha(path.read_bytes()))
        path.write_bytes(b'SYNTHETIC ALTERED!')
        self.reject('private immutable-reader file hash', private.verify)
        self.reject('cannot change after admission', lambda: private.read(path, sha(path.read_bytes())))
        self.reject('intended output hashes', output.verify)

    def test_private_same_byte_physical_replacement(self):
        output, private, paths = self.private('replacement')
        path = paths[0]
        raw = path.read_bytes()
        private.read(path, sha(raw))
        original_identity = private.identities[path]
        with mock_stat(path, changed_stat(path.stat(), st_ino=original_identity[1] + 1)):
            self.reject('(?i)physical|identity', lambda: private.read(path, sha(raw)))
            self.reject('(?i)physical|identity', private.verify)
        self.assertEqual(private.identities[path], original_identity)
        self.assertEqual(path.read_bytes(), raw)

    def test_private_reader_physical_identity_is_bound_before_first_admission(self):
        output, private, paths = self.private('reader-identity')
        path = paths[0]
        raw, info = path.read_bytes(), path.stat()
        observed = physical(info)
        with mock_stat(path, changed_stat(info, st_ino=info.st_ino + 1)):
            self.reject('(?i)physical|identity', lambda: private.read(path, sha(raw), observed))
        self.assertEqual(private.identities, {})
        self.assertEqual(output.expected, {})
        self.assertEqual(path.read_bytes(), raw)

    def test_private_exact_reader_identity_and_legacy_two_argument_api(self):
        output, private, paths = self.private('reader-positive', ('reference.bin', 'legacy.bin'))
        reference, legacy = paths
        raw, info = reference.read_bytes(), reference.stat()
        observed = physical(info)
        self.assertEqual(private.read(reference, sha(raw), observed), raw)
        self.assertEqual(private.identities[reference], stat_tuple(info))
        self.assertEqual(private.mutable_identities[reference], stat_tuple(info)[:3])
        observed['FileId'] += 1
        self.assertEqual(private.identities[reference], stat_tuple(info))
        legacy_raw = legacy.read_bytes()
        self.assertEqual(private.read(legacy, sha(legacy_raw)), legacy_raw)
        private.verify()
        output.verify()

    def test_private_mutable_identity_survives_legitimate_pre_admission_resizes(self):
        output, private, paths = self.private('resize')
        path = paths[0]
        info = path.stat()
        first = path.read_bytes()
        self.assertEqual(private.read_mutable(path), first)
        self.assertEqual(private.mutable_identities[path], stat_tuple(info)[:3])
        self.assertEqual(private.identities, {})
        self.assertEqual(output.expected, {})
        for raw in (b'a longer synthetic text buffer before admission\r\n', b'short\n'):
            path.write_bytes(raw)
            self.assertEqual(private.read_mutable(path), raw)
            self.assertEqual(private.mutable_identities[path], stat_tuple(info)[:3])
            self.assertEqual(private.identities, {})
            self.assertEqual(output.expected, {})
        observed = physical(path.stat())
        self.assertEqual(private.read(path, sha(raw), observed), raw)
        self.assertEqual(private.identities[path], stat_tuple(path.stat()))
        private.verify()
        output.verify()

    def test_private_first_mutable_read_rejects_same_bytes_replaced_identity(self):
        for index, field in enumerate(('st_dev', 'st_ino', 'st_nlink')):
            output, private, paths = self.private(str(index))
            path = paths[0]
            raw, info = path.read_bytes(), path.stat()
            self.assertEqual(private.read_mutable(path), raw)
            original_identity = private.mutable_identities[path]
            replacement = changed_stat(info, **{field: getattr(info, field) + 1})
            with mock_stat(path, replacement):
                self.reject('(?i)physical|identity', lambda: private.read_mutable(path), field)
                self.reject('(?i)physical|identity', lambda: private.read(path, sha(raw)), field + '/admit')
            self.assertEqual(private.mutable_identities[path], original_identity)
            self.assertEqual(private.identities, {})
            self.assertEqual(output.expected, {})
            self.assertEqual(path.read_bytes(), raw)

    def test_private_stat_brackets_reject_changes_during_actual_read(self):
        for mode in ('mutable', 'admit'):
            for index, field in enumerate(('st_dev', 'st_ino', 'st_nlink', 'st_size')):
                output, private, paths = self.private(mode + str(index))
                path = paths[0]
                raw, info = path.read_bytes(), path.stat()
                after = changed_stat(info, **{field: getattr(info, field) + 1})
                events = []
                phase = dict(read=False)
                def stat():
                    events.append('stat-after' if phase['read'] else 'stat-before')
                    return after if phase['read'] else info
                def read(actual):
                    self.assertEqual(actual, path)
                    events.append('read')
                    phase['read'] = True
                    return raw
                with mock_stat(path, stat), patch.object(private, 'raw_read', read):
                    action = (lambda: private.read_mutable(path)) if mode == 'mutable' else (
                        lambda: private.read(path, sha(raw), physical(info)))
                    self.reject('(?i)physical|identity|while.*read', action, mode + '/' + field)
                self.assertIn('stat-before', events[:events.index('read')])
                self.assertIn('stat-after', events[events.index('read') + 1:])
                self.assertEqual(private.identities, {})
                self.assertEqual(output.expected, {})
                self.assertEqual(path.read_bytes(), raw)

    def test_private_mutable_reads_cannot_change_admitted_hash_or_size(self):
        for index, raw in enumerate((b'SYNTHETIC ORIGINAL', b'longer text after admission\n')):
            output, private, paths = self.private(str(index))
            path = paths[0]
            original = path.read_bytes()
            private.read(path, sha(original))
            identity = private.identities[path]
            digest = output.expected[path.relative_to(output.path).as_posix()]
            path.write_bytes(raw)
            self.reject('(?i)hash|physical|identity|admission', lambda: private.read_mutable(path))
            self.assertEqual(private.identities[path], identity)
            self.assertEqual(output.expected[path.relative_to(output.path).as_posix()], digest)

    def test_private_mutable_membership_rejected_before_read(self):
        output, private, paths = self.private('mutable-membership')
        with patch.object(private, 'raw_read') as read:
            self.reject('predetermined canonical private',
                        lambda: private.read_mutable(output.path / 'not-declared.bin'))
            read.assert_not_called()

    def test_private_hardlink_is_not_single_physical_file(self):
        output, private, paths = self.private('hardlink')
        path = paths[0]
        os.link(path, output.path / 'retained-hardlink.bin')
        self.assertEqual(path.stat().st_nlink, 2)
        self.reject('private physical identity', lambda: private.read(path, sha(path.read_bytes())))

    def test_private_missing_member_and_extra_output_member(self):
        output, private, paths = self.private('missing')
        path = paths[0]
        private.read(path, sha(path.read_bytes()))
        path.rename(path.with_suffix('.retained'))
        self.reject('.*', private.verify, exception=FileNotFoundError)
        output, private, paths = self.private('extra')
        private.read(paths[0], sha(paths[0].read_bytes()))
        (output.path / 'undeclared.bin').write_bytes(b'preserve unexpected diagnostic')
        private.verify()
        self.reject('exact declared artifact membership', output.verify)

    def test_actual_catalogs_declare_and_close_exact_172_synthetic_files(self):
        output = self.output('catalogs')
        rows = role_rows(output.path / 'synthetic-basis')
        actual = catalogs()
        paths = subject.private_paths(output.path, rows, actual)
        self.assertEqual(len(paths), 172)
        self.assertEqual(len(set(paths)), 172)
        expected = []
        for side in ('Native', 'Reference'):
            for name, _ in actual[side].CASES:
                expected.extend(output.path / 'controls' / side / 'mutants' / name / (role + SUFFIXES[role])
                                for role in subject.TRANSPORT)
            expected.extend(output.path / 'controls' / side / 'protocol-mutants' / 'coherent-svc-immediate' /
                            (role + SUFFIXES[role]) for role in subject.CANONICAL)
        self.assertEqual(paths, expected)
        private = subject.PrivateArtifacts(output, paths, Path.read_bytes)
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = ('SYNTHETIC, NOT ELF: ' + path.relative_to(output.path).as_posix()).encode('ascii')
            path.write_bytes(raw)
            self.assertEqual(private.read(path, sha(raw)), raw)
        private.verify()
        output.verify()
        self.assertEqual(len(private.identities), 172)
        EVENTS.append(dict(Test=self._testMethodName, SyntheticPrivateFilesVerified=172))

    def test_catalog_shape_duplicate_names_and_noncanonical_names(self):
        output = self.output('bad-catalogs')
        rows = role_rows(output.path / 'synthetic-basis')
        for label in ('list', 'short', 'duplicate', 'empty', 'dot', 'parent', 'slash',
                      'backslash', 'nonstring', 'empty-reason', 'nonstring-reason'):
            actual = catalogs()
            cases = list(actual['Native'].CASES)
            if label == 'list':
                actual['Native'].CASES = cases
            elif label == 'short':
                actual['Native'].CASES = tuple(cases[:-1])
            else:
                if label == 'duplicate':
                    cases[1] = cases[0]
                else:
                    names = dict(empty='', dot='.', parent='..', slash='a/b', backslash='a\\b', nonstring=1)
                    cases[0] = (names[label], 'reason') if label in names else (
                        cases[0][0], '' if label == 'empty-reason' else 1)
                actual['Native'].CASES = tuple(cases)
            with self.subTest(case=label):
                self.reject('fixed sixteen-case|canonical fixed case',
                            lambda: subject.private_paths(output.path, rows, actual), label)

    def test_sequential_byte_and_complete_hash_edits(self):
        originals = dict(Machine=b'abcdef', Disassembly=b'old text\r\n', Startup=b'unchanged')
        files = dict(Machine=b'aXZdef', Disassembly=b'new text\r\n', Startup=b'unchanged')
        record = dict(Edits=[dict(Role='Machine', FileOffset=1, Before='6263', After='5859'),
                            dict(Role='Machine', FileOffset=2, Before='5964', After='5a64'),
                            dict(Role='Disassembly', BeforeSha256=sha(originals['Disassembly']),
                                 AfterSha256=sha(files['Disassembly']))])
        before = copy.deepcopy((record, originals, files))
        subject.bind_edits(record, originals, files)
        self.assertEqual((record, originals, files), before)
        subject.bind_edits(dict(Edits=[dict(Role='Machine', FileOffset=5, Before='66', After='46')]),
                           dict(Machine=b'abcdef'), dict(Machine=b'abcdeF'))
        intermediate = b'aXcdef'
        subject.bind_edits(dict(Edits=[dict(Role='Machine', FileOffset=1, Before='62', After='58'),
            dict(Role='Machine', BeforeSha256=sha(intermediate), AfterSha256=sha(b'whole new file'))]),
            dict(Machine=b'abcdef'), dict(Machine=b'whole new file'))

    def test_byte_edits_require_bounded_actual_original_fields(self):
        valid = dict(Role='Machine', FileOffset=1, Before='62', After='58')
        variants = [('role', dict(Role='Foreign')), ('negative', dict(FileOffset=-1)),
            ('bool', dict(FileOffset=True)), ('float', dict(FileOffset=1.0)),
            ('past-end', dict(FileOffset=6)), ('overrun', dict(FileOffset=5, Before='6667', After='5859')),
            ('before-type', dict(Before=b'b')), ('after-type', dict(After=b'X')),
            ('empty', dict(Before='', After='')), ('empty-old', dict(Before='')),
            ('empty-new', dict(After='')), ('no-op', dict(After='62')), ('wrong-before', dict(Before='61')),
            ('odd-hex', dict(Before='6')), ('invalid-hex', dict(After='xx'))]
        for label, changes in variants:
            edit = dict(valid, **changes)
            with self.subTest(case=label):
                self.reject('.*', lambda: subject.bind_edits(dict(Edits=[edit]),
                    dict(Machine=b'abcdef'), dict(Machine=b'aXcdef')), label)
        for edits in (None, [], (), 'decorative'):
            self.reject('actual edits required', lambda: subject.bind_edits(dict(Edits=edits),
                dict(Machine=b'abcdef'), dict(Machine=b'aXcdef')), repr(edits))

    def test_variable_length_text_edits_use_sequential_resized_offsets(self):
        original = b'head:old\r\ntail:old\r\n'
        first = b'head:longer-value\r\ntail:old\r\n'
        changed = b'head:longer-value\r\ntail:X\r\n'
        tail_offset = first.index(b'old')
        self.assertNotEqual(tail_offset, original.rindex(b'old'))
        edits = [dict(Role='LinkMap', FileOffset=5, Before=b'old'.hex(), After=b'longer-value'.hex()),
                 dict(Role='LinkMap', FileOffset=tail_offset, Before=b'old'.hex(), After=b'X'.hex())]
        before = copy.deepcopy(edits)
        subject.bind_edits(dict(Edits=edits), dict(LinkMap=original), dict(LinkMap=changed))
        self.assertEqual(edits, before)
        subject.bind_edits(dict(Edits=[dict(Role='Disassembly', FileOffset=0,
            Before=b'long'.hex(), After=b'x'.hex())]), dict(Disassembly=b'long text\n'),
            dict(Disassembly=b'x text\n'))
        self.reject('private bytes equal declared edits/LinkMap', lambda: subject.bind_edits(
            dict(Edits=edits), dict(LinkMap=original), dict(LinkMap=changed + b'UNDECLARED TAIL')))
        bad_offsets = copy.deepcopy(edits)
        bad_offsets[1]['FileOffset'] = original.rindex(b'old')
        self.reject('actual original field bytes', lambda: subject.bind_edits(
            dict(Edits=bad_offsets), dict(LinkMap=original), dict(LinkMap=changed)))

    def test_complete_hash_edits_require_actual_before_after_and_change(self):
        for label in ('before', 'after', 'unchanged'):
            original, changed = b'old whole file', b'new whole file'
            if label == 'unchanged':
                changed = original
            edit = dict(Role='LinkMap', BeforeSha256=sha(original), AfterSha256=sha(changed))
            if label == 'before':
                edit['BeforeSha256'] = '0' * 64
            if label == 'after':
                edit['AfterSha256'] = '0' * 64
            with self.subTest(case=label):
                self.reject('actual complete-file hash edit', lambda: subject.bind_edits(dict(Edits=[edit]),
                    dict(LinkMap=original), dict(LinkMap=changed)), label)

    def test_edits_reject_undeclared_changes_decorations_and_unexplained_bytes(self):
        originals = dict(Machine=b'abc', Startup=b'xyz')
        edit = dict(Role='Machine', FileOffset=0, Before='61', After='41')
        self.reject('private bytes equal declared edits/Startup', lambda: subject.bind_edits(
            dict(Edits=[edit]), originals, dict(Machine=b'Abc', Startup=b'Xyz')))
        self.reject('private bytes equal declared edits/Machine', lambda: subject.bind_edits(
            dict(Edits=[edit]), originals, dict(Machine=b'ABc', Startup=b'xyz')))
        cancel = [edit, dict(Role='Machine', FileOffset=0, Before='41', After='61')]
        self.reject('no decorative edits or undeclared changed roles', lambda: subject.bind_edits(
            dict(Edits=cancel), originals, dict(originals)))
        decorative = [edit, dict(Role='Startup', FileOffset=0, Before='78', After='58'),
                      dict(Role='Startup', FileOffset=0, Before='58', After='78')]
        self.reject('no decorative edits or undeclared changed roles', lambda: subject.bind_edits(
            dict(Edits=decorative), originals, dict(Machine=b'Abc', Startup=b'xyz')))

    def test_transport_and_canonical_bindings_both_sides(self):
        for side in ('Native', 'Reference'):
            for canonical in (False, True):
                with self.subTest(side=side, canonical=canonical):
                    output, private, record, check = self.binding(side + str(canonical), side, canonical)
                    before = copy.deepcopy(record)
                    with patch.object(private, 'read', wraps=private.read) as read:
                        check()
                    self.assertEqual(len(read.call_args_list), len(record['Files']))
                    for call, row in zip(read.call_args_list, record['Files']):
                        supplied = call.args[2] if len(call.args) > 2 else call.kwargs.get('physical')
                        if side == 'Reference' and not canonical:
                            self.assertEqual(supplied, row['PhysicalIdentity'])
                            self.assertEqual(set(supplied), {'Device', 'FileId', 'Links'})
                        else:
                            self.assertNotIn('PhysicalIdentity', row)
                            self.assertIsNone(supplied)
                    private.verify()
                    output.verify()
                    self.assertEqual(record, before)
                    self.assertEqual(len(private.identities), 6 if canonical else 5)

    def test_reference_transport_requires_exact_reader_identity_for_every_role(self):
        variants = ['missing', 'none', 'bool', 'empty', 'list', 'extra-field', 'wrong-field']
        variants.extend(field + '/' + kind for field in ('Device', 'FileId', 'Links')
                        for kind in ('missing', 'bool-true', 'bool-false', 'float', 'wrong'))
        for role_index, role in enumerate(subject.TRANSPORT):
            for index, label in enumerate(variants):
                output, private, record, check = self.binding(str(role_index) + '-' + str(index), 'Reference')
                row = record['Files'][role_index]
                if label == 'missing':
                    del row['PhysicalIdentity']
                elif label == 'none': row['PhysicalIdentity'] = None
                elif label == 'bool': row['PhysicalIdentity'] = True
                elif label == 'empty': row['PhysicalIdentity'] = {}
                elif label == 'list': row['PhysicalIdentity'] = list(row['PhysicalIdentity'].values())
                elif label == 'extra-field': row['PhysicalIdentity']['Size'] = Path(row['Path']).stat().st_size
                elif label == 'wrong-field': row['PhysicalIdentity']['FileID'] = row['PhysicalIdentity'].pop('FileId')
                else:
                    field, kind = label.split('/')
                    if kind == 'missing': del row['PhysicalIdentity'][field]
                    elif kind == 'bool-true': row['PhysicalIdentity'][field] = True
                    elif kind == 'bool-false': row['PhysicalIdentity'][field] = False
                    elif kind == 'float': row['PhysicalIdentity'][field] = float(row['PhysicalIdentity'][field])
                    elif kind == 'wrong': row['PhysicalIdentity'][field] += 1
                with self.subTest(role=role, case=label):
                    self.reject('reference reader physical identity required|frozen reader physical identity',
                                check, role + '/' + label)
                    self.assertNotIn(Path(row['Path']), private.identities)

    def test_bindings_reject_verdict_reason_roles_path_hash_and_fake_edits(self):
        cases = ('name', 'expected', 'status', 'error', 'immutable-bool', 'closing-bool',
                 'closing-count', 'reason', 'rejection-type', 'reordered', 'missing', 'duplicate',
                 'extra', 'substituted-path', 'hash', 'fake-edit')
        for label in cases:
            output, private, record, check = self.binding(label)
            if label == 'name': record['Name'] = 'other-case'
            elif label == 'expected': record['Expected'] = 'OTHER'
            elif label == 'status': record['Status'] = 'FAIL'
            elif label == 'error': record['Error'] = 'hidden failure'
            elif label == 'immutable-bool': record['ImmutableInputBuffersConsumed'] = 1
            elif label == 'closing-bool': record['ClosingFilesVerified'] = True
            elif label == 'closing-count': record['ClosingFilesVerified'] = 4
            elif label == 'reason': record['Rejection'] = 'REJECT:OTHER:synthetic'
            elif label == 'rejection-type': record['Rejection'] = None
            elif label == 'reordered': record['Files'].reverse()
            elif label == 'missing': record['Files'].pop()
            elif label == 'duplicate': record['Files'][1] = dict(record['Files'][0])
            elif label == 'extra': record['Files'].append(dict(record['Files'][0]))
            elif label == 'substituted-path': record['Files'][0]['Path'] = str(output.path / 'other-case' / 'Machine.bin')
            elif label == 'hash': record['Files'][0]['Sha256'] = '0' * 64
            elif label == 'fake-edit': record['Edits'][0]['Before'] = 'ff'
            with self.subTest(case=label):
                self.reject('complete expected control verdict|actual intended rejection reason|'
                    'complete ordered private file roles|cannot substitute another private case|'
                    'private immutable-reader file hash|actual original field bytes', check, label)

    def test_binding_requires_exact_control_list_and_order(self):
        output, private, record, _ = self.binding('count')
        name, reason = catalogs()['Native'].CASES[0]
        originals = {role: (output.path / (role + SUFFIXES[role]), ('synthetic ' + role).encode('ascii'))
                     for role in subject.TRANSPORT}
        for rows in ([], (record,), [record, record]):
            self.reject('exact control count', lambda: subject.bind_controls('Native', rows,
                [(name, reason)], subject.TRANSPORT, private, originals))
        self.reject('complete expected control verdict', lambda: subject.bind_controls('Native', [record],
            [('other-first-case', reason)], subject.TRANSPORT, private, originals))

    def test_canonical_binding_requires_transport_and_exact_authority_rejection(self):
        for side in ('Native', 'Reference'):
            for index, (field, value) in enumerate((('TransportPreservationAccepted', False), ('TransportPreservationAccepted', 1),
                    ('TwinComparisonExecuted', True), ('TwinComparisonExecuted', 0),
                    ('SourceAuthorityPreserved', True), ('SourceAuthorityPreserved', 0),
                    ('Rejection', 'REJECT:CM3-CLOSED-ROOTS:Other/wrong-root/'))):
                output, private, record, check = self.binding(side + str(index), side, True)
                record[field] = value
                with self.subTest(side=side, field=field, value=value):
                    self.reject('coherent drift preserves transport|exact canonical SVC rejection', check, field)

    def test_report_exact_counts_bool_credit_and_stronger_claims(self):
        subject.require_report(self.report(), replay)
        for field, count in (('TransportControlsExecuted', 32), ('CanonicalControlsExecuted', 2),
                ('PrivateFilesVerified', 172), ('RequiredCellsSatisfied', 0),
                ('NativeCommandsExecuted', 0), ('ClosingFilesVerified', 1)):
            for value in (True, False, float(count), str(count), count + 1, None):
                bad = self.report()
                bad[field] = value
                with self.subTest(field=field, value=value):
                    self.reject('literal fresh count|complete input identity closure',
                        lambda: subject.require_report(bad, replay), field + '=' + repr(value))
        for field in replay.NOCLAIMS:
            for value in (True, 0, None):
                bad = self.report()
                bad[field] = value
                with self.subTest(field=field, value=value):
                    self.reject('no inherited or stronger claims', lambda: subject.require_report(bad, replay),
                                field + '=' + repr(value))

    def test_report_requires_positive_phases_no_errors_and_complete_groups(self):
        for field in ('OwnFinalInputsBound', 'FreshNegativeControlsExecuted', 'CanonicalProtocolValidated',
                      'InputClosureVerified', 'OutputSealVerified'):
            for value in (False, 1, None):
                bad = self.report()
                bad[field] = value
                self.reject('all actual positive and negative phases', lambda: subject.require_report(bad, replay), field)
        for field, value in (('Status', 'PASS'), ('Error', 'hidden'), ('PrimaryError', 'hidden'),
                             ('ClosingErrors', ['late failure'])):
            bad = self.report()
            bad[field] = value
            self.reject('all actual positive|no opening or closing errors',
                        lambda: subject.require_report(bad, replay), field)
        for label in ('own-final', 'read-count', 'body-count', 'missing-side', 'extra-side',
                      'transport-short', 'transport-tuple', 'canonical-short', 'hash-empty', 'identity-membership'):
            bad = self.report()
            if label == 'own-final': bad['Replay']['OwnFinalInputsBound'] = 1
            elif label == 'read-count': bad['Replay']['ReadFiles'] = 11
            elif label == 'body-count': bad['Replay']['CanonicalJoin']['ClosedBodies'] = 5
            elif label == 'missing-side': del bad['Controls']['Reference']
            elif label == 'extra-side': bad['Controls']['Foreign'] = bad['Controls']['Native']
            elif label == 'transport-short': bad['Controls']['Native']['Transport'].pop()
            elif label == 'transport-tuple': bad['Controls']['Native']['Transport'] = tuple(bad['Controls']['Native']['Transport'])
            elif label == 'canonical-short': bad['Controls']['Reference']['Canonical'] = []
            elif label == 'hash-empty': bad['InputHashes'] = {}
            elif label == 'identity-membership': bad['InputPhysicalIdentities'] = {'other': [1, 2, 1, 3]}
            with self.subTest(case=label):
                self.reject('fresh positive own-final|both fresh complete control groups|complete input identity closure',
                            lambda: subject.require_report(bad, replay), label)

    def test_strict_text_uses_current_nested_snapshot_not_live_disk(self):
        output = self.output('nested-text')
        path = output.path / 'snapshot.txt'
        path.write_bytes(b'live disk must not be read')
        outer = {path: b'outer\r\nbytes\n'}
        inner = {path: b'inner\r\nbytes\n'}
        with patch.object(Path, 'read_text', subject.strict_text), \
                patch.object(Path, 'read_bytes', lambda actual: outer[actual]):
            self.assertEqual(path.read_text(), 'outer\r\nbytes\n')
            with patch.object(Path, 'read_bytes', lambda actual: inner[actual]):
                for options in ({}, dict(encoding='ascii'), dict(encoding='utf-8', errors='strict', newline=None)):
                    self.assertEqual(path.read_text(**options), 'inner\r\nbytes\n')
            self.assertEqual(path.read_text(), 'outer\r\nbytes\n')
        self.assertEqual(path.read_bytes(), b'live disk must not be read')

    def test_strict_text_rejects_loose_decoding_before_any_read(self):
        absent = OUTPUT / 'not-admitted-and-not-on-disk.txt'
        with patch.object(Path, 'read_bytes') as read:
            for options in (dict(encoding='utf-16'), dict(encoding='latin-1'), dict(encoding='utf-8-sig'),
                    dict(errors='ignore'), dict(errors='replace'), dict(errors='surrogateescape'),
                    dict(newline=''), dict(newline='\n'), dict(newline='\r\n')):
                self.reject('strict snapshot text decoding', lambda: subject.strict_text(absent, **options), repr(options))
            read.assert_not_called()
        for raw, options in ((b'\xff', {}), (b'\xc3\xa9', dict(encoding='ascii'))):
            with patch.object(Path, 'read_bytes', return_value=raw):
                self.reject('.*', lambda: subject.strict_text(absent, **options), exception=UnicodeDecodeError)

    def test_executed_source_requires_nonempty_exact_bytes_and_late_drift(self):
        for value in (None, b'', bytearray(SOURCE), 'not bytes'):
            with patch.object(subject, '__executed_source_bytes__', value):
                self.reject('live runtime equals the exact injected executed source buffer', subject.executed_source,
                            type(value).__name__)
        output = self.output('source-drift')
        path = output.path / 'final_controls.py'
        path.write_bytes(SOURCE)
        with patch.object(subject, '__file__', str(path)):
            self.assertEqual(subject.executed_source(), SOURCE)
            path.write_bytes(SOURCE + b'\n# source B, never executed\n')
            self.reject('live runtime equals the exact injected executed source buffer', subject.executed_source)

    def test_load_compiles_supplied_source_a_not_later_disk_b(self):
        output = self.output('load')
        path = output.path / 'source.py'
        raw = b"MARKER = 'source-A'\n"
        path.write_bytes(b"MARKER = 'source-B'\n")
        name = 'selected_final_controls_host_load_probe'
        with patch.dict(sys.modules):
            module = subject.load(name, path, raw)
            self.assertEqual(module.MARKER, 'source-A')
            self.assertIs(sys.modules[name], module)
        self.assertEqual(path.read_bytes(), b"MARKER = 'source-B'\n")

    def test_bootstrap_executes_captured_a_and_rejects_later_b(self):
        output = self.output('bootstrap')
        path = output.path / 'final_controls.py'
        raw_a = SOURCE + b"\nBOOTSTRAP_MARKER = 'source-A'\ndef main(argv=None):\n    return executed_source()\n"
        raw_b = raw_a.replace(b"BOOTSTRAP_MARKER = 'source-A'", b"BOOTSTRAP_MARKER = 'source-B'")
        path.write_bytes(raw_a)
        (output.path / 'source-A.py').write_bytes(raw_a)
        compile_exact = builtins.compile
        seen = []
        def compiling(raw, filename, mode, **kwargs):
            self.assertEqual(raw, raw_a)
            seen.append(raw)
            path.write_bytes(raw_b)
            return compile_exact(raw, filename, mode, **kwargs)
        with patch.dict(sys.modules), patch.object(subject, '__file__', str(path)), \
                patch.object(builtins, 'compile', compiling):
            self.reject('live runtime equals the exact injected executed source buffer', subject.bootstrap)
            module = sys.modules['selected_final_controls_bootstrapped_runtime']
            self.assertEqual(module.__dict__['__executed_source_bytes__'], raw_a)
            self.assertEqual(module.BOOTSTRAP_MARKER, 'source-A')
        self.assertEqual(seen, [raw_a])
        self.assertEqual(path.read_bytes(), raw_b)

    def test_private_post_seal_drift_revokes_pass_and_retains_diagnostics(self):
        output, private, paths = self.private('seal')
        private.read(paths[0], sha(paths[0].read_bytes()))
        report = self.report()
        output.seal(report)
        raw_receipt = (output.path / 'results.json').read_bytes()
        private.verify()
        output.verify()
        self.assertEqual(raw_receipt, encoded(report))
        paths[0].write_bytes(b'late completion changed private bytes')
        with self.assertRaisesRegex(ValueError, 'private immutable-reader file hash') as raised:
            private.verify()
        # Match the enclosure's exception path; do not grant fresh control credit.
        report.update(FreshNegativeControlsExecuted=False, TransportControlsExecuted=0, CanonicalControlsExecuted=0)
        output.revoke(report, raised.exception)
        observed = json.loads((output.path / 'results.json').read_bytes())
        self.assertEqual(observed['Status'], 'FAIL')
        self.assertIs(observed['FreshNegativeControlsExecuted'], False)
        self.assertIs(observed['OutputSealVerified'], False)
        self.assertEqual(observed['TransportControlsExecuted'], 0)
        self.assertEqual(observed['CanonicalControlsExecuted'], 0)
        self.assertEqual(paths[0].read_bytes(), b'late completion changed private bytes')
        manifest = json.loads((output.path / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(manifest), set(files_under(output.path)) - {'artifacts.json'})
        for name, digest in manifest.items():
            self.assertEqual(sha((output.path / name).read_bytes()), digest)


def captured_inputs():
    inputs = {HERE / 'test_final_controls.py': SELF_SOURCE, HERE / 'final_controls.py': SOURCE,
              HERE / 'final_replay.py': REPLAY_SOURCE}
    paths = [HERE / name for name in ('FINAL_CONTROLS_CONTRACT.md', 'FINAL_REPLAY_CONTRACT.md',
                                     'FINAL_WITNESS_CONTRACT.md', 'controls.py', 'final.py')]
    paths.extend(subject.ROOT / relative for relative, _ in subject.SOURCES.values())
    paths.extend(subject.ROOT / relative for relative, _ in replay.HELPERS.values())
    for path in paths:
        inputs[path] = path.read_bytes()
    return inputs


def main(argv=None):
    global OUTPUT, INPUTS
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules):
        raise ValueError('host helper tests must not load ELF readers')
    output = replay.Output(Path(args.output_dir), API)
    OUTPUT = output.path
    INPUTS = captured_inputs()
    captured = []
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name)
        output.put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(OUTPUT / name), Sha256=sha(raw)))
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('pure host tests cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('pure host tests cannot execute shell commands')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    output.put('unittest.log', stream.getvalue().encode('utf-8'))
    output.put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closure_errors = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw:
                closure_errors.append(str(path) + ': source drift')
        except OSError as error:
            closure_errors.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closure_errors else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_FINAL_CONTROLS_HELPERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors),
        Skipped=len(result.skipped), ExpectedFailures=len(result.expectedFailures),
        UnexpectedSuccesses=len(result.unexpectedSuccesses), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not closure_errors, ClosingErrors=closure_errors,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        FreshNegativeControlsExecuted=False, NativeCommandsExecuted=0, RequiredCellsSatisfied=0)
    report.update(dict.fromkeys(replay.NOCLAIMS, False))
    # Deliberately damaged fixtures are retained as diagnostics, not PASS evidence.
    for name, path in files_under(OUTPUT).items():
        if name not in output.expected:
            output.expected[name] = sha(path.read_bytes())
    output.seal(report)
    receipt = (OUTPUT / 'results.json').read_bytes()
    manifest_raw = (OUTPUT / 'artifacts.json').read_bytes()
    manifest = json.loads(manifest_raw)['Artifacts']
    if receipt != encoded(report) or set(manifest) != set(files_under(OUTPUT)) - {'artifacts.json'}:
        raise ValueError('exact immutable host receipt/manifest membership')
    if any(sha((OUTPUT / name).read_bytes()) != digest for name, digest in manifest.items()):
        raise ValueError('exact immutable host manifest hashes')
    output.verify()
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'],
        Failures=report['Failures'], Errors=report['Errors'], Skipped=report['Skipped'],
        SourceClosureVerified=report['SourceClosureVerified'], DiagnosticEvents=len(EVENTS),
        ResultsSha256=sha(receipt), ArtifactsSha256=sha(manifest_raw), Output=str(OUTPUT)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
