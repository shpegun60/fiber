"""Pure host/model tests: no physical filesystem, races, native tools or board proof.

Only the three sibling Python sources are read when importing this module. Tests
run the unchanged OwnedOutput and PrivateArtifacts against MemoryFilesystem;
catalogs/witnesses in the orchestration test are synthetic, not frozen controls.
"""
import sys

sys.dont_write_bytecode = True

import builtins
from contextlib import ExitStack
import io
import os
from pathlib import Path
import stat
import subprocess
from types import ModuleType, SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent


def load_sibling(name):
    path = HERE / (name + '.py')
    module = ModuleType('private_writes_model_' + name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), module.__dict__)
    return module


subject = load_sibling('private_writes')
providers = load_sibling('providers_replay')
final_controls = load_sibling('final_controls')
SUFFIXES = dict(Machine='.bin', Final='.elf', Disassembly='.txt', LinkMap='.map',
                Startup='.o', MachineDisassembly='.txt')


class _Node:
    def __init__(self, inode, *, directory=False, raw=b''):
        self.inode, self.directory, self.raw = inode, directory, raw
        self.links = 2 if directory else 1
        self.symlink = self.junction = False

    def stat(self):
        return NS(st_dev=73, st_ino=self.inode, st_nlink=self.links,
                  st_mode=(stat.S_IFDIR if self.directory else stat.S_IFREG) | 0o700,
                  st_size=0 if self.directory else len(self.raw))


class _Handle(io.BytesIO):
    """A descriptor keeps its original node even if a pathname is replaced."""
    def __init__(self, fs, path, node, mode):
        super().__init__(node.raw)
        self.fs, self.path, self.node, self.mode = fs, path, node, mode
        self.fd = fs.next_fd
        fs.next_fd += 1
        fs.handles[self.fd] = self

    def fileno(self):
        if self.closed:
            raise ValueError('closed model handle')
        return self.fd

    def write(self, raw):
        if self.mode not in ('xb', 'r+b'):
            raise io.UnsupportedOperation('model read-only handle')
        count = super().write(raw)
        self.node.raw = self.getvalue()
        self.fs.events.append(('write', self.path, raw))
        return count

    def truncate(self, size=None):
        if self.mode not in ('xb', 'r+b'):
            raise io.UnsupportedOperation('model read-only handle')
        count = super().truncate(size)
        self.node.raw = self.getvalue()
        self.fs.events.append(('truncate', self.path, count))
        return count

    def close(self):
        self.fs.handles.pop(self.fd, None)
        super().close()


class MemoryFilesystem:
    """Single-threaded metadata/byte model, never a physical or race proof.

    Public seeding API for supplied retained bytes:
        with MemoryFilesystem() as fs:
            fs.seed_directory(absolute_parent)
            fs.seed_file(absolute_input, raw_bytes)

    Seeding makes ancestors in memory. Unseeded reads fail, with no host fallback.
    Path.mkdir/open/stat/exists/resolve/is_symlink/is_junction/rglob/iterdir and
    os.fstat are modeled. Native open/mkdir/scandir/process fallbacks are blocked.
    """
    def __init__(self):
        self.root = Path(HERE.anchor) / '__cm3_private_writes_model__'
        self.nodes, self.handles, self.resolutions = {}, {}, {}
        self.events, self.open_overrides = [], {}
        self.next_inode, self.next_fd = 100, 10000
        self.stack = ExitStack()
        self.seed_directory(self.root)

    def _node(self, *, directory=False, raw=b''):
        node = _Node(self.next_inode, directory=directory, raw=raw)
        self.next_inode += 1
        return node

    @staticmethod
    def _absolute(path):
        path = Path(path)
        if not path.is_absolute():
            raise AssertionError('model needs absolute paths: ' + str(path))
        return path

    def seed_directory(self, path):
        path = self._absolute(path)
        for parent in reversed((path, *path.parents)):
            if parent not in self.nodes:
                self.nodes[parent] = self._node(directory=True)
                if parent.parent != parent and parent.parent in self.nodes:
                    self.nodes[parent.parent].links += 1
            elif not self.nodes[parent].directory:
                raise NotADirectoryError(str(parent))
        return path

    def seed_file(self, path, raw):
        path = self._absolute(path)
        if type(raw) is not bytes:
            raise TypeError('model literal bytes')
        self.seed_directory(path.parent)
        if path in self.nodes and self.nodes[path].directory:
            raise IsADirectoryError(str(path))
        self.nodes[path] = self._node(raw=raw)
        return path

    def read_bytes(self, path):
        node = self.nodes[Path(path)]
        if node.directory:
            raise IsADirectoryError(str(path))
        return node.raw

    def replace_identity(self, path):
        path = Path(path)
        old = self.nodes[path]
        new = self._node(directory=old.directory, raw=old.raw)
        new.links = old.links
        self.nodes[path] = new

    def mkdir(self, path, mode=0o777, parents=False, exist_ok=False):
        path = self._absolute(path)
        self.events.append(('mkdir', path, mode, parents, exist_ok))
        if path in self.nodes:
            if not exist_ok or not self.nodes[path].directory:
                raise FileExistsError(str(path))
            return None
        if parents:
            self.seed_directory(path.parent)
        if path.parent not in self.nodes:
            raise FileNotFoundError(str(path.parent))
        if not self.nodes[path.parent].directory:
            raise NotADirectoryError(str(path.parent))
        self.nodes[path] = self._node(directory=True)
        self.nodes[path.parent].links += 1

    def open(self, path, mode='r', buffering=-1, encoding=None, errors=None, newline=None):
        path = self._absolute(path)
        self.events.append(('open', path, mode, buffering, encoding, errors, newline))
        if mode == 'xb':
            if path in self.nodes:
                raise FileExistsError(str(path))
            if path.parent not in self.nodes:
                raise FileNotFoundError(str(path.parent))
            self.nodes[path] = self._node()
        elif mode not in ('r', 'rb', 'r+b'):
            raise AssertionError('unmodeled open mode: ' + mode)
        if path not in self.nodes:
            raise FileNotFoundError(str(path))
        node = self.open_overrides.get((path, mode), self.nodes[path])
        if node.directory:
            raise IsADirectoryError(str(path))
        stream = _Handle(self, path, node, mode)
        if mode == 'r':
            return io.TextIOWrapper(stream, encoding=encoding or 'utf-8',
                                    errors=errors or 'strict', newline=newline)
        return stream

    def stat(self, path, *, follow_symlinks=True):
        try:
            return self.nodes[Path(path)].stat()
        except KeyError:
            raise FileNotFoundError(str(path)) from None

    def exists(self, path, *, follow_symlinks=True):
        return Path(path) in self.nodes

    def resolve(self, path, strict=False):
        path = self._absolute(path)
        target = self.resolutions.get(path, Path(os.path.normpath(str(path))))
        if strict and target not in self.nodes:
            raise FileNotFoundError(str(target))
        return target

    def is_symlink(self, path):
        node = self.nodes.get(Path(path))
        return bool(node and node.symlink)

    def is_junction(self, path):
        node = self.nodes.get(Path(path))
        return bool(node and node.junction)

    def rglob(self, path, pattern, **kwargs):
        if pattern != '*':
            raise AssertionError('model supports only membership rglob')
        path = Path(path)
        self.events.append(('rglob', path))
        return iter(sorted((item for item in self.nodes if item != path
                            and item.is_relative_to(path)), key=str))

    def iterdir(self, path):
        path = self._absolute(path)
        if path not in self.nodes:
            raise FileNotFoundError(str(path))
        if not self.nodes[path].directory:
            raise NotADirectoryError(str(path))
        self.events.append(('iterdir', path))
        return iter(sorted((item for item in self.nodes if item != path
                            and item.parent == path), key=str))

    def fstat(self, fd):
        self.events.append(('fstat', fd))
        return self.handles[fd].node.stat()

    def __enter__(self):
        for name in ('mkdir', 'open', 'stat', 'exists', 'resolve', 'is_symlink',
                     'is_junction', 'rglob', 'iterdir'):
            def primitive(path, *args, _name=name, **kwargs):
                return getattr(self, _name)(path, *args, **kwargs)
            self.stack.enter_context(patch.object(Path, name, primitive, create=True))
        self.stack.enter_context(patch.object(os, 'fstat', self.fstat))
        for target, name in ((builtins, 'open'), (io, 'open'), (os, 'open'),
                             (os, 'mkdir'), (os, 'scandir'), (os, 'system'), (subprocess, 'Popen')):
            self.stack.enter_context(patch.object(target, name, side_effect=AssertionError(
                'native I/O/process forbidden in private-writes model')))
        return self

    def __exit__(self, *error):
        return self.stack.__exit__(*error)


def catalogs():
    return {side: NS(CASES=tuple(('case-%02d' % number, 'MODEL-REJECTION')
                                for number in range(16)))
            for side in ('Native', 'Reference')}


def roles_at(root):
    return {side: {role: dict(Path=str(root / side / (role + SUFFIXES[role])))
                   for role in subject.CANONICAL} for side in ('Native', 'Reference')}


def primitives():
    return Path.mkdir, Path.write_bytes, Path.open, Path.read_bytes, Path.read_text


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.fs = self.enterContext(MemoryFilesystem())
        self.sequence = 0

    def owner(self):
        self.sequence += 1
        path = self.fs.root / ('output-%03d' % self.sequence)

        def checked_path(value, *, fresh):
            result = Path(value).resolve()
            if fresh and result.exists():
                raise ValueError('model output must be fresh')
            return result

        return providers.OwnedOutput(path, NS(checked_path=checked_path))

    def bundle(self):
        output = self.owner()
        declared = final_controls.private_paths(output.path, roles_at(self.fs.root / 'inputs'), catalogs())
        writer = subject.GuardedPrivateWrites(output, declared)
        private = final_controls.PrivateArtifacts(output, declared, writer.read_mutable)
        writer.attach_private(private)
        return output, declared, writer, private

    @staticmethod
    def group(writer, side='Native', kind='mutants'):
        return next(group for group in writer.groups.values()
                    if next(iter(group.values())).relative_to(writer.output.path).parts[1:3]
                    == (side, kind))

    def create_group(self, writer, group):
        directory = next(iter(group.values())).parent
        directory.mkdir(parents=True, exist_ok=True)
        for role, path in group.items():
            raw = ('initial-' + role).encode('ascii')
            if path.relative_to(writer.output.path).parts[1] == 'Reference':
                with path.open('xb') as stream:
                    self.assertEqual(stream.write(raw[:3]), 3)
                    self.assertEqual(stream.write(raw[3:]), len(raw) - 3)
            else:
                self.assertEqual(path.write_bytes(raw), len(raw))
        return directory

    def complete(self, writer):
        for group in writer.groups.values():
            directory = self.create_group(writer, group)
            for role, path in group.items():
                before = writer.private.read_mutable(path)
                self.assertEqual(before, ('initial-' + role).encode('ascii'))
                identity = writer.output.identities[writer.names[str(path)]]
                self.assertEqual(path.write_bytes(b'new-' + role.encode('ascii')), len(role) + 4)
                self.assertEqual(writer.output.identities[writer.names[str(path)]], identity)
            writer.admit_case(directory, consumer_read=Path.read_bytes)

    def assert_first_failure(self, writer, error):
        self.assertTrue(writer.failed)
        self.assertIs(writer.failure, error)
        with self.assertRaises(type(error)) as caught:
            writer.verify()
        self.assertIs(caught.exception, error)

    def test_172_create_mutate_admit_and_verify_with_both_copy_apis(self):
        output, declared, writer, private = self.bundle()
        before = primitives()
        self.assertIs(type(output), providers.OwnedOutput)
        self.assertIs(type(private), final_controls.PrivateArtifacts)
        with writer.redirect() as active:
            self.assertIs(active, writer)
            self.complete(writer)
        self.assertEqual(primitives(), before)
        self.assertEqual(writer.state, 'CLOSED')
        self.assertFalse(writer.failed)
        self.assertEqual(len(declared), 172)
        self.assertEqual(len(writer.groups), 34)
        self.assertEqual(writer.created, set(declared))
        self.assertEqual(set(writer.frozen), set(private.identities))
        self.assertEqual(set(private.identities), set(declared))
        self.assertEqual(writer.admitted, writer.directories)
        self.assertEqual(writer.admitted, set(writer.groups))
        writer.verify()
        writer.verify()
        self.assertEqual(set(output.expected), set(writer.names.values()))
        self.assertEqual(len(output.expected), 172)
        self.assertEqual({event[2] for event in self.fs.events if event[0] == 'open'},
                         {'xb', 'rb', 'r+b'})
        self.assertIn(('rglob', output.path), self.fs.events)
        self.assertFalse(self.fs.handles)

    def test_malformed_declarations_are_rejected_without_output_writes(self):
        output, declared, _, _ = self.bundle()
        first = declared[0]
        variants = [declared[:-1], tuple(declared[:-1]), set(declared),
                    [*declared[:-1], first],
                    [str(first), *declared[1:]],
                    [Path('relative.bin'), *declared[1:]],
                    [self.fs.root / 'outside.bin', *declared[1:]],
                    [first.parent / '..' / first.parent.name / first.name, *declared[1:]],
                    [first.with_name('Unknown.bin'), *declared[1:]],
                    [first.with_name('Machine.other'), *declared[:-1]],
                    [output.path / 'other' / 'Native/mutants/case-00/Machine.bin', *declared[1:]],
                    [output.path / 'controls/Other/mutants/case-00/Machine.bin', *declared[1:]],
                    [output.path / 'controls/Native/other/case-00/Machine.bin', *declared[1:]],
                    [first.parent.parent / 'bad_case' / first.name, *declared[1:]],
                    [first.parent.parent / 'case-16' / first.name, *declared[1:]]]
        canonical = next(path for path in declared if 'protocol-mutants' in path.parts)
        variants.append([canonical.parent.parent / 'not-the-canonical-case' / canonical.name
                         if path == canonical else path for path in declared])
        for number, bad in enumerate(variants):
            with self.subTest(declaration=number):
                events = list(self.fs.events)
                with self.assertRaises(ValueError):
                    subject.GuardedPrivateWrites(output, bad)
                self.assertEqual(self.fs.events, events)
        self.fs.resolutions[first] = self.fs.root / 'aliased.bin'
        with self.assertRaisesRegex(ValueError, 'canonical contained'):
            subject.GuardedPrivateWrites(output, declared)

    def test_declaration_never_adopts_existing_owner_or_model_file(self):
        for conflict in ('expected', 'identity', 'file', 'symlink', 'junction'):
            with self.subTest(conflict=conflict):
                output, declared, _, _ = self.bundle()
                path = declared[0]
                name = path.relative_to(output.path).as_posix()
                if conflict == 'expected':
                    output.expected[name] = subject.sha(b'foreign')
                elif conflict == 'identity':
                    output.identities[name] = (73, 999, 1)
                else:
                    self.fs.seed_file(path, b'foreign')
                    if conflict in ('symlink', 'junction'):
                        setattr(self.fs.nodes[path], conflict, True)
                    # Seeding directories changes the model root link count.
                    output.root_identity = output._stamp(output.path)
                with self.assertRaisesRegex(ValueError, 'fresh private file'):
                    subject.GuardedPrivateWrites(output, declared)

    def test_attach_requires_one_fresh_matching_private_artifacts(self):
        for conflict in ('repeat', 'owner', 'declaration', 'identity', 'mutable'):
            with self.subTest(conflict=conflict):
                output, declared, writer, private = self.bundle()
                if conflict != 'repeat':
                    writer.private = None
                if conflict == 'owner':
                    private.output = self.owner()
                elif conflict == 'declaration':
                    private.declared.remove(declared[0])
                elif conflict == 'identity':
                    private.identities[declared[0]] = (73, 999, 1, 0)
                elif conflict == 'mutable':
                    private.mutable_identities[declared[0]] = (73, 999, 1)
                with self.assertRaisesRegex(ValueError, 'one fresh existing'):
                    writer.attach_private(private)

    def test_mkdir_accepts_only_case_directory_signature(self):
        for change in ('unknown', 'mode', 'parents', 'exist_ok'):
            with self.subTest(change=change):
                _, declared, writer, _ = self.bundle()
                directory, kwargs = declared[0].parent, dict(parents=True, exist_ok=True)
                if change == 'unknown':
                    directory = directory.parent
                else:
                    kwargs[change] = dict(mode=0o700, parents=False, exist_ok=1)[change]
                with self.assertRaisesRegex(ValueError, 'mkdir signature') as caught:
                    with writer.redirect():
                        directory.mkdir(**kwargs)
                self.assert_first_failure(writer, caught.exception)
        _, declared, writer, _ = self.bundle()
        with self.assertRaises(FileExistsError):
            with writer.redirect():
                declared[0].parent.mkdir(parents=True)
                declared[0].parent.mkdir(parents=True, exist_ok=True)
                declared[0].parent.mkdir(parents=True)

    def test_unknown_writes_and_nonliteral_bytes_fail_before_any_open(self):
        for change in ('unknown', 'relative', 'case-spelling', 'bytearray', 'memoryview'):
            with self.subTest(change=change):
                _, declared, writer, _ = self.bundle()
                path, raw = declared[0], b'valid'
                with self.assertRaises(ValueError):
                    with writer.redirect():
                        path.parent.mkdir(parents=True)
                        count = len(self.fs.events)
                        if change == 'unknown':
                            path = path.with_name('Unknown.bin')
                        elif change == 'relative':
                            path = Path(path.name)
                        elif change == 'case-spelling':
                            path = path.with_name('machine.bin')
                        elif change == 'bytearray':
                            raw = bytearray(raw)
                        else:
                            raw = memoryview(raw)
                        path.write_bytes(raw)
                self.assertFalse(any(event[0] == 'open' for event in self.fs.events[count:]))

    def test_open_whitelist_rejects_other_modes_and_options(self):
        variants = [dict(mode=mode) for mode in ('w', 'wb', 'ab', 'r+b', 'x', 'x+b')]
        variants += [dict(mode='xb', **{name: value}) for name, value in
                     (('buffering', 0), ('encoding', 'utf-8'), ('errors', 'strict'), ('newline', '\n'))]
        for kwargs in variants:
            with self.subTest(kwargs=kwargs):
                _, declared, writer, _ = self.bundle()
                with self.assertRaisesRegex(ValueError, 'exclusive binary writer'):
                    with writer.redirect():
                        declared[0].open(**kwargs)
                self.assertFalse(writer.created)

    def test_read_open_forwards_arguments_unchanged(self):
        _, declared, writer, _ = self.bundle()
        with writer.redirect():
            group = self.group(writer)
            self.create_group(writer, group)
            path = declared[0]
            with path.open('rb') as stream:
                self.assertEqual(stream.read(), b'initial-Machine')
            with path.open('r', -1, 'ascii', 'strict', '') as stream:
                self.assertEqual(stream.read(), 'initial-Machine')
            self.assertEqual(self.fs.events[-1], ('open', path, 'r', -1, 'ascii', 'strict', ''))

    def test_foreign_file_or_directory_is_not_adopted(self):
        for conflict in ('file', 'owned-file', 'directory'):
            with self.subTest(conflict=conflict):
                output, declared, writer, _ = self.bundle()
                path = declared[0]
                with self.assertRaisesRegex(ValueError, 'fresh owned output|no foreign owned-file|root/parent identity'):
                    with writer.redirect():
                        if conflict == 'directory':
                            self.fs.mkdir(output.path / 'controls')
                            path.parent.mkdir(parents=True)
                        else:
                            path.parent.mkdir(parents=True)
                            if conflict == 'owned-file':
                                with writer._owner_primitives():
                                    output._write(writer.names[str(path)], b'foreign')
                            else:
                                self.fs.seed_file(path, b'foreign')
                            path.write_bytes(b'forbidden')
                if conflict != 'directory':
                    self.assertEqual(self.fs.read_bytes(path), b'foreign')

    def test_owner_rejects_hardlink_file_root_parent_and_directory_replacement(self):
        for change in ('hardlink', 'file', 'root', 'parent', 'directory', 'symlink', 'junction'):
            with self.subTest(change=change):
                output, declared, writer, _ = self.bundle()
                path = declared[0]
                with self.assertRaises(ValueError) as caught:
                    with writer.redirect():
                        self.create_group(writer, self.group(writer))
                        if change == 'hardlink':
                            self.fs.nodes[path].links = 2
                        elif change in ('symlink', 'junction'):
                            setattr(self.fs.nodes[path.parent], change, True)
                        else:
                            target = dict(file=path, root=output.path, parent=output.path.parent,
                                          directory=path.parent)[change]
                            self.fs.replace_identity(target)
                        count = len(self.fs.events)
                        path.write_bytes(b'forbidden')
                self.assert_first_failure(writer, caught.exception)
                self.assertEqual(self.fs.read_bytes(path), b'initial-Machine')
                self.assertFalse(any(event[0] in ('write', 'truncate')
                                     for event in self.fs.events[count:]))

    def test_owner_checks_replacement_handle_before_truncate_or_write(self):
        _, declared, writer, _ = self.bundle()
        path = declared[0]
        foreign = self.fs._node(raw=b'foreign handle must survive')
        with self.assertRaisesRegex(ValueError, 'single-link output handle'):
            with writer.redirect():
                self.create_group(writer, self.group(writer))
                self.fs.open_overrides[path, 'r+b'] = foreign
                count = len(self.fs.events)
                path.write_bytes(b'forbidden')
        self.assertEqual(foreign.raw, b'foreign handle must survive')
        self.assertFalse(any(event[0] in ('write', 'truncate') for event in self.fs.events[count:]))

    def test_preimage_drift_rejects_mutation_and_cannot_be_repaired(self):
        _, declared, writer, _ = self.bundle()
        path = declared[0]
        with self.assertRaisesRegex(ValueError, 'guarded owner preimage') as caught:
            with writer.redirect():
                self.create_group(writer, self.group(writer))
                self.fs.nodes[path].raw = b'drifted'
                path.write_bytes(b'repair attempt')
        self.assertEqual(self.fs.read_bytes(path), b'drifted')
        self.fs.nodes[path].raw = b'initial-Machine'
        self.assert_first_failure(writer, caught.exception)

    def test_admission_requires_complete_closed_group_and_is_once_only(self):
        for change in ('missing', 'repeat', 'unknown'):
            with self.subTest(change=change):
                _, declared, writer, _ = self.bundle()
                with self.assertRaises(ValueError):
                    with writer.redirect():
                        directory = self.create_group(writer, self.group(writer))
                        if change == 'missing':
                            writer.created.remove(declared[0])
                        elif change == 'repeat':
                            writer.admit_case(directory)
                        elif change == 'unknown':
                            directory = directory.parent
                        writer.admit_case(directory)

    def test_frozen_writes_are_rejected_even_when_bytes_identical(self):
        for api in ('write_bytes', 'xb'):
            with self.subTest(api=api):
                _, declared, writer, _ = self.bundle()
                path = declared[0]
                with self.assertRaisesRegex(ValueError, 'cannot change after admission'):
                    with writer.redirect():
                        directory = self.create_group(writer, self.group(writer))
                        writer.admit_case(directory)
                        if api == 'write_bytes':
                            path.write_bytes(b'initial-Machine')
                        else:
                            path.open('xb')
                self.assertEqual(self.fs.read_bytes(path), b'initial-Machine')

    def test_independent_frozen_hash_rejects_owner_expected_rewrite(self):
        output, declared, writer, private = self.bundle()
        with writer.redirect():
            self.complete(writer)
        path = declared[0]
        frozen = writer.frozen[path]
        self.fs.nodes[path].raw = b'x' * len(self.fs.read_bytes(path))
        output.expected[writer.names[str(path)]] = subject.sha(self.fs.read_bytes(path))
        self.assertNotEqual(output.expected[writer.names[str(path)]], frozen)
        with self.assertRaisesRegex(ValueError, 'admitted bytes cannot drift') as caught:
            private.read_mutable(path)
        self.assert_first_failure(writer, caught.exception)

    def test_pending_exclusive_writer_blocks_admission_and_other_writes(self):
        for operation in ('admit', 'write', 'scope-exit'):
            with self.subTest(operation=operation):
                _, _, writer, _ = self.bundle()
                group = self.group(writer, 'Reference')
                path = group['Machine']
                with self.assertRaises(ValueError) as caught:
                    with writer.redirect():
                        path.parent.mkdir(parents=True)
                        stream = path.open('xb')
                        stream.__enter__()
                        stream.write(b'not yet committed')
                        self.assertEqual(self.fs.read_bytes(path), b'')
                        for other in group.values():
                            if other != path:
                                other.write_bytes(b'other')
                        if operation == 'admit':
                            writer.admit_case(path.parent)
                        elif operation == 'write':
                            path.write_bytes(b'cannot overlap')
                self.assert_first_failure(writer, caught.exception)
                with self.assertRaises(ValueError) as late:
                    stream.__exit__(None, None, None)
                self.assertIs(late.exception, caught.exception)
                self.assertEqual(self.fs.read_bytes(path), b'')
                stream.buffer.close()

    def test_buffer_body_exception_is_original_and_does_not_commit(self):
        for error in (ValueError('original buffer body'), KeyboardInterrupt('buffer cancel'), SystemExit(9)):
            with self.subTest(error=type(error).__name__):
                _, _, writer, _ = self.bundle()
                path = self.group(writer, 'Reference')['Machine']
                before = primitives()
                with self.assertRaises(type(error)) as caught:
                    with writer.redirect():
                        path.parent.mkdir(parents=True)
                        with path.open('xb') as stream:
                            stream.write(b'must not commit')
                            raise error
                self.assertIs(caught.exception, error)
                self.assertTrue(stream.closed)
                self.assertFalse(writer.pending)
                self.assertEqual(self.fs.read_bytes(path), b'')
                self.assertEqual(primitives(), before)
                self.assert_first_failure(writer, error)

    def test_buffer_cleanup_failure_cannot_replace_body_or_extract_bytes(self):
        _, _, writer, _ = self.bundle()
        path = self.group(writer, 'Reference')['Machine']
        error = ValueError('original body sentinel')
        broken = NS(getvalue=Mock(side_effect=AssertionError('must not extract')),
                    close=Mock(side_effect=MemoryError('secondary close failure')))
        with self.assertRaises(ValueError) as caught:
            with writer.redirect():
                path.parent.mkdir(parents=True)
                with path.open('xb') as stream:
                    stream.buffer.close()
                    stream.buffer = broken
                    raise error
        self.assertIs(caught.exception, error)
        broken.getvalue.assert_not_called()
        broken.close.assert_called_once_with()
        self.assertFalse(writer.pending)
        self.assertEqual(self.fs.read_bytes(path), b'')
        self.assert_first_failure(writer, error)

    def test_normal_buffer_extraction_or_close_failure_poisons_without_commit(self):
        for operation in ('getvalue', 'close'):
            with self.subTest(operation=operation):
                _, _, writer, _ = self.bundle()
                path = self.group(writer, 'Reference')['Machine']
                error = MemoryError(operation + ' sentinel')
                broken = NS(getvalue=Mock(return_value=b'not committed'), close=Mock())
                getattr(broken, operation).side_effect = error
                with self.assertRaises(MemoryError) as caught:
                    with writer.redirect():
                        path.parent.mkdir(parents=True)
                        with path.open('xb') as stream:
                            stream.buffer.close()
                            stream.buffer = broken
                self.assertIs(caught.exception, error)
                self.assertEqual(self.fs.read_bytes(path), b'')
                self.assert_first_failure(writer, error)

    def test_transport_forwards_and_freezes_before_first_snapshot_reader(self):
        _, _, writer, private = self.bundle()
        group = self.group(writer)
        core, adapter, image, edits, result = (object() for _ in range(5))
        events = []

        def mutate(name, actual_core, actual_adapter, actual_image, paths, actual_edits):
            self.assertEqual(name, 'case-00')
            for actual, expected in ((actual_core, core), (actual_adapter, adapter),
                                     (actual_image, image), (actual_edits, edits), (paths, group)):
                self.assertIs(actual, expected)
            self.assertNotIn(str(group['Machine'].parent), writer.admitted)
            group['Machine'].write_bytes(b'mutated before first reader')
            events.append('mutate')
            return result

        def run_cases(*args, **kwargs):
            self.assertEqual(args, (core, adapter, image))
            self.assertEqual(kwargs, dict(paths=group, edits=edits))
            self.create_group(writer, group)
            self.assertIs(mutations.mutate('case-00', core, adapter, image, group, edits), result)
            self.assertTrue(set(group.values()) <= set(writer.frozen))
            self.assertTrue(set(group.values()) <= set(private.identities))
            events.append('first snapshot')
            self.assertEqual(group['Machine'].read_bytes(), b'mutated before first reader')
            events.append('coherence reader')
            return result

        mutations = NS(mutate=mutate, run_cases=run_cases)
        with writer.redirect():
            self.assertIs(writer.transport(mutations, core, adapter, image, paths=group, edits=edits), result)
            self.assertIs(mutations.mutate, mutate)
        self.assertEqual(events, ['mutate', 'first snapshot', 'coherence reader'])

    def test_out_of_scope_or_failed_transport_invokes_no_frozen_callback(self):
        for state in ('NEW', 'CLOSED', 'FAILED'):
            with self.subTest(state=state):
                _, _, writer, _ = self.bundle()
                mutations = NS(mutate=Mock(), run_cases=Mock())
                if state == 'CLOSED':
                    with writer.redirect():
                        pass
                elif state == 'FAILED':
                    error = ValueError('first failure')
                    writer._poison(error)
                with self.assertRaises(ValueError) as caught:
                    writer.transport(mutations, 'must not run')
                mutations.mutate.assert_not_called()
                mutations.run_cases.assert_not_called()
                self.assert_first_failure(writer, caught.exception)

    def test_caught_per_case_failure_poison_reraises_first_through_wrapper_and_scope(self):
        _, declared, writer, _ = self.bundle()
        seen = []
        original = Mock()

        def run_cases():
            try:
                declared[0].with_name('Unknown.bin').write_bytes(b'forbidden')
            except ValueError as error:
                seen.append(error)
            return ['synthetic caught-and-continued result']

        mutations = NS(mutate=original, run_cases=run_cases)
        with self.assertRaises(ValueError) as outer:
            with writer.redirect():
                with self.assertRaises(ValueError) as wrapper:
                    writer.transport(mutations)
                self.assertIs(wrapper.exception, seen[0])
                self.assertIs(mutations.mutate, original)
                with self.assertRaises(ValueError) as retry:
                    declared[0].parent.mkdir(parents=True)
                self.assertIs(retry.exception, seen[0])
        self.assertIs(outer.exception, seen[0])
        original.assert_not_called()
        self.assert_first_failure(writer, seen[0])

    def test_transport_original_error_is_preserved_and_patch_is_restored(self):
        _, _, writer, _ = self.bundle()
        error = ValueError('original mutator error')
        original = Mock(side_effect=error)
        mutations = NS(mutate=original)
        mutations.run_cases = lambda: mutations.mutate('name', None, None, None, {}, [])
        before = primitives()
        with self.assertRaises(ValueError) as caught:
            with writer.redirect():
                writer.transport(mutations)
        self.assertIs(caught.exception, error)
        self.assertIs(mutations.mutate, original)
        self.assertEqual(primitives(), before)
        self.assert_first_failure(writer, error)

    def test_cancellation_after_complete_admission_poison_verification(self):
        for error in (KeyboardInterrupt('complete cancel'), SystemExit(17)):
            with self.subTest(error=type(error).__name__):
                _, declared, writer, _ = self.bundle()
                before = primitives()
                with self.assertRaises(type(error)) as caught:
                    with writer.redirect():
                        self.complete(writer)
                        self.assertEqual(writer.created, set(declared))
                        raise error
                self.assertIs(caught.exception, error)
                self.assertEqual(primitives(), before)
                self.assert_first_failure(writer, error)

    def test_caught_guard_failure_at_scope_exit_preserves_first_error(self):
        _, declared, writer, _ = self.bundle()
        errors = []
        with self.assertRaises(ValueError) as caught:
            with writer.redirect():
                try:
                    declared[0].with_name('Unknown.bin').write_bytes(b'undeclared output')
                except ValueError as error:
                    errors.append(error)
        self.assertIs(caught.exception, errors[0])
        self.assert_first_failure(writer, errors[0])

    def test_canonical_factory_freezes_active_snapshot_then_forwards_exact_arguments(self):
        for side in ('Native', 'Reference'):
            with self.subTest(side=side):
                _, _, writer, private = self.bundle()
                group = self.group(writer, side, 'protocol-mutants')
                core, result, attribute = object(), object(), object()
                provider_objects = {'machine-key': group['Machine'], 'startup-key': group['Startup']}
                calls, snapshots = [], {}

                def original(*args, **kwargs):
                    self.assertTrue(set(group.values()) <= set(writer.frozen))
                    self.assertTrue(set(group.values()) <= set(private.identities))
                    self.assertEqual(group['Machine'].read_bytes(), snapshots[group['Machine']])
                    calls.append((args, kwargs))
                    return result

                factory_name = side + 'CM3LTOImage'
                adapter = NS(**{factory_name: original, 'unchanged': attribute})
                wrapped = writer.canonical_adapter(adapter, side)
                self.assertIs(getattr(adapter, factory_name), original)
                self.assertIs(wrapped.unchanged, attribute)
                with writer.redirect():
                    self.create_group(writer, group)
                    group['Machine'].write_bytes(b'mutated canonical machine')
                    snapshots.update((path, self.fs.read_bytes(path)) for path in group.values())
                    with patch.object(Path, 'read_bytes', lambda path: snapshots[Path(path)]):
                        self.assertIs(getattr(wrapped, factory_name)(
                            core, group['Machine'], group['Final'], group['Disassembly'],
                            provider_objects=provider_objects, link_map=group['LinkMap']), result)
                self.assertEqual(calls[0][0], (core, group['Machine'], group['Final'], group['Disassembly']))
                self.assertIs(calls[0][1]['provider_objects'], provider_objects)
                self.assertIs(calls[0][1]['link_map'], group['LinkMap'])

    def test_canonical_factory_rejects_consumer_snapshot_substitution_before_original(self):
        _, _, writer, _ = self.bundle()
        group = self.group(writer, kind='protocol-mutants')
        original = Mock()
        wrapped = writer.canonical_adapter(NS(NativeCM3LTOImage=original), 'Native')
        with self.assertRaisesRegex(ValueError, 'consumer snapshot equals') as caught:
            with writer.redirect():
                self.create_group(writer, group)
                stale = {path: self.fs.read_bytes(path) for path in group.values()}
                group['Machine'].write_bytes(b'mutated after stale consumer snapshot')
                with patch.object(Path, 'read_bytes', lambda path: stale[Path(path)]):
                    wrapped.NativeCM3LTOImage(None, group['Machine'], group['Final'], group['Disassembly'],
                        provider_objects={'m': group['Machine'], 's': group['Startup']}, link_map=group['LinkMap'])
        original.assert_not_called()
        self.assertIn(str(group['Machine'].parent), writer.admitted)
        self.assertFalse(writer.frozen)
        self.assert_first_failure(writer, caught.exception)

    def test_canonical_factory_rejects_wrong_group_arguments_before_original(self):
        for change in ('side', 'transport', 'final', 'disassembly', 'link_map', 'provider-count', 'provider-value'):
            with self.subTest(change=change):
                _, _, writer, _ = self.bundle()
                group = self.group(writer, 'Reference' if change == 'side' else 'Native',
                                   'mutants' if change == 'transport' else 'protocol-mutants')
                original = Mock()
                wrapped = writer.canonical_adapter(NS(NativeCM3LTOImage=original), 'Native')
                args = [None, group['Machine'], group['Final'], group['Disassembly']]
                kwargs = dict(provider_objects={'m': group['Machine'], 's': group['Startup']},
                              link_map=group['LinkMap'])
                if change == 'final':
                    args[2] = group['Machine']
                elif change == 'disassembly':
                    args[3] = group['Machine']
                elif change == 'link_map':
                    kwargs['link_map'] = group['Machine']
                elif change == 'provider-count':
                    kwargs['provider_objects'].pop('s')
                elif change == 'provider-value':
                    kwargs['provider_objects']['s'] = group['Final']
                with self.assertRaisesRegex(ValueError, 'exact predetermined case'):
                    with writer.redirect():
                        wrapped.NativeCM3LTOImage(*args, **kwargs)
                original.assert_not_called()

    def test_verify_rejects_incomplete_or_foreign_output_membership(self):
        for change in ('incomplete', 'foreign-file'):
            with self.subTest(change=change):
                output, _, writer, _ = self.bundle()
                with writer.redirect():
                    if change == 'incomplete':
                        directory = self.create_group(writer, self.group(writer))
                        writer.admit_case(directory)
                    else:
                        self.complete(writer)
                if change == 'foreign-file':
                    self.fs.seed_file(output.path / 'foreign.bin', b'not owned')
                with self.assertRaises(ValueError):
                    writer.verify()

    def orchestration_inputs(self):
        """Synthetic catalogs/witnesses; retain real private_paths/bind_controls."""
        output, core = self.owner(), object()
        roles = roles_at(self.fs.root / ('originals-%03d' % self.sequence))
        helpers, controls, events = {'decoder': object(), 'checker': object()}, {}, []
        positive = {'TransportRoots': {side: [side + '-root'] for side in roles}}
        for side, rows in roles.items():
            for role, row in rows.items():
                raw = ('original-' + side + '-' + role).encode('ascii')
                self.fs.seed_file(Path(row['Path']), raw)
                row['Sha256'] = subject.sha(raw)

        def make_side(side):
            source_paths = {role: Path(row['Path']) for role, row in roles[side].items()}
            original_bytes = {role: self.fs.read_bytes(path) for role, path in source_paths.items()}
            image = NS(function=lambda name: side + '-root')

            def factory(actual_core, machine, final, disassembly, *, provider_objects, link_map):
                self.assertIs(actual_core, core)
                self.assertEqual(set(provider_objects.values()), {machine, machine.parent / source_paths['Startup'].name})
                self.assertEqual(final, machine.parent / source_paths['Final'].name)
                self.assertEqual(disassembly, machine.parent / source_paths['Disassembly'].name)
                self.assertEqual(link_map, machine.parent / source_paths['LinkMap'].name)
                if machine == source_paths['Machine']:
                    events.append((side, 'positive factory'))
                else:
                    events.append((side, 'canonical factory'))
                    self.assertNotEqual(machine.read_bytes(), original_bytes['Machine'])
                return image

            adapter = NS(ROOTS=('model-root',), **{side + 'CM3LTOImage': factory})
            catalog = catalogs()[side]

            def copy_group(directory, role_names):
                directory.mkdir(parents=True, exist_ok=True)
                paths = {role: directory / source_paths[role].name for role in role_names}
                for role, path in paths.items():
                    if side == 'Reference':
                        with path.open('xb') as stream:
                            stream.write(original_bytes[role])
                    else:
                        path.write_bytes(original_bytes[role])
                return paths

            def mutate(name, actual_core, actual_adapter, actual_image, paths, edits):
                self.assertIs(actual_core, core)
                self.assertIs(actual_adapter, adapter)
                self.assertIs(actual_image, image)
                paths['Machine'].write_bytes(b'mutant-' + original_bytes['Machine'])
                events.append((side, 'mutate', name))

            def record(paths, name, reason, canonical=False):
                files = []
                for role, path in paths.items():
                    raw = path.read_bytes()
                    info = path.stat()
                    files.append(dict(Role=role, Path=str(path), Sha256=subject.sha(raw),
                                      PhysicalIdentity=dict(Device=info.st_dev, FileId=info.st_ino, Links=info.st_nlink)))
                    if role == 'Disassembly':
                        self.assertEqual(path.read_text(encoding='ascii'), raw.decode('ascii'))
                rejection = 'REJECT:' + reason + ':model'
                extra = {}
                if canonical:
                    prefix = ('Native/fiber_port_start_first_context/' if side == 'Native'
                              else 'Reference/prvPortStartFirstTask/')
                    rejection = 'REJECT:CM3-CLOSED-ROOTS:' + prefix + 'model'
                    extra = dict(TransportPreservationAccepted=True, TwinComparisonExecuted=False,
                                 SourceAuthorityPreserved=False)
                return dict(Name=name, Expected=reason, Status='PASS', Error=None,
                            ImmutableInputBuffersConsumed=True, ClosingFilesVerified=len(paths),
                            Rejection=rejection, Files=files, Edits=[dict(Role='Machine',
                                BeforeSha256=subject.sha(original_bytes['Machine']),
                                AfterSha256=subject.sha(paths['Machine'].read_bytes()))], **extra)

            def run_cases(actual_core, actual_adapter, actual_image, inputs, destination):
                self.assertIs(actual_core, core)
                self.assertIs(actual_adapter, adapter)
                self.assertIs(actual_image, image)
                self.assertEqual(inputs, {role: source_paths[role] for role in subject.TRANSPORT})
                records = []
                for name, reason in catalog.CASES:
                    paths = copy_group(destination / 'mutants' / name, subject.TRANSPORT)
                    catalog.mutate(name, core, adapter, image, paths, [])
                    events.append((side, 'snapshot', name))
                    records.append(record(paths, name, reason))
                return records

            def constant_control(facade, actual_core, wrapped, decoder, checker, protocol,
                                 side_roles, binaries, actual_image):
                self.assertIs(actual_core, core)
                self.assertIs(decoder, helpers['decoder'])
                self.assertIs(checker, helpers['checker'])
                self.assertIs(protocol, helpers[side.lower() + '_protocol'])
                self.assertEqual(side_roles, source_paths)
                self.assertIs(actual_image, image)
                self.assertIs(type(facade.watch), final_controls.PrivateArtifacts)
                name = 'coherent-svc-immediate'
                paths = copy_group(facade.output / 'protocol-mutants' / name, subject.CANONICAL)
                for path in paths.values():
                    facade.declare(path)
                    facade.declare_output(path)
                paths['Machine'].write_bytes(b'canonical-' + original_bytes['Machine'])
                getattr(wrapped, side + 'CM3LTOImage')(core, paths['Machine'], paths['Final'], paths['Disassembly'],
                    provider_objects={'m': paths['Machine'], 's': paths['Startup']}, link_map=paths['LinkMap'])
                facade.report['ProtocolControls'] = [record(paths, name, 'CM3-CLOSED-ROOTS', canonical=True)]

            catalog.mutate, catalog.run_cases = mutate, run_cases
            helpers[side.lower() + '_roots'] = adapter
            helpers[side.lower() + '_protocol'] = object()
            controls[side.lower() + '_mutations'] = catalog
            controls[side.lower() + '_control'] = NS(witness_type=lambda: NS(_constant_control=constant_control))

        for side in roles:
            make_side(side)
        return output, core, roles, positive, helpers, controls, events

    def test_execute_controls_with_synthetic_32_plus_2_catalogs_and_real_binding(self):
        output, core, roles, positive, helpers, controls, events = self.orchestration_inputs()
        before = primitives()
        results, writer = subject.execute_controls(output, core, roles, positive, helpers, controls,
                                                   final_controls, self.fs.read_bytes)
        self.assertEqual(primitives(), before)
        self.assertIs(type(writer.private), final_controls.PrivateArtifacts)
        self.assertIs(writer.private.output, output)
        self.assertEqual(set(results), {'Native', 'Reference'})
        for side in results:
            self.assertEqual(len(results[side]['Transport']), 16)
            self.assertEqual(len(results[side]['Canonical']), 1)
        self.assertEqual(len(writer.created), 172)
        self.assertEqual(len(writer.admitted), 34)
        self.assertEqual(len(writer.private.identities), 172)
        self.assertEqual(sum(event[1] == 'mutate' for event in events), 32)
        self.assertEqual(sum(event[1] == 'canonical factory' for event in events), 2)
        writer.verify()

    def test_execute_controls_rejects_bad_input_hash_before_private_writes(self):
        output, core, roles, positive, helpers, controls, events = self.orchestration_inputs()
        roles['Native']['Machine']['Sha256'] = '0' * 64
        before = primitives()
        with self.assertRaisesRegex(ValueError, 'original control input binding'):
            subject.execute_controls(output, core, roles, positive, helpers, controls,
                                     final_controls, self.fs.read_bytes)
        self.assertEqual(primitives(), before)
        self.assertFalse(output.expected)
        self.assertFalse(events)

    def test_execute_controls_restores_all_path_patches_after_witness_failure(self):
        output, core, roles, positive, helpers, controls, _ = self.orchestration_inputs()
        error = ValueError('synthetic witness body sentinel')
        controls['native_control'] = NS(witness_type=lambda: NS(_constant_control=Mock(side_effect=error)))
        before = primitives()
        with self.assertRaises(ValueError) as caught:
            subject.execute_controls(output, core, roles, positive, helpers, controls,
                                     final_controls, self.fs.read_bytes)
        self.assertIs(caught.exception, error)
        self.assertEqual(primitives(), before)


class ModelBoundaryTests(unittest.TestCase):
    def test_iterdir_models_only_immediate_members_and_never_uses_native_scandir(self):
        with MemoryFilesystem() as fs:
            directory = fs.root / 'membership'
            first = fs.seed_file(directory / 'first.bin', b'first')
            fs.seed_file(directory / 'nested' / 'deep.bin', b'deep')
            empty = fs.seed_directory(directory / 'empty')
            self.assertEqual(set(directory.iterdir()), {first, directory / 'nested', empty})
            self.assertEqual(list(empty.iterdir()), [])
            with self.assertRaises(FileNotFoundError):
                list((directory / 'missing').iterdir())
            with self.assertRaises(NotADirectoryError):
                list(first.iterdir())
            with self.assertRaisesRegex(AssertionError, 'native I/O/process forbidden'):
                os.scandir(directory)

    def test_model_restores_host_primitives_after_failure_without_host_io(self):
        before = (primitives(), Path.stat, Path.exists, Path.resolve, Path.is_symlink,
                  getattr(Path, 'is_junction', None), Path.rglob, Path.iterdir, os.fstat, io.open,
                  builtins.open, os.open, os.mkdir, os.scandir, subprocess.Popen)
        error = ValueError('model context body')
        with self.assertRaises(ValueError) as caught:
            with MemoryFilesystem() as fs:
                fs.seed_file(fs.root / 'input.bin', b'in-memory')
                self.assertEqual((fs.root / 'input.bin').read_bytes(), b'in-memory')
                for callback, args in ((builtins.open, ('not-a-real-file', 'wb')),
                                       (os.mkdir, ('not-a-real-directory',)),
                                       (os.scandir, ('not-a-real-directory',)),
                                       (subprocess.Popen, (['must-not-execute'],))):
                    with self.assertRaisesRegex(AssertionError, 'native I/O/process forbidden'):
                        callback(*args)
                raise error
        self.assertIs(caught.exception, error)
        self.assertEqual((primitives(), Path.stat, Path.exists, Path.resolve, Path.is_symlink,
                          getattr(Path, 'is_junction', None), Path.rglob, Path.iterdir, os.fstat, io.open,
                          builtins.open, os.open, os.mkdir, os.scandir, subprocess.Popen), before)


if __name__ == '__main__':
    unittest.main(verbosity=2)
