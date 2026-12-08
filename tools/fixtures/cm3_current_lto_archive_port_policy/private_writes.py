"""Bounded writes for the existing 172 private CM3 final-control files."""
from contextlib import contextmanager
import hashlib
import io
from pathlib import Path
import re
from types import SimpleNamespace
from unittest.mock import patch


TRANSPORT = ('Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup')
CANONICAL = (*TRANSPORT, 'MachineDisassembly')


def need(value, message):
    if not value:
        raise ValueError('cm3-private-writes: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


class GuardedPrivateWrites:
    """Delegate ownership to OwnedOutput; never adopt frozen-writer outputs.

    This caller-scoped adapter is single-threaded. It does not defend against
    arbitrary hostile Python callbacks or establish a filesystem race proof.
    """
    def __init__(self, output, declared):
        self.output = output
        self.private = None
        self.state, self.failed = 'NEW', False
        self.failure = None
        self.paths, self.groups, self.names = {}, {}, {}
        self.created, self.directories, self.admitted = set(), set(), set()
        self.frozen = {}
        self.pending = set()
        output._root()
        need(type(declared) in (tuple, list) and len(declared) == 172,
             'fixed 172-file declaration')
        spellings = set()
        for path in declared:
            need(isinstance(path, Path) and path.is_absolute()
                 and '..' not in path.parts and path == path.resolve()
                 and path.is_relative_to(output.path), 'canonical contained declared path')
            text = str(path)
            need(text.casefold() not in spellings, 'distinct exact private spelling')
            spellings.add(text.casefold())
            relative = path.relative_to(output.path)
            parts = relative.parts
            need(len(parts) == 5 and parts[0] == 'controls'
                 and parts[1] in ('Native', 'Reference')
                 and parts[2] in ('mutants', 'protocol-mutants')
                 and re.fullmatch('[a-z0-9]+(?:-[a-z0-9]+)*', parts[3]) is not None,
                 'fixed private path shape')
            roles = TRANSPORT if parts[2] == 'mutants' else CANONICAL
            need(path.stem in roles and (parts[2] == 'mutants'
                 or parts[3] == 'coherent-svc-immediate'), 'fixed private role/group')
            name = relative.as_posix()
            need(name not in output.expected and name not in output.identities
                 and not path.exists() and not path.is_symlink() and not path.is_junction(),
                 'fresh private file; no identity adoption')
            self.paths[text], self.names[text] = path, name
            group = self.groups.setdefault(str(path.parent), {})
            need(path.stem not in group, 'one file per private role')
            group[path.stem] = path
        for side in ('Native', 'Reference'):
            for kind, count, roles in (('mutants', 16, TRANSPORT),
                                       ('protocol-mutants', 1, CANONICAL)):
                groups = [group for group in self.groups.values()
                          if next(iter(group.values())).relative_to(output.path).parts[1:3] == (side, kind)]
                need(len(groups) == count and all(set(group) == set(roles) for group in groups),
                     'complete fixed private groups')
        need(len(self.groups) == 34, 'fixed 34 private directories')

    def attach_private(self, private):
        need(self.state == 'NEW' and not self.failed and self.private is None
             and private.output is self.output
             and {str(path) for path in private.declared} == set(self.paths)
             and not private.identities and not private.mutable_identities,
             'one fresh existing PrivateArtifacts enrollment')
        self.private = private

    @contextmanager
    def _operation(self):
        try:
            self._healthy()
            yield
            self._healthy()
        except BaseException as error:
            self._poison(error)
            raise

    def _poison(self, error):
        if self.failure is None:
            self.failure = error
        self.failed = True

    def _healthy(self):
        if self.failed:
            if self.failure is not None:
                raise self.failure
            raise ValueError('cm3-private-writes: failed private writer cannot recover in place')

    def _path(self, path):
        path = Path(path)
        text = str(path)
        need(text in self.paths and path.is_absolute(), 'exact declared private path')
        return self.paths[text], self.names[text]

    def _active(self):
        need(self.state == 'ACTIVE' and self.private is not None,
             'writes only inside one attached caller scope')

    def _unfrozen(self, path):
        need(str(path.parent) not in self.admitted and path not in self.private.identities,
             'private bytes cannot change after admission')

    def _parents_checked(self, path, name):
        self.output._root()
        relative = Path(name).parent
        for parent in reversed((relative, *relative.parents)):
            if parent != Path('.'):
                self.output._directory(parent.as_posix())
        need(str(path.parent) in self.directories, 'case directory created through guarded writer')

    @contextmanager
    def _owner_primitives(self):
        # Only the unchanged owner may use the saved primitives inside this scope.
        with patch.object(Path, 'mkdir', self._mkdir_original), patch.object(Path, 'open', self._open_original):
            yield

    def mkdir(self, path, mode=0o777, parents=False, exist_ok=False):
        with self._operation():
            self._active()
            key = str(Path(path))
            need(key in self.groups and type(mode) is int and mode == 0o777
                 and parents is True and type(exist_ok) is bool,
                 'only frozen case-directory mkdir signature')
            if key in self.directories:
                group = self.groups[key]
                first = next(iter(group.values()))
                self._parents_checked(first, self.names[str(first)])
                if not exist_ok:
                    raise FileExistsError(key)
                return None
            first = next(iter(self.groups[key].values()))
            with self._owner_primitives():
                self.output._parents(self.names[str(first)])
            self.directories.add(key)

    def read_mutable(self, path):
        with self._operation():
            path, name = self._path(path)
            need(path in self.created and name in self.output.expected, 'owned private preimage required')
            self._parents_checked(path, name)
            target = self.output._owned(name)
            opener = getattr(self, '_open_original', Path.open)
            with opener(target, 'rb') as stream:
                self.output._handle(name, stream)
                raw = stream.read()
                self.output._handle(name, stream)
            need(type(raw) is bytes and sha(raw) == self.output.expected[name],
                 'private bytes equal guarded owner preimage')
            need(path not in self.frozen or sha(raw) == self.frozen[path],
                 'private admitted bytes cannot drift with mutable owner hashes')
            return raw

    def _write(self, path, raw, *, exclusive=False):
        path, name = self._path(path)
        self._active()
        self._unfrozen(path)
        need(type(raw) is bytes and path not in self.pending, 'literal bytes and no open private writer')
        self._parents_checked(path, name)
        replace = path in self.created
        need(not exclusive or not replace, 'exclusive private creation')
        if replace:
            self.read_mutable(path)
        else:
            need(name not in self.output.expected and name not in self.output.identities,
                 'no foreign owned-file adoption')
        with self._owner_primitives():
            self.output._write(name, raw, replace=replace)
        self.created.add(path)
        return len(raw)

    def write_bytes(self, path, raw):
        with self._operation():
            return self._write(path, raw)

    def open(self, path, mode='r', buffering=-1, encoding=None, errors=None, newline=None):
        if mode in ('r', 'rb'):
            return self._open_original(path, mode, buffering, encoding, errors, newline)
        with self._operation():
            need(mode == 'xb' and buffering == -1 and encoding is None
                 and errors is None and newline is None, 'only frozen exclusive binary writer')
            path, _ = self._path(path)
            self._write(path, b'', exclusive=True)
            self.pending.add(path)
            return _ExclusiveBuffer(self, path)

    def _finish_buffer(self, path, raw):
        with self._operation():
            need(path in self.pending, 'original open private buffer')
            self.pending.remove(path)
            self._write(path, raw)

    def _abort_buffer(self, path, error):
        self.pending.discard(path)
        self._poison(error)

    def admit_case(self, directory, *, consumer_read=None):
        with self._operation():
            self._active()
            key = str(Path(directory))
            need(key in self.groups and key not in self.admitted, 'one predetermined case admission')
            group = self.groups[key]
            need(set(group.values()) <= self.created and not (set(group.values()) & self.pending),
                 'complete closed case before consumer')
            # Fail closed even if only part of the group can be admitted.
            self.admitted.add(key)
            for path in group.values():
                raw = self.read_mutable(path)
                need(consumer_read is None or consumer_read(path) == raw,
                     'consumer snapshot equals original owned case bytes')
                self.frozen[path] = sha(raw)
                need(self.private.read(path, sha(raw)) == raw,
                     'existing private reader enrolls original owned bytes')

    def transport(self, mutations, *args, **kwargs):
        """Freeze after the unchanged mutator, before either snapshot/coherence reader."""
        with self._operation():
            self._active()
            original = mutations.mutate

            def mutate(name, core, adapter, image, paths, edits):
                result = original(name, core, adapter, image, paths, edits)
                self.admit_case(Path(paths['Machine']).parent)
                return result

            with patch.object(mutations, 'mutate', mutate):
                return mutations.run_cases(*args, **kwargs)

    def canonical_adapter(self, adapter, side):
        need(side in ('Native', 'Reference'), 'literal canonical adapter side')
        factory_name = side + 'CM3LTOImage'
        original = getattr(adapter, factory_name)

        def factory(core, machine, final, disassembly, *, provider_objects, link_map):
            with self._operation():
                checked_machine, _ = self._path(machine)
                key = str(checked_machine.parent)
                group = self.groups[key]
                relative = checked_machine.relative_to(self.output.path).parts
                need(relative[1:3] == (side, 'protocol-mutants')
                     and str(machine) == str(group['Machine'])
                     and str(final) == str(group['Final'])
                     and str(disassembly) == str(group['Disassembly'])
                     and str(link_map) == str(group['LinkMap'])
                     and type(provider_objects) is dict and len(provider_objects) == 2
                     and {str(path) for path in provider_objects.values()}
                     == {str(group['Machine']), str(group['Startup'])},
                     'canonical factory consumes its exact predetermined case')
                self.admit_case(checked_machine.parent, consumer_read=Path.read_bytes)
            return original(core, machine, final, disassembly,
                            provider_objects=provider_objects, link_map=link_map)

        forwarded = dict(vars(adapter))
        forwarded[factory_name] = factory
        return SimpleNamespace(**forwarded)

    @contextmanager
    def redirect(self):
        with self._operation():
            need(self.state == 'NEW' and self.private is not None,
                 'one private write redirection scope')
            self._mkdir_original, self._open_original = Path.mkdir, Path.open
            self.state = 'ACTIVE'
            try:
                def mkdir(path, mode=0o777, parents=False, exist_ok=False):
                    return self.mkdir(path, mode, parents, exist_ok)

                def write_bytes(path, raw):
                    return self.write_bytes(path, raw)

                def open_file(path, mode='r', buffering=-1, encoding=None, errors=None, newline=None):
                    return self.open(path, mode, buffering, encoding, errors, newline)

                with patch.object(Path, 'mkdir', mkdir), patch.object(Path, 'write_bytes', write_bytes), \
                        patch.object(Path, 'open', open_file):
                    yield self
                self._healthy()
                need(not self.pending, 'all private exclusive writers closed')
            finally:
                self.state = 'CLOSED'

    def verify(self):
        with self._operation():
            need(self.state == 'CLOSED' and not self.pending
                 and self.created == set(self.paths.values())
                 and set(self.frozen) == set(self.paths.values())
                 and self.directories == self.admitted == set(self.groups),
                 'complete closed 172-file private write/admission set')
            self.private.verify()
            for path in self.paths.values():
                self.read_mutable(path)
            self.output.verify()


class _ExclusiveBuffer:
    """Only the write/close context used by frozen Reference initial copies."""
    def __init__(self, owner, path):
        self.owner, self.path = owner, path
        self.buffer, self.closed = io.BytesIO(), False

    def __enter__(self):
        need(not self.closed, 'open exclusive private buffer')
        return self

    def write(self, raw):
        with self.owner._operation():
            need(not self.closed and type(raw) is bytes, 'literal bytes in open private buffer')
            return self.buffer.write(raw)

    def __exit__(self, kind, value, traceback):
        need(not self.closed, 'one private buffer close')
        self.closed = True
        if kind is not None:
            self.owner._abort_buffer(self.path, value)
            try:
                self.buffer.close()
            except BaseException as error:
                self.owner._poison(error)
            return False
        with self.owner._operation():
            raw = self.buffer.getvalue()
            self.buffer.close()
            self.owner._finish_buffer(self.path, raw)
        return False


def execute_controls(output, core, roles, positive, helpers, controls, final_controls, read):
    """Run only the frozen 32+2 catalogs inside the caller's existing reader.

    The caller owns admission, source-graph loading, outer closure and revocation.
    Return the writer so it can be reverified at each later closing/seal boundary.
    """
    catalogs = {side: controls[side.lower() + '_mutations'] for side in ('Native', 'Reference')}
    declared = final_controls.private_paths(output.path, roles, catalogs)
    writer = GuardedPrivateWrites(output, declared)
    private = final_controls.PrivateArtifacts(output, declared, writer.read_mutable)
    writer.attach_private(private)
    binaries = {}
    for rows in roles.values():
        for row in rows.values():
            path = Path(row['Path'])
            raw = read(path)
            need(type(raw) is bytes and sha(raw) == row['Sha256'], 'original control input binding')
            need(path not in binaries or binaries[path] == raw, 'no conflicting original control bytes')
            binaries[path] = raw

    def control_read(path):
        if str(Path(path)) in writer.paths:
            return private.read_mutable(Path(path))
        return read(path)

    results = {}
    with writer.redirect(), patch.object(Path, 'read_bytes', control_read), \
            patch.object(Path, 'read_text', final_controls.strict_text):
        for side in ('Native', 'Reference'):
            side_roles = {role: Path(row['Path']) for role, row in roles[side].items()}
            adapter, protocol = helpers[side.lower() + '_roots'], helpers[side.lower() + '_protocol']
            factory = getattr(adapter, side + 'CM3LTOImage')
            image = factory(core, side_roles['Machine'], side_roles['Final'],
                            side_roles['Disassembly'], provider_objects={
                                str(side_roles['Machine']): side_roles['Machine'],
                                str(side_roles['Startup']): side_roles['Startup']},
                            link_map=side_roles['LinkMap'])
            need([image.function(name) for name in adapter.ROOTS] == positive['TransportRoots'][side],
                 'fixed controls use the exact freshly inspected positive final')
            originals = {role: (side_roles[role], binaries[side_roles[role]]) for role in CANONICAL}
            cases = writer.transport(catalogs[side], core, adapter, image,
                                     {role: side_roles[role] for role in TRANSPORT},
                                     output.path / 'controls' / side)
            final_controls.bind_controls(side, cases, catalogs[side].CASES, TRANSPORT, private, originals)
            facade = SimpleNamespace(output=output.path / 'controls' / side, watch=private,
                                     report={}, declare=private.declare, declare_output=private.declare)
            controls[side.lower() + '_control'].witness_type()._constant_control(
                facade, core, writer.canonical_adapter(adapter, side), helpers['decoder'],
                helpers['checker'], protocol, side_roles, binaries, image)
            canonical = facade.report['ProtocolControls']
            final_controls.bind_controls(side, canonical, [('coherent-svc-immediate', 'CM3-CLOSED-ROOTS')],
                                         CANONICAL, private, originals, canonical=True)
            results[side] = dict(Transport=cases, Canonical=canonical)
    writer.verify()
    return results, writer
