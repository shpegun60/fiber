"""Pure-host synthetic binding regressions; no ELF readers or native processes."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PureWindowsPath
import re
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
OUTPUT = None
INPUTS = {}
EVENTS = []
subject = enclosure = replay = None
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'FullABIProof', 'TypedABIProof',
    'FullSemanticABIProof', 'OriginalTranslationUnitOwnership', 'SourceToMachineSemanticProof',
    'OrdinaryTwinInspected', 'LoadTwinEqualityProven', 'ReferenceBindingsInspected',
    'NegativeControlsReused', 'ArchiveExtractionQualified', 'FullInstructionSemantics',
    'OtherGeneratedBodiesProven', 'HostedCIQualified', 'GlobalFreezeQualified',
    'CpuExecution', 'BoardExecution')
SHARED = ('SVC_Handler', 'PendSV_Handler', 'fiber_internal_runtime_current_context_slot',
          'fiber_panic', 'fiber_port_scheduler_pick_next_from_pendsv')
UNSHARED = ('fiber_port_context_validate_restore', 'fiber_port_context_validate_save_current',
            'fiber_port_start_first_context')
ORIGIN_FIELDS = ('Name', 'Provider', 'InputSection', 'InputSectionIndex', 'SectionAddress',
    'SectionSize', 'SymbolOffset', 'Size', 'Entry', 'OutputSection', 'OutputSectionIndex',
    'OutputSectionOffset', 'GeneratedMachineOriginBound')
PHASES = ('OwnFinalInputsBound', 'FreshBindingsRecomputed', 'RuntimeProviderBindingsValidated',
    'FinalLinkContractValidated', 'ExactAttributeTransferValidated', 'CanonicalProtocolValidated',
    'SameFinalOriginJoinValidated', 'InputClosureVerified', 'OutputSealVerified')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def files_under(root):
    return {path.relative_to(root).as_posix(): path for path in root.rglob('*') if path.is_file()}


def checked_path(path, *, fresh):
    result = Path(path).resolve()
    if fresh and result.exists():
        raise ValueError('fresh host output required')
    return result


API = SimpleNamespace(checked_path=checked_path, files_under=files_under)


def fake_binding(path, digest):
    # Only model the injected callback's hash gate, not the real path parser.
    if type(path) is not str or type(digest) is not str or re.fullmatch('[A-F0-9]{64}', digest) is None:
        raise ValueError('synthetic binding rejects path/hash')
    return dict(Path=path, Sha256=digest)


def capture():
    root = PureWindowsPath('C:/synthetic-original-native')
    directory = root / 'emit-relocs'
    machine, final = directory / 'image.elf.ltrans0.ltrans.o', directory / 'image.elf'
    commands = [dict(Label='unused synthetic command', Argv=['synthetic-unused']) for _ in range(66)]
    for index, path in ((60, machine), (63, final)):
        commands[index] = dict(Argv=[str(root / 'toolchain/bin/arm-none-eabi-readelf.exe'),
            '-hSWsrA', '-lW', str(path)], Exit=0, State='TERMINAL', Status='PASS',
            TimedOut=False, Error=None, ClosingErrors=[], FailurePhase=None,
            StdoutCaptured=True, StderrCaptured=True, Cwd=str(root),
            Label='inspect ' + path.name + '.readelf')
    link = dict(Kind='emit-relocs', Machine=str(machine), Path=str(final),
        MachineSha256='A' * 64, Sha256='B' * 64,
        EntireDirectoryArtifacts={machine.name + '.readelf': 'C' * 64, final.name + '.readelf': 'D' * 64})
    return dict(Root=str(root), Result=dict(Profile='CM3', Mode='O2-lto', Linkage='archive',
        LTO=True, Links=[link], Commands=commands))


def elf(final=False, *, raw=b'A-synthetic-attributes', offset=64, fill=b'x'):
    data = fill * offset + raw + fill * 16
    header = dict(sh_type='SHT_ARM_ATTRIBUTES', sh_flags=0, sh_addr=0, sh_offset=offset,
        sh_size=len(raw), sh_link=0, sh_info=0, sh_addralign=1, sh_entsize=0)
    section = SimpleNamespace(name='.ARM.attributes', header=header, data=Mock(return_value=raw))
    return SimpleNamespace(final=final, data=data, sections=[section])


def inspection():
    machine, final = elf(), elf(True, fill=b'f')
    image = SimpleNamespace(prelink=machine, final=final, link_map_hash=sha(b'synthetic map'),
        providers={'own-machine': machine, 'own-startup': SimpleNamespace(data=b'synthetic startup')})
    originals = dict(Machine=elf(fill=b'o', offset=80), Final=elf(True, fill=b'z', offset=96))
    texts = dict(Machine=b'OLD machine ELF header 0xDEAD\r\nAttribute Section: aeabi\n',
                 Final=b'OLD final symbols 0xBEEF\r\nAttribute Section: aeabi\n')
    proof = dict(MachineProvider='own-machine', StartupProvider='own-startup',
        MachineSha256=sha(machine.data), FinalSha256=sha(final.data),
        LinkMapSha256=image.link_map_hash, StartupSha256=sha(image.providers['own-startup'].data))
    trace = []
    def inspect(*args, **kwargs):
        trace.append('inspect')
        return proof
    def validate(actual, **kwargs):
        trace.append('validate')
        return actual
    helpers = dict(archive_bindings=SimpleNamespace(inspect=Mock(side_effect=inspect)),
        link_audit=object(), original_bindings=object(),
        binding_validator=SimpleNamespace(require_proof=Mock(side_effect=validate)))
    return SimpleNamespace(image=image, core=object(), originals=originals, texts=texts,
                           proof=proof, helpers=helpers, trace=trace)


def inspect_fixture(item):
    return subject.inspect(item.image, item.core, item.originals, item.texts, item.helpers)


def origins(proof):
    rows = {}
    for name in SHARED + UNSHARED:
        rows[name] = dict(Name=name, Provider='own-machine', InputSection='.text.' + name,
            InputSectionIndex=1, SectionAddress=1, SectionSize=8, SymbolOffset=0, Size=8,
            Entry=1, OutputSection='.text', OutputSectionIndex=1, OutputSectionOffset=0,
            GeneratedMachineOriginBound=True, ProviderSha256=proof['MachineSha256'],
            LinkMapSha256=proof['LinkMapSha256'])
    proof['MandatoryDefinitions'] = {name: copy.deepcopy(rows[name]) for name in SHARED[:4]}
    proof['MandatoryDefinitions'].update({'synthetic-definition-%02d' % index:
        dict(Name='synthetic-definition-%02d' % index) for index in range(26)})
    proof['AdditionalConsumerOrigins'] = [copy.deepcopy(rows[SHARED[4]]),
        dict(Name='fiber_port_scheduler_pick_first_from_start'), dict(Name='fiber_port_init_context_frame')]
    result = []
    for name, definitions in ((SHARED[0], (SHARED[2], SHARED[3], UNSHARED[0])),
            (SHARED[1], (SHARED[2], SHARED[4], UNSHARED[1])),
            (UNSHARED[2], (SHARED[2], SHARED[3]))):
        result.append(dict(Name=name, GeneratedMachineBoundRootPreservation=True,
            RootOrigin=copy.deepcopy(rows[name]), DefinitionOrigins=[copy.deepcopy(rows[key]) for key in definitions]))
    return result


def model():
    item = inspection()
    roots = origins(item.proof)
    item.bindings = inspect_fixture(item)
    item.roots = roots
    item.joined = subject.join_origins(roots, item.proof)
    item.positive = dict(OwnFinalInputsBound=True, ReadFiles=12, CanonicalJoin=dict(ClosedBodies=6),
                         TransportRoots=dict(Native=roots))
    item.capture = capture()
    item.originals_rows = subject.original_roles(item.capture, binding=fake_binding)
    item.buffers = {}
    native = dict(Machine=item.image.prelink.data, Final=item.image.final.data,
        Startup=item.image.providers['own-startup'].data, LinkMap=b'synthetic map',
        Disassembly=b'synthetic final disassembly', MachineDisassembly=b'synthetic machine disassembly')
    item.roles = {}
    for side in ('Native', 'Reference'):
        item.roles[side] = {}
        for role, raw in native.items():
            path = Path('C:/synthetic-selected-' + side) / (role + '.bin')
            raw = raw if side == 'Native' else b'reference ' + raw
            item.roles[side][role] = dict(Path=str(path), Sha256=sha(raw))
            item.buffers[path] = raw
    for role, raw in dict(OriginalMachine=item.originals['Machine'].data,
            OriginalFinal=item.originals['Final'].data, MachineAttributes=item.texts['Machine'],
            FinalAttributes=item.texts['Final']).items():
        row = item.originals_rows[role]
        row['Sha256'] = sha(raw)
        item.buffers[Path(row['Path'])] = raw
    root = Path(item.capture['Root'])
    artifacts = {Path(row['Path']).relative_to(root).as_posix(): row['Sha256']
                 for row in item.originals_rows.values()}
    for role, index in (('MachineAttributes', 60), ('FinalAttributes', 63)):
        for suffix, raw in (('json', encoded(item.capture['Result']['Commands'][index])),
                ('stdout', item.texts[role.removesuffix('Attributes')]), ('stderr', b'')):
            name = 'command-%04d.%s' % (index, suffix)
            item.buffers[root / name] = raw
            artifacts[name] = sha(raw)
    item.group = dict(Root=root, Artifacts=artifacts, Result=item.capture['Result'])
    def read(path, digest):
        raw = item.buffers[Path(path)]
        if sha(raw) != digest:
            raise ValueError('synthetic immutable-reader hash mismatch')
        return raw
    item.watch = SimpleNamespace(read=Mock(side_effect=read), hashes={path: sha(raw) for path, raw in item.buffers.items()})
    item.producers = enclosure.producer_bindings(item.group, item.originals_rows, item.watch)
    item.identities = {path: (1, index + 1, 1, len(raw))
                       for index, (path, raw) in enumerate(item.buffers.items())}
    return item


def report_model():
    item = model()
    report = dict(Status=enclosure.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
        Scope=subject.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter='synthetic-python', Argv=['synthetic'], Arguments={}),
        PolicyAuthority=dict(Build='synthetic-policy', ReceiptSha256='A' * 64, ArtifactsSha256='B' * 64),
        OriginalNativeAuthority=dict(Root=item.capture['Root'], ReceiptSha256='C' * 64),
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, TransportControlsExecuted=0,
        CanonicalControlsExecuted=0, ReadFiles=16, ReadProducerFiles=6,
        Replay=item.positive, Bindings=item.bindings, RootBindingJoin=item.joined,
        AttributeProducers=item.producers, AttributeOriginals=item.originals_rows,
        BinaryInputs=[], CapturedSourceBuffers=[], ExecutedReaderBuffers={},
        InputHashes={str(path): digest for path, digest in item.watch.hashes.items()},
        InputPhysicalIdentities={str(path): list(value) for path, value in item.identities.items()},
        ClosingFilesVerified=len(item.watch.hashes))
    report.update(dict.fromkeys(PHASES, True))
    report.update(dict.fromkeys(enclosure.NOCLAIMS, False))
    for group, rows in list(item.roles.items()) + [('AttributeOriginals', item.originals_rows)]:
        for role, row in rows.items():
            report['BinaryInputs'].append(dict(Group=group, Role=role, Original=row['Path'],
                Sha256=row['Sha256'], Captured='C:\\synthetic-output\\' + group + '-' + role))
    expected = copy.deepcopy(report)
    expected['Roles'] = copy.deepcopy(item.roles)
    return item, report, expected


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised:
            action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def output(self, suffix):
        return OUTPUT / 'cases' / (self._testMethodName + '-' + suffix)

    def no_helpers(self, item):
        item.helpers['archive_bindings'].inspect.assert_not_called()
        item.helpers['binding_validator'].require_proof.assert_not_called()

    def test_exact_sources_and_pins(self):
        self.assertEqual(subject.__executed_source_bytes__, INPUTS[HERE / 'final_bindings.py'])
        self.assertEqual(enclosure.__executed_source_bytes__, INPUTS[HERE / 'bindings_replay.py'])
        self.assertEqual(replay.__executed_source_bytes__, INPUTS[HERE / 'final_replay.py'])
        self.assertEqual(sha(INPUTS[HERE / 'final_bindings.py']), enclosure.LEAF_SHA)
        self.assertEqual(sha(INPUTS[HERE / 'final_replay.py']), enclosure.REPLAY_SHA)
        self.assertEqual(tuple(subject.NONCLAIMS), NOCLAIMS)
        self.assertEqual(set(enclosure.NOCLAIMS), set(NOCLAIMS) | {'FinalReferenceParity'})
        self.assertEqual(set(enclosure.HELPERS), set(subject.HELPERS))
        self.assertEqual(len(enclosure.HELPERS), 4)
        for relative, digest in enclosure.HELPERS.values():
            self.assertEqual(sha(INPUTS[enclosure.ROOT / relative]), digest)

    def test_sha_requires_exact_immutable_bytes(self):
        self.assertEqual(subject.sha(b'abc'), sha(b'abc'))
        for raw in (None, '', bytearray(b'a'), memoryview(b'a')):
            self.reject(lambda: subject.sha(raw), type(raw).__name__, 'immutable bytes')

    def test_original_roles_exact_paths_hashes_order_and_commands(self):
        item = capture()
        bind = Mock(side_effect=fake_binding)
        before = copy.deepcopy(item)
        rows = subject.original_roles(item, binding=bind)
        self.assertEqual(tuple(rows), ('OriginalMachine', 'OriginalFinal', 'MachineAttributes', 'FinalAttributes'))
        root = PureWindowsPath(item['Root']) / 'emit-relocs'
        names = ('image.elf.ltrans0.ltrans.o', 'image.elf', 'image.elf.ltrans0.ltrans.o.readelf', 'image.elf.readelf')
        self.assertEqual([call.args for call in bind.call_args_list],
                         [(str(root / name), char * 64) for name, char in zip(names, 'ABCD')])
        self.assertEqual(item, before)
        item['Roles'] = {'MachineAttributes': 'foreign already-watched file'}
        item['Result']['OldProof'] = {'Status': 'PASS', 'Qualification': True}
        self.assertEqual(subject.original_roles(item, binding=fake_binding), rows)

    def test_original_roles_profile_counts_and_owned_paths(self):
        for field, bad in (('Profile', 'CM33'), ('Mode', 'O2'), ('Linkage', 'direct'),
                           ('LTO', False), ('LTO', 1)):
            item = capture()
            item['Result'][field] = bad
            bind = Mock(side_effect=fake_binding)
            self.reject(lambda: subject.original_roles(item, binding=bind), field, 'fixed original')
            bind.assert_not_called()
        for label in ('short', 'long', 'tuple', 'no-emitted', 'two-emitted', 'machine', 'final'):
            item = capture()
            result = item['Result']
            if label == 'short': result['Commands'].pop()
            elif label == 'long': result['Commands'].append({})
            elif label == 'tuple': result['Commands'] = tuple(result['Commands'])
            elif label == 'no-emitted': result['Links'][0]['Kind'] = 'ordinary'
            elif label == 'two-emitted': result['Links'].append(copy.deepcopy(result['Links'][0]))
            else: result['Links'][0]['Machine' if label == 'machine' else 'Path'] = 'C:\\foreign\\image.elf'
            bind = Mock(side_effect=fake_binding)
            self.reject(lambda: subject.original_roles(item, binding=bind), label)
            bind.assert_not_called()

    def test_original_roles_exact_producer_fields_at_60_and_63(self):
        changes = [('Exit', value) for value in (False, True, 0.0, 1, None)]
        changes += [('State', 'RUNNING'), ('Status', 'FAIL'), ('TimedOut', 0), ('TimedOut', True),
            ('Error', 'hidden'), ('ClosingErrors', ['late']), ('ClosingErrors', ()),
            ('FailurePhase', 'read'), ('StdoutCaptured', 1), ('StdoutCaptured', False),
            ('StderrCaptured', 1), ('StderrCaptured', False), ('Cwd', 'C:\\foreign'), ('Label', 'other')]
        for index in (60, 63):
            for field, value in changes:
                item = capture()
                item['Result']['Commands'][index][field] = value
                with self.subTest(index=index, field=field, value=value):
                    self.reject(lambda: subject.original_roles(item, binding=fake_binding), str(index) + '/' + field)
            for label in ('tool', 'switch', 'path', 'reorder', 'tuple', 'extra', 'wrong-index'):
                item = capture()
                argv = item['Result']['Commands'][index]['Argv']
                if label == 'tool': argv[0] = 'readelf.exe'
                elif label == 'switch': argv[1] = '-A'
                elif label == 'path': argv[-1] = 'C:\\foreign\\image.elf'
                elif label == 'reorder': argv[1:3] = reversed(argv[1:3])
                elif label == 'tuple': item['Result']['Commands'][index]['Argv'] = tuple(argv)
                elif label == 'extra': argv.append('--extra')
                else:
                    commands = item['Result']['Commands']
                    commands[index], commands[index + 1] = commands[index + 1], commands[index]
                self.reject(lambda: subject.original_roles(item, binding=fake_binding), str(index) + '/' + label)

    def test_original_roles_pass_hashes_through_binding_and_reject_aliases(self):
        for role in range(4):
            for value in (None, True, '', 'a' * 64, 'A' * 63):
                item = capture()
                link = item['Result']['Links'][0]
                if role < 2: link['MachineSha256' if role == 0 else 'Sha256'] = value
                else: link['EntireDirectoryArtifacts'][list(link['EntireDirectoryArtifacts'])[role - 2]] = value
                self.reject(lambda: subject.original_roles(item, binding=fake_binding), '%d/hash=%r' % (role, value))
        self.reject(lambda: subject.original_roles(capture(), binding=lambda path, digest:
            dict(Path='C:\\Same.BIN' if 'ltrans' in path else 'c:\\same.bin', Sha256=digest)), 'callback aliases')

    def test_attribute_positive_exact_header_slice_and_hashes(self):
        for final in (False, True):
            item = elf(final)
            actual, raw = subject.attribute_section(item, final=final)
            self.assertEqual(raw, item.data[64:64 + len(raw)])
            self.assertEqual(actual, dict(Header={key: value for key, value in item.sections[0].header.items()
                if key != 'sh_offset'}, FileOffset=64, ElfSha256=sha(item.data), Sha256=sha(raw)))
            item.sections[0].data.assert_called_once_with()

    def test_attribute_role_and_immutable_container_types(self):
        for label in ('role', 'role-int', 'requested-int', 'data-mutable', 'data-view', 'sections-tuple'):
            item, final = elf(), False
            if label == 'role': item.final = True
            elif label == 'role-int': item.final = 0
            elif label == 'requested-int': final = 0
            elif label == 'data-mutable': item.data = bytearray(item.data)
            elif label == 'data-view': item.data = memoryview(item.data)
            else: item.sections = tuple(item.sections)
            self.reject(lambda: subject.attribute_section(item, final=final), label)
            item.sections[0].data.assert_not_called()

    def test_attribute_requires_one_section_by_name_and_type(self):
        for label in ('missing', 'duplicate', 'typed-hidden', 'numeric-hidden', 'wrong-name', 'wrong-type'):
            item = elf()
            section = item.sections[0]
            if label == 'missing': item.sections = []
            elif label == 'duplicate': item.sections.append(copy.deepcopy(section))
            elif label in ('typed-hidden', 'numeric-hidden'):
                other = copy.deepcopy(section)
                other.name = '.hidden-attributes'
                if label == 'numeric-hidden': other.header['sh_type'] = 0x70000003
                item.sections.append(other)
            elif label == 'wrong-name': section.name = '.other'
            else: section.header['sh_type'] = 'SHT_PROGBITS'
            self.reject(lambda: subject.attribute_section(item, final=False), label)
            section.data.assert_not_called()

    def test_attribute_header_types_storage_and_bounds(self):
        cases = [('sh_flags', 2), ('sh_addr', 1), ('sh_link', 1), ('sh_info', 1), ('sh_entsize', 1)]
        for field in ('sh_flags', 'sh_addr', 'sh_size', 'sh_link', 'sh_info', 'sh_addralign', 'sh_entsize'):
            cases += [(field, value) for value in (True, False, -1, 1.0, '0')]
        cases += [('sh_offset', value) for value in (True, False, -1, 51, 64.0, '64', 1000)]
        cases += [('sh_size', 0), ('sh_size', 1000), ('sh_addralign', 0), ('sh_addralign', 3)]
        for field, value in cases:
            item = elf()
            item.sections[0].header[field] = value
            with self.subTest(field=field, value=value):
                self.reject(lambda: subject.attribute_section(item, final=False), field + '=' + repr(value))
            item.sections[0].data.assert_not_called()
        item = elf(offset=65)
        item.sections[0].header['sh_addralign'] = 4
        self.reject(lambda: subject.attribute_section(item, final=False), 'unaligned offset')

    def test_attribute_data_is_exact_actual_immutable_slice(self):
        for label in ('mutable', 'view', 'short', 'long', 'different', 'none', 'actual-slice-drift'):
            item = elf()
            raw = item.sections[0].data.return_value
            values = dict(mutable=bytearray(raw), view=memoryview(raw), short=raw[:-1],
                          long=raw + b'x', different=b'x' * len(raw), none=None)
            if label == 'actual-slice-drift': item.data = item.data[:64] + b'x' + item.data[65:]
            else: item.sections[0].data.return_value = values[label]
            self.reject(lambda: subject.attribute_section(item, final=False), label)

    def test_inspect_only_transfers_attribute_text_and_recomputes_own_proof(self):
        item = inspection()
        result = inspect_fixture(item)
        item.helpers['archive_bindings'].inspect.assert_called_once_with(item.image, item.core,
            item.helpers['link_audit'], item.helpers['original_bindings'], item.texts['Final'].decode('ascii'),
            emit_relocs=True, machine_attributes_text=item.texts['Machine'].decode('ascii'))
        item.helpers['binding_validator'].require_proof.assert_called_once_with(item.proof, emit_relocs=True)
        self.assertEqual(item.trace, ['inspect', 'validate'])
        self.assertIs(result['BindingProof'], item.proof)
        self.assertEqual(set(result), set(NOCLAIMS) | {'Scope', 'RuntimeProviderBindingsValidated',
            'FinalLinkContractValidated', 'ExactAttributeTransferValidated', 'AttributeTransfers',
            'BindingProof', 'RequiredCellsSatisfied'})
        self.assertIs(type(result['RequiredCellsSatisfied']), int)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        for field in NOCLAIMS:
            self.assertIs(result[field], False)
        for role in ('Machine', 'Final'):
            transfer = result['AttributeTransfers'][role]
            self.assertIs(transfer['AttributeBytesIdentical'], True)
            self.assertIs(transfer['OnlyAttributeTextTransferred'], True)
            self.assertIs(transfer['OtherReadelfFieldsTrusted'], False)
            self.assertEqual(transfer['OriginalReadelfSha256'], sha(item.texts[role]))
            self.assertNotEqual(transfer['Selected']['ElfSha256'], transfer['Original']['ElfSha256'])
            self.assertNotEqual(transfer['Selected']['FileOffset'], transfer['Original']['FileOffset'])

    def test_inspect_equality_and_text_reject_before_any_helpers(self):
        for role in ('Machine', 'Final'):
            for label in ('bytes', 'header', 'role', 'empty', 'nul', 'mutable', 'non-ascii'):
                item = inspection()
                if label == 'bytes':
                    old = item.originals[role]
                    item.originals[role] = elf(old.final, raw=b'B-synthetic-attributes')
                elif label == 'header': item.originals[role].sections[0].header['sh_addralign'] = 2
                elif label == 'role': item.originals[role].final = not item.originals[role].final
                elif label == 'empty': item.texts[role] = b''
                elif label == 'nul': item.texts[role] += b'\0'
                elif label == 'mutable': item.texts[role] = bytearray(item.texts[role])
                else: item.texts[role] = b'\xff'
                self.reject(lambda: inspect_fixture(item), role + '/' + label,
                            exception=UnicodeDecodeError if label == 'non-ascii' else ValueError)
                self.no_helpers(item)
        for group in ('originals', 'texts', 'helpers'):
            for change in ('missing', 'extra', 'not-dict'):
                item = inspection()
                rows = getattr(item, group)
                if change == 'missing': rows.pop(next(iter(rows)))
                elif change == 'extra': rows['foreign'] = object()
                else: setattr(item, group, list(rows))
                # Preserve separate spies when the closed helper dictionary itself changes.
                archive = item.helpers.get('archive_bindings') if type(item.helpers) is dict else None
                self.reject(lambda: inspect_fixture(item), group + '/' + change)
                if archive is not None: archive.inspect.assert_not_called()

    def test_inspect_validator_must_return_identical_proof_not_none_bool_or_copy(self):
        for label in ('none', 'true', 'false', 'copy'):
            item = inspection()
            validator = item.helpers['binding_validator'].require_proof
            validator.side_effect = None
            validator.return_value = {'none': None, 'true': True, 'false': False,
                                      'copy': copy.deepcopy(item.proof)}[label]
            self.reject(lambda: inspect_fixture(item), label, 'actual recomputed proof')
            item.helpers['archive_bindings'].inspect.assert_called_once()
        item = inspection()
        item.helpers['binding_validator'].require_proof.side_effect = ValueError('validator owns proof rejection')
        self.reject(lambda: inspect_fixture(item), 'validator rejection', 'validator owns')

    def test_inspect_proof_hashes_and_two_distinct_current_providers(self):
        for field in ('MachineSha256', 'FinalSha256', 'LinkMapSha256', 'StartupSha256'):
            item = inspection()
            item.proof[field] = '0' * 64
            self.reject(lambda: inspect_fixture(item), field, 'own current')
        for label in ('machine-provider', 'startup-provider', 'same-provider', 'extra', 'no-machine', 'two-machines'):
            item = inspection()
            if label == 'machine-provider': item.proof['MachineProvider'] = 'foreign'
            elif label == 'startup-provider': item.proof['StartupProvider'] = 'foreign'
            elif label == 'same-provider': item.proof['StartupProvider'] = 'own-machine'
            elif label == 'extra': item.image.providers['foreign'] = SimpleNamespace(data=b'extra')
            elif label == 'no-machine': item.image.providers['own-machine'] = SimpleNamespace(data=b'foreign')
            else: item.image.providers['own-startup'] = item.image.prelink
            self.reject(lambda: inspect_fixture(item), label, 'exactly current machine')

    def test_join_exact_five_shared_three_unshared_and_no_promotion(self):
        item = inspection()
        roots = origins(item.proof)
        self.assertEqual(subject.SHARED, SHARED)
        self.assertEqual(subject.UNSHARED, UNSHARED)
        self.assertEqual(subject.ORIGIN_FIELDS, ORIGIN_FIELDS)
        before = copy.deepcopy((roots, item.proof))
        result = subject.join_origins(roots, item.proof)
        self.assertEqual([row['Name'] for row in result['Origins']], list(SHARED))
        self.assertEqual(result['UnsharedTransportOrigins'], list(UNSHARED))
        self.assertEqual(result['SharedOriginCount'], 5)
        self.assertIs(type(result['SharedOriginCount']), int)
        for field in ('OtherTransportBindingsProven', 'CalleePreservationProven', 'FullABIProof'):
            self.assertIs(result[field], False)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        self.assertEqual((roots, item.proof), before)

    def test_join_rejects_each_shared_origin_field_drift_including_bool_int(self):
        for name in SHARED:
            for field in ORIGIN_FIELDS:
                item = inspection()
                roots = origins(item.proof)
                bound = item.proof['MandatoryDefinitions'].get(name)
                if bound is None:
                    bound = next(row for row in item.proof['AdditionalConsumerOrigins'] if row['Name'] == name)
                value = bound[field]
                bound[field] = (not value) if type(value) is bool else (value + 1 if type(value) is int else value + '-drift')
                self.reject(lambda: subject.join_origins(roots, item.proof), name + '/' + field)
        for field in ('InputSectionIndex', 'SectionAddress', 'Entry', 'OutputSectionIndex', 'GeneratedMachineOriginBound'):
            item = inspection()
            roots = origins(item.proof)
            item.proof['MandatoryDefinitions'][SHARED[0]][field] = 1 if field == 'GeneratedMachineOriginBound' else True
            self.reject(lambda: subject.join_origins(roots, item.proof), 'bool-int/' + field)

    def test_join_rejects_catalog_duplicates_machine_map_and_role_confusion(self):
        for label in ('short-roots', 'tuple-roots', 'root-name', 'phase-int', 'origin-bound-int',
                'machine-hash', 'map-hash', 'missing-origin', 'extra-origin', 'repeat-drift',
                'repeat-bool', 'short-bindings', 'short-consumers', 'consumer-overlap', 'unshared-bound'):
            item = inspection()
            roots = origins(item.proof)
            if label == 'short-roots': roots.pop()
            elif label == 'tuple-roots': roots = tuple(roots)
            elif label == 'root-name': roots[2]['Name'] = 'fiber_port_runtime_start_first'
            elif label == 'phase-int': roots[0]['GeneratedMachineBoundRootPreservation'] = 1
            elif label == 'origin-bound-int': roots[0]['RootOrigin']['GeneratedMachineOriginBound'] = 1
            elif label == 'machine-hash': roots[0]['RootOrigin']['ProviderSha256'] = '0' * 64
            elif label == 'map-hash': roots[0]['RootOrigin']['LinkMapSha256'] = '0' * 64
            elif label == 'missing-origin': roots[0]['DefinitionOrigins'].pop()
            elif label == 'extra-origin':
                extra = copy.deepcopy(roots[0]['RootOrigin'])
                extra['Name'] = 'foreign'
                roots[0]['DefinitionOrigins'].append(extra)
            elif label == 'repeat-drift': roots[1]['DefinitionOrigins'][0]['Size'] += 1
            elif label == 'repeat-bool': roots[1]['DefinitionOrigins'][0]['InputSectionIndex'] = True
            elif label == 'short-bindings': item.proof['MandatoryDefinitions'].pop('synthetic-definition-00')
            elif label == 'short-consumers': item.proof['AdditionalConsumerOrigins'].pop()
            elif label == 'consumer-overlap': item.proof['AdditionalConsumerOrigins'][1]['Name'] = SHARED[0]
            else:
                item.proof['MandatoryDefinitions'].pop('synthetic-definition-00')
                item.proof['MandatoryDefinitions'][UNSHARED[2]] = copy.deepcopy(roots[2]['RootOrigin'])
            self.reject(lambda: subject.join_origins(roots, item.proof), label)

    def test_original_ownership_rejects_foreign_even_if_already_watched_and_wrong_digest(self):
        item = model()
        enclosure.original_ownership(item.group, item.originals_rows)
        for role in item.originals_rows:
            for label in ('foreign-watched', 'wrong-digest', 'not-listed'):
                rows = copy.deepcopy(item.originals_rows)
                group = copy.deepcopy(item.group)
                if label == 'foreign-watched':
                    rows[role]['Path'] = 'C:\\foreign-already-watched\\same.bin'
                    item.watch.hashes[Path(rows[role]['Path'])] = rows[role]['Sha256']
                elif label == 'wrong-digest': rows[role]['Sha256'] = '0' * 64
                else: group['Artifacts'].clear()
                self.reject(lambda: enclosure.original_ownership(group, rows), role + '/' + label)
        self.reject(lambda: enclosure.original_ownership(item.group, {}), 'role count')

    def test_producers_bind_exact_journals_stdout_stderr_and_copy_metadata(self):
        item = model()
        result = item.producers
        self.assertEqual([(row['Role'], row['CommandIndex']) for row in result],
                         [('MachineAttributes', 60), ('FinalAttributes', 63)])
        for row in result:
            self.assertEqual(set(row['Files']), {'Journal', 'Stdout', 'Stderr'})
            self.assertIs(row['JournalEqualsCommand'], True)
            self.assertIs(row['StdoutEqualsAttributeBytes'], True)
            self.assertIs(row['EmptyStderr'], True)
        result[0]['Command']['Argv'].append('receipt-only-change')
        result[0]['Attribute']['Path'] = 'receipt-only-change'
        self.assertNotIn('receipt-only-change', item.group['Result']['Commands'][60]['Argv'])
        self.assertNotEqual(item.originals_rows['MachineAttributes']['Path'], 'receipt-only-change')

    def test_producers_reject_journal_drift_duplicate_keys_stdout_stderr_and_hash_drift(self):
        for index in (60, 63):
            for label in ('journal', 'duplicate-key', 'stdout', 'stderr', 'hash'):
                item = model()
                kind = 'json' if label in ('journal', 'duplicate-key', 'hash') else label
                name = 'command-%04d.%s' % (index, kind)
                path = item.group['Root'] / name
                raw = item.buffers[path]
                if label == 'duplicate-key': raw = b'{"Exit":0,"Exit":0}'
                elif label == 'journal':
                    command = copy.deepcopy(item.group['Result']['Commands'][index])
                    command['Argv'][-1] = 'foreign'
                    raw = encoded(command)
                elif label == 'stderr': raw = b'warning'
                else: raw += b'altered'
                item.buffers[path] = raw
                if label != 'hash': item.group['Artifacts'][name] = sha(raw)
                self.reject(lambda: enclosure.producer_bindings(item.group, item.originals_rows, item.watch),
                            str(index) + '/' + label)

    def test_prepare_exact_source_enrollment_and_four_helper_pins(self):
        item = model()
        admitted = SimpleNamespace(buffers={}, groups={'Native': item.group},
            outer_watch=SimpleNamespace(hashes=item.watch.hashes), close=Mock())
        suite = SimpleNamespace(admitted=admitted, watch=item.watch)
        positive = SimpleNamespace(binding=fake_binding)
        state = (suite, {}, object(), positive, {}, {'Native': item.capture}, item.roles)
        fake_replay = SimpleNamespace(prepare=Mock(return_value=state))
        fake_leaf = SimpleNamespace(original_roles=Mock(return_value=item.originals_rows))
        item.buffers.update(INPUTS)
        def loading(name, path, raw):
            self.assertEqual(raw, INPUTS[path])
            return fake_replay if name == 'selected_binding_positive_enclosure' else fake_leaf
        def stat(path, *args, **kwargs):
            identity = item.identities[path]
            return SimpleNamespace(st_dev=identity[0], st_ino=identity[1])
        with patch.object(Path, 'read_bytes', lambda path: item.buffers[path]), \
                patch.object(Path, 'stat', stat), patch.object(enclosure, 'load', side_effect=loading) as load:
            actual = enclosure.prepare(object())
        self.assertEqual(actual, (fake_replay, state, fake_leaf, item.originals_rows, item.producers))
        self.assertEqual(load.call_count, 2)
        expected_paths = {HERE / name for name in ('bindings_replay.py', 'final_bindings.py', 'FINAL_BINDINGS_CONTRACT.md')}
        expected_paths.update(enclosure.ROOT / row[0] for row in enclosure.HELPERS.values())
        self.assertEqual(set(admitted.buffers), expected_paths)
        for path, raw in admitted.buffers.items(): self.assertEqual(raw, INPUTS[path])
        for relative, pin in enclosure.HELPERS.values():
            self.assertIn(((enclosure.ROOT / relative, pin), {}), item.watch.read.call_args_list)
        admitted.close.assert_called_once_with()

    def test_prepare_rejects_each_source_pin_and_conflicting_enrollment(self):
        paths = [HERE / 'final_replay.py', HERE / 'final_bindings.py']
        paths.extend(enclosure.ROOT / row[0] for row in enclosure.HELPERS.values())
        for target in paths + [None]:
            item = model()
            item.buffers.update(INPUTS)
            admitted = SimpleNamespace(buffers={}, close=Mock())
            suite = SimpleNamespace(admitted=admitted, watch=item.watch)
            state = (suite, {}, object(), object(), {}, {}, {})
            positive = SimpleNamespace(prepare=Mock(return_value=state))
            if target is None: admitted.buffers[HERE / 'bindings_replay.py'] = b'other executed source'
            else: item.buffers[target] += b'\n# drift\n'
            with patch.object(Path, 'read_bytes', lambda path: item.buffers[path]), \
                    patch.object(enclosure, 'load', return_value=positive) as load:
                self.reject(lambda: enclosure.prepare(object()), str(target))
            admitted.close.assert_not_called()
            if target == HERE / 'final_replay.py': load.assert_not_called()

    def test_exact_executed_source_and_load_do_not_substitute_later_disk_bytes(self):
        raw = INPUTS[HERE / 'bindings_replay.py']
        for value in (None, b'', bytearray(raw), 'text'):
            with patch.object(enclosure, '__executed_source_bytes__', value):
                self.reject(enclosure.executed_source, type(value).__name__, 'exact executed')
        with patch.object(Path, 'read_bytes', return_value=raw): self.assertEqual(enclosure.executed_source(), raw)
        with patch.object(Path, 'read_bytes', return_value=raw + b'\n# later disk B\n'):
            self.reject(enclosure.executed_source, 'later disk source', 'exact executed')
        path = self.output('never-read.py')
        with patch.dict(sys.modules), patch.object(Path, 'read_bytes', side_effect=AssertionError('no live read')):
            module = enclosure.load('binding_host_source_probe', path, b"MARKER = 'captured-A'\n")
            self.assertEqual(module.MARKER, 'captured-A')
            self.assertIs(sys.modules['binding_host_source_probe'], module)

    def test_bootstrap_executes_captured_a_and_detects_later_b(self):
        raw_a = INPUTS[HERE / 'bindings_replay.py'] + b"\nMARKER = 'A'\ndef main(argv=None):\n    return executed_source()\n"
        raw_b = raw_a.replace(b"MARKER = 'A'", b"MARKER = 'B'")
        current = [raw_a]
        seen = []
        original_compile = builtins.compile
        def compiling(raw, filename, mode, **kwargs):
            seen.append(raw)
            current[0] = raw_b
            return original_compile(raw, filename, mode, **kwargs)
        with patch.dict(sys.modules), patch.object(Path, 'read_bytes', lambda path: current[0]), \
                patch.object(builtins, 'compile', compiling):
            self.reject(enclosure.bootstrap, 'bootstrap captured A then disk B', 'exact executed')
            runtime = sys.modules['selected_binding_bootstrapped_runtime']
            self.assertEqual(runtime.MARKER, 'A')
            self.assertEqual(runtime.__executed_source_bytes__, raw_a)
        self.assertEqual(seen, [raw_a])

    def test_report_positive_and_validator_owns_actual_proof(self):
        item, report, expected = report_model()
        validator = SimpleNamespace(require_proof=Mock(side_effect=lambda proof, **kwargs: proof))
        enclosure.require_report(report, validator, subject, expected)
        validator.require_proof.assert_called_once_with(report['Bindings']['BindingProof'], emit_relocs=True)
        for value in (None, True, False, copy.deepcopy(item.proof)):
            validator.require_proof.side_effect = None
            validator.require_proof.return_value = value
            self.reject(lambda: enclosure.require_report(report, validator, subject, expected),
                        'validator=' + repr(value), 'exact complete unchanged')
        validator.require_proof.side_effect = ValueError('low-level validator rejection')
        self.reject(lambda: enclosure.require_report(report, validator, subject, expected), 'validator rejection', 'low-level')

    def test_report_literal_counts_phases_no_claims_and_complete_schema(self):
        _, baseline, expected = report_model()
        validator = SimpleNamespace(require_proof=lambda proof, **kwargs: proof)
        changes = []
        for field, count in (('RequiredCellsSatisfied', 0), ('NativeCommandsExecuted', 0),
                ('TransportControlsExecuted', 0), ('CanonicalControlsExecuted', 0),
                ('ReadFiles', 16), ('ReadProducerFiles', 6), ('ClosingFilesVerified', baseline['ClosingFilesVerified'])):
            changes.extend((field, value) for value in (True, False, float(count), str(count), count + 1, None))
        for field in PHASES: changes.extend((field, value) for value in (1, False, None))
        for field in enclosure.NOCLAIMS: changes.extend((field, value) for value in (0, True, None))
        changes += [('Status', 'PASS'), ('Profile', 'CM55'), ('Mode', 'O3'), ('Linkage', 'direct'),
            ('Scope', 'ALL_CELLS'), ('RuntimeSourceExecution', 'DISK_RELOAD'),
            ('Error', 'hidden'), ('PrimaryError', 'hidden'), ('ClosingErrors', ['late'])]
        for field, value in changes:
            bad = copy.deepcopy(baseline)
            bad[field] = value
            with self.subTest(field=field, value=value):
                self.reject(lambda: enclosure.require_report(bad, validator, subject, expected), field + '=' + repr(value))
        for field in baseline:
            bad = copy.deepcopy(baseline)
            del bad[field]
            self.reject(lambda: enclosure.require_report(bad, validator, subject, expected), 'missing/' + field)
        bad = copy.deepcopy(baseline)
        bad['UnknownClaim'] = True
        self.reject(lambda: enclosure.require_report(bad, validator, subject, expected), 'extra field')

    def test_report_reviewer_mutations_do_not_replace_independent_actual_evidence(self):
        _, baseline, expected = report_model()
        validator = SimpleNamespace(require_proof=lambda proof, **kwargs: proof)
        for label in ('Origins', 'BinaryInputs', 'AttributeTransfers', 'ProducerFiles', 'FinalSha',
                'PolicyReceipt', 'OriginalAuthority', 'Invocation', 'CapturedSourceBuffers',
                'ExecutedReaderBuffers', 'InputHashes', 'InputPhysicalIdentities', 'RootCount',
                'ProducerCount', 'JoinPhase', 'ReplayCount'):
            bad = copy.deepcopy(baseline)
            if label == 'Origins': bad['RootBindingJoin']['Origins'] = []
            elif label == 'BinaryInputs': bad['BinaryInputs'] = []
            elif label == 'AttributeTransfers': bad['Bindings']['AttributeTransfers'] = {}
            elif label == 'ProducerFiles': bad['AttributeProducers'][0]['Files'] = {}
            elif label == 'FinalSha': bad['Bindings']['BindingProof']['FinalSha256'] = '0' * 64
            elif label == 'PolicyReceipt': bad['PolicyAuthority']['ReceiptSha256'] = '0' * 64
            elif label == 'OriginalAuthority': bad['OriginalNativeAuthority']['Root'] = 'C:\\foreign'
            elif label == 'Invocation': bad['Invocation']['Argv'] = ['foreign']
            elif label == 'CapturedSourceBuffers': bad['CapturedSourceBuffers'].append({'foreign': True})
            elif label == 'ExecutedReaderBuffers': bad['ExecutedReaderBuffers']['foreign'] = '0' * 64
            elif label == 'InputHashes': bad['InputHashes'].clear()
            elif label == 'InputPhysicalIdentities': bad['InputPhysicalIdentities'].clear()
            elif label == 'RootCount': bad['RootBindingJoin']['SharedOriginCount'] = 5.0
            elif label == 'ProducerCount': bad['AttributeProducers'].pop()
            elif label == 'JoinPhase': bad['RootBindingJoin']['SharedBindingOriginsValidated'] = 1
            else: bad['Replay']['ReadFiles'] = 12.0
            self.reject(lambda: enclosure.require_report(bad, validator, subject, expected), label)

    def test_report_recomputes_join_instead_of_trusting_retained_verdict(self):
        _, report, expected = report_model()
        validator = SimpleNamespace(require_proof=lambda proof, **kwargs: proof)
        fake_leaf = SimpleNamespace(join_origins=Mock(return_value=dict(SharedOriginCount=0)))
        self.reject(lambda: enclosure.require_report(report, validator, fake_leaf, expected), 'terminal rejoin')
        fake_leaf.join_origins.assert_called_once_with(report['Replay']['TransportRoots']['Native'],
                                                       report['Bindings']['BindingProof'])

    def fake_run(self, suffix):
        item = model()
        source_path = HERE / 'bindings_replay.py'
        admitted = SimpleNamespace(buffers={source_path: INPUTS[source_path]}, master=b'synthetic master',
            policy=b'synthetic policy', close=Mock(), outer_watch=SimpleNamespace(identities=item.identities))
        suite = SimpleNamespace(admitted=admitted, watch=item.watch, output=self.output(suffix), api=API)
        positive = SimpleNamespace(inspect=Mock(return_value=item.positive))
        core = SimpleNamespace(FinalImage=Mock(return_value=item.image),
            _ELF=Mock(side_effect=[item.originals['Machine'], item.originals['Final']]))
        graph = SimpleNamespace(executed={'synthetic-only': 'not-a-reader-proof'})
        def load(name, path):
            for helper in enclosure.HELPERS:
                if name == 'selected_binding_' + helper: return item.helpers[helper]
            return object()
        graph.load = Mock(side_effect=load)
        actual_read = Path.read_bytes
        @contextlib.contextmanager
        def immutable_reader(actual_suite, paths):
            self.assertIs(actual_suite, suite)
            self.assertEqual(len(paths), 16)
            def read(path):
                if path in item.buffers: return item.buffers[path]
                return actual_read(path)
            with patch.object(Path, 'read_bytes', read): yield core, graph
        modules = {'links': SimpleNamespace(immutable_reader=immutable_reader)}
        policy = SimpleNamespace(require_report=Mock())
        bundle = dict(Descriptor=dict(Build='synthetic policy'), Result={})
        state = (suite, modules, policy, positive, bundle, {'Native': item.capture}, item.roles)
        fake_replay = SimpleNamespace(Output=replay.Output, HELPERS=replay.HELPERS,
            immutable_text=replay.immutable_text, require_physical_closure=Mock())
        item.prepared = (fake_replay, state, subject, item.originals_rows, item.producers)
        item.suite, item.positive_reader, item.graph, item.fake_core = suite, positive, graph, core
        return item

    def manifest(self, root):
        manifest = json.loads((root / 'artifacts.json').read_bytes())['Artifacts']
        self.assertEqual(set(manifest), set(files_under(root)) - {'artifacts.json'})
        for name, digest in manifest.items(): self.assertEqual(sha((root / name).read_bytes()), digest)

    def test_run_synthetic_metadata_and_strict_actual_source_copies(self):
        item = self.fake_run('positive')
        args = argparse.Namespace(output_dir=str(item.suite.output), nested={'values': ['original']})
        before = copy.deepcopy(vars(args))
        with patch.object(enclosure, 'prepare', return_value=item.prepared) as prepare:
            report = enclosure.run(args)
        self.assertEqual(vars(args), before)
        self.assertIsNot(prepare.call_args.args[0], args)
        self.assertEqual(vars(prepare.call_args.args[0]), before)
        self.assertEqual(report['Status'], enclosure.PASS)
        self.assertEqual(report['ReadFiles'], 16)
        self.assertEqual(report['ReadProducerFiles'], 6)
        self.assertEqual(len(report['BinaryInputs']), 16)
        self.assertEqual(report['NativeCommandsExecuted'], 0)
        self.assertEqual(report['RequiredCellsSatisfied'], 0)
        for row in report['CapturedSourceBuffers']:
            raw = Path(row['Captured']).read_bytes()
            self.assertEqual(raw, INPUTS[Path(row['Original'])])
            self.assertEqual(sha(raw), row['Sha256'])
        self.assertEqual((item.suite.output / 'results.json').read_bytes(), encoded(report))
        self.assertEqual(item.graph.load.call_count, len(replay.HELPERS) + 4)
        self.manifest(item.suite.output)

    def test_run_failure_revocation_keeps_diagnostics_and_revokes_all_binding_phases(self):
        for label in ('callback-error', 'callback-verdict', 'late-byte-drift', 'reader-error'):
            item = self.fake_run(label)
            args = argparse.Namespace(output_dir=str(item.suite.output))
            def completed(report):
                if label == 'callback-error': raise BrokenPipeError('synthetic completion delivery')
                if label == 'callback-verdict': return True
                if label == 'late-byte-drift':
                    Path(report['CapturedSourceBuffers'][0]['Captured']).write_bytes(b'late diagnostic bytes')
            if label == 'reader-error': item.positive_reader.inspect.side_effect = ValueError('synthetic reader rejection')
            with patch.object(enclosure, 'prepare', return_value=item.prepared):
                self.reject(lambda: enclosure.run(args, completed=completed), label,
                            exception=BrokenPipeError if label == 'callback-error' else ValueError)
            report = json.loads((item.suite.output / 'results.json').read_bytes())
            self.assertEqual(report['Status'], 'FAIL')
            for field in ('FreshBindingsRecomputed', 'RuntimeProviderBindingsValidated',
                    'FinalLinkContractValidated', 'ExactAttributeTransferValidated',
                    'SameFinalOriginJoinValidated', 'InputClosureVerified', 'OutputSealVerified'):
                self.assertIs(report[field], False)
            self.assertTrue(report['PrimaryError'])
            self.assertTrue((item.suite.output / 'source-buffers').is_dir())
            if label == 'late-byte-drift':
                self.assertEqual(next((item.suite.output / 'source-buffers').iterdir()).read_bytes(), b'late diagnostic bytes')
            self.manifest(item.suite.output)

    def test_strict_text_decoding_uses_only_admitted_bytes_and_no_process_entry(self):
        path = Path('C:/synthetic-not-on-disk.txt')
        with patch.object(Path, 'read_bytes', return_value=b'captured\r\ntext\n') as read:
            self.assertEqual(replay.immutable_text(path), 'captured\r\ntext\n')
            read.assert_called_once_with()
        for options in (dict(encoding='latin-1'), dict(errors='ignore'), dict(newline='')):
            with patch.object(Path, 'read_bytes') as read:
                self.reject(lambda: replay.immutable_text(path, **options), repr(options))
                read.assert_not_called()
        arguments = []
        for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
                'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
                'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256',
                'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256', 'output-dir'):
            arguments.extend(['--' + name, 'synthetic-not-opened'])
        def run(args, **kwargs):
            import subprocess
            self.reject(lambda: subprocess.Popen(['must-never-launch']), 'guarded process', exception=AssertionError)
            self.reject(lambda: os.system('must-never-launch'), 'guarded shell', exception=AssertionError)
            raise ValueError('stop before any admission')
        with patch.object(enclosure, 'run', side_effect=run): self.assertEqual(enclosure.main(arguments), 1)


def main(argv=None):
    global OUTPUT, INPUTS, subject, enclosure, replay
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules):
        raise ValueError('ELF parsers must not be loaded')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own:
        raise ValueError('host runner must execute exact captured bootstrap bytes')
    OUTPUT = checked_path(args.output_dir, fresh=True)
    OUTPUT.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('final_bindings.py', 'bindings_replay.py', 'final_replay.py', 'FINAL_BINDINGS_CONTRACT.md'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('selected_binding_host_leaf', HERE / 'final_bindings.py', INPUTS[HERE / 'final_bindings.py'])
    enclosure = inject('selected_binding_host_enclosure', HERE / 'bindings_replay.py', INPUTS[HERE / 'bindings_replay.py'])
    replay = inject('selected_binding_host_positive', HERE / 'final_replay.py', INPUTS[HERE / 'final_replay.py'])
    # Capture these four source buffers for pin checks only; never execute their code.
    for relative, _ in enclosure.HELPERS.values():
        path = enclosure.ROOT / relative
        if any(part in ('cm33f_secure_transfer_reference', 'm55_secure_closed_parity') for part in path.parts):
            raise ValueError('protected source outside host test scope')
        INPUTS[path] = path.read_bytes()
    captured = []
    intended = {}
    def put(name, raw):
        target = OUTPUT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name)
        put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(OUTPUT / name), Sha256=sha(raw)))
    stream = io.StringIO()
    imported = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'):
            raise AssertionError('pure host suite cannot import ELF parsers')
        return imported(name, *args, **kwargs)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('pure host tests cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('pure host tests cannot execute shell commands')), \
            patch.object(builtins, '__import__', host_import):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    errors = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: errors.append(str(path) + ': source drift')
        except OSError as error: errors.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not errors else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_FINAL_BINDINGS_AND_ENCLOSURE_HELPERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors),
        Skipped=len(result.skipped), ExpectedFailures=len(result.expectedFailures),
        UnexpectedSuccesses=len(result.unexpectedSuccesses), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not errors, ClosingErrors=errors, CapturedSources=captured,
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False,
        FreshNegativeControlsExecuted=False, HostedCIQualified=False)
    report.update(dict.fromkeys(set(NOCLAIMS) | {'FinalReferenceParity'}, False))
    put('results.json', encoded(report))
    for name, path in files_under(OUTPUT).items():
        if name not in intended: intended[name] = sha(path.read_bytes())
    manifest_raw = encoded(dict(Artifacts=intended))
    (OUTPUT / 'artifacts.json').write_bytes(manifest_raw)
    actual = files_under(OUTPUT)
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership and intended hashes')
    receipt = (OUTPUT / 'results.json').read_bytes()
    if receipt != encoded(report) or (OUTPUT / 'artifacts.json').read_bytes() != manifest_raw:
        raise ValueError('exact immutable host receipt and manifest')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest_raw), Output=str(OUTPUT)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    runtime = inject('selected_binding_host_bootstrapped_runtime', path, raw)
    return runtime.main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
