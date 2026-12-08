"""Retained synthetic archive-slot controls; no ELF parser, admission or tools."""
import argparse
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'slot.py'
FROZEN = ROOT / 'tools/fixtures/cm3_lto_isolation/slot.py'
FIXTURE = FROZEN.with_name('test_slot.py')
PINS = {FROZEN: '669F294A622B076984E36F6FA9C73235BD0D3F778AA4A36F496051D49DE822B3',
        FIXTURE: '0816B192F630259E6C4DD6579D9268A3A22898EAC1D8AE248F1B9DAF35C26AAE'}
CASE_ROOT = None
BUFFERS = {}
subject = frozen = fixtures = fixture_model = predicate_core = None
STATE_NAMES = dict(Closed='fiber_internal_runtime_context_configuration_closed',
    FirstSelection='fiber_internal_runtime_scheduler_first_selection_started',
    User='fiber_internal_runtime_scheduler_user')
STATE_OPERANDS = (
    ('fiber_internal_runtime_context_configuration_is_open', 'ldr r2,[r3,#4]', 'Closed'),
    ('fiber_internal_runtime_context_configuration_is_open', 'ldr r3,[r3,#8]', 'FirstSelection'),
    ('fiber_internal_runtime_select_scheduler_candidate', 'ldr r1,[r5,#16]', 'User'),
    ('fiber_internal_runtime_select_scheduler_candidate', 'ldr r3,[r5,#8]', 'FirstSelection'),
    ('fiber_internal_runtime_select_scheduler_candidate', 'str r3,[r5,#8]', 'FirstSelection'),
    ('ctxrt_v1_set_dispatcher', 'ldr r3,[r6,#8]', 'FirstSelection'),
    ('ctxrt_v1_set_dispatcher', 'str r5,[r6,#16]', 'User'))
NONCLAIMS = ('CommonSourceOwnershipValidated', 'CompleteHandlerBodiesValidated', 'ArbitraryPointerAliasProof',
    'WholeProgramMemorySafetyProof', 'FullSemanticABIProof', 'SourceToMachineSemanticProof',
    'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated', 'PolicyEquivalence',
    'Qualification', 'CellContractSatisfied', 'CpuExecution', 'BoardExecution',
    'GlobalFreezeQualified', 'RequiredCellSatisfied')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(BUFFERS[path], str(path), 'exec'), module.__dict__)
    return module


def check(fixture, *, slot_core=None):
    return subject.inspect(fixture.source, fixture.assembly, fixture.image, fixture.core,
        slot_core=predicate_core if slot_core is None else slot_core, emit_relocs=fixture.emitted)


def forbidden(*args, **kwargs):
    raise AssertionError('frozen direct inspector/assembly/test driver forbidden')


def archive_fixture(emitted=True, *, user=16):
    """Extend the frozen model with independently declared named BSS metadata."""
    offsets = dict(Closed=4, FirstSelection=8, User=user)
    protocols = dict(frozen.PROGRAMS)
    for name, original, role in STATE_OPERANDS:
        prefix = original.rsplit('#', 1)[0]
        protocols[name] = protocols[name].replace(original, prefix + '#' + str(offsets[role]) + ']', 1)
    proxy = SimpleNamespace(**dict(vars(predicate_core), PROGRAMS=protocols))
    # Only the fixture module's synthetic subject changes; frozen globals never do.
    with patch.object(fixture_model, 'subject', proxy):
        f = fixture_model.Fixture(emitted)
    f.state_offsets = offsets
    state_size = user + 4
    f.machine.sections[2].header.sh_size = state_size
    f.final.sections[2].header.sh_size = state_size + 4
    f.final.loads[1]['MemorySize'] = state_size + 4
    f.image.placements['machine.o', '.bss'] = 0x20000000, state_size
    slot_address = 0x20000000 + state_size
    f.image.placements['machine.o', frozen.SECTION] = slot_address, 4
    f.final.symbol(frozen.SLOT)['value'] = slot_address
    for role, name in STATE_NAMES.items():
        f.machine.add(name, 2, offsets[role], 4, 'STT_OBJECT', 'STB_LOCAL')
        f.final.add(name, 2, 0x20000000 + offsets[role], 4, 'STT_OBJECT', 'STB_LOCAL')
    if user == 92:
        f.machine.add('synthetic_worker_context', 2, 16, 76, 'STT_OBJECT', 'STB_LOCAL')
        f.final.add('synthetic_worker_context', 2, 0x20000010, 76, 'STT_OBJECT', 'STB_LOCAL')
    for (section, offset), (_, target) in f.machine.relocations.items():
        if target['section'] == 3:
            raw = struct.pack('<I', slot_address)
            f.final.write(section, offset, raw)
            key = section, f.final.sections[section].header.sh_addr + offset
            op, _, _ = f.image.instructions[key]
            f.image.instructions[key] = op, hex(slot_address), raw
    return f


def elf_record(elf):
    return dict(Final=elf.final, DataSha256=sha(elf.data), Symbols=elf.symbols,
        Sections=[dict(Name=row.name, Header=vars(row.header)) for row in elf.sections], Loads=elf.loads,
        Relocations=[dict(Section=sec, Offset=offset, Kind=kind, Target=target)
                     for (sec, offset), (kind, target) in sorted(elf.relocations.items())],
        Mappings=[dict(Section=sec, Address=at, Kind=kind) for (sec, at), kind in sorted(elf.mappings.items())])


class SlotTests(unittest.TestCase):
    def setUp(self):
        self.directory = CASE_ROOT / self._testMethodName
        self.directory.mkdir()
        self.serial = 0

    def retain(self, fixture, label):
        path = self.directory / ('%03d-' % self.serial + label)
        self.serial += 1
        path.mkdir()
        (path / 'port-source.c').write_bytes(fixture.source)
        (path / 'generated.s').write_bytes(fixture.assembly)
        (path / 'machine.model.bin').write_bytes(fixture.machine.data)
        (path / 'final.model.bin').write_bytes(fixture.final.data)
        record = dict(EmitRelocs=fixture.emitted, ExpectedStateOffsets=fixture.state_offsets,
            Machine=elf_record(fixture.machine), Final=elf_record(fixture.final),
            Providers={name: elf_record(elf) for name, elf in sorted(fixture.image.providers.items())},
            Placements=[dict(Owner=owner, Section=section, Address=value[0], Size=value[1])
                        for (owner, section), value in sorted(fixture.image.placements.items())],
            Instructions=[dict(Section=sec, Address=at, Record=row)
                          for (sec, at), row in sorted(fixture.image.instructions.items())],
            LinkMapSha256=fixture.image.link_map_hash)
        # Instruction bytes are retained in the raw models and as exact hex here.
        for row in record['Instructions']:
            if row['Record'] is not None:
                op, operands, raw = row['Record']
                row['Record'] = dict(Op=op, Operands=operands, Bytes=raw.hex())
        (path / 'model.json').write_bytes(encoded(record))
        return path

    def reject(self, fixture, label):
        path = self.retain(fixture, label)
        with self.assertRaises(ValueError) as caught:
            check(fixture)
        (path / 'rejection.txt').write_text(str(caught.exception) + '\n', encoding='ascii', newline='\n')

    def test_archive_positive_twins_detailed_evidence_and_nonclaims(self):
        for emitted, user in ((False, 16), (True, 16), (False, 92), (True, 92)):
            f = fixtures.Fixture(emitted, user=user)
            path = self.retain(f, ('emitted-' if emitted else 'ordinary-') + str(user))
            proof = check(f)
            self.assertEqual(proof['Status'], 'CM3-LTO-ARCHIVE-SLOT-ISOLATION-PASS-NOT-QUALIFIED')
            self.assertEqual(proof['Scope'], 'NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_SECTION_MEDIATED_SLOT_ACCESSES_ONLY')
            self.assertEqual((proof['Profile'], proof['Mode'], proof['Linkage']), ('CM3', 'O2-lto', 'archive'))
            self.assertIs(proof['EmitRelocs'], emitted)
            for field, value in (('ClosedCommonBodies', 6), ('HandlerLoadPairs', 2), ('CommonLoads', 5),
                    ('CommonStores', 1), ('SlotReferences', 8), ('AppliedSlotReferences', 8 if emitted else 0),
                    ('RequiredCellsSatisfied', 0)):
                self.assertIs(type(proof[field]), int)
                self.assertEqual(proof[field], value)
            for field in NONCLAIMS:
                self.assertIs(proof[field], False)
            for field in ('SlotIsolationValidated', 'RawSectionSymbolsPreserved', 'AllSectionMediatedSlotReferencesValidated'):
                self.assertIs(proof[field], True)
            self.assertIs(proof['StateOffsetsBound'], True)
            layout = proof['StateLayout']
            self.assertEqual(set(layout), {'Base', 'Objects', 'Offsets'})
            self.assertEqual(layout['Offsets'], dict(Closed=4, FirstSelection=8, User=user))
            self.assertEqual(layout['Base']['Name'], frozen.SCHEDULER)
            self.assertEqual(layout['Base']['SymbolOffset'], 0)
            self.assertEqual(set(layout['Objects']), set(STATE_NAMES))
            for role, name in STATE_NAMES.items():
                origin = layout['Objects'][role]
                self.assertEqual(origin['Name'], name)
                self.assertEqual(origin['Provider'], layout['Base']['Provider'])
                self.assertEqual(origin['InputSection'], '.bss')
                self.assertEqual(origin['Size'], 4)
                self.assertEqual(origin['SymbolOffset'], layout['Offsets'][role])
                self.assertEqual(origin['Entry'] - layout['Base']['Entry'], layout['Offsets'][role])
            for field, raw in (('SourceSha256', f.source), ('AssemblySha256', f.assembly),
                               ('MachineSha256', f.machine.data), ('FinalSha256', f.final.data)):
                self.assertEqual(proof[field], sha(raw))
            self.assertEqual(proof['LinkMapSha256'], f.image.link_map_hash)
            self.assertEqual(proof['Publisher'], frozen.PUBLISHER)
            self.assertEqual([row['Name'] for row in proof['CommonBodies']], list(frozen.PROGRAMS))
            self.assertEqual(len(proof['SourcePairs']), 2)
            self.assertEqual(len(proof['GeneratedPairs']), 2)
            for row in proof['CommonBodies']:
                self.assertIs(row['CompleteBodyValidated'], True)
                self.assertEqual(len(row['MachineBodySha256']), 64)
                self.assertTrue(row['References'])
            self.assertEqual([row['Owner'] for row in proof['HandlerLoads']], list(frozen.HANDLERS))
            for row in proof['HandlerLoads']:
                self.assertIs(row['BothInstructionStreamsCensused'], True)
                self.assertIs(row['CrossOwnerSlotLiteralUsesRejected'], True)
                self.assertIsNotNone(row['OriginalRelocationSymbol'])
                self.assertEqual(row['FinalRelocationSymbol'] is not None, emitted)
            (path / 'proof.json').write_bytes(encoded(proof))

    def test_each_lowlevel_phase_failure_propagates_without_verdict(self):
        phases = ['Audit', 'layout', 'protocols', 'source', 'assembly',
                  *('common:' + name for name in frozen.PROGRAMS), 'handlers', 'all_slot_references']
        original_source, original_audit = frozen._port_source, frozen.Audit
        layout, protocols, assembly = subject.state_layout, subject.state_programs, subject.assembly_programs
        for index, selected in enumerate(phases):
            f, calls = fixtures.Fixture(), []
            path = self.retain(f, 'phase-%02d' % index)
            def invoke(name, function, *args):
                calls.append(name)
                if name == selected:
                    raise ValueError('synthetic phase failure: ' + selected)
                return function(*args)
            def audit(image, core, emitted):
                value = invoke('Audit', original_audit, image, core, emitted)
                common, handlers, census = value.common, value.handlers, value.all_slot_references
                value.common = lambda name, program: invoke('common:' + name, common, name, program)
                value.handlers = lambda: invoke('handlers', handlers)
                value.all_slot_references = lambda: invoke('all_slot_references', census)
                return value
            proxy = SimpleNamespace(**dict(vars(predicate_core), Audit=audit,
                _port_source=lambda raw: invoke('source', original_source, raw)))
            with patch.object(subject, 'state_layout', side_effect=lambda *args: invoke('layout', layout, *args)), \
                    patch.object(subject, 'state_programs', side_effect=lambda *args: invoke('protocols', protocols, *args)), \
                    patch.object(subject, 'assembly_programs', side_effect=lambda *args: invoke('assembly', assembly, *args)):
                with self.assertRaisesRegex(ValueError, 'synthetic phase failure: ' + selected):
                    check(f, slot_core=proxy)
            self.assertEqual(calls, phases[:index + 1])
            (path / 'phases.json').write_bytes(encoded(dict(FailedPhase=selected, Calls=calls)))

    def test_metadata_bound_offsets_reject_coherent_wrong_body_operands(self):
        for emitted in (False, True):
            for user in (16, 92):
                for owner, original, role in STATE_OPERANDS:
                    for rewrite_assembly in (False, True):
                        f = fixtures.Fixture(emitted, user=user)
                        op, operands = original.split(' ', 1)
                        prefix = operands.rsplit('#', 1)[0]
                        actual = prefix + '#' + str(f.state_offsets[role]) + ']'
                        wrong = prefix + '#' + str(16 if user == 92 else 92) + ']' if role == 'User' else prefix + '#12]'
                        offset = next(at for at, operation, args in f.programs[owner][0]
                                      if operation == op and args == actual)
                        f.put(owner, offset, frozen._fixed(op, wrong), op, wrong)
                        if rewrite_assembly:
                            old, new = (op + ' ' + actual).encode(), (op + ' ' + wrong).encode()
                            self.assertEqual(f.assembly.count(old), 1)
                            f.assembly = f.assembly.replace(old, new, 1)
                        self.reject(f, 'coherent-wrong-state' if rewrite_assembly else 'binary-wrong-state')

    def test_named_state_metadata_address_alias_and_bounds_mutants(self):
        changes = ('missing', 'duplicate', 'global', 'size', 'bool-offset', 'machine-delta',
            'final-delta', 'coherent-address', 'alias', 'same-offset', 'unaligned', 'zero-offset',
            'offset-128', 'input-bounds', 'output-bounds', 'file-backed', 'non-bss-section')
        for user in (16, 92):
            for change in changes:
                f = fixtures.Fixture(user=user)
                name = STATE_NAMES['User']
                before, after = f.machine.symbol(name), f.final.symbol(name)
                if change == 'missing':
                    before['name'] = 'missing_user'
                elif change == 'duplicate':
                    f.machine.add(name, 2, user, 4, 'STT_OBJECT', 'STB_LOCAL')
                elif change == 'global':
                    before['binding'] = 'STB_GLOBAL'
                elif change == 'size':
                    before['size'] = 8
                elif change == 'bool-offset':
                    before['value'] = True
                elif change == 'machine-delta':
                    before['value'] = 12
                elif change == 'final-delta':
                    after['value'] = 0x2000000C
                elif change == 'coherent-address':
                    before['value'], after['value'] = 12, 0x2000000C
                elif change == 'alias':
                    f.machine.add('synthetic_user_alias', 2, user, 4, 'STT_OBJECT', 'STB_LOCAL')
                elif change in ('same-offset', 'unaligned', 'zero-offset', 'offset-128'):
                    offset = {'same-offset': 8, 'unaligned': 13, 'zero-offset': 0, 'offset-128': 128}[change]
                    before['value'], after['value'] = offset, 0x20000000 + offset
                elif change == 'input-bounds':
                    f.machine.sections[2].header.sh_size = user
                elif change == 'output-bounds':
                    f.final.sections[2].header.sh_size = user
                elif change == 'file-backed':
                    f.final.loads[1]['FileSize'] = 8
                else:
                    before['section'], after['section'] = 1, 1
                    before['value'], after['value'] = 0xF00, 0x1F00
                self.reject(f, 'metadata-' + change)

    def test_source_generated_body_alias_and_pair_mutants(self):
        for old, new in ((b' /* pair */ ', b' /* pair */ macro_token '),
                (b'ldr r0, [r0]', b'str r0, [r0]')):
            f = fixtures.Fixture()
            f.source = f.source.replace(old, new)
            self.reject(f, 'source-pair')
        for suffix in (b'\n(void)&' + frozen.SLOT.encode() + b';', b'\xff'):
            f = fixtures.Fixture()
            f.source += suffix
            self.reject(f, 'source-extra')
        for old, new in ((b'ldr r1, [r1]', b'mov r2,r1\nldr r1, [r1]'),
                (b'.set .LANCHOR0,. + 0', b'.set .LANCHOR0,. + 4'),
                (b'.word .LANCHOR0', b'.word .LANCHOR1'), (b'cbz r0,badnext', b'cbnz r0,badnext'),
                (b'blx r6', b'blx r5'), (b'str r4,[r3]', b'str r4,[r3]\nmov r0,r3')):
            f = fixtures.Fixture()
            f.assembly = f.assembly.replace(old, new, 1)
            self.reject(f, 'assembly')
        f = fixtures.Fixture()
        f.assembly += b'.word .LANCHOR0\n'
        self.reject(f, 'extra-slot-alias')

    def test_all_six_common_bodies_coherent_machine_text_mutants(self):
        for emitted in (False, True):
            for name in frozen.PROGRAMS:
                f = fixtures.Fixture(emitted)
                offset = next(at for at, op, args in f.programs[name][0] if op in ('ldr', 'str'))
                f.put(name, offset, b'\x00\xbf', 'nop', '')
                self.reject(f, 'coherent-body')
        for change in ('source-branch', 'applied-branch', 'disassembly', 'mapping', 'interior'):
            f = fixtures.Fixture()
            name = frozen.PUBLISHER
            offset = f.site(name, 'bl')
            at = f.entries[name] + offset
            if change == 'source-branch':
                f.machine.write(1, at, frozen._long_branch(at, at + 2, True))
            elif change == 'applied-branch':
                f.final.write(1, at, frozen._long_branch(at + 0x1000, f.entries['fiber_panic'] + 0x1000, True))
            elif change == 'disassembly':
                op, args, raw = f.image.instructions[1, at + 0x1000]
                f.image.instructions[1, at + 0x1000] = op, 'abcd <foreign>', raw
            elif change == 'mapping':
                f.machine.mappings[1, f.entries[name]] = 'd'
            else:
                f.image.instructions[1, at + 0x1001] = 'nop', '', b'\x00\xbf'
            self.reject(f, change)

    def test_handler_store_pool_reuse_and_cross_owner_mutants(self):
        for emitted in (False, True):
            for name, reg in frozen.HANDLERS.items():
                f = fixtures.Fixture(emitted)
                f.put(name, 2, struct.pack('<H', 0x6000 | reg << 3 | reg), 'str', 'r%d,[r%d,#0]' % (reg, reg))
                self.reject(f, 'handler-store')
            for side in ('machine', 'final', 'both'):
                f = fixtures.Fixture(emitted)
                at = f.entries['SVC_Handler'] + 4
                target = f.entries['PendSV_Handler'] + 12
                delta = target - ((at + 4) & ~3)
                raw = struct.pack('<H', 0x4B00 | delta // 4)
                if side in ('machine', 'both'):
                    f.machine.write(1, at, raw)
                if side in ('final', 'both'):
                    f.final.write(1, at, raw)
                    f.image.instructions[1, at + 0x1000] = 'ldr', 'r3,[pc,#%d]' % delta, raw
                self.reject(f, 'cross-owner-' + side)
            for raw, op, args in ((b'\x01\x4b', 'ldr', 'r3,[pc,#4]'),
                    (struct.pack('<HH', 0xF8DF, 0x3004), 'ldr', 'r3,[pc,#4]'),
                    (b'\x01\xa3', 'adr', 'r3,pc')):
                f = fixtures.Fixture(emitted)
                f.put('SVC_Handler', 4, raw, op, args)
                if len(raw) == 4:
                    del f.machine.mappings[1, f.entries['SVC_Handler'] + 6]
                    del f.final.mappings[1, 0x1000 + f.entries['SVC_Handler'] + 6]
                    del f.image.instructions[1, 0x1000 + f.entries['SVC_Handler'] + 6]
                self.reject(f, 'pc-pool-form')

    def test_original_rel_census_kind_addend_raw_target_mutants(self):
        for emitted in (False, True):
            for change in ('extra', 'missing', 'kind', 'bool-kind', 'addend', 'named', 'raw-index'):
                f = fixtures.Fixture(emitted)
                key = next(key for key, value in f.machine.relocations.items() if value[1]['section'] == 3)
                kind, target = f.machine.relocations[key]
                if change == 'extra':
                    f.machine.relocations[1, 0xF00] = kind, target
                elif change == 'missing':
                    del f.machine.relocations[key]
                elif change in ('kind', 'bool-kind'):
                    f.machine.relocations[key] = (43 if change == 'kind' else True), target
                elif change == 'addend':
                    f.machine.write(key[0], key[1], struct.pack('<I', 4))
                elif change == 'named':
                    f.machine.relocations[key] = kind, f.machine.symbol(frozen.SLOT)
                else:
                    f.machine.relocations[key] = kind, dict(target, index=True)
                self.reject(f, 'original-' + change)

    def test_final_rel_values_membership_and_foreign_provider_mutants(self):
        for emitted in (False, True):
            for change in ('value', 'extra', 'named', 'foreign') + (('missing', 'kind') if emitted else ('ordinary-rel',)):
                f = fixtures.Fixture(emitted)
                key = next(key for key, value in f.machine.relocations.items() if value[1]['section'] == 3)
                if change == 'value':
                    f.final.write(key[0], key[1], struct.pack('<I', 0x20000000))
                elif change == 'extra':
                    f.final.relocations[1, 0xF00] = 2, f.final.section_symbol(2)
                    f.final.write(1, 0xF00, struct.pack('<I', f.final.symbol(frozen.SLOT)['value']))
                elif change == 'missing':
                    del f.final.relocations[key]
                elif change == 'kind':
                    f.final.relocations[key] = 10, f.final.relocations[key][1]
                elif change == 'named':
                    f.final.relocations[key] = 2, f.final.symbol(frozen.SLOT)
                elif change == 'ordinary-rel':
                    f.final.relocations[key] = 2, f.final.section_symbol(2)
                else:
                    foreign = fixtures.Elf()
                    foreign.relocations[1, 0] = 2, foreign.section_symbol(3)
                    f.image.providers['startup.o'] = foreign
                self.reject(f, 'final-' + change)

    def test_storage_map_literal_types_and_pure_nonmutation(self):
        for change in ('binding', 'size', 'placement', 'alias', 'executable', 'file-backed', 'bool-index'):
            f = fixtures.Fixture()
            if change == 'binding':
                f.machine.symbol(frozen.SLOT)['binding'] = 'STB_GLOBAL'
            elif change == 'size':
                f.machine.symbol(frozen.SLOT)['size'] = 8
            elif change == 'placement':
                f.image.placements['machine.o', frozen.SECTION] = 0x2000000C, 4
            elif change == 'alias':
                f.machine.add('foreign_alias', 3, 0, 4, 'STT_OBJECT', 'STB_LOCAL')
            elif change == 'executable':
                f.final.loads[1]['Flags'] = 7
            elif change == 'file-backed':
                f.final.loads[1]['FileSize'] = 20
            else:
                f.machine.symbol(frozen.SLOT)['index'] = False
            self.reject(f, change)
        f = fixtures.Fixture()
        for selected in (1, 0, None, 'true'):
            with self.assertRaises(subject.Rejected):
                subject.inspect(f.source, f.assembly, f.image, f.core, slot_core=frozen, emit_relocs=selected)
        for source, assembly in ((bytearray(f.source), f.assembly), (f.source, bytearray(f.assembly)), (None, f.assembly)):
            with self.assertRaises(subject.Rejected):
                subject.inspect(source, assembly, f.image, f.core, slot_core=frozen)
        with self.assertRaises(TypeError):
            subject.inspect(f.source, f.assembly, f.image, f.core)
        before = copy.deepcopy((vars(f.machine), vars(f.final), f.image.placements, f.image.instructions))
        with patch('builtins.open', side_effect=AssertionError('pure slot file IO forbidden')) as opened, \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('pure slot path read forbidden')) as read, \
                patch.object(Path, 'write_bytes', side_effect=AssertionError('pure slot path write forbidden')) as write, \
                patch('os.stat', side_effect=AssertionError('pure slot stat forbidden')) as stat, \
                patch('subprocess.Popen', side_effect=AssertionError('pure slot process forbidden')) as process, \
                patch('os.system', side_effect=AssertionError('pure slot shell forbidden')) as shell:
            proof = check(f)
            for mocked in (opened, read, write, stat, process, shell):
                mocked.assert_not_called()
        self.assertEqual((vars(f.machine), vars(f.final), f.image.placements, f.image.instructions), before)
        path = self.retain(f, 'pure-positive')
        (path / 'proof.json').write_bytes(encoded(proof))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    if output.exists() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external retained output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized -I -S -B interpreter required')
    output.mkdir(parents=True, exist_ok=False)
    global CASE_ROOT, BUFFERS, subject, frozen, fixtures, fixture_model, predicate_core
    CASE_ROOT = output / 'cases'
    CASE_ROOT.mkdir()
    BUFFERS = {path: path.read_bytes() for path in (SUBJECT, Path(__file__).resolve(), *PINS)}
    for path, expected in PINS.items():
        if sha(BUFFERS[path]) != expected:
            raise ValueError('frozen slot/fixture pin mismatch: ' + str(path))
    sources = []
    for path, raw in sorted(BUFFERS.items()):
        target = output / 'source-buffers' / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        sources.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(), Size=len(raw), Sha256=sha(raw)))
    log = io.StringIO()
    with patch('subprocess.Popen', side_effect=AssertionError('synthetic host processes forbidden')), \
            patch('os.system', side_effect=AssertionError('synthetic host shell forbidden')), redirect_stdout(log), redirect_stderr(log):
        frozen = load('_archive_slot_frozen_predicates', FROZEN)
        fixture_model = load('_archive_slot_frozen_fixture_only', FIXTURE)
        predicate_core = SimpleNamespace(**dict(vars(frozen), PROGRAMS=dict(frozen.PROGRAMS),
                                               inspect=forbidden, _assembly=forbidden))
        fixture_model.subject = predicate_core
        fixtures = SimpleNamespace(Fixture=archive_fixture, Elf=fixture_model.Elf)
        subject = load('_archive_slot_leaf', SUBJECT)
        original_programs = copy.deepcopy(frozen.PROGRAMS)
        with patch.object(fixture_model, 'main', side_effect=AssertionError('old test driver forbidden')):
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(SlotTests)
            if suite.countTestCases() != 10:
                raise ValueError('exact ten-method bounded slot suite required')
            result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
        if frozen.PROGRAMS != original_programs:
            raise ValueError('frozen protocol globals changed')
    (output / 'tests.log').write_text(log.getvalue(), encoding='utf-8', newline='\n')
    def inventory():
        files = {}
        for path in sorted(output.rglob('*')):
            if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('retained reparse/symlink forbidden')
            if path.is_file() and path.name not in ('results.json', 'fixture-manifest.json'):
                raw = path.read_bytes()
                files[path.relative_to(output).as_posix()] = dict(Size=len(raw), Sha256=sha(raw))
        return files
    initial = inventory()
    closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    copied = all((output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])] for row in sources)
    source_closed = all(closing[str(path)] == sha(raw) for path, raw in BUFFERS.items())
    fixture_closed = initial == inventory()
    complete = (result.wasSuccessful() and result.testsRun == 10 and not result.skipped and
        not result.expectedFailures and not result.unexpectedSuccesses and copied and source_closed and fixture_closed)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun, Failures=len(result.failures),
        Errors=len(result.errors), Skipped=len(result.skipped), Scope='SYNTHETIC_ARCHIVE_MERGED_SLOT_PREDICATES_ONLY',
        SourceBuffers=sources, ClosingSourceHashes=closing, SourceCopiesVerified=copied,
        SourceClosureVerified=source_closed, FixtureClosureVerified=fixture_closed, AccountingVerified=complete,
        FixtureInventorySha256=sha(encoded(initial)), FixturesRetained=True, SyntheticModels=True,
        ActualELFParsed=False, Admission=False, ActualCaptureRead=False, CompilerInvocations=0,
        CpuExecution=False, BoardExecution=False, Qualification=False, RequiredCellsSatisfied=0,
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    receipt = encoded(report)
    (output / 'results.json').write_bytes(receipt)
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', SourceBuffers=sources,
        Artifacts=dict(initial, **{'results.json': dict(Size=len(receipt), Sha256=sha(receipt))})))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (initial != inventory() or (output / 'results.json').read_bytes() != receipt
            or (output / 'fixture-manifest.json').read_bytes() != manifest
            or any(path.read_bytes() != raw for path, raw in BUFFERS.items())):
        raise ValueError('post-accounting retained artifact/source closing failed')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(output / 'results.json'), Sha256=sha(receipt),
                         ManifestSha256=sha(manifest)), sort_keys=True), flush=True)
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
