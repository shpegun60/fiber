"""Synthetic common-body tests with real attribute/slot helpers and mocked census."""
import argparse
import builtins
import contextlib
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
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INPUTS = {}
EVENTS = []
subject = attributes = slot = None
ATTRIBUTES = ROOT / 'tools/fixtures/cm3_lto_attributes/attributes.py'
SLOT_CORE = ROOT / 'tools/fixtures/cm3_lto_isolation/slot.py'
PINS = {ATTRIBUTES: '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0',
        SLOT_CORE: '669F294A622B076984E36F6FA9C73235BD0D3F778AA4A36F496051D49DE822B3'}
PROTECTED = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open',
    'fiber_panic')
NONCLAIMS = ('InputAuthenticationProof', 'SourceAnnotationsValidated', 'HostileFlagsValidated',
    'CompilerExperimentsComposed', 'FullAttributeEquivalence', 'TransitiveProtection',
    'FullInstructionSemantics', 'FullABIProof', 'WholeCellSatisfied', 'RequiredCellSatisfied',
    'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
TEXT, RODATA, CALLEE_OFFSET = 0x08001000, 0x20001000, 14 * 32
OWNER = 'synthetic-current-machine'


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


class SyntheticELF:
    """In-memory metadata/storage only; this class never parses an ELF file."""
    def __init__(self, final, pieces):
        self.final, self.symbols, self.relocations, self.maps, self.body_bounds = final, [], {}, {}, {}
        self.sections = [SimpleNamespace(name='', header=SimpleNamespace(sh_type='SHT_NULL', sh_flags=0,
            sh_addr=0, sh_size=0, sh_offset=0, sh_addralign=1))]
        raw = bytearray(64)
        raw[:7] = b'\x7fELF\x01\x01\x01'
        struct.pack_into('<HHI', raw, 16, 2 if final else 1, 40, 1)
        for name, data, flags, address in pieces:
            raw.extend(b'\0' * (-len(raw) % 4))
            self.sections.append(SimpleNamespace(name=name, header=SimpleNamespace(sh_type='SHT_PROGBITS',
                sh_flags=flags, sh_addr=address, sh_size=len(data), sh_offset=len(raw), sh_addralign=4)))
            raw.extend(data)
        self.data, self.names = bytes(raw), [row.name for row in self.sections]

    def section_read(self, section, offset, size):
        h = self.sections[section].header
        if not (0 <= offset and offset + size <= h.sh_size and h.sh_offset + offset + size <= len(self.data)):
            raise ValueError('synthetic fixture section bounds')
        return self.data[h.sh_offset + offset:h.sh_offset + offset + size]

    def mapping(self, section, address):
        for start, end, kind in self.maps.get(section, []):
            if start <= address < end: return kind, end
        return '?', address + 1


def width(first):
    # Synthetic core boundary: classify Thumb width only, not instruction semantics.
    return 4 if first >> 11 in (0b11101, 0b11110, 0b11111) else 2


def symbol(name, value, size, kind, section, index, binding='STB_GLOBAL'):
    return dict(name=name, value=value, size=size, kind=kind, binding=binding,
                section=section, visibility='STV_DEFAULT', index=index)


def write(elf, section, offset, raw):
    at = elf.sections[section].header.sh_offset + offset
    elf.data = elf.data[:at] + raw + elf.data[at + len(raw):]


def forward_branch(address, target, call):
    # Independent fixture encoding for the short forward destinations used below.
    delta = target - address - 4
    assert 0 <= delta < 2048 and delta % 2 == 0
    return struct.pack('<HH', 0xF000, (0xF800 if call else 0xB800) | (delta >> 1))


def fixture(*, references=True):
    old_bodies, new_bodies = [], []
    for index in range(14):
        old = bytearray(b'\x00\xbf' * 11 + b'\x70\x47')
        if references:
            old[4:8], old[8:12] = bytes.fromhex('fff7feff'), bytes.fromhex('fff7febf')
            struct.pack_into('<II', old, 12, 4, 8)
        new = bytearray(old)
        if references:
            new[4:8] = forward_branch(TEXT + index * 32 + 4, TEXT + CALLEE_OFFSET, True)
            new[8:12] = forward_branch(TEXT + index * 32 + 8, TEXT + CALLEE_OFFSET, False)
            struct.pack_into('<II', new, 12, RODATA + 4, RODATA + 12)
        old_bodies.append(bytes(old)); new_bodies.append(bytes(new))
    before = SyntheticELF(False, [('.text.synthetic_common_%02d' % index, body, 6, 0)
        for index, body in enumerate(old_bodies)] + [('.text.synthetic_callee', b'\x00\xbf' * 4, 6, 0),
                                                   ('.rodata.synthetic_object', bytes(range(32)), 2, 0)])
    final_text = bytearray(b'\0' * (CALLEE_OFFSET + 16))
    for index, body in enumerate(new_bodies): final_text[index * 32:index * 32 + 24] = body
    final_text[CALLEE_OFFSET:CALLEE_OFFSET + 8] = b'\x00\xbf' * 4
    after = SyntheticELF(True, [('.text', bytes(final_text), 6, TEXT), ('.rodata', bytes(range(32)), 2, RODATA)])
    for elf in (before, after): elf.symbols.append(symbol('', 0, 0, 'STT_NOTYPE', 'SHN_UNDEF', 0, 'STB_LOCAL'))
    instructions, placements = {}, {}
    for index, name in enumerate(PROTECTED):
        section, at = index + 1, index * 32
        before.symbols.append(symbol(name, 1, 24, 'STT_FUNC', section, index + 1))
        after.symbols.append(symbol(name, (TEXT + at) | 1, 24, 'STT_FUNC', 1, index + 1))
        before.body_bounds[name], after.body_bounds[name] = (section, 0, 24), (1, at, 24)
        placements[(OWNER, before.sections[section].name)] = (TEXT + at, 24)
        ranges = [(0, 12, 't'), (12, 20, 'd'), (20, 24, 't')] if references else [(0, 24, 't')]
        before.maps[section] = list(ranges)
        after.maps.setdefault(1, []).extend((TEXT + at + start, TEXT + at + end, kind) for start, end, kind in ranges)
        offsets = (0, 2, 4, 8, 20, 22) if references else range(0, 24, 2)
        for offset in offsets:
            length = 4 if references and offset in (4, 8) else 2
            op, operand = ('bl' if offset == 4 else 'b', '%x <synthetic_callee>' % (TEXT + CALLEE_OFFSET)) \
                if length == 4 else ('nop', '')
            instructions[(1, TEXT + at + offset)] = (op, operand, new_bodies[index][offset:offset + length])
    before.symbols.extend([symbol('synthetic_callee', 1, 8, 'STT_FUNC', 15, 15),
        symbol('synthetic_object', 4, 4, 'STT_OBJECT', 16, 16), symbol('', 0, 0, 'STT_SECTION', 16, 17, 'STB_LOCAL')])
    after.symbols.extend([symbol('synthetic_callee', (TEXT + CALLEE_OFFSET) | 1, 8, 'STT_FUNC', 1, 15),
        symbol('synthetic_object', RODATA + 4, 4, 'STT_OBJECT', 2, 16), symbol('', RODATA, 0, 'STT_SECTION', 2, 17, 'STB_LOCAL')])
    before.maps[15], before.maps[16] = [(0, 8, 't')], [(0, 32, 'd')]
    after.maps[1].append((TEXT + CALLEE_OFFSET, TEXT + CALLEE_OFFSET + 8, 't'))
    after.maps[2] = [(RODATA, RODATA + 32, 'd')]
    placements[(OWNER, '.text.synthetic_callee')] = (TEXT + CALLEE_OFFSET, 8)
    placements[(OWNER, '.rodata.synthetic_object')] = (RODATA, 32)
    before.body_bounds['synthetic_callee'], after.body_bounds['synthetic_callee'] = (15, 0, 8), (1, CALLEE_OFFSET, 8)
    if references:
        for index in range(14):
            for offset, kind, target in ((4, 10, 15), (8, 30, 15), (12, 2, 17), (16, 2, 16)):
                before.relocations[(index + 1, offset)] = kind, before.symbols[target]
                after.relocations[(1, index * 32 + offset)] = kind, after.symbols[target]
    image = SimpleNamespace(prelink=before, final=after, providers={OWNER: before},
        placements=placements, instructions=instructions, link_map_hash=sha(b'synthetic map only'))
    core = SimpleNamespace(_ELF=SyntheticELF, _width=width)
    item = SimpleNamespace(image=image, core=core, machine_dump=b'synthetic machine disassembly',
        final_dump=b'synthetic final disassembly', ir_definitions={'unfiltered': ['common', 'selected-port', 'other']})
    # Explicit mock boundary: no policy scanner/parser is executed. The real helpers
    # below still check symbols, origins, complete mappings, bytes and relocations.
    def census(elf, dump, final):
        rows = []
        for name, (section, offset, size) in elf.body_bounds.items():
            candidates = [row for row in elf.symbols if row['name'] == name]
            if candidates:
                rows.append(dict(Name=name, Symbol=copy.deepcopy(candidates[0]),
                    BodySha256=sha(elf.section_read(section, offset, size))))
        return dict(CompleteExecutableCensus=True, ForbiddenDependenciesAbsent=True,
            RecognizedForbiddenFormsAbsent=True, FinalELF=final, ObjectSha256=sha(elf.data),
            DisassemblySha256=sha(dump), FunctionEvidence=rows)
    item.census = census
    item.policy = SimpleNamespace(inspect_lowered=Mock(side_effect=lambda elf, core, dump, definitions, **kw:
        census(elf, dump, False)), inspect_final=Mock(side_effect=lambda elf, core, dump, definitions: census(elf, dump, True)))
    item.helpers = dict(attributes=attributes, slot_core=slot, policy=item.policy)
    return item


def inspect(item):
    return subject.inspect(item.image, item.core, item.helpers, item.machine_dump, item.final_dump, item.ir_definitions)


def abs_function(item, addend, applied):
    for index in range(14):
        item.image.prelink.relocations[(index + 1, 16)] = (2, item.image.prelink.symbols[15])
        item.image.final.relocations[(1, index * 32 + 16)] = (2, item.image.final.symbols[15])
        write(item.image.prelink, index + 1, 16, struct.pack('<I', addend))
        write(item.image.final, 1, index * 32 + 16, struct.pack('<I', applied))


class Tests(unittest.TestCase):
    def reject(self, item, label, pattern='.'):
        with self.assertRaisesRegex(ValueError, pattern) as raised: inspect(item)
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(raised.exception)))

    def test_exact_executed_sources_and_unchanged_real_helper_pins(self):
        for module, path in ((subject, HERE / 'final_common_effects.py'), (attributes, ATTRIBUTES), (slot, SLOT_CORE)):
            self.assertEqual(module.__executed_source_bytes__, INPUTS[path])
        for path, pin in PINS.items(): self.assertEqual(sha(INPUTS[path]), pin)
        self.assertEqual(tuple(attributes.PROTECTED), PROTECTED)
        self.assertEqual(subject.PROTECTED, PROTECTED)
        self.assertEqual(subject.NONCLAIMS, NONCLAIMS)

    def test_all_fourteen_complete_bodies_and_four_relocation_kinds_with_real_helpers(self):
        item = fixture()
        proof = inspect(item)
        self.assertEqual(proof['ProtectedFunctions'], 14)
        self.assertEqual(proof['AppliedCommonReferences'], 56)
        self.assertEqual([row['Name'] for row in proof['Bodies']], list(PROTECTED))
        self.assertEqual([row['Name'] for row in proof['Origins']], list(PROTECTED))
        self.assertEqual(len(proof['MachineCensus']['FunctionEvidence']), 15)
        for row in proof['Bodies']:
            self.assertIs(row['CompleteBodyPreserved'], True)
            self.assertEqual((row['Size'], row['InstructionCount'], row['NamedCompilerEffects']), (24, 6, 0))
            self.assertEqual([ref['Kind'] for ref in row['References']], [10, 30, 2, 2])
            self.assertEqual([ref['FunctionOffset'] for ref in row['References']], [4, 8, 12, 16])
            self.assertEqual(row['References'][0]['OriginalBytes'], 'fff7feff')
            self.assertEqual(row['References'][1]['OriginalBytes'], 'fff7febf')
            self.assertNotEqual(row['OriginalBodySha256'], row['FinalBodySha256'])
            self.assertEqual(row['MappedData'][0]['Size'], 8)
        for name in NONCLAIMS: self.assertIs(proof[name], False)
        self.assertIs(type(proof['RequiredCellsSatisfied']), int)
        self.assertEqual(proof['RequiredCellsSatisfied'], 0)
        self.assertEqual(proof['MachineSha256'], sha(item.image.prelink.data))
        self.assertEqual(proof['FinalSha256'], sha(item.image.final.data))
        self.assertEqual(proof['LinkMapSha256'], item.image.link_map_hash)

    def test_no_relocations_and_zero_addend_thumb_function_abs32(self):
        proof = inspect(fixture(references=False))
        self.assertEqual(proof['AppliedCommonReferences'], 0)
        self.assertTrue(all(row['OriginalBodySha256'] == row['FinalBodySha256'] for row in proof['Bodies']))
        item = fixture()
        abs_function(item, 0, (TEXT + CALLEE_OFFSET) | 1)
        self.assertEqual(inspect(item)['AppliedCommonReferences'], 56)

    def test_policy_receives_actual_unfiltered_images_dumps_ir_and_whole_image_true(self):
        item = fixture(); inspect(item)
        item.policy.inspect_lowered.assert_called_once_with(item.image.prelink, item.core, item.machine_dump,
            item.ir_definitions, whole_image=True)
        item.policy.inspect_final.assert_called_once_with(item.image.final, item.core, item.final_dump, item.ir_definitions)
        for side in ('inspect_lowered', 'inspect_final'):
            item = fixture(); error = RuntimeError('unchanged policy rejection/' + side)
            getattr(item.policy, side).side_effect = error
            with self.assertRaises(RuntimeError) as raised: inspect(item)
            self.assertIs(raised.exception, error)
            if side == 'inspect_lowered': item.policy.inspect_final.assert_not_called()
            EVENTS.append(dict(Test=self._testMethodName, Case=side, Rejection=str(error)))

    def test_policy_census_literal_ownership_and_each_common_body_record(self):
        for side in ('inspect_lowered', 'inspect_final'):
            for label in ('complete', 'dependencies', 'forms', 'role-int', 'object-hash', 'dump-hash',
                          'missing-body', 'duplicate-body', 'body-symbol', 'body-hash'):
                item = fixture()
                def census(elf, core, dump, definitions, **kwargs):
                    row = item.census(elf, dump, side == 'inspect_final')
                    if label == 'complete': row['CompleteExecutableCensus'] = 1
                    elif label == 'dependencies': row['ForbiddenDependenciesAbsent'] = False
                    elif label == 'forms': row['RecognizedForbiddenFormsAbsent'] = 1
                    elif label == 'role-int': row['FinalELF'] = int(side == 'inspect_final')
                    elif label == 'object-hash': row['ObjectSha256'] = '0' * 64
                    elif label == 'dump-hash': row['DisassemblySha256'] = '0' * 64
                    elif label == 'missing-body': row['FunctionEvidence'].pop(0)
                    elif label == 'duplicate-body': row['FunctionEvidence'].append(copy.deepcopy(row['FunctionEvidence'][0]))
                    elif label == 'body-symbol': row['FunctionEvidence'][0]['Symbol']['size'] += 2
                    else: row['FunctionEvidence'][0]['BodySha256'] = '0' * 64
                    return row
                getattr(item.policy, side).side_effect = census
                self.reject(item, side + '/' + label)

    def test_closed_helper_catalog_and_immutable_nonempty_dump_inputs(self):
        for label in ('missing-helper', 'extra-helper', 'helper-list', 'machine-empty', 'machine-mutable',
                      'final-empty', 'final-text'):
            item = fixture()
            if label == 'missing-helper': item.helpers.pop('slot_core')
            elif label == 'extra-helper': item.helpers['foreign'] = object()
            elif label == 'helper-list': item.helpers = list(item.helpers)
            elif label == 'machine-empty': item.machine_dump = b''
            elif label == 'machine-mutable': item.machine_dump = bytearray(item.machine_dump)
            elif label == 'final-empty': item.final_dump = b''
            else: item.final_dump = 'not immutable bytes'
            self.reject(item, label)
            item.policy.inspect_lowered.assert_not_called()

    def test_elf_like_headers_final_role_and_section_name_metadata(self):
        for side in ('prelink', 'final'):
            for label in ('magic', 'machine', 'kind', 'hard-float', 'role', 'duplicate-name', 'lto-name'):
                item = fixture(); elf = getattr(item.image, side); raw = bytearray(elf.data)
                if label == 'magic': raw[0] = 0
                elif label == 'machine': struct.pack_into('<H', raw, 18, 3)
                elif label == 'kind': struct.pack_into('<H', raw, 16, 3)
                elif label == 'hard-float': struct.pack_into('<I', raw, 36, 0x400)
                elif label == 'role': elf.final = not elf.final
                elif label == 'duplicate-name': elf.names.append(elf.names[1])
                else: elf.names.append('.gnu.lto_unexpected')
                elf.data = bytes(raw)
                self.reject(item, side + '/' + label)

    def test_all_fourteen_symbols_and_complete_raw_metadata_drift(self):
        for side in ('prelink', 'final'):
            for index in range(1, 15):
                for field, value in (('binding', 'STB_LOCAL'), ('visibility', 'STV_HIDDEN'), ('value', 2),
                                     ('size', 23), ('index', True)):
                    item = fixture(); getattr(item.image, side).symbols[index][field] = value
                    self.reject(item, side + '/%d/' % index + field)
            item = fixture(); getattr(item.image, side).symbols[1]['Unknown'] = True
            self.reject(item, side + '/extra raw symbol field')
        item = fixture(); item.image.prelink.symbols[1]['name'] = 'missing-common'; self.reject(item, 'missing common definition')

    def test_map_provider_section_storage_and_size_drift(self):
        for label in ('missing-map', 'map-size', 'map-address', 'map-tuple', 'provider-duplicate', 'provider-other-bytes',
                      'original-allocated', 'original-write', 'final-write', 'final-size', 'original-size'):
            item = fixture(); image = item.image; key = (OWNER, image.prelink.sections[1].name)
            if label == 'missing-map': image.placements.pop(key)
            elif label == 'map-size': image.placements[key] = (TEXT, 22)
            elif label == 'map-address': image.placements[key] = (TEXT + 4, 24)
            elif label == 'map-tuple': image.placements[key] = [TEXT, 24]
            elif label == 'provider-duplicate': image.providers['second'] = image.prelink
            elif label == 'provider-other-bytes':
                other = copy.deepcopy(image.prelink); other.data += b'other'; image.providers[OWNER] = other
            elif label == 'original-allocated': image.prelink.sections[1].header.sh_addr = 4
            elif label == 'original-write': image.prelink.sections[1].header.sh_flags = 7
            elif label == 'final-write': image.final.sections[1].header.sh_flags = 7
            elif label == 'final-size': image.final.symbols[1]['size'] = 22
            else: image.prelink.symbols[1]['size'] = 22
            self.reject(item, label)

    def test_mapping_holes_instruction_boundaries_and_nonrelocated_byte_drift(self):
        for label in ('original-hole', 'original-split-wide', 'final-code-data', 'final-data-code', 'original-bytes', 'final-bytes'):
            item = fixture()
            if label == 'original-hole': item.image.prelink.maps[1] = [(0, 2, 't'), (2, 4, '?'), (4, 12, 't'), (12, 20, 'd'), (20, 24, 't')]
            elif label == 'original-split-wide': item.image.prelink.maps[1] = [(0, 6, 't'), (6, 20, 'd'), (20, 24, 't')]
            elif label == 'final-code-data': item.image.final.maps[1].insert(0, (TEXT, TEXT + 2, 'd'))
            elif label == 'final-data-code': item.image.final.maps[1].insert(0, (TEXT + 12, TEXT + 20, 't'))
            elif label == 'original-bytes': write(item.image.prelink, 1, 0, b'\x01\xbf')
            else: write(item.image.final, 1, 0, b'\x01\xbf')
            self.reject(item, label)

    def test_final_instruction_disassembly_coverage_and_interior_records(self):
        for label in ('missing', 'bytes', 'list', 'short', 'interior'):
            item = fixture(); key = (1, TEXT)
            if label == 'missing': item.image.instructions.pop(key)
            elif label == 'bytes': item.image.instructions[key] = ('nop', '', b'\x01\xbf')
            elif label == 'list': item.image.instructions[key] = list(item.image.instructions[key])
            elif label == 'short': item.image.instructions[key] = ('nop', '')
            else: item.image.instructions[(1, TEXT + 1)] = ('nop', '', b'\x00\xbf')
            self.reject(item, label)

    def test_original_applied_relocation_bijection_partial_overlap_and_raw_shapes(self):
        for label in ('extra-applied', 'missing-applied', 'partial-original', 'overlap', 'kind',
                      'applied-kind', 'key-bool', 'key-extra', 'pair-list', 'target-membership', 'undefined-target'):
            item = fixture(); before, after = item.image.prelink, item.image.final
            if label == 'extra-applied': after.relocations[(1, 0)] = (2, after.symbols[17])
            elif label == 'missing-applied': after.relocations.pop((1, 4))
            elif label == 'partial-original': before.relocations[(1, 22)] = (2, before.symbols[17])
            elif label == 'overlap':
                before.relocations[(1, 14)] = (2, before.symbols[17]); after.relocations[(1, 14)] = (2, after.symbols[17])
            elif label == 'kind': before.relocations[(1, 4)] = (11, before.symbols[15])
            elif label == 'applied-kind': after.relocations[(1, 4)] = (30, after.symbols[15])
            elif label == 'key-bool': before.relocations[(True, 0)] = (2, before.symbols[17])
            elif label == 'key-extra': before.relocations[(1, 0, 4)] = (2, before.symbols[17])
            elif label == 'pair-list': before.relocations[(1, 4)] = list(before.relocations[(1, 4)])
            elif label == 'target-membership': before.relocations[(1, 4)] = (10, dict(before.symbols[15], index=0))
            else: before.symbols[15]['section'] = 'SHN_UNDEF'
            self.reject(item, label)

    def test_abs32_section_object_addends_and_no_address_wrap(self):
        for label in ('applied-word', 'original-addend', 'section-name', 'section-visibility', 'section-placement', 'wrap'):
            item = fixture()
            if label == 'applied-word': write(item.image.final, 1, 12, struct.pack('<I', RODATA + 5))
            elif label == 'original-addend': write(item.image.prelink, 1, 12, struct.pack('<I', 5))
            elif label == 'section-name': item.image.prelink.symbols[17]['name'] = 'not-empty'
            elif label == 'section-visibility':
                item.image.prelink.symbols[17]['visibility'] = 'STV_HIDDEN'; item.image.final.symbols[17]['visibility'] = 'STV_HIDDEN'
            elif label == 'section-placement': item.image.placements[(OWNER, '.rodata.synthetic_object')] = (RODATA + 4, 32)
            else: write(item.image.prelink, 1, 16, struct.pack('<I', 0xFFFFFFFF))
            self.reject(item, label)

    def test_named_target_positive_extents_bounds_and_zero_only_function_abs32_grammar(self):
        for label in ('zero-object', 'oversized-object', 'object-outside', 'object-section-binding', 'function-odd-size'):
            item = fixture(); before, after = item.image.prelink, item.image.final
            if label == 'zero-object': before.symbols[16]['size'] = after.symbols[16]['size'] = 0
            elif label == 'oversized-object': before.symbols[16]['size'] = after.symbols[16]['size'] = 64
            elif label == 'object-outside':
                before.symbols[16]['value'], after.symbols[16]['value'] = 40, RODATA + 40
                for index in range(14): write(after, 1, index * 32 + 16, struct.pack('<I', RODATA + 48))
            elif label == 'object-section-binding': after.symbols[16]['section'] = 1
            else: before.symbols[15]['size'] = after.symbols[15]['size'] = 7
            self.reject(item, label)
        for addend in (1, 2, 3):
            item = fixture()
            # The old plain S+A implementation accepted this even address for A=1.
            abs_function(item, addend, ((TEXT + CALLEE_OFFSET) | 1) + addend)
            self.reject(item, 'unsupported nonzero Thumb function addend=' + str(addend))

    def test_bl_and_bw_original_placeholder_applied_encoding_and_disassembly_destination(self):
        for offset, kind in ((4, 10), (8, 30)):
            for label in ('original-placeholder', 'applied-encoding', 'opcode', 'destination', 'operand', 'stale-bytes'):
                item = fixture(); key = (1, TEXT + offset); op, operand, raw = item.image.instructions[key]
                if label == 'original-placeholder':
                    old = item.image.prelink.section_read(1, offset, 4)
                    write(item.image.prelink, 1, offset, old[:2] + bytes([old[2] ^ 2, old[3]]))
                elif label == 'applied-encoding':
                    changed = raw[:2] + bytes([raw[2] ^ 2, raw[3]])
                    write(item.image.final, 1, offset, changed); item.image.instructions[key] = (op, operand, changed)
                elif label == 'opcode': item.image.instructions[key] = ('b' if kind == 10 else 'bl', operand, raw)
                elif label == 'destination': item.image.instructions[key] = (op, '%x <wrong>' % (TEXT + CALLEE_OFFSET + 2), raw)
                elif label == 'operand': item.image.instructions[key] = (op, 'not-a-destination', raw)
                else: item.image.instructions[key] = (op, operand, b'\0' * 4)
                self.reject(item, str(kind) + '/' + label)

    def test_hooks_and_protected_clone_names_rejected_anywhere_in_both_symbol_tables(self):
        names = ('__cyg_profile_func_enter', '__stack_chk_fail', '__gcov_init', '__sanitizer_cov_trace_pc',
            '__ubsan_handle_add_overflow', '__gnu_mcount_nc', 'mcount', 'mcount.local', '_mcount', '_sub_I_00099_0', '_sub_D_001')
        for side in ('prelink', 'final'):
            for name in names + tuple(PROTECTED[0] + suffix for suffix in ('.isra.0', '.constprop.0', '.cold', '.part.1')):
                item = fixture(); elf = getattr(item.image, side)
                elf.symbols.append(symbol(name, 0, 0, 'STT_NOTYPE', 'SHN_UNDEF', len(elf.symbols)))
                self.reject(item, side + '/' + name)
            item = fixture(); elf = getattr(item.image, side)
            alias = dict(elf.symbols[1], name='synthetic_positive_alias', index=len(elf.symbols)); elf.symbols.append(alias)
            self.reject(item, side + '/positive-size alias')


def main(argv=None):
    global INPUTS, subject, attributes, slot
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parser')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for path in (HERE / 'final_common_effects.py', HERE / 'FINAL_COMMON_EFFECTS_CONTRACT.md', ATTRIBUTES, SLOT_CORE):
        INPUTS[path] = path.read_bytes()
    subject = inject('common_effects_host_subject', HERE / 'final_common_effects.py', INPUTS[HERE / 'final_common_effects.py'])
    attributes = inject('common_effects_real_attributes', ATTRIBUTES, INPUTS[ATTRIBUTES])
    slot = inject('common_effects_real_slot_core', SLOT_CORE, INPUTS[SLOT_CORE])
    captured, intended = [], {}
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO()
    original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no real ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), patch.object(builtins, '__import__', host_import):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_COMMON_EFFECTS_REAL_ATTRIBUTE_AND_SLOT_HELPERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False, HostedCIQualified=False,
        MockBoundaries=dict(Reader='SYNTHETIC_ELF_LIKE_STORAGE_NO_PARSER', CoreWidth='FIXTURE_THUMB_WIDTH_CLASSIFIER',
            PolicyCensus='MOCK_ENVELOPE_AND_BODY_HASHES_NOT_WHOLE_IMAGE_POLICY_QUALIFICATION'),
        UnchangedPureHelperPins={str(path): pin for path, pin in PINS.items()})
    report.update(dict.fromkeys(NONCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    receipt = (output / 'results.json').read_bytes()
    if receipt != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('common_effects_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
