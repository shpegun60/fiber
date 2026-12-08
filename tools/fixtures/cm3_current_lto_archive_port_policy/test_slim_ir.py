"""Retained synthetic ELF32 slim-IR tests with the unchanged transport parser."""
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
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEAF = HERE / 'slim_ir.py'
CONTRACT = HERE / 'SLIM_IR_CONTRACT.md'
TRANSPORT = ROOT / 'tools/fixtures/cm3_lto_transport/probe.py'
TRANSPORT_SHA = 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'
FIELDS = ('Index', 'Name', 'Type', 'Address', 'Offset', 'Size', 'Flags')
TYPE_NAMES = {0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA',
    7: 'NOTE', 8: 'NOBITS', 9: 'REL', 0x70000003: 'ARM_ATTRIBUTES'}
FLAGS = ((1, 'W'), (2, 'A'), (4, 'X'), (16, 'M'), (32, 'S'),
    (64, 'I'), (128, 'L'), (256, 'O'), (1024, 'T'), (0x80000000, 'E'))
NONCLAIMS = ('Qualification', 'FullCellSatisfied', 'IRContentSemanticsProven',
    'SourceToMachineSemanticProof', 'CompilerExecutionRecomputed', 'CommandLineRecomputed',
    'DependenciesRecomputed', 'LTOCompositionProven', 'ABICompatibilityProven',
    'AttributeEffectsProven', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified')
INPUTS, EVENTS, TRACES = {}, [], []
subject = transport = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def section(name, kind=1, flags=0, data=b'', alignment=1, link=0, info=0, entry_size=0, size=None):
    return dict(Name=name, Kind=kind, Flags=flags, Data=data, Alignment=alignment,
        Link=link, Info=info, EntrySize=entry_size, Size=len(data) if size is None else size)


def definitions():
    return [section('', kind=0, alignment=0), section('.text', flags=6, alignment=2),
        section('.data', flags=3), section('.bss', kind=8, flags=3, size=16, alignment=4),
        section('.gnu.lto_.opts', flags=0x80000000, data=b'opaque LTO options\0'),
        section('.gnu.lto_worker.0.a', flags=0x80000000, data=b'\0opaque LTO bytes\xff'),
        section('.comment', flags=48, data=b'synthetic GCC\0', entry_size=1),
        section('.ARM.attributes', kind=0x70000003, data=b'Aopaque attributes'),
        section('.note.GNU-stack'),
        section('.symtab', kind=2, data=b'\0' * 32, alignment=4, link=10, info=1, entry_size=16),
        section('.strtab', kind=3, data=b'\0symbol\0')]


def stdout_for(records, count=None):
    lines = ['ELF Header:', '  Number of section headers: %d' % (len(records) if count is None else count),
        'Section Headers:', '  [Nr] Name Type Addr Off Size ES Flg Lk Inf Al']
    for row in records:
        if row['Index'] == 0 and row['Name'] == '':
            lines.append('  [ 0] NULL 00000000 000000 000000 00 0 0 0')
        else:
            lines.append('  [%2d] %s %s %08x %06x %06x 00 %s 0 0 1' %
                tuple(row[key] for key in ('Index', 'Name', 'Type', 'Address', 'Offset', 'Size', 'Flags')))
    lines.append('Key to Flags:')
    lines.append('  W (write), A (alloc), X (execute), E (exclude)')
    return ('\n'.join(lines) + '\n').encode('ascii')


def model(rows=None):
    """Build complete synthetic ELF bytes; payloads deliberately have no IR semantics."""
    rows = copy.deepcopy(definitions() if rows is None else rows)
    rows.append(section('.shstrtab', kind=3))
    strings, name_offsets = bytearray(b'\0'), [0]
    for row in rows[1:]:
        name_offsets.append(len(strings))
        strings.extend(row['Name'].encode('ascii') + b'\0')
    rows[-1]['Data'] = bytes(strings); rows[-1]['Size'] = len(strings)
    raw, headers, records = bytearray(52), [], []
    for index, (row, name_offset) in enumerate(zip(rows, name_offsets)):
        if index == 0:
            header = (0,) * 10
        else:
            alignment = max(1, row['Alignment'])
            raw.extend(b'\0' * ((-len(raw)) % alignment))
            offset = len(raw)
            header = (name_offset, row['Kind'], row['Flags'], 0, offset, row['Size'],
                row['Link'], row['Info'], row['Alignment'], row['EntrySize'])
            if row['Kind'] != 8: raw.extend(row['Data'])
        headers.append(header)
        records.append(dict(Index=index, Name=row['Name'], Type=TYPE_NAMES[row['Kind']], Address=0,
            Offset=header[4], Size=header[5], Flags=''.join(letter for bit, letter in FLAGS if header[2] & bit)))
    raw.extend(b'\0' * ((-len(raw)) % 4))
    table_offset = len(raw)
    for header in headers: raw.extend(struct.pack('<10I', *header))
    struct.pack_into('<16sHHIIIIIHHHHHH', raw, 0, b'\x7fELF\x01\x01\x01' + b'\0' * 9,
        1, 40, 1, 0, 0, table_offset, 0x05000000, 52, 0, 0, 40, len(headers), len(headers) - 1)
    return NS(raw=bytes(raw), stdout=stdout_for(records), records=records,
        headers=headers, table_offset=table_offset, count=len(headers))


def header_change(item, offset, value, fmt='<I'):
    raw = bytearray(item.raw); struct.pack_into(fmt, raw, offset, value); item.raw = bytes(raw)


def section_change(item, index, field, value):
    header_change(item, item.table_offset + index * 40 + field * 4, value)


def real_helpers():
    return NS(require_elf32le=Mock(wraps=transport.require_elf32le),
        section_records=Mock(wraps=transport.section_records))


def inspect(item, helpers=None):
    return subject.inspect(item.raw, item.stdout, helpers or transport)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label,
            Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def test_exact_source_pins_bootstrap_and_independent_catalogs(self):
        self.assertEqual(sha(INPUTS[TRANSPORT]), TRANSPORT_SHA)
        self.assertEqual(subject.__executed_source_bytes__, INPUTS[LEAF])
        self.assertEqual(transport.__executed_source_bytes__, INPUTS[TRANSPORT])
        self.assertEqual(subject.FIELDS, FIELDS)
        self.assertEqual(subject.TYPES, TYPE_NAMES)
        self.assertEqual(subject.FLAG_BITS, FLAGS)
        self.assertEqual(subject.NONCLAIMS, NONCLAIMS)
        path = Path(__file__).resolve(); main = Mock(return_value=17); loader = Mock(return_value=NS(main=main))
        with patch.object(Path, 'read_bytes', return_value=INPUTS[path]), patch.dict(bootstrap.__globals__, inject=loader):
            self.assertEqual(bootstrap(), 17)
        self.assertEqual(loader.call_args.args[1:], (path, INPUTS[path])); main.assert_called_once_with()

    def test_valid_real_transport_raw_header_sections_and_all_hashes(self):
        item = model(); helpers = real_helpers(); result = inspect(item, helpers)
        helpers.require_elf32le.assert_called_once_with(item.raw)
        helpers.section_records.assert_called_once_with(item.stdout.decode('ascii'))
        self.assertEqual(result['Scope'], 'CURRENT_CM3_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY')
        self.assertEqual(result['Header'], transport.require_elf32le(item.raw))
        self.assertEqual(result['Sections'], item.records)
        self.assertTrue(all(set(row) == set(FIELDS) for row in result['Sections']))
        self.assertEqual(result['ObjectSha256'], sha(item.raw))
        self.assertEqual(result['ReadelfSha256'], sha(item.stdout))
        self.assertEqual(result['HeaderSha256'], sha(item.raw[:52]))
        self.assertEqual(result['SectionTableSha256'], sha(item.raw[item.table_offset:]))
        self.assertEqual(result['SectionNameTableIndex'], item.count - 1)
        self.assertEqual(result['LTOSectionIndices'], [4, 5])
        self.assertEqual(result['NonemptyLTOSections'], 2)
        for field in ('FreshSlimIRValidated', 'SlimIR', 'MachineFallbackAbsent'): self.assertIs(result[field], True)
        self.assertEqual(result['NonemptyExecutableSections'], 0)
        self.assertIs(type(result['RequiredCellsSatisfied']), int)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        for field in NONCLAIMS: self.assertIs(result[field], False)
        for index, (evidence, header) in enumerate(zip(result['RawSections'], item.headers)):
            self.assertEqual(evidence['HeaderOffset'], item.table_offset + index * 40)
            self.assertEqual(evidence['HeaderSha256'], sha(struct.pack('<10I', *header)))
            self.assertEqual((evidence['NameOffset'], evidence['TypeValue'], evidence['FlagsValue'], evidence['Link'],
                evidence['Info'], evidence['Alignment'], evidence['EntrySize']),
                (header[0], header[1], header[2], header[6], header[7], header[8], header[9]))
            expected = None if header[1] == 8 else sha(item.raw[header[4]:header[4] + header[5]])
            self.assertEqual(evidence['DataSha256'], expected)
        self.assertEqual(result['SectionNameTableSha256'], result['RawSections'][-1]['DataSha256'])
        TRACES.append(dict(Test=self._testMethodName, Evidence=result))

    def test_mutable_wrong_type_and_incomplete_raw_or_stdout_inputs(self):
        for raw in (None, True, b'', b'\x7fELF', bytearray(model().raw), model().raw[:51]):
            item = model(); item.raw = raw; helpers = real_helpers()
            self.reject(lambda: inspect(item, helpers), 'raw/' + type(raw).__name__)
            helpers.require_elf32le.assert_not_called(); helpers.section_records.assert_not_called()
        for stdout in (None, True, b'', bytearray(model().stdout), b'\xff', b'\0'):
            item = model(); item.stdout = stdout; helpers = real_helpers()
            self.reject(lambda: inspect(item, helpers), 'stdout/' + type(stdout).__name__)
            helpers.require_elf32le.assert_not_called(); helpers.section_records.assert_not_called()

    def test_all_header_ident_class_endian_machine_layout_and_index_mutants(self):
        for offset, value in ((0, 0), (4, 2), (5, 2), (6, 0), (7, 97), (8, 1), (15, 1)):
            item = model(); raw = bytearray(item.raw); raw[offset] = value; item.raw = bytes(raw)
            self.reject(lambda: inspect(item), 'ident/%d=%d' % (offset, value))
        mutations = ((16, 2, '<H'), (18, 3, '<H'), (20, 2, '<I'), (24, 1, '<I'),
            (28, 52, '<I'), (32, 0, '<I'), (32, 53, '<I'), (32, 0xfffffffc, '<I'),
            (40, 64, '<H'), (42, 32, '<H'), (44, 1, '<H'), (46, 32, '<H'),
            (48, 0, '<H'), (48, 0xff00, '<H'), (50, 0, '<H'), (50, 0xffff, '<H'))
        for offset, value, fmt in mutations:
            item = model(); header_change(item, offset, value, fmt)
            self.reject(lambda: inspect(item), 'header/%d=%d' % (offset, value))
        item = model(); header_change(item, 50, item.count, '<H')
        self.reject(lambda: inspect(item), 'name index at count')
        item = model(); item.raw = item.raw[:-1]
        self.reject(lambda: inspect(item), 'truncated final section header')
        item = model(); header_change(item, 36, 0x05000200)
        self.assertEqual(inspect(item)['ElfFlags'], 0x05000200)

    def test_null_and_section_name_table_authority(self):
        for field in range(10):
            item = model(); section_change(item, 0, field, 1)
            self.reject(lambda: inspect(item), 'null/' + str(field), 'canonical null section')
        for field, value in ((1, 1), (2, 2), (3, 4), (4, 0), (5, 0xffffffff), (6, 2), (7, 1), (9, 1)):
            item = model(); section_change(item, item.count - 1, field, value)
            self.reject(lambda: inspect(item), 'shstrtab/%d=%d' % (field, value))
        item = model(); header_change(item, 50, 10, '<H')
        self.reject(lambda: inspect(item), 'wrong selected string table')
        for edge in ('first', 'last'):
            item = model(); header = item.headers[-1]; raw = bytearray(item.raw)
            raw[header[4] + (0 if edge == 'first' else header[5] - 1)] = ord('x'); item.raw = bytes(raw)
            self.reject(lambda: inspect(item), 'unterminated name table/' + edge)

    def test_section_names_ascii_bounds_empty_whitespace_and_duplicates(self):
        for field_value in (0, 0xffffffff, model().headers[-1][5]):
            item = model(); section_change(item, 4, 0, field_value)
            self.reject(lambda: inspect(item), 'name-offset/' + str(field_value))
        for value in (0xff, ord(' ')):
            item = model(); raw = bytearray(item.raw)
            raw[item.headers[-1][4] + item.headers[4][0] + 1] = value; item.raw = bytes(raw)
            self.reject(lambda: inspect(item), 'name-byte/' + str(value))
        item = model(); section_change(item, 5, 0, item.headers[4][0])
        self.reject(lambda: inspect(item), 'duplicate section names', 'unique section names')

    def test_section_bounds_alignment_overflow_and_payload_overlap(self):
        cases = ((3, 1), (4, 0), (4, 0xffffffff), (5, 0xffffffff), (6, 0xffffffff), (8, 3), (8, 16))
        for field, value in cases:
            item = model(); section_change(item, 4, field, value)
            helpers = real_helpers()
            self.reject(lambda: inspect(item, helpers), 'section/%d=%d' % (field, value))
            helpers.section_records.assert_not_called()
        for offset in (model().table_offset, len(model().raw) - 1):
            item = model(); section_change(item, 4, 4, offset)
            self.reject(lambda: inspect(item), 'payload intersects table/' + str(offset))
        item = model(); section_change(item, 5, 4, item.headers[4][4])
        self.reject(lambda: inspect(item), 'overlapping payloads', 'disjoint stored section payloads')
        for index in (1, 3):
            item = model(); section_change(item, index, 4, len(item.raw) + 1)
            self.reject(lambda: inspect(item), 'empty/NOBITS offset/' + str(index))

    def test_section_type_flag_merge_string_and_ordinary_link_sanity(self):
        for kind in (0, 6, 17, 18, 0x70000001, 0xffffffff):
            item = model(); section_change(item, 7, 1, kind)
            self.reject(lambda: inspect(item), 'type/' + hex(kind))
        for flag in (8, 0x200, 0x800, 0x20000000):
            item = model(); section_change(item, 7, 2, flag)
            self.reject(lambda: inspect(item), 'flag/' + hex(flag))
        for field, value in ((2, 32), (9, 0), (9, 4)):
            item = model(); section_change(item, 6, field, value)
            self.reject(lambda: inspect(item), 'merge/%d=%d' % (field, value))
        item = model(); section_change(item, 6, 5, 12); section_change(item, 6, 9, 3)
        self.reject(lambda: inspect(item), 'unsupported string width')
        for field, value in ((6, 2), (7, 2), (9, 4)):
            item = model(); section_change(item, 7, field, value)
            self.reject(lambda: inspect(item), 'ordinary link/info/entry/%d' % field)
        item = model(); section_change(item, 7, 2, 0x80); section_change(item, 7, 6, 7)
        self.reject(lambda: inspect(item), 'self link')

    def test_symbol_string_and_relocation_link_entry_sanity(self):
        for field, value in ((6, 0), (6, 2), (6, 9), (6, 12), (7, 0), (7, 3), (9, 8), (5, 17)):
            item = model(); section_change(item, 9, field, value)
            self.reject(lambda: inspect(item), 'symtab/%d=%d' % (field, value))
        for offset in (0, 7):
            item = model(); raw = bytearray(item.raw); raw[item.headers[10][4] + offset] = ord('x'); item.raw = bytes(raw)
            self.reject(lambda: inspect(item), 'strtab termination/' + str(offset))
        for kind, width in ((4, 12), (9, 8)):
            rows = definitions() + [section('.reloc.data', kind=kind, flags=64,
                data=b'\0' * width, alignment=4, link=9, info=2, entry_size=width)]
            item = model(rows); self.assertIs(inspect(item)['SlimIR'], True)
            for field, value in ((6, 0), (6, 10), (7, 0), (7, 13), (9, 1), (5, 1)):
                item = model(rows); section_change(item, 11, field, value)
                self.reject(lambda: inspect(item), 'reloc/%d/%d=%d' % (kind, field, value))

    def test_nonempty_lto_inventory_and_no_named_or_hidden_machine_fallback(self):
        for label in ('no-lto', 'empty-lto', 'prefix-only', 'nobits-lto', 'allocated-lto', 'writable-lto'):
            rows = definitions()
            if label == 'no-lto': rows[4]['Name'] = '.opaque.a'; rows[5]['Name'] = '.opaque.b'
            elif label == 'empty-lto': rows[4]['Data'] = b''; rows[4]['Size'] = 0
            elif label == 'prefix-only': rows[4]['Name'] = '.gnu.lto_'
            elif label == 'nobits-lto': rows[4]['Kind'] = 8
            elif label == 'allocated-lto': rows[4]['Flags'] |= 2
            else: rows[4]['Flags'] |= 1
            item = model(rows)
            self.reject(lambda: inspect(item), label)
        for name, kind in (('.text', 1), ('.renamed.fallback', 1), ('.bss.exec', 8)):
            rows = definitions()
            if name == '.text': rows[1]['Data'] = b'\x70\x47'; rows[1]['Size'] = 2
            else: rows.append(section(name, kind=kind, flags=6, data=b'\x70\x47', size=2, alignment=2))
            item = model(rows)
            self.reject(lambda: inspect(item), 'nonempty executable/' + name, 'no nonempty executable machine fallback')
        rows = definitions(); rows[2]['Data'] = b'non-executable data'; rows[2]['Size'] = len(rows[2]['Data'])
        self.assertIs(inspect(model(rows))['SlimIR'], True)

    def test_all_seven_readelf_fields_join_raw_not_old_boolean(self):
        changes = dict(Index=99, Name='.foreign', Type='NOTE', Address=1, Offset=53, Size=1, Flags='')
        for field, value in changes.items():
            item = model(); displayed = copy.deepcopy(item.records); displayed[4][field] = value
            item.stdout = stdout_for(displayed)
            self.reject(lambda: inspect(item), 'readelf/' + field)
        for label in ('missing', 'extra', 'duplicate', 'reorder'):
            item = model(); displayed = copy.deepcopy(item.records)
            if label == 'missing': displayed.pop()
            elif label == 'extra': displayed.append(dict(displayed[-1], Index=len(displayed), Name='.extra'))
            elif label == 'duplicate': displayed[5]['Index'] = displayed[4]['Index']
            else: displayed[4], displayed[5] = displayed[5], displayed[4]
            item.stdout = stdout_for(displayed, item.count)
            self.reject(lambda: inspect(item), label)

    def test_readelf_complete_block_and_unchanged_strict_text_grammar(self):
        item = model()
        mutations = (item.stdout.replace(b'Section Headers:', b'Sections:'),
            item.stdout.replace(b'Key to Flags:', b'Flags:'), item.stdout + b'Section Headers:\n',
            item.stdout.replace(b'Key to Flags:', b'not a section row\nKey to Flags:'),
            item.stdout.replace(b'Number of section headers: 12', b'Number of section headers: 11'),
            item.stdout.replace(b'ARM_ATTRIBUTES', b'UNKNOWN_ATTRIBUTES'),
            b'Section Headers:\nKey to Flags:\n')
        for index, stdout in enumerate(mutations):
            changed = model(); changed.stdout = stdout
            self.reject(lambda: inspect(changed), 'grammar/' + str(index))

    def test_boundary_header_proof_exact_keys_types_and_rejection_propagation(self):
        for label in ('none', 'bool', 'extra', 'missing', 'int-bool', 'wrong-class'):
            item = model(); result = transport.require_elf32le(item.raw)
            if label == 'none': result = None
            elif label == 'bool': result = True
            elif label == 'extra': result['OldSlimIR'] = True
            elif label == 'missing': result.pop('SectionCount')
            elif label == 'int-bool': result['Version'] = True
            else: result['Class'] = 'ELF64'
            helpers = NS(require_elf32le=Mock(return_value=result), section_records=Mock(wraps=transport.section_records))
            self.reject(lambda: inspect(item, helpers), 'mock header/' + label, 'exact unchanged header proof')
            helpers.section_records.assert_not_called()
        for name in ('require_elf32le', 'section_records'):
            item = model(); helpers = real_helpers(); error = RuntimeError('synthetic helper rejection/' + name)
            getattr(helpers, name).side_effect = error
            with self.assertRaises(RuntimeError) as raised: inspect(item, helpers)
            self.assertIs(raised.exception, error)
            EVENTS.append(dict(Test=self._testMethodName, Case=name, Rejection=str(error)))

    def test_boundary_section_proof_exact_shape_and_bool_integer_drift(self):
        for field, value in (('Index', True), ('Address', False), ('Offset', True), ('Size', True),
                ('Name', b'.text'), ('Type', True), ('Flags', False)):
            item = model(); displayed = copy.deepcopy(item.records); displayed[1][field] = value
            helpers = NS(require_elf32le=transport.require_elf32le, section_records=Mock(return_value=displayed))
            self.reject(lambda: inspect(item, helpers), 'mock record/' + field, 'all seven exact raw/readelf')
        for label in ('none', 'bool', 'tuple', 'extra-key', 'missing-key'):
            item = model(); displayed = copy.deepcopy(item.records)
            if label == 'none': displayed = None
            elif label == 'bool': displayed = True
            elif label == 'tuple': displayed = tuple(displayed)
            elif label == 'extra-key': displayed[1]['OldSlimIR'] = True
            else: displayed[1].pop('Flags')
            helpers = NS(require_elf32le=transport.require_elf32le, section_records=Mock(return_value=displayed))
            self.reject(lambda: inspect(item, helpers), 'mock shape/' + label)

    def test_detached_evidence_no_helper_metadata_alias_or_input_mutation(self):
        item = model(); before = (item.raw, item.stdout)
        header = transport.require_elf32le(item.raw); displayed = transport.section_records(item.stdout.decode('ascii'))
        helpers = NS(require_elf32le=Mock(return_value=header), section_records=Mock(return_value=displayed))
        result = inspect(item, helpers); original = copy.deepcopy(result)
        header['SectionCount'] = 0; displayed[4]['Name'] = '.changed'
        self.assertEqual(result, original)
        result['Sections'][4]['Name'] = '.receipt-only'
        self.assertEqual(result['RawSections'][4]['Name'], '.gnu.lto_.opts')
        self.assertEqual((item.raw, item.stdout), before)

    def test_real_helpers_and_leaf_use_no_input_files_or_processes(self):
        item = model()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no object file reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no readelf file reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no filesystem I/O')):
            self.assertIs(inspect(item)['FreshSlimIRValidated'], True)


def main(argv=None):
    global INPUTS, subject, transport
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no third-party ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for path in (LEAF, CONTRACT, TRANSPORT): INPUTS[path] = path.read_bytes()
    subject = inject('slim_ir_host_subject', LEAF, INPUTS[LEAF])
    transport = inject('slim_ir_frozen_transport', TRANSPORT, INPUTS[TRANSPORT])
    intended, captured = {}, []
    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO(); original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no third-party ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import), \
            patch.object(transport, 'regular', side_effect=AssertionError('no transport file admission')), \
            patch.object(transport, 'Probe', side_effect=AssertionError('no actual capture')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS, CallTraces=TRACES)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_ELF32_SLIM_IR_REAL_FROZEN_TRANSPORT_PARSERS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, ThirdPartyELFParserUsed=False,
        SyntheticELF32Decoded=True, FrozenTransportSha256=TRANSPORT_SHA,
        MockBoundaries=dict(NormalInspection='UNCHANGED_PINNED_TRANSPORT_HEADER_AND_SECTION_PARSERS',
            Input='SYNTHETIC_COMPLETE_ELF32_BYTES_AND_READELF_STDOUT_NO_ACTUAL_CAPTURE',
            HelperReturnMutations='EXPLICIT_TYPE_SHAPE_AND_ALIAS_BOUNDARY_TESTS_ONLY'))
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
    return inject('slim_ir_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
