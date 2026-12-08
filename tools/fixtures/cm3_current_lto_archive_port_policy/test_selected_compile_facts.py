"""Real frozen dependency/undefined/slim parsers on retained synthetic snapshots."""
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
LEAF = HERE / 'selected_compile_facts.py'
CONTRACT = HERE / 'SELECTED_COMPILE_FACTS_CONTRACT.md'
PINS = {
    'selected': ('tools/fixtures/cm3_current_lto_archive_port_policy/selected_experiments.py', '09C84D2AE29420811B63399E0690AB3C86A54FA953672F4BAAA8FB30C8BEA5EB'),
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'native': ('tools/fixtures/classic_final_image/run.py', 'FBCBA0C4FF480E139ADE401ECFA90822E9EA01A6AB554CEF157036EC9DE7F014'),
    'slim_ir': ('tools/fixtures/cm3_current_lto_archive_port_policy/slim_ir.py', '35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3'),
    'transport': ('tools/fixtures/cm3_lto_transport/probe.py', 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'),
    'links': ('tools/fixtures/cm3_current_lto_archive_links/controls.py', '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py', '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0')}
INPUTS, EVENTS, BASELINE = {}, [], {}
subject = selected = utils = native = slim_ir = transport = links = policy = attributes = layout = None
SYNTHETIC_ROOT = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, filename, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, filename))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(filename), 'exec'), module.__dict__)
    return module


def bind(path, digest):
    """Deliberately different parameter name from selected.binding(value, digest)."""
    return dict(Path=path, Sha256=digest)


def elf_fixture(tag):
    """Small valid ARM ELF32 container; LTO payload is intentionally opaque."""
    names = b'\0.text\0.gnu.lto_.opts\0.shstrtab\0'
    payload = b'opaque synthetic LTO/' + tag.encode('ascii')
    raw = bytearray(52) + payload + names
    raw.extend(b'\0' * ((-len(raw)) % 4)); shoff = len(raw)
    headers = [(0,) * 10, (1, 1, 6, 0, 52, 0, 0, 0, 2, 0),
        (7, 1, 0x80000000, 0, 52, len(payload), 0, 0, 1, 0),
        (22, 3, 0, 0, 52 + len(payload), len(names), 0, 0, 1, 0)]
    # Compute the name-table index rather than assuming the string lengths.
    headers[3] = (names.index(b'.shstrtab'), *headers[3][1:])
    records = []
    for index, header in enumerate(headers):
        raw.extend(struct.pack('<10I', *header))
        name = ('', '.text', '.gnu.lto_.opts', '.shstrtab')[index]
        records.append(dict(Index=index, Name=name, Type=('NULL', 'PROGBITS', 'PROGBITS', 'STRTAB')[index],
            Address=0, Offset=header[4], Size=header[5], Flags=('', 'AX', 'E', '')[index]))
    struct.pack_into('<16sHHIIIIIHHHHHH', raw, 0, b'\x7fELF\x01\x01\x01' + b'\0' * 9,
        1, 40, 1, 0, 0, shoff, 0x05000000, 52, 0, 0, 40, 4, 3)
    lines = ['ELF Header:', 'Section Headers:', '  [Nr] Name Type Addr Off Size ES Flg Lk Inf Al',
             '  [ 0] NULL 00000000 000000 000000 00 0 0 0']
    for row in records[1:]:
        lines.append('  [%d] %s %s %08x %06x %06x 00 %s 0 0 1' % tuple(row[key]
            for key in ('Index', 'Name', 'Type', 'Address', 'Offset', 'Size', 'Flags')))
    lines.append('Key to Flags:')
    return bytes(raw), ('\n'.join(lines) + '\n').encode('ascii'), records


def dep_bytes(entries, *, target='pilot-source-3', aliases=True, repeat=False):
    values = []
    for entry in entries:
        value = entry['Path']
        if aliases:
            parent, name = str(Path(value).parent), Path(value).name
            value = parent + '/intermediate/../' + name
        values.append(value.replace(' ', '\\ ').replace('#', '\\#'))
    if repeat: values += values[:2]
    return (target + ': ' + ' \\\n '.join(values) + '\n').encode('ascii')


def model():
    """Reuse only the prior synthetic layout builder, never its tests/inspectors."""
    item = layout.model()
    source_root = Path(item.native['Sources'][3]['Source']).parents[3]
    native_root = source_root.parent
    header_paths = [native_root / 'tools/lib/gcc/include' / name for name in ('stdint.h', 'stdint-gcc.h')]
    header_paths += [native_root / 'cmsis' / name for name in ('core_cm3.h', 'cmsis_gcc.h', 'cmsis_version.h', 'cmsis_compiler.h')]
    header_paths += [source_root / name for name in ('context/context_api_types.h', 'context/context_api_attributes.h', 'fiber/fiber_api_attributes.h')]
    header_paths.append(native_root / 'main.h')
    header_map = {}
    def header(value):
        if value in header_map:
            return copy.deepcopy(header_map[value])
        raw = ('synthetic header bytes/' + value.name).encode('ascii'); item.raw[value] = raw
        entry = bind(str(value), sha(raw)); header_map[value] = entry
        item.native['InputHashes'][str(value)] = entry['Sha256']
        item.bundle['Result']['InputHashes'][str(value)] = entry['Sha256']
        return copy.deepcopy(entry)
    headers = [header(value) for value in header_paths]
    for row in item.native['Sources']: row['ActualCompileDependencies'] = copy.deepcopy(headers)
    for ordinal, row in enumerate(item.bundle['Result']['Compilations']):
        command_index = (4, 9, 14, 22, 29)[ordinal]
        names = ['selected_import_' + str(ordinal)] if ordinal < 3 else [] if ordinal == 3 else ['__gcov_exit', '__gcov_init', '__gcov_merge_add']
        nm = ''.join('         U ' + name + '\n' for name in names).encode('ascii')
        layout.change(item, item.root / ('commands/%03d.stdout' % command_index), nm)
        row['IRImports'] = dict(Object=row['Object'], Plugin=item.native['LTOPlugin']['Path'], RawNmSha256=sha(nm), Imports=names)
        elf, stdout, records = elf_fixture(subject.ROLES[ordinal])
        layout.change(item, row['Object'], elf); row['ObjectSha256'] = sha(elf)
        readelf_index = subject.STARTS[ordinal] + 2
        layout.change(item, item.root / ('commands/%03d.stdout' % readelf_index), stdout)
        row['SlimIR'] = dict(Object=row['Object'], Sha256=sha(elf), SlimIR=True, Sections=records)
        source = bind(row['Source'], row['SourceSha256'])
        consumed = {entry['Path']: entry for entry in copy.deepcopy(headers)}
        if ordinal < 3:
            names = subject.HEADERS + (subject.REVERSE_HEADERS if ordinal < 2 else ())
            for name in names:
                entry = header(source_root / name); consumed[entry['Path']] = entry
            for number in range(subject.COUNTS[ordinal] - len(consumed) - 1):
                entry = header(source_root / 'synthetic-selected-headers' / subject.ROLES[ordinal] / ('header%02d.h' % number))
                consumed[entry['Path']] = entry
        dependencies = sorted([*consumed.values(), source], key=lambda entry: Path(entry['Path']))
        row.update(Dependencies=dependencies, DiscoveryDependencies=copy.deepcopy(dependencies),
            CompileDependenciesVerified=True, CpuFreeIncludes=False, CoverageNotes=None)
        item.bundle['Result']['InputHashes'][source['Path']] = source['Sha256']
        for key in ('DiscoveryDependencyFile', 'CompileDependencyFile'):
            layout.change(item, row[key], dep_bytes(dependencies, target='pilot-source-' + str(row['TemplateIndex'])))
        if ordinal < 3:
            item.native['Sources'][ordinal + 3]['ActualCompileDependencies'] = copy.deepcopy(dependencies)
        if ordinal == 4:
            row['CoverageNotes'] = item.own('ir/stress-raw/stress.gcno', b'opaque gcno bytes, never decoded')
    item.bundle['Result']['PositiveSources'] = copy.deepcopy(item.native['Sources'])
    for ordinal, lowering in enumerate(item.bundle['Result']['Lowerings']):
        rows = item.bundle['Result']['Compilations'][:3] if ordinal == 0 else [item.bundle['Result']['Compilations'][ordinal + 2]]
        lowering['Inputs'] = [bind(row['Object'], row['ObjectSha256']) for row in rows]
    refresh(item)
    item.utils = NS(admitted_dependencies=Mock(wraps=utils.admitted_dependencies), flags_for=Mock(wraps=utils.flags_for))
    item.slim = NS(NONCLAIMS=slim_ir.NONCLAIMS, inspect=Mock(wraps=slim_ir.inspect))
    item.native_helpers = NS(read_dependencies=native.read_dependencies,
        require_compile_dependencies=Mock(wraps=native.require_compile_dependencies))
    item.undefined = Mock(wraps=links.suite_type(object)._undefined)
    return item


def refresh(item):
    layout.refresh(item)
    item.selected_plan = item.plan
    item.plan = subject.inputs(item.selected_plan, bind, selected=selected)


def inspect(item, reader=None):
    def read(path, digest):
        item.reads.append(dict(Path=str(path), Sha256=digest))
        return item.raw[path]
    return subject.inspect(item.plan, reader or read, selected=selected, utils=item.utils,
        native=item.native_helpers, slim_ir=item.slim, transport=transport, undefined=item.undefined)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=ValueError):
        with self.assertRaisesRegex(exception, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=type(raised.exception).__name__ + ': ' + str(raised.exception)))

    def no_predicates(self, item):
        item.utils.admitted_dependencies.assert_not_called(); item.slim.inspect.assert_not_called(); item.undefined.assert_not_called()

    def test_pins_and_original_parser_functions(self):
        for name, (relative, pin) in PINS.items():
            self.assertEqual(sha(INPUTS[ROOT / relative]), pin)
            self.assertEqual(globals()[name].__executed_source_bytes__, INPUTS[ROOT / relative])
        self.assertEqual(subject.__executed_source_bytes__, INPUTS[LEAF])
        self.assertEqual(subject.IMPORTS, (4, 9, 14, 22, 29)); self.assertEqual(subject.STARTS, (1, 6, 11, 19, 26))
        self.assertEqual(subject.COUNTS, (38, 39, 36, 11, 11)); self.assertEqual(subject.INDICES, (3, 4, 5, 3, 3))

    def test_positive_original_parsers_real_slim_and_all_five_lists(self):
        item = model(); before = copy.deepcopy(item.plan); result = inspect(item)
        self.assertEqual(item.plan, before)
        expected = dict(Compilations=5, DependencyFiles=10, DependencyMemberships=135, ReadelfInspections=5,
            ImportLists=5, BoundCoverageNotes=1, RetainedCommandsBound=20, NativeCommandsExecuted=0, RequiredCellsSatisfied=0)
        for key, value in expected.items():
            self.assertIs(type(result[key]), int); self.assertEqual(result[key], value)
        self.assertEqual(item.slim.inspect.call_count, 5); self.assertEqual(item.undefined.call_count, 5)
        self.assertEqual(item.native_helpers.require_compile_dependencies.call_count, 5)
        self.assertEqual(len(item.reads), len(item.plan['Files']))
        for key in subject.NONCLAIMS: self.assertIs(result[key], False)
        self.assertIs(type(result['RequiredCellsSatisfied']), int); self.assertEqual(result['NativeCommandsExecuted'], 0)
        self.assertEqual([row['Role'] for row in result['Results']], ['runtime', 'boot', 'exception', 'stress-supported', 'stress-raw'])
        self.assertEqual([len(row['CompileDependencies']) for row in result['Results']], [38, 39, 36, 11, 11])
        self.assertEqual([row['TemplateIndex'] for row in result['Results']], [3, 4, 5, 3, 3])
        self.assertEqual(result['Results'][3]['IRImports']['Imports'], [])
        self.assertEqual(result['Results'][4]['IRImports']['Imports'], ['__gcov_exit', '__gcov_init', '__gcov_merge_add'])
        for row in result['Results']:
            self.assertIs(row['SlimIR']['FreshSlimIRValidated'], True)
            self.assertTrue(any('intermediate/../' in entry['Spelling'] for entry in row['DependencyNormalization'][0]['Spellings']))
        BASELINE.update(Plan=before, Result=result, InputBytes={str(path): raw.hex() for path, raw in item.raw.items()})

    def test_binding_positional_and_substitution_and_detachment(self):
        item = model(); callback = Mock(side_effect=bind)
        self.assertEqual(subject.inputs(item.selected_plan, callback, selected=selected), item.plan)
        self.assertTrue(callback.call_args_list); self.assertTrue(all(len(call.args) == 2 and not call.kwargs for call in callback.call_args_list))
        for callback in (lambda path, digest: bind(path + '.foreign', digest), lambda path, digest: bind(path, '0' * 64),
                         lambda path, digest: dict(Path=path, Sha256=digest, Extra=True)):
            self.reject(lambda: subject.inputs(item.selected_plan, callback, selected=selected), 'callback substitution')
        before = copy.deepcopy(item.plan); item.selected_plan['Compilations'][3]['Record']['CompileFlags'].append('foreign')
        self.assertEqual(item.plan, before)

    def test_derived_selected_and_new_plan_mutations_fail_before_reads(self):
        for key in ('Start', 'Object', 'Imports', 'Files'):
            item = model()
            if key == 'Start': item.plan['Compilations'][0]['Start'] = True
            elif key == 'Object': item.plan['Compilations'][0]['Object']['Path'] += '.foreign'
            elif key == 'Imports': item.plan['Compilations'][0]['ImportCommandIndex'] = False
            else: item.plan['Files'][0]['Sha256'] = '0' * 64
            self.reject(lambda: inspect(item), key, 'unmodified'); self.assertEqual(item.reads, []); self.no_predicates(item)
        item = model(); item.selected_plan['Compilations'][3]['Source']['Path'] += '.foreign'
        self.reject(lambda: subject.inputs(item.selected_plan, bind, selected=selected), 'selected derived mutation', 'canonical supplied')

    def test_all_catalog_hashes_preflight_before_any_parser(self):
        item = model()
        for entry in item.plan['Files']:
            path = Path(entry['Path']); old = item.raw[path]; item.raw[path] += b'DRIFT'
            self.reject(lambda: inspect(item), str(path), 'preflight'); self.no_predicates(item); item.raw[path] = old
        self.reject(lambda: inspect(item, Mock(return_value=bytearray(b'mutable'))), 'mutable reader', 'preflight'); self.no_predicates(item)

    def test_recorded_duplicate_omitted_foreign_and_hash_dependencies(self):
        for ordinal in range(5):
            for kind in ('duplicate', 'omitted', 'foreign', 'hash', 'no-source'):
                item = model(); row = item.bundle['Result']['Compilations'][ordinal]
                if kind == 'duplicate': row['Dependencies'][-1] = copy.deepcopy(row['Dependencies'][0])
                elif kind == 'omitted': row['Dependencies'].pop()
                elif kind == 'foreign': row['Dependencies'][0]['Path'] += '.foreign'
                elif kind == 'hash': row['Dependencies'][0]['Sha256'] = '0' * 64
                else: row['Dependencies'] = [entry if entry['Path'] != row['Source'] else bind(str(item.root / 'foreign.c'), entry['Sha256']) for entry in row['Dependencies']]
                row['DiscoveryDependencies'] = copy.deepcopy(row['Dependencies'])
                self.reject(lambda: refresh(item), '%d/%s' % (ordinal, kind))

    def test_selected_required_header_catalog_and_all_twenty_commands(self):
        self.assertEqual(subject.HEADERS, ('context/context_port_abi.h', 'context/context_api_attributes.h',
            'context/context_api_types.h', 'fiber/fiber_api_attributes.h', 'fiber/fiber_api_types.h', 'fiber/port/fiber_port_runtime_abi.h'))
        self.assertEqual(subject.REVERSE_HEADERS, ('context/context_runtime_port_abi.h', 'fiber/fiber_runtime_port_abi.h'))
        item = model(); result = inspect(item)
        self.assertEqual([int(key) for key in item.plan['Commands']], [index for start in (1, 6, 11, 19, 26) for index in range(start, start + 4)])
        self.assertEqual([call.args[1] for call in item.utils.flags_for.call_args_list], [3, 4, 5, 3, 3])
        self.assertEqual([call.kwargs['supported'] for call in item.utils.flags_for.call_args_list], [True, True, True, True, False])
        self.assertIs(result['SelectedConsumedHeadersJoined'], True)
        for ordinal, row in enumerate(result['Results'][:3]):
            source_root = Path(row['Source']['Path']).parents[3]
            consumed = {entry['Path'] for entry in row['CompileDependencies']}
            self.assertTrue({str(source_root / name) for name in subject.HEADERS} <= consumed)
            reverse = {str(source_root / name) for name in subject.REVERSE_HEADERS}
            self.assertTrue(reverse <= consumed if ordinal < 2 else not reverse & consumed)

    def test_selected_missing_mandatory_forward_reverse_and_exception_reverse(self):
        for ordinal in range(3):
            names = subject.HEADERS + (subject.REVERSE_HEADERS if ordinal < 2 else ())
            for name in names:
                item = model(); row = item.bundle['Result']['Compilations'][ordinal]
                source_root = Path(row['Source']).parents[3]
                missing = str(source_root / name)
                replacement_path = source_root / 'synthetic-replacements' / Path(name).name
                raw = b'synthetic independently enrolled replacement header'
                item.raw[replacement_path] = raw
                replacement = bind(str(replacement_path), sha(raw))
                for hashes in (item.native['InputHashes'], item.bundle['Result']['InputHashes']):
                    hashes[replacement['Path']] = replacement['Sha256']
                item.native['Sources'][0]['ActualCompileDependencies'].append(copy.deepcopy(replacement))
                item.bundle['Result']['PositiveSources'] = copy.deepcopy(item.native['Sources'])
                row['Dependencies'] = [replacement if entry['Path'] == missing else entry for entry in row['Dependencies']]
                row['DiscoveryDependencies'] = copy.deepcopy(row['Dependencies'])
                self.reject(lambda: refresh(item), '%d/%s' % (ordinal, name), 'mandatory consumed')
        for name in subject.REVERSE_HEADERS:
            item = model(); row = item.bundle['Result']['Compilations'][2]
            value = str(Path(row['Source']).parents[3] / name)
            replacement = bind(value, item.native['InputHashes'][value])
            replaced = next(entry['Path'] for entry in row['Dependencies'] if 'synthetic-selected-headers' in entry['Path'])
            row['Dependencies'] = [replacement if entry['Path'] == replaced else entry for entry in row['Dependencies']]
            row['DiscoveryDependencies'] = copy.deepcopy(row['Dependencies'])
            self.reject(lambda: refresh(item), 'exception reverse/' + name, 'exception consumes forward ABI only')

    def test_selected_source_and_header_authority_and_no_private_source_rescue(self):
        for ordinal in range(3):
            item = model(); row = item.bundle['Result']['Compilations'][ordinal]
            item.bundle['Result']['InputHashes'][row['Source']] = '0' * 64
            self.reject(lambda: refresh(item), 'source identity/%d' % ordinal, 'native/policy identity')
            item = model(); row = item.bundle['Result']['Compilations'][ordinal]
            header = next(entry['Path'] for entry in row['Dependencies'] if 'synthetic-selected-headers' in entry['Path'])
            item.native['InputHashes'][header] = '0' * 64
            self.reject(lambda: refresh(item), 'independent header identity/%d' % ordinal, 'independent native source/header hash')
            item = model(); source = item.bundle['Result']['Compilations'][ordinal]['Source']
            for native_row in item.native['Sources']:
                native_row['ActualCompileDependencies'] = [entry for entry in native_row['ActualCompileDependencies'] if entry['Path'] != source]
            item.bundle['Result']['PositiveSources'] = copy.deepcopy(item.native['Sources']); refresh(item)
            self.reject(lambda: inspect(item), 'no selected source rescue/%d' % ordinal, 'admitted dependency closure')

    def test_selected_exact_nine_file_tree_and_no_coverage_notes(self):
        for name in ('foreign.o', 'fiber_port.gcno', 'fabricated.cpp', 'fiber_port.i'):
            item = model(); item.own('ir/selected/' + name, b'contaminating selected output')
            self.reject(lambda: refresh(item), name, 'nine-file selected')
        item = model(); del item.bundle['Artifacts']['ir/selected/fiber_port_boot.compile.d']
        self.reject(lambda: refresh(item), 'missing selected dependency file')
        for ordinal in range(3):
            item = model(); item.bundle['Result']['Compilations'][ordinal]['CoverageNotes'] = {}
            self.reject(lambda: refresh(item), 'selected falsey coverage/%d' % ordinal, 'no coverage note')

    def test_all_five_indexed_targets_flags_and_producer_streams(self):
        for ordinal in range(5):
            item = model(); row = item.bundle['Result']['Compilations'][ordinal]
            wrong = 4 if row['TemplateIndex'] == 3 else 3
            layout.change(item, row['CompileDependencyFile'], dep_bytes(row['Dependencies'], target='pilot-source-' + str(wrong)))
            refresh(item); self.reject(lambda: inspect(item), 'indexed target/%d' % ordinal, 'indexed dependency target')
            item = model(); item.bundle['Result']['Compilations'][ordinal]['CompileFlags'].append('-O3'); refresh(item)
            self.reject(lambda: inspect(item), 'indexed flags/%d' % ordinal, 'indexed compile flags')
        for index in [value for start in subject.STARTS for value in range(start, start + 4)]:
            item = model(); layout.change(item, item.root / ('commands/%03d.stderr' % index), b'unexpected diagnostic')
            refresh(item); self.reject(lambda: inspect(item), 'stderr/%d' % index, 'clean compile/slim/import stderr')

    def test_original_parser_mixed_slashes_dotdot_case_and_benign_duplicates(self):
        item = model()
        for row in item.bundle['Result']['Compilations']:
            raw = dep_bytes(row['Dependencies'], target='pilot-source-' + str(row['TemplateIndex']), repeat=True)
            for key in ('DiscoveryDependencyFile', 'CompileDependencyFile'): layout.change(item, row[key], raw)
        refresh(item); result = inspect(item)
        for count, row in zip(subject.COUNTS, result['Results']):
            for evidence in row['DependencyNormalization']:
                self.assertEqual((evidence['RawPrerequisiteVisits'], evidence['UniqueDependencies'], evidence['NormalizedRepeatedVisits']), (count + 2, count, 2))
        item = model(); row = item.bundle['Result']['Compilations'][3]
        raw = dep_bytes(row['Dependencies'], aliases=False).upper().replace(b'PILOT-SOURCE-3', b'pilot-source-3')
        for key in ('DiscoveryDependencyFile', 'CompileDependencyFile'): layout.change(item, row[key], raw)
        refresh(item); self.assertEqual(inspect(item)['DependencyFiles'], 10)

    def test_dependency_target_omission_escape_foreign_and_unbound_header(self):
        for kind in ('target', 'omitted', 'escape', 'foreign', 'relative'):
            item = model(); row = item.bundle['Result']['Compilations'][3]
            if kind == 'target': raw = dep_bytes(row['Dependencies'], target='pilot-source-4')
            elif kind == 'omitted': raw = dep_bytes(row['Dependencies'][:-1])
            else:
                entries = copy.deepcopy(row['Dependencies'])
                entries[0]['Path'] = {'escape': 'C:\\outside\\..\\escape.h', 'foreign': str(item.root / 'foreign.h'), 'relative': '..\\foreign.h'}[kind]
                raw = dep_bytes(entries, aliases=False)
            layout.change(item, row['CompileDependencyFile'], raw); refresh(item)
            self.reject(lambda: inspect(item), kind)
        item = model(); header = item.plan['Compilations'][3]['Dependencies'][0]['Path']
        for row in item.native['Sources']:
            row['ActualCompileDependencies'] = [entry for entry in row['ActualCompileDependencies'] if entry['Path'] != header]
        item.bundle['Result']['PositiveSources'] = copy.deepcopy(item.native['Sources']); refresh(item)
        self.reject(lambda: inspect(item), 'header absent independent closure', 'admitted dependency closure')

    def test_falsey_record_dispositions_command_contracts_and_indices(self):
        for ordinal in range(5):
            for field, value in (('CompileDependenciesVerified', 1), ('CompileDependenciesVerified', False), ('CpuFreeIncludes', 0),
                                 ('CoverageNotes', {}), ('Dependencies', []), ('Dependencies', False)):
                item = model(); item.bundle['Result']['Compilations'][ordinal][field] = value
                self.reject(lambda: refresh(item), '%d/%s=%r' % (ordinal, field, value))
        for value in (None, False, 0, '', {}, ()):
            item = model(); item.bundle['Result']['Commands'][22]['JournalErrors'] = value
            self.reject(lambda: refresh(item), 'JournalErrors=' + repr(value))
        for field, value in (('Exit', False), ('ExpectedExit', False), ('TimedOut', 0), ('Seconds', False), ('Error', None)):
            item = model(); item.bundle['Result']['Commands'][22][field] = value
            self.reject(lambda: refresh(item), field)
        item = model(); item.bundle['Result']['Compilations'][3]['CommandIndices'][0] = True
        self.reject(lambda: refresh(item), 'boolean command index')

    def test_command_aggregate_journal_and_complete_stream_joins(self):
        for kind in ('aggregate', 'journal', 'stderr', 'stdout', 'argv', 'label'):
            item = model()
            if kind == 'aggregate':
                raw = encoded([]); layout.change(item, item.root / 'commands.json', raw)
                item.bundle['Result']['CommandsSha256'] = sha(raw)
                item.selected_plan = selected.inputs(item.bundle, item.native, bind)
                item.plan = subject.inputs(item.selected_plan, bind, selected=selected)
            elif kind == 'journal':
                layout.change(item, item.root / 'commands/022.json', b'{"Exit":0,"Exit":0}')
                item.selected_plan = selected.inputs(item.bundle, item.native, bind)
                item.plan = subject.inputs(item.selected_plan, bind, selected=selected)
            else:
                if kind in ('stderr', 'stdout'): layout.change(item, item.root / ('commands/019.' + kind), b'unexpected')
                elif kind == 'argv': item.bundle['Result']['Commands'][21]['Argv'].append('-foreign')
                else: item.bundle['Result']['Commands'][21]['Label'] = 'foreign'
                refresh(item)
            self.reject(lambda: inspect(item), kind)

    def test_real_slim_parser_rejects_fallback_raw_header_and_readelf_changes(self):
        for ordinal in range(5):
            for kind in ('fallback', 'header', 'readelf'):
                item = model(); row = item.bundle['Result']['Compilations'][ordinal]
                if kind == 'readelf':
                    path = item.root / ('commands/%03d.stdout' % (subject.STARTS[ordinal] + 2))
                    layout.change(item, path, item.raw[path].replace(b'PROGBITS', b'NOBITS', 1))
                else:
                    raw = bytearray(item.raw[Path(row['Object'])])
                    if kind == 'header': raw[0] = 0
                    else:
                        shoff = struct.unpack_from('<I', raw, 32)[0]
                        struct.pack_into('<I', raw, shoff + 40 + 20, 2)
                    layout.change(item, row['Object'], bytes(raw)); row['ObjectSha256'] = sha(bytes(raw))
                    lowering = item.bundle['Result']['Lowerings'][0 if ordinal < 3 else ordinal - 2]
                    entries = item.bundle['Result']['Compilations'][:3] if ordinal < 3 else [row]
                    lowering['Inputs'] = [bind(entry['Object'], entry['ObjectSha256']) for entry in entries]
                refresh(item); self.reject(lambda: inspect(item), '%d/%s' % (ordinal, kind))

    def test_slim_target_and_literal_success_fields_cannot_supply_verdict(self):
        for value in (False, 1, None):
            item = model(); item.bundle['Result']['Compilations'][3]['SlimIR']['SlimIR'] = value; refresh(item)
            self.reject(lambda: inspect(item), 'legacy SlimIR=' + repr(value), 'slim target')
        for key, value in (('FreshSlimIRValidated', 1), ('NonemptyExecutableSections', False), ('RequiredCellsSatisfied', False),
                           ('MachineFallbackAbsent', 1), ('ReadelfSha256', '0' * 64), ('Qualification', 0)):
            item = model()
            def altered(*args):
                proof = slim_ir.inspect(*args); proof[key] = value; return proof
            item.slim.inspect.side_effect = altered
            self.reject(lambda: inspect(item), key + '=' + repr(value), 'literal strict slim')

    def test_gcno_ownership_and_namespace_contamination_no_semantic_claim(self):
        for kind in ('missing', 'record', 'supported', 'extra-ir', 'extra-private'):
            item = model(); report = item.bundle['Result']
            if kind == 'missing': del item.bundle['Artifacts']['ir/stress-raw/stress.gcno']
            elif kind == 'record': report['Compilations'][4]['CoverageNotes']['Sha256'] = '0' * 64
            elif kind == 'supported': report['Compilations'][3]['CoverageNotes'] = copy.deepcopy(report['Compilations'][4]['CoverageNotes'])
            else: item.own(('ir/stress-raw/' if kind == 'extra-ir' else 'private/stress-raw/') + 'foreign', b'contamination')
            self.reject(lambda: refresh(item), kind)

    def test_all_five_import_lists_grammar_order_names_hash_and_provenance(self):
        for index in (4, 9, 14, 22, 29):
            for raw in (b'         U foreign_import\n', b'         W weak_import\n', b'         U duplicate\n         U duplicate\n', b'malformed\n'):
                item = model(); layout.change(item, item.root / ('commands/%03d.stdout' % index), raw); refresh(item)
                self.reject(lambda: inspect(item), 'imports/%d/%r' % (index, raw))
        for field, value in (('Imports', []), ('Object', 'C:\\foreign.o'), ('Plugin', 'C:\\foreign.dll'), ('RawNmSha256', '0' * 64)):
            item = model(); item.bundle['Result']['Compilations'][4]['IRImports'][field] = value; refresh(item)
            self.reject(lambda: inspect(item), field, 'retained target')
        item = model(); row = item.bundle['Result']['Compilations'][4]; row['IRImports']['Imports'].reverse(); refresh(item)
        self.reject(lambda: inspect(item), 'import order', 'retained target')

    def test_dependency_function_and_original_globals_unchanged_no_disk_or_machine(self):
        item = model(); code = native.read_dependencies.__code__; namespace = native.read_dependencies.__globals__
        original_regular = native.regular
        with patch.object(native, 'regular', side_effect=AssertionError('live regular forbidden')) as regular, \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('disk read forbidden')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('disk text forbidden')), \
                patch.object(Path, 'resolve', side_effect=AssertionError('filesystem resolve forbidden')), \
                patch.object(Path, 'lstat', side_effect=AssertionError('filesystem identity forbidden')), \
                patch.object(builtins, 'open', side_effect=AssertionError('filesystem open forbidden')):
            self.assertEqual(inspect(item)['ImportLists'], 5); regular.assert_not_called()
        self.assertIs(native.regular, original_regular); self.assertIs(native.read_dependencies.__code__, code)
        self.assertIs(native.read_dependencies.__globals__, namespace)


def main(argv=None):
    global INPUTS, subject, selected, utils, native, slim_ir, transport, links, policy, attributes, layout, SYNTHETIC_ROOT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False); parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize): raise ValueError('unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact executed test buffer required')
    output = Path(args.output_dir).resolve()
    if output.exists() or output.is_relative_to(ROOT): raise ValueError('fresh external host output required')
    output.mkdir(parents=True, exist_ok=False); SYNTHETIC_ROOT = output / 'nonexistent-synthetic-inputs'
    INPUTS = {Path(__file__).resolve(): own}
    for filename in (LEAF, CONTRACT, HERE / 'SELECTED_EXPERIMENTS_CONTRACT.md', HERE / 'test_selected_experiments.py'):
        INPUTS[filename] = filename.read_bytes()
    for name, (relative, pin) in PINS.items():
        filename = ROOT / relative; raw = filename.read_bytes()
        if sha(raw) != pin: raise ValueError('frozen source pin/' + relative)
        INPUTS[filename] = raw; globals()[name] = inject('selected_compile_host_' + name, filename, raw)
    subject = inject('selected_compile_host_subject', LEAF, INPUTS[LEAF])
    fixture = HERE / 'test_selected_experiments.py'
    layout = inject('selected_compile_host_existing_synthetic_layout', fixture, INPUTS[fixture])
    for name in ('selected', 'utils', 'policy', 'attributes'):
        setattr(layout, 'subject' if name == 'selected' else name, globals()[name])
    layout.SYNTHETIC_ROOT = SYNTHETIC_ROOT
    intended, copies = {}, []
    def put(relative, raw):
        filename = output / relative; filename.parent.mkdir(parents=True, exist_ok=True); filename.write_bytes(raw); intended[relative] = sha(raw)
    for index, (filename, raw) in enumerate(sorted(INPUTS.items())):
        relative = 'sources/%02d-%s' % (index, filename.name); put(relative, raw)
        copies.append(dict(Original=str(filename), Captured=str(output / relative), Sha256=sha(raw)))
    stream = io.StringIO(); original_import = builtins.__import__
    def imports(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF package import')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native process')), \
            patch('os.system', side_effect=AssertionError('no shell command')), \
            patch.object(builtins, '__import__', imports), \
            patch.object(selected, 'inspect', side_effect=AssertionError('no selected machine inspection')), \
            patch.object(utils, 'prepare', side_effect=AssertionError('no admission')), \
            patch.object(utils, 'lower', side_effect=AssertionError('no compiler')):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8')); put('diagnostics.json', encoded(dict(Events=EVENTS)))
    put('synthetic-baseline.json', encoded(BASELINE))
    closing = [str(filename) for filename, raw in INPUTS.items() if filename.read_bytes() != raw]
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=copies,
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        RequiredCellsSatisfied=0, NativeCommandsExecuted=0, ActualCaptureInspected=False,
        SyntheticELFStructureParsed=True, RealELFPackageImported=False, FrozenSourcePins=PINS,
        MockBoundaries=dict(Metadata='SYNTHETIC_ADMITTED_LAYOUT', SourceHeaderToolBytes='SYNTHETIC_NO_NATIVE_EXECUTION',
            SnapshotReader='IN_MEMORY_ONLY', ParserBoundary='COPIED_FUNCTION_GLOBALS_REGULAR_ONLY_NO_NATIVE_MUTATION',
            Undefined='ORIGINAL_METHOD_ONE_TRANSCRIPT_ONLY_COMMAND_FACADE', Slim='REAL_STRICT_SLIM_AND_TRANSPORT_ON_SYNTHETIC_ELF',
            ExistingFixture='LAYOUT_BUILDER_ONLY_NO_OLD_TESTS_OR_MACHINE_INSPECTION', PhysicalIdentity='NOT_TESTED'))
    put('results.json', encoded(report)); manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {filename.relative_to(output).as_posix(): filename for filename in output.rglob('*') if filename.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[key].read_bytes()) != digest for key, digest in intended.items()): raise ValueError('exact host artifact membership/hash mismatch')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'], Errors=report['Errors'],
        DiagnosticEvents=len(EVENTS), SourceCopies=len(copies), ManifestFiles=len(intended), ResultsSha256=sha(encoded(report)),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    filename = Path(__file__).resolve()
    return inject('selected_compile_host_exact_bootstrap', filename, filename.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
