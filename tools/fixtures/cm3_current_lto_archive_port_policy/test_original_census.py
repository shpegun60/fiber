"""Host-only census regressions. Admission, ELF parsing, twins and output are mocks.

The pinned definition parser, generic whole-image census, raw archive parser,
collector predicates and additional vector checks are real. No actual capture
admission, native command, real ELF parsing or filesystem output recovery runs.
"""
import argparse
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import struct
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = (HERE / 'original_census.py').read_bytes()
SPEC = importlib.util.spec_from_file_location('original_census_host', HERE / 'original_census.py')
c = importlib.util.module_from_spec(SPEC)
c.__dict__['__executed_source_bytes__'] = SOURCE
exec(compile(SOURCE, str(HERE / 'original_census.py'), 'exec'), c.__dict__)


def pinned(name):
    relative, digest = c.HELPERS[name]
    path = ROOT / relative
    raw = path.read_bytes()
    if c.sha(raw) != digest:
        raise ValueError('host helper pin/' + name)
    return c.load('original_census_host_' + name, path, raw)


p, utils, collector, checked, archive = (pinned(name) for name in ('policy', 'utils', 'collector', 'checked', 'archive'))
BASE = HERE / '_synthetic_original_census_only'


def definition_bytes():
    groups = {role: [(name, 'W' if name == 'fiber_fallback_initial_msp' else 'T') for name in names]
              for role, names in zip(c.ROLES, (p.RUNTIME, p.BOOT, p.EXCEPTION))}
    groups['runtime'] += [(p.PRIVATE, 'D'), (p.STORAGE, 'D')]
    return {role: ''.join('%s %s 0\n' % row for row in rows).encode('ascii') for role, rows in groups.items()}


def symbol(name, section, value=0, size=0, kind='STT_FUNC', binding='STB_GLOBAL'):
    return dict(name=name, section=section, value=value, size=size, kind=kind,
                binding=binding, visibility='STV_DEFAULT', index=0)


class SyntheticELF:
    registry = {}

    def __new__(cls, path=None, kind=None, **kwargs):
        if path is not None:
            result = cls.registry[str(path)]
            if kind != ('ET_EXEC' if result.final else 'ET_REL'):
                raise ValueError('synthetic ELF role')
            return result
        return super().__new__(cls)

    def __init__(self, path=None, kind=None, *, final=False, pool=False):
        if path is not None:
            return
        self.final = final
        self.names = ['', '.text', '.common', '.application', '.rodata', '.isr_vector']
        self.symbols, self.relocations, self.instructions = [], {}, {}
        self.maps = {}
        header = bytearray(52)
        header[:7] = b'\x7fELF\x01\x01\x01'
        struct.pack_into('<HHI', header, 16, 2 if final else 1, 40, 1)
        self.data = bytes(header)
        self.sections = [NS(header=NS(sh_flags=0, sh_size=0, sh_type='SHT_NULL', sh_addr=0, sh_offset=0))]
        names = list(p.RUNTIME + p.BOOT + p.EXCEPTION + p.LOCAL)
        if final:
            names += ['Reset_Handler', 'pilot_fault']
        for section, functions in enumerate((names, ['context_common_helper'], ['pilot_application']), 1):
            origin = 0x08000000 + section * 0x1000 if final else 0
            raw = bytearray()
            for name in functions:
                offset = len(raw)
                # A COMMON transfer exercises REL validation outside port functions.
                body = bytes.fromhex('fff7feff') if section == 2 else bytes.fromhex('00bf')
                raw += body
                self.instructions[section, origin + offset] = ('bl', '0', body) if section == 2 else ('nop', '', body)
                if section == 3 and pool:
                    raw = bytearray(struct.pack('<HHI', 0x4800, 0xBF00, 0xE000ED04))
                    self.instructions[section, origin] = ('ldr', 'r0, [pc]', bytes(raw[:2]))
                    self.instructions[section, origin + 2] = ('nop', '', bytes(raw[2:4]))
                    self.instructions[section, origin + 4] = ('.word', '0xe000ed04', bytes(raw[4:]))
                self.symbols.append(symbol(name, section, origin + offset + 1, len(body),
                    binding='STB_LOCAL' if name in p.LOCAL else 'STB_WEAK' if name == 'fiber_fallback_initial_msp' else 'STB_GLOBAL'))
                if section == 3 and pool:
                    self.symbols[-1]['size'] = 4
            self.maps[section] = [(origin, 't')]
            if section == 3 and pool:
                self.maps[section].append((origin + 4, 'd'))
            self._section(bytes(raw), 6, origin)
        self.relocations[2, 0] = 10, self.symbols[0]
        for offset, name in enumerate((p.PRIVATE, p.STORAGE)):
            self.symbols.append(symbol(name, 4, (0x08004000 if final else 0) + offset, 1, 'STT_OBJECT'))
        if not final:
            for index, name in enumerate(p.FINAL_WORKER_UNDEFINED):
                target = symbol(name, 'SHN_UNDEF', kind='STT_NOTYPE')
                self.symbols.append(target)
                self.relocations[4, 4 + index * 4] = 2, target
        self._section(bytes(64), 2, 0x08004000 if final else 0)
        vectors = bytearray(1024)
        if final:
            for index, name in ((1, 'Reset_Handler'), (11, 'SVC_Handler'), (14, 'PendSV_Handler')):
                struct.pack_into('<I', vectors, index * 4, next(row['value'] for row in self.symbols if row['name'] == name))
            self.symbols.append(symbol('pilot_vectors', 5, 0x08005000, 1024, 'STT_OBJECT'))
        self._section(bytes(vectors), 2, 0x08005000 if final else 0)
        self.elf = NS(header=NS(e_entry=struct.unpack_from('<I', vectors, 4)[0]))
        self.loads = [dict(Vaddr=h.sh_addr, Offset=h.sh_offset, FileSize=h.sh_size,
                           MemorySize=h.sh_size, Flags=5 if h.sh_flags & 4 else 4)
                      for h in (section.header for section in self.sections[1:])]
        for index, row in enumerate(self.symbols):
            row['index'] = index

    def _section(self, raw, flags, origin):
        self.sections.append(NS(header=NS(sh_flags=flags, sh_size=len(raw), sh_type='SHT_PROGBITS',
                                         sh_addr=origin, sh_offset=len(self.data))))
        self.data += raw

    def mapping(self, section, address):
        rows = self.maps[section]
        index = max(index for index, (start, _) in enumerate(rows) if start <= address)
        h = self.sections[section].header
        return rows[index][1], rows[index + 1][0] if index + 1 < len(rows) else h.sh_addr + h.sh_size

    def section_read(self, section, offset, size):
        h = self.sections[section].header
        if not (0 <= offset and size > 0 and offset + size <= h.sh_size):
            raise ValueError('synthetic section bounds')
        return self.data[h.sh_offset + offset:h.sh_offset + offset + size]

    def dis(self, path):
        rows = [str(path) + ':     file format elf32-littlearm']
        for section in (1, 2, 3):
            rows.append('Disassembly of section ' + self.names[section] + ':')
            for (owner, address), (op, args, raw) in sorted(self.instructions.items()):
                if owner == section:
                    words = ' '.join('%04x' % word for word in struct.unpack('<' + 'H' * (len(raw) // 2), raw))
                    rows.append(' %x: %s %s %s' % (address, words, op, args))
        return ('\n'.join(rows) + '\n').encode('ascii')


def raw_archive(payloads):
    def member(name, raw):
        special = name in ('/', '//')
        fields = ((name, 16), ('0', 12), ('0', 6), ('0', 6), ('' if special else '644', 8), (str(len(raw)), 10))
        return ''.join(value.ljust(width) for value, width in fields).encode('ascii') + b'`\n' + raw + (b'\n' if len(raw) & 1 else b'')
    long_names, offsets = b'', []
    for name in c.MEMBERS:
        offsets.append(len(long_names))
        long_names += name.encode('ascii') + b'/\n'
    names = b''.join(('entry%d' % index).encode('ascii') + b'\0' for index in range(6))
    index = struct.pack('>I', 6) + bytes(24) + names
    index += b'\0' if len(index) & 1 else b''
    prefix_size = 8 + len(member('/', index)) + len(member('//', long_names))
    records, headers, offset = [], [], prefix_size
    for position, payload in zip(offsets, payloads):
        headers.append(offset)
        record = member('/%d' % position, payload)
        records.append(record)
        offset += len(record)
    index = struct.pack('>I6I', 6, *headers) + names
    index += b'\0' if len(index) & 1 else b''
    return b'!<arch>\n' + member('/', index) + member('//', long_names) + b''.join(records)


class Corpus:
    """Synthetic byte store; no path below BASE is ever created or read."""
    def __init__(self):
        self.raw, self.reads = {}, []
        self.machine, self.final = SyntheticELF(), SyntheticELF(final=True)
        self.native_root, self.reference_root, self.selected_root = (BASE / name for name in ('Native', 'Reference', 'Selected'))
        self.seed, self.dump_root = BASE / 'Seed', BASE / 'Collector'
        relative = [*c.SELECTED_SOURCES, *('other/source%02d.c' % index for index in range(15))]
        self.project = {name: self.put(self.seed / 'source' / name, ('source/' + name).encode('ascii')) for name in relative}
        self.groups = {}
        self.proofs = {side: dict(Identical=True, Geometry=side, LoadedBytes=1234) for side in ('Native', 'Reference')}
        for side, root in (('Native', self.native_root), ('Reference', self.reference_root)):
            self.groups[side] = dict(Root=root, Artifacts={})
            links = []
            for kind in ('ordinary', 'emit-relocs'):
                image = self.final.data if side == 'Native' and kind == 'emit-relocs' else (side + '/' + kind).encode('ascii')
                row = self.put(root / kind / 'image.elf', image)
                links.append(dict(Kind=kind, Path=row['Path'], Sha256=row['Sha256']))
            load = self.put(root / 'load-image.json', c.encoded(self.proofs[side]))
            self.groups[side]['Result'] = dict(Status='PASS', Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
                Links=links, TwinLoadImagesPath=load['Path'], TwinLoadImagesSha256=load['Sha256'], TwinLoadImages=self.proofs[side])
        native = self.groups['Native']['Result']
        machine = self.put(self.native_root / 'emit-relocs/image.elf.ltrans0.ltrans.o', self.machine.data)
        native['Links'][1].update(Machine=machine['Path'], MachineSha256=machine['Sha256'])
        SyntheticELF.registry = {machine['Path']: self.machine, native['Links'][1]['Path']: self.final}
        self.tools = {name: self.put(self.native_root / ('toolchain/bin/arm-none-eabi-' + name + '.exe'), name.encode('ascii'))
                      for name in ('nm', 'objdump')}
        plugin = self.put(self.native_root / 'toolchain/lib/lto_plugin.dll', b'plugin')
        native['LTOPlugin'] = plugin
        native['InputHashes'] = {row['Path']: row['Sha256'] for row in self.tools.values()}
        native['Sources'] = []
        for index in range(9):
            source = self.project[c.SELECTED_SOURCES[index - 3]] if index in (3, 4, 5) else self.project['other/source%02d.c' % index]
            obj = self.put(self.native_root / ('objects/%02d.o' % index), ('object%d' % index).encode('ascii'))
            native['Sources'].append(dict(Source=source['Path'], SourceSha256=source['Sha256'], Object=obj['Path'], ObjectSha256=obj['Sha256']))
        payloads = [self.raw[row['Object']] for row in native['Sources'][:6]]
        native['Archive'] = self.put(self.native_root / 'engine.a', raw_archive(payloads))
        native['Commands'] = [{} for _ in range(31)]
        for ordinal, (role, index) in enumerate(zip(c.ROLES, (22, 26, 30))):
            obj = native['Sources'][ordinal + 3]['Object']
            stdout = definition_bytes()[role]
            self.put(Path(obj + '.nm'), stdout)
            command = dict(Argv=[self.tools['nm']['Path'], '--plugin', plugin['Path'], '-P', '-S', '--defined-only', obj],
                Cwd=str(self.native_root), Label='inspect ' + Path(obj).name + '.nm', State='TERMINAL', Status='PASS',
                Exit=0, TimedOut=False, Error=None, FailurePhase=None, ClosingErrors=[], Seconds=0.1,
                StdoutCaptured=True, StderrCaptured=True)
            native['Commands'][index] = command
            for suffix, raw in (('json', c.encoded(command)), ('stdout', stdout), ('stderr', b'')):
                self.put(self.native_root / ('command-%04d.%s' % (index, suffix)), raw)
        for group in self.groups.values():
            self.finish(group)
        selected = self.put(self.selected_root / 'final-supported/image.elf', self.final.data)
        self.policy = dict(Root=self.selected_root, Result=dict(FinalLink=selected), Artifacts={})
        self.finish(self.policy)
        self.policy['Descriptor'] = dict(Build=str(self.selected_root), ReceiptSha256=self.policy['ReceiptSha256'], ArtifactsSha256=self.policy['ManifestSha256'])
        self.captures = {side: dict(Root=str(group['Root']), ReceiptSha256=group['ReceiptSha256'], ManifestSha256=group['ManifestSha256'])
                         for side, group in self.groups.items()}
        self.authority = dict(Captures=self.captures, Policy=self.policy['Descriptor'], SourceRoot=str(self.seed / 'source'))
        self.build_collector()
        self.plan = c.inputs(self.groups, self.policy, selected, self.project, str(self.seed / 'source'), self.collector)
        self.source_mock = Mock(return_value=dict(RawSourceIdentitiesChecked=True, Sources=list(self.project)))
        self.helpers = dict(policy=p, utils=utils, collector=collector, checked=checked, archive=archive, abi=NS(inspect_sources=self.source_mock))
        self.compare = Mock(side_effect=self.twin)
        self.core = NS(_ELF=SyntheticELF, _width=lambda first: 4 if first >> 11 in (29, 30, 31) else 2,
                       _address_form=lambda raw, at: ('ldr', ((at + 4) & ~3) + (struct.unpack_from('<H', raw)[0] & 255) * 4, 0, 0),
                       compare_load_images=self.compare)

    def put(self, path, raw):
        self.raw[str(path)] = raw
        return c.binding(str(path), c.sha(raw))

    def catalog(self, root):
        return {Path(path).relative_to(root).as_posix(): c.sha(raw) for path, raw in self.raw.items()
                if Path(path).is_relative_to(root) and Path(path) != root / 'artifacts.json'}

    def finish(self, group):
        root = group['Root']
        receipt = self.put(root / 'results.json', c.encoded(group['Result']))
        group['Artifacts'] = self.catalog(root)
        manifest = self.put(root / 'artifacts.json', c.encoded(dict(Artifacts=group['Artifacts'])))
        group.update(ReceiptSha256=receipt['Sha256'], ManifestSha256=manifest['Sha256'])

    def build_collector(self):
        native = self.groups['Native']
        recipe = collector.plan(self.native_root, native['Result'], dict(Artifacts=native['Artifacts']))
        source_pins = ((ROOT / c.HELPERS['collector'][0], c.HELPERS['collector'][1]), (ROOT / c.COLLECTOR_CONTRACT[0], c.COLLECTOR_CONTRACT[1]))
        for path, digest in source_pins:
            self.raw[str(path)] = path.read_bytes()
            if c.sha(self.raw[str(path)]) != digest:
                raise ValueError('host collector source pin')
        known = {str(self.native_root / name): c.sha(self.raw[str(self.native_root / name)])
                 for name in ('results.json', 'artifacts.json', collector.TOOL, *(relative for _, relative in collector.ROLES))}
        known.update({str(path): digest for path, digest in source_pins})
        identities = {path: [1, index + 1, 1, len(self.raw[path])] for index, path in enumerate(known)}
        self.authority['CollectorInputIdentities'] = identities
        copies = []
        for index, (path, digest) in enumerate(sorted(known.items(), key=lambda row: Path(row[0]))):
            if path == recipe['Tool']['Path']:
                continue
            target = self.dump_root / ('inputs/%02d-%s' % (index, Path(path).name))
            self.put(target, self.raw[path])
            copies.append(dict(Original=path, Captured=str(target), Sha256=digest))
        commands = []
        for index, (row, image) in enumerate(zip(recipe['Commands'], (self.machine, self.final))):
            row = dict(row, Cwd=str(self.dump_root), Exit=0, TimedOut=False)
            for key, suffix, raw in (('Stdout', 'stdout', image.dis(row['Input'])), ('Stderr', 'stderr', b'')):
                name = 'commands/%03d.%s' % (index, suffix)
                self.put(self.dump_root / name, raw)
                row.update({key: name, key + 'Sha256': c.sha(raw)})
            self.put(self.dump_root / ('commands/%03d.json' % index), c.encoded(row))
            commands.append(row)
        args = dict(native_build=str(self.native_root), native_receipt_sha256=native['ReceiptSha256'],
                    native_artifacts_sha256=native['ManifestSha256'], output_dir=str(self.dump_root))
        argv = [c.COLLECTOR_SCRIPT, '--native-build', args['native_build'], '--native-receipt-sha256', args['native_receipt_sha256'],
                '--native-artifacts-sha256', args['native_artifacts_sha256'], '--output-dir', args['output_dir']]
        report = dict(Status=collector.STATUS, Scope=collector.SCOPE, RequiredCellsSatisfied=0, InspectionCommandsExecuted=2, Error=None,
            InputClosureVerified=True, OutputSealVerified=True, Commands=commands, InputCopies=copies, Tool=recipe['Tool'],
            Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
            Invocation=dict(Interpreter=str(BASE / 'python.exe'), Argv=argv, Arguments=args),
            InputHashes=known, InputPhysicalIdentities=identities, **dict.fromkeys(collector.NONCLAIMS, False))
        self.collector = dict(Root=self.dump_root, Result=report)
        self.finish(self.collector)
        self.collector['Descriptor'] = dict(Build=str(self.dump_root), ReceiptSha256=self.collector['ReceiptSha256'], ArtifactsSha256=self.collector['ManifestSha256'])
        self.authority['Collector'] = self.collector['Descriptor']

    def read(self, path, expected=None):
        self.reads.append(str(path))
        raw = self.raw[str(path)]
        if expected is not None and c.sha(raw) != expected:
            raise ValueError('synthetic watch drift')
        return raw

    def twin(self, ordinary, emitted):
        for side, root in (('Native', self.native_root), ('Reference', self.reference_root)):
            if (ordinary, emitted) == (root / 'ordinary/image.elf', root / 'emit-relocs/image.elf'):
                return copy.deepcopy(self.proofs[side])
        if (ordinary, emitted) == (self.native_root / 'emit-relocs/image.elf', self.selected_root / 'final-supported/image.elf'):
            return copy.deepcopy(self.proofs['Native'])
        raise AssertionError('foreign/cross-side twin comparison')

    def inspect(self):
        return c.inspect(self.plan, self.read, self.core, self.helpers, self.authority)

    def rebind(self, item, raw):
        self.raw[item['Path']] = raw
        item['Sha256'] = c.sha(raw)

    def refresh_native(self):
        self.finish(self.groups['Native'])
        group = self.groups['Native']
        self.captures['Native'].update(ReceiptSha256=group['ReceiptSha256'], ManifestSha256=group['ManifestSha256'])
        self.build_collector()
        self.plan = c.inputs(self.groups, self.policy, self.plan['SelectedFinal'], self.project, str(self.seed / 'source'), self.collector)


class MemoryOutput:
    """Explicit output mock: this is not a SafeOutput filesystem qualification."""
    instances = []

    def __init__(self, path, api, *, phases):
        self.path, self.phases, self.files = path, phases, {}
        self.revoked = False
        self.instances.append(self)

    def put(self, name, raw):
        if name in self.files:
            raise ValueError('duplicate synthetic output')
        self.files[name] = raw

    def verify(self):
        if self.files.get('tamper'):
            raise ValueError('synthetic output drift')

    def seal(self, report):
        self.put('results.json', c.encoded(report))
        self.put('artifacts.json', c.encoded(dict(Artifacts={name: c.sha(raw) for name, raw in self.files.items()})))
        self.verify()

    def revoke(self, report, error):
        self.revoked = True
        report.update(Status='FAIL', Error=str(error), **dict.fromkeys(self.phases, False))
        self.files['results.json'] = c.encoded(report)


class Tests(unittest.TestCase):
    def setUp(self):
        self.f = Corpus()

    def test_reviewed_source_pins_and_no_os_census_adapter(self):
        self.assertEqual((HERE / 'original_census.py').read_bytes(), SOURCE)
        self.assertEqual(c.sha((HERE / 'final_replay.py').read_bytes()), c.BASE_SHA)
        for relative, digest in (*c.HELPERS.values(), c.COLLECTOR_CONTRACT):
            self.assertEqual(c.sha((ROOT / relative).read_bytes()), digest)
        for name, digest in (c.OUTPUT_SOURCE, c.OUTPUT_CONTRACT):
            self.assertEqual(c.sha((HERE / name).read_bytes()), digest)
        self.assertNotIn('port_census', repr(c.HELPERS))

    def test_real_predicates_whole_image_and_separate_twins(self):
        facts = self.f.inspect()
        self.assertEqual([len(row['Definitions']) for row in facts['SourceCohort']], [15, 14, 2])
        self.assertEqual(facts['DefinitionSurface']['PublicFunctions'], 29)
        for key in ('OriginalMachine', 'OriginalFinal'):
            proof = facts[key]
            self.assertGreater(proof['FunctionsAudited'], 29)
            self.assertTrue({'context_common_helper', 'pilot_application'} <= {row['Name'] for row in proof['FunctionEvidence']})
            self.assertTrue(any(row['Owner'] == 'context_common_helper' for row in proof['References']))
            self.assertEqual(proof['Scope'], 'CM3_O2_LTO_SUPPORTED_PORT_POLICY_COMPONENT_ONLY')
            self.assertFalse(proof['FullInstructionSemantics'])
            self.assertFalse(proof['References'][0]['AppliedDestinationValidated'])
        self.assertNotEqual(facts['OwnSideTwins']['Native'], facts['OwnSideTwins']['Reference'])
        self.assertEqual(self.f.compare.call_count, 3)
        self.assertTrue(facts['SameEmittedFinalBytes'])
        self.assertTrue(all(facts[key] is False for key in c.NOCLAIMS))
        self.assertEqual(set(self.f.reads), {row['Path'] for row in c.records(self.f.plan)})
        self.f.source_mock.assert_called_once_with({name: self.f.raw[row['Path']] for name, row in self.f.project.items()})

    def test_all_inputs_preflight_before_any_predicate(self):
        item = c.records(self.f.plan)[-1]
        self.f.raw[item['Path']] += b'drift'
        with self.assertRaisesRegex(ValueError, 'drift'):
            self.f.inspect()
        self.f.source_mock.assert_not_called()
        self.f.compare.assert_not_called()

    def test_nm_root_paths_not_seed_lookalikes(self):
        for key in ('Journal', 'Stdout', 'Stderr'):
            f = Corpus()
            row = f.plan['Definitions'][0]['Files'][key]
            raw = f.raw[row['Path']]
            row.update(f.put(f.seed / 'input-bytes' / Path(row['Path']).name, raw))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'actual root Native'):
                f.inspect()

    def test_nm_exact_clean_journal_and_original_stream(self):
        mutations = dict(Exit=True, TimedOut=0, Seconds=True, StdoutCaptured=1, StderrCaptured=False,
                         Status='FAIL', ClosingErrors=None, JournalErrors=None, Cwd=str(self.f.seed), Argv=['lookalike'])
        for key, value in mutations.items():
            f = Corpus()
            row = f.plan['Definitions'][0]
            command = copy.deepcopy(f.groups['Native']['Result']['Commands'][22])
            command[key] = value
            f.groups['Native']['Result']['Commands'][22] = command
            f.rebind(row['Files']['Journal'], c.encoded(command))
            f.refresh_native()
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'clean original NM'):
                f.inspect()
        row = self.f.plan['Definitions'][0]
        self.f.rebind(row['Files']['Stdout'], b'foreign T 0\n')
        with self.assertRaisesRegex(ValueError, 'stdout owns'):
            self.f.inspect()

    def test_journal_errors_clean_absence_or_exact_empty_list(self):
        for value in ([], None, False, 0, '', {}, ['bad']):
            f = Corpus()
            command = f.groups['Native']['Result']['Commands'][22]
            command['JournalErrors'] = value
            f.rebind(f.plan['Definitions'][0]['Files']['Journal'], c.encoded(command))
            f.refresh_native()
            with self.subTest(value=value):
                if type(value) is list and value == []:
                    f.inspect()
                else:
                    with self.assertRaisesRegex(ValueError, 'clean original NM'):
                        f.inspect()

    def test_raw_nm_surface_rejects_weak_fallback_and_foreign_definition(self):
        for role, old, new in (('boot', b' W 0', b' T 0'), ('exception', b' T 0', b' W 0'), ('runtime', b' D 0', b' T 0')):
            raw = definition_bytes()
            raw[role] = raw[role].replace(old, new, 1)
            with self.subTest(role=role), self.assertRaises(p.Rejected):
                p.inspect_ir_definitions({key: utils.parse_ir_definitions(value) for key, value in raw.items()})
        for raw in (b'bad', b'bad T 0\0\n', b'bad T 0\nunknown row\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                utils.parse_ir_definitions(raw)

    def test_real_archive_payload_join_rejects_changed_member(self):
        payloads = [self.f.raw[item['Path']] for item in self.f.plan['OriginalObjects']]
        payloads[4] += b'foreign'
        self.f.rebind(self.f.plan['OriginalArchive'], raw_archive(payloads))
        with self.assertRaisesRegex(ValueError, 'raw archive payload'):
            self.f.inspect()

    def test_real_source_predicate_rejects_synthetic_bytes_at_canonical_pins(self):
        abi = pinned('abi')
        hashes = abi.source_hashes()
        self.assertEqual(len(hashes), 18)
        with self.assertRaisesRegex(abi.Rejected, 'raw source identity mismatch'):
            abi.inspect_sources({name: b'synthetic bytes are not the pinned source' for name, _ in hashes})

    def test_selected_raw_bytes_required_even_when_twin_mock_says_identical(self):
        self.f.rebind(self.f.plan['SelectedFinal'], self.f.final.data + b'changed')
        selected = self.f.plan['SelectedFinal']
        self.f.rebind(self.f.plan['SelectedReceipt'], c.encoded(dict(FinalLink=selected)))
        self.f.rebind(self.f.plan['SelectedManifest'], c.encoded(dict(Artifacts={'final-supported/image.elf': selected['Sha256']})))
        with self.assertRaisesRegex(ValueError, 'final byte equality'):
            self.f.inspect()
        self.f.compare.assert_not_called()

    def test_both_own_side_saved_load_records_recomputed(self):
        for side in ('Native', 'Reference'):
            f = Corpus()
            f.rebind(f.plan['Sides'][side]['LoadImages'], c.encoded(dict(Identical=True, Geometry='foreign')))
            with self.subTest(side=side), self.assertRaisesRegex(ValueError, 'saved load-image'):
                f.inspect()

    def test_generic_common_application_and_rel_violations_not_filtered(self):
        surface = p.inspect_ir_definitions({role: utils.parse_ir_definitions(raw) for role, raw in definition_bytes().items()})
        for final in (False, True):
            for change in ('common-vmov', 'application-vmov', 'common-rel', 'missing-application', 'extra-row', 'common-padding'):
                image = SyntheticELF(final=final)
                path = BASE / 'synthetic.elf'
                if change in ('common-vmov', 'application-vmov'):
                    section = 2 if change == 'common-vmov' else 3
                    key = next(key for key in image.instructions if key[0] == section)
                    _, _, raw = image.instructions[key]
                    image.instructions[key] = ('vmov', 's0, r0', raw)
                elif change == 'common-rel':
                    image.relocations[2, 0] = 999, image.symbols[0]
                elif change == 'missing-application':
                    image.instructions = {key: value for key, value in image.instructions.items() if key[0] != 3}
                elif change == 'common-padding':
                    image.symbols = [row for row in image.symbols if row['name'] != 'context_common_helper']
                dis = image.dis(path)
                if change == 'extra-row':
                    dis += b' fffffff0: bf00 nop\n'
                with self.subTest(final=final, change=change), self.assertRaises(p.Rejected):
                    if final:
                        p.inspect_final(image, self.f.core, dis, surface)
                    else:
                        p.inspect_lowered(image, self.f.core, dis, surface, whole_image=True)

    def test_mapped_pool_bytes_censused_without_instruction_semantics_claim(self):
        surface = p.inspect_ir_definitions({role: utils.parse_ir_definitions(raw) for role, raw in definition_bytes().items()})
        for final in (False, True):
            image = SyntheticELF(final=final, pool=True)
            scan = (lambda raw: p.inspect_final(image, self.f.core, raw, surface)) if final else (
                lambda raw: p.inspect_lowered(image, self.f.core, raw, surface, whole_image=True))
            dis = image.dis(BASE / 'pool.elf')
            proof = scan(dis)
            self.assertEqual(proof['ExecutableMappedDataBytes'], 4)
            self.assertEqual(len(proof['UnownedMappedPools']), 1)
            self.assertFalse(proof['FullInstructionSemantics'])
            with self.subTest(final=final), self.assertRaises(p.Rejected):
                scan(dis.replace(b'.word', b'nop'))

    def test_pipeline_propagates_generic_nonport_rejection(self):
        f = self.f
        key = next(key for key in f.machine.instructions if key[0] == 3)
        f.machine.instructions[key] = ('vmov', 's0, r0', f.machine.instructions[key][2])
        f.build_collector()
        f.plan = c.inputs(f.groups, f.policy, f.plan['SelectedFinal'], f.project, str(f.seed / 'source'), f.collector)
        with self.assertRaisesRegex(p.Rejected, 'forbidden extended-register mnemonic'):
            f.inspect()
        f.compare.assert_not_called()

    def test_vector_allocation_file_backing_and_unique_load_coverage(self):
        for change in ('weak', 'unallocated', 'nobits', 'executable', 'no-load', 'two-loads', 'unreadable', 'short-file', 'offset', 'bool', 'entry', 'pointer'):
            image = SyntheticELF(final=True)
            vector = next(row for row in image.symbols if row['name'] == 'pilot_vectors')
            header, owner = image.sections[5].header, image.loads[-1]
            if change == 'weak': vector['binding'] = 'STB_WEAK'
            elif change == 'unallocated': header.sh_flags = 0
            elif change == 'nobits': header.sh_type = 'SHT_NOBITS'
            elif change == 'executable': header.sh_flags = 6
            elif change == 'no-load': image.loads.pop()
            elif change == 'two-loads': image.loads.append(copy.deepcopy(owner))
            elif change == 'unreadable': owner['Flags'] = 1
            elif change == 'short-file': owner['FileSize'] = 1023
            elif change == 'offset': owner['Offset'] += 1
            elif change == 'bool': owner['MemorySize'] = True
            elif change == 'entry': image.elf.header.e_entry ^= 2
            else:
                raw = bytearray(image.data)
                struct.pack_into('<I', raw, header.sh_offset + 44, 0)
                image.data = bytes(raw)
            with self.subTest(change=change), self.assertRaises(ValueError):
                c.vector_load_binding(image, p)

    def test_collector_schema_commands_copies_and_actual_input_binding(self):
        f = self.f
        raw = copy.deepcopy(f.raw)
        report_path = str(f.dump_root / 'results.json')
        original = c.parsed(raw[report_path])
        for change in ('invented-closing', 'tool-argv', 'zero-elision', 'exit-bool', 'copy', 'identity-bool', 'input-hash', 'launch-argv'):
            data, report = copy.deepcopy(f.raw), copy.deepcopy(original)
            if change == 'invented-closing': report['ClosingFilesVerified'] = 7
            elif change == 'tool-argv': report['Commands'][0]['Argv'].remove('-z')
            elif change == 'zero-elision': data[str(f.dump_root / 'commands/000.stdout')] += b' ...\n'
            elif change == 'exit-bool': report['Commands'][0]['Exit'] = False
            elif change == 'copy': report['InputCopies'].pop()
            elif change == 'identity-bool': next(iter(report['InputPhysicalIdentities'].values()))[0] = True
            elif change == 'input-hash': report['InputHashes'][str(f.native_root / 'results.json')] = 'A' * 64
            else: report['Invocation']['Argv'][0] = 'lookalike/census_dumps.py'
            data[report_path] = c.encoded(report)
            with self.subTest(change=change), self.assertRaises(ValueError):
                c.collector_facts(f.plan, data, f.groups['Native']['Result'], dict(Artifacts=f.groups['Native']['Artifacts']), f.authority, collector)

    def test_strict_json_and_input_record_aliases(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                c.parsed(raw)
        plan = copy.deepcopy(self.f.plan)
        plan['ProjectSources']['conflict'] = dict(plan['Machine'], Sha256='A' * 64)
        with self.assertRaisesRegex(ValueError, 'shared input hash'):
            c.records(plan)

    def harness(self):
        f = self.f
        buffers = {}
        for path in (HERE / 'original_census.py', HERE / 'ORIGINAL_CENSUS_CONTRACT.md'):
            buffers[path] = path.read_bytes()
        inventory = c.records(f.plan)
        hashes = {Path(row['Path']): row['Sha256'] for row in inventory}
        hashes.update({path: c.sha(raw) for path, raw in buffers.items()})
        identities = {path: (1, index + 1, 1, len(buffers[path] if path in buffers else f.raw[str(path)])) for index, path in enumerate(hashes)}
        for path, raw in buffers.items(): f.raw[str(path)] = raw
        watch = NS(read=f.read, hashes=hashes)
        close = Mock()
        admitted = NS(buffers=buffers, close=close, outer_watch=NS(identities=identities))
        suite = NS(output=BASE / 'Output', api=NS(), watch=watch, admitted=admitted)
        graph = NS(load=lambda name, path: f.helpers[next(key for key, (relative, _) in c.HELPERS.items() if ROOT / relative == path)], executed=[])

        @contextlib.contextmanager
        def immutable(suite_arg, paths):
            self.assertIs(suite_arg, suite)
            self.assertEqual(set(paths), {Path(row['Path']) for row in inventory} - set(buffers))
            yield f.core, graph

        replay = NS(immutable_text=lambda *args, **kwargs: None, require_physical_closure=Mock())
        prepared = (replay, suite, dict(links=NS(immutable_reader=immutable)), f.policy, f.groups, f.collector, f.plan, f.authority, MemoryOutput)
        return prepared

    def test_run_real_inspect_detached_report_and_mock_boundaries(self):
        prepared = self.harness()
        def callback(report):
            report['CensusFacts']['SameEmittedFinalBytes'] = False
        with patch.object(c, 'prepare', return_value=prepared) as admission, patch('subprocess.Popen', side_effect=AssertionError('no native tools')):
            report = c.run(argparse.Namespace(output_dir=str(BASE / 'Output')), completed=callback)
        admission.assert_called_once()
        self.assertEqual(report['Status'], c.PASS)
        self.assertTrue(report['CensusFacts']['SameEmittedFinalBytes'])
        self.assertEqual(report['NativeCommandsExecuted'], 0)
        self.assertEqual(report['RequiredCellsSatisfied'], 0)
        self.assertEqual(MemoryOutput.instances[-1].phases, c.PHASES)
        self.assertFalse(MemoryOutput.instances[-1].revoked)
        prepared[0].require_physical_closure.assert_called()

    def test_callback_failure_revokes_only_census_phases(self):
        prepared = self.harness()
        def callback(report):
            raise ValueError('late callback failure')
        with patch.object(c, 'prepare', return_value=prepared), self.assertRaisesRegex(ValueError, 'late callback'):
            c.run(argparse.Namespace(), completed=callback)
        output = MemoryOutput.instances[-1]
        self.assertTrue(output.revoked)
        report = c.parsed(output.files['results.json'])
        self.assertEqual(report['Status'], 'FAIL')
        self.assertTrue(all(report[key] is False for key in c.PHASES))
        self.assertEqual(set(report), set(c.literals()) | set(c.EVIDENCE))

    def test_late_closure_and_output_failures_revoke(self):
        for cause in ('closure', 'output', 'callback-return'):
            self.f = Corpus()
            prepared = self.harness()
            def callback(report):
                if cause == 'closure':
                    prepared[1].admitted.close.side_effect = ValueError('late closure drift')
                elif cause == 'output':
                    MemoryOutput.instances[-1].files['tamper'] = b'output drift'
                else:
                    return True
            with self.subTest(cause=cause), patch.object(c, 'prepare', return_value=prepared), self.assertRaises(ValueError):
                c.run(argparse.Namespace(), completed=callback)
            self.assertTrue(MemoryOutput.instances[-1].revoked)

    def test_guard_pin_rejects_before_full_admission(self):
        with patch.object(c, 'OUTPUT_SOURCE', (c.OUTPUT_SOURCE[0], '0' * 64)), patch.object(c, 'load') as loader:
            with self.assertRaisesRegex(ValueError, 'pinned independent safe output guard'):
                c.prepare(argparse.Namespace())
            loader.assert_not_called()

    def test_main_blocks_native_launch_even_with_mocked_run(self):
        argv = []
        for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
                     'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory', 'inventory-receipt-sha256',
                     'inventory-artifacts-sha256', 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256',
                     'dumps-build', 'dumps-receipt-sha256', 'dumps-artifacts-sha256', 'output-dir'):
            argv.extend(['--' + name, 'synthetic'])
        def attempted_launch(*args, **kwargs):
            import subprocess
            subprocess.Popen(['must-not-run'])
        errors = io.StringIO()
        with patch.object(c, 'run', side_effect=attempted_launch), contextlib.redirect_stderr(errors):
            self.assertEqual(c.main(argv), 1)
        self.assertIn('cannot execute native tools', errors.getvalue())

    def test_report_literal_types_and_detached_evidence_rejected(self):
        prepared = self.harness()
        with patch.object(c, 'prepare', return_value=prepared):
            report = c.run(argparse.Namespace())
        expected = {key: copy.deepcopy(report[key]) for key in c.EVIDENCE}
        for key, value in (('NativeCommandsExecuted', False), ('RequiredCellsSatisfied', True), ('SameEmittedFinalBytes', 1), ('Qualification', 0)):
            bad = copy.deepcopy(report)
            bad[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.require_report(bad, expected, self.f.authority)
        for identity in ([True, 1, 1, 10], [1, 2, 0, 10], [1, 2, 1], [1, 2, 1, -1]):
            bad = copy.deepcopy(report)
            bad['InputPhysicalIdentities'][next(iter(bad['InputHashes']))] = identity
            matching = {key: copy.deepcopy(bad[key]) for key in c.EVIDENCE}
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                c.require_report(bad, matching, self.f.authority)

    def test_prepare_calls_only_pinned_final_admission_not_provider_replay(self):
        f = self.f
        prepared = self.harness()
        suite = prepared[1]
        suite.base = f.seed
        suite.bundle = dict(Artifacts={'source/' + name: row['Sha256'] for name, row in f.project.items()})
        suite.admitted.groups = f.groups
        for path in (HERE / c.OUTPUT_SOURCE[0], HERE / c.OUTPUT_CONTRACT[0], *(ROOT / relative for relative, _ in c.HELPERS.values()), ROOT / c.COLLECTOR_CONTRACT[0]):
            f.raw[str(path)] = path.read_bytes()
        captures = {side: dict(Root=str(group['Root']), Result=group['Result'], ReceiptSha256=group['ReceiptSha256'], ManifestSha256=group['ManifestSha256'])
                    for side, group in f.groups.items()}
        replay = NS(prepare=Mock(return_value=(suite, {}, None, None, f.policy, captures, dict(Native=dict(Final=f.plan['SelectedFinal'])))),
                    run=Mock(side_effect=AssertionError('no replay run/verdict')))
        outer = suite.admitted.outer_watch
        outer.hashes = {}
        for path in f.collector['Result']['InputHashes']:
            outer.identities[Path(path)] = tuple(f.authority['CollectorInputIdentities'][path])
        suite.admitted.replay_api = NS(checked_path=lambda value, **kwargs: Path(value), digest=lambda value: value,
                                     Admission=lambda watch: NS(bundle=lambda descriptor, **kwargs: f.collector))
        args = argparse.Namespace(dumps_build=str(f.dump_root), dumps_receipt_sha256=f.collector['ReceiptSha256'], dumps_artifacts_sha256=f.collector['ManifestSha256'])
        original = c.load
        def loader(name, path, raw):
            if path == HERE / 'final_replay.py':
                self.assertEqual(c.sha(raw), c.BASE_SHA)
                return replay
            # Real pinned guard import, never its prepare/run or filesystem output.
            return original(name, path, raw)
        with patch.object(c, 'load', side_effect=loader), patch('subprocess.Popen', side_effect=AssertionError('no native')):
            result = c.prepare(args)
        replay.prepare.assert_called_once_with(args)
        replay.run.assert_not_called()
        authority = result[-2]
        for side, capture in captures.items():
            self.assertIs(type(authority['Captures'][side]['Root']), str)
            self.assertEqual(authority['Captures'][side]['Root'], capture['Root'])
        self.assertEqual(json.loads(c.encoded(authority)), authority)
        self.assertEqual(result[-1].__name__, 'OwnedOutput')
        self.assertEqual(result[-2]['CollectorInputIdentities'], f.authority['CollectorInputIdentities'])
        self.assertIn(HERE / c.OUTPUT_SOURCE[0], suite.admitted.buffers)


if __name__ == '__main__':
    unittest.main()
