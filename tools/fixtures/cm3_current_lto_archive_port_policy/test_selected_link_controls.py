"""Retained synthetic selected-route controls; no admission or native tools."""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'selected_link_controls.py'
CONTRACT = HERE / 'SELECTED_LINK_CONTROLS_CONTRACT.md'
API_FILE = ROOT / 'tools/freeze_replay.py'
API_PIN = '142BDDE647122DB2D66EF66E4C44A33ECEAA9292FFE304EF3C7CBCC740283275'
FILES = {
    'utility': ('cm0_final_cell/controls.py', '9FA3297C5C1D3861F8B422977E876D40B0F6D7275AA4431B0AC579AECB777C9A'),
    'recovery': ('cm3_lto_abi_controls/controls.py', '7984A228966FC17641BD83D23486DB7E50BC2B7E5BC12D70A712F6E83800F14F'),
    'policy_controls': ('cm3_current_lto_archive_port_policy/controls.py', '33C28C5FD30F3AA383C22987F58D26E8559370A278C080ACD60FEAE3FBF98CAD'),
    'links': ('cm3_current_lto_archive_links/controls.py', '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'archive_base': ('cm3_current_lto_archive_links/archive.py', 'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'archive_parser': ('cm3_lto_archive/probe.py', 'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'payloads': ('cm3_current_lto_archive_port_policy/archive.py', 'DFB492388ADA588A5A9A1279B5EEFF0395468E38C1817EB5E360FCA47AFA6216'),
    'archive_fixture': ('cm3_current_lto_archive_links/test_archive.py', '380DC34E0D9707009E03843D60CCD3050F604BCFFC27CED6225C9D1D917A0539'),
    'diagnostic_core': ('cm3_lto_abi_controls/diagnostics.py', '0A1CD4EB14172C3E3FF1E5B05A733C7837404E7DD95C8D6953323EB26FEA250C'),
    'diagnostics': ('cm3_current_lto_archive_links/diagnostics.py', 'C64511A60E184DC1EFFF7FAA316C3E3FE5C9A2C36A3E45EC8391C0971CA3E9F9'),
    'plan': ('ordinary_final_cell/controls.py', '10F8203B7AA24502BDCA2274DA8C5B7A8763EF7630E8FE8350C64AC50699F18A'),
    'slim': ('cm3_current_lto_archive_port_policy/slim_ir.py', '35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3'),
    'elf_fixture': ('cm3_current_lto_archive_port_policy/test_slim_ir.py', 'E002760DD6CB268F15084122B7F37A0132BB4D9EE706751AE0C3836A12A51965'),
    'transport': ('cm3_lto_transport/probe.py', 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626')}
NAMES = ('stale-nvic-expectation', 'stale-storage-application', 'stale-reverse-anchor', 'duplicate-svc', 'duplicate-pendsv')
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
V1 = 'fiber_internal_runtime_port_abi_v1_anchor'
V2 = 'fiber_internal_runtime_port_abi_v2_anchor'
PRIVATE = 'fiber_port_context_cohort_armv7m_g4_test'
MISSING = (PRIVATE.replace('_g4_', '_g5_'), 'fiber_port_storage_cohort_arm_cm3_v999_r0', V1, 'SVC_Handler', 'PendSV_Handler')
RAW = ('-finstrument-functions', '-fstack-protector-all', '-fprofile-arcs', '-ftest-coverage',
    '-fsanitize=undefined', '-fsanitize-coverage=trace-pc')
COUNTER = ('-fno-instrument-functions', '-fno-stack-protector', '-fno-profile-arcs',
    '-fno-test-coverage', '-fno-sanitize=all', '-fno-sanitize-coverage=trace-pc', '-mgeneral-regs-only')
PREFIX = ('-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto', '-flto-partition=one',
    '-save-temps=obj', '-v', '-nostdlib', '-Wl,-plugin-opt=-save-temps',
    '-Wl,--gc-sections,--no-undefined,--fatal-warnings,--build-id=none,-z,noexecstack', '-T')
INPUTS, MODULES, EVENTS, TRACES = {}, {}, [], []
subject = OUTPUT = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


class MemoryWatch:
    """Synthetic immutable byte ownership; no real file/stat admission."""
    def __init__(self, data):
        self.data, self.hashes, self.identities = dict(data), {}, {}

    def read(self, path, digest=None):
        path = Path(path); raw = self.data[path]; actual = sha(raw)
        if digest is not None and digest != actual: raise ValueError('synthetic watch: digest drift')
        if path in self.hashes and self.hashes[path] != actual: raise ValueError('synthetic watch: enrolled bytes drift')
        self.hashes[path] = actual
        self.identities[path] = (1, len(self.identities) + 1, 1, len(raw))
        return raw

    def close(self):
        for path, digest in list(self.hashes.items()): self.read(path, digest)


def model():
    base = OUTPUT / 'invented-paths-not-real-captures'
    native_root, seed, selected_root, out = (base / name for name in ('native', 'seed', 'selected', 'new-output'))
    compiler = str(base / 'tools/arm-none-eabi-gcc.exe')
    old = [b'invented-original-payload-' + bytes([index]) for index in range(9)]
    selected = old[:3] + [b'invented-selected-payload-' + bytes([index]) for index in (3, 4, 5)]
    rows = [dict(Source=str(seed / 'source' / ('provider%d.c' % i)), SourceSha256=sha(b'source' + bytes([i])),
        Object=str(native_root / 'objects' / ('%02d.o' % i)), ObjectSha256=sha(raw)) for i, raw in enumerate(old)]
    entries = MODULES['archive_fixture'].symbols() + [('SVC_Handler', 3), ('PendSV_Handler', 3), (PRIVATE, 3)]
    before = MODULES['archive_fixture'].archive(old[:6], entries=entries)
    after = MODULES['archive_fixture'].archive(selected, entries=entries)
    a0, a1 = native_root / 'libcm3_context.a', selected_root / 'selected-archive/libcm3_context.a'
    data = {Path(row['Object']): raw for row, raw in zip(rows, old)}
    data.update({a0: before.raw, a1: after.raw})
    native = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Sources=rows,
        SeedBuild=str(seed), CapturedCompiler=compiler, Archive=dict(Path=str(a0), Sha256=sha(before.raw)),
        Links=[dict(Path=str(native_root / 'ordinary/image.elf'), Map=str(native_root / 'ordinary/image.map'))])
    original = [compiler, *PREFIX, str(seed / 'source/tools/fixtures/classic_final_image/link.ld'),
        *(rows[i]['Object'] for i in (8, 7, 6)), str(a0), '-Wl,-Map=' + native['Links'][0]['Map'], '-o', native['Links'][0]['Path']]
    native['Commands'] = [dict(Label='link ordinary', Argv=original)]
    copies, compilations, artifacts = [], [], {}
    for index, name in enumerate(MEMBERS):
        path = selected_root / 'selected-archive/members' / name
        data[path] = selected[index]
        copies.append(dict(Name=name, Path=str(path), Sha256=sha(data[path])))
        artifacts[path.relative_to(selected_root).as_posix()] = sha(data[path])
        if index >= 3:
            obj = selected_root / 'compilations' / ('selected-%d.o' % index)
            data[obj] = selected[index]
            compilations.append(dict(Object=str(obj), ObjectSha256=sha(data[obj])))
    evidence = MODULES['payloads'].inspect_replacement(before.raw, after.raw, old[:6], selected[3:],
        parse_archive=MODULES['archive_parser'].archive_records, checked_archive=MODULES['archive_base']._checked_archive)
    final, link_map = selected_root / 'final-supported/image.elf', selected_root / 'final-supported/image.map'
    data[final], data[link_map] = b'invented selected final, not ELF', b'invented selected map'
    inputs = [dict(Path=rows[i]['Object'], Sha256=rows[i]['ObjectSha256']) for i in (8, 7, 6)] + [dict(Path=str(a1), Sha256=sha(after.raw))]
    argv = [compiler, *PREFIX, str(seed / 'source/tools/fixtures/classic_final_image/link.ld'),
        '-Wl,--emit-relocs', *RAW, *COUNTER, *(row['Path'] for row in inputs), '-Wl,-Map=' + str(link_map), '-o', str(final)]
    report = dict(PositiveSources=copy.deepcopy(rows), Compilations=compilations,
        SelectedArchive=dict(Path=str(a1), Sha256=sha(after.raw), Members=copies, Evidence=evidence),
        FinalLink=dict(Path=str(final), Map=str(link_map), Sha256=sha(data[final]), MapSha256=sha(data[link_map]), Argv=argv, ConsumedInputs=inputs),
        Commands=[{} for _ in range(34)] + [dict(Argv=copy.deepcopy(argv))])
    for path in (a1, final, link_map): artifacts[path.relative_to(selected_root).as_posix()] = sha(data[path])
    bundle = dict(Root=selected_root, Result=report, Artifacts=artifacts, Nested=[],
        Descriptor=dict(Build=str(selected_root), ReceiptSha256=sha(b'policy receipt'), ArtifactsSha256=sha(b'policy manifest')))
    watch = MemoryWatch(data)
    suite = NS(result=native, objects=[Path(row['Object']) for row in rows], sources=rows, watch=watch)
    route = subject.derive_route(native, bundle, MODULES['policy_controls'], MODULES['links'])
    authority = subject.archive_authority(suite, bundle, MODULES)
    return NS(native=native, bundle=bundle, suite=suite, watch=watch, out=out, route=route, authority=authority,
        old=old, selected=selected, entries=entries, before=before, after=after)


def command_row(label, index, output, argv=None):
    failure = label in ['link ' + name for name in NAMES]
    return dict(Label=label, Argv=argv or ['invented-tool', label], Cwd=str(output), State='TERMINAL',
        Status='EXPECTED-NONZERO' if failure else 'PASS', Exit=int(failure), ExpectedExit=int(failure), TimedOut=False,
        Stdout='commands/%03d.stdout' % index, Stderr='commands/%03d.stderr' % index,
        StdoutSha256=sha(b''), StderrSha256=sha(b'invented rejection' if failure else b''))


def terminal(item=None):
    item = item or model(); route, authority, out = item.route, item.authority, item.out
    commands = [command_row(label, i, out) for i, label in enumerate(subject.labels())]
    own_positive, own_map = out / 'links/positive/image.elf', out / 'links/positive/image.map'
    commands[0]['Argv'] = subject.link_arguments(route, [row['Path'] for row in route['Inputs']], own_positive, own_map)
    handler = dict(Archive=copy.deepcopy(authority['Archive']), Member=copy.deepcopy(authority['Members'][3]),
        StrongDefinitions=[dict(Name=name, Kind='T') for name in ('SVC_Handler', 'PendSV_Handler')])
    controls, compilations = [], []
    for i, name in enumerate(NAMES):
        obj = str(out / 'compilations' / name / 'control.o')
        compilation = dict(TemplateIndex=(6, 7, 1, 3, 3)[i], Object=obj, ObjectSha256=sha(name.encode('ascii')), CompileDependenciesVerified=True)
        inputs = copy.deepcopy(route['Inputs'])
        classification = dict(ClosedGrammarValidated=True)
        row = dict(Name=name, Expected=MISSING[i], Compilation=compilation,
            SlimIR=dict(SlimIR=True, Object=obj, ObjectSha256=compilation['ObjectSha256']),
            Status='INTENDED-LINK-REJECTION-PASS', FinalImageAbsent=True, Classification=classification)
        if i < 2: inputs[2 if i == 0 else 1] = dict(Path=obj, Sha256=compilation['ObjectSha256'])
        elif i == 2:
            replacement = dict(Path=str(out / 'selected-reverse-archive/libcm3_context.a'), Sha256=sha(b'changed selected archive'),
                ParentArchive=copy.deepcopy(authority['Archive']), ReplacementValidated=True,
                Evidence=dict(OnlyRuntimeStatePayloadChanged=True, IndexAnchorSubstitutionChecked=True,
                    OtherIndexRowsIdentical=True, ChangedPayloadSha256=compilation['ObjectSha256']))
            row['ReplacementArchive'] = replacement
            inputs[-1] = dict(Path=replacement['Path'], Sha256=replacement['Sha256'])
        else:
            inputs.append(dict(Path=obj, Sha256=compilation['ObjectSha256']))
            row['ArchiveProviderAuthority'] = copy.deepcopy(handler)
        if i < 3:
            classification.update(Classification='INTENDED-LTO-UNDEFINED', MissingSymbols=[MISSING[i]], MachinePathCallerBound=True)
            row['DiagnosticMachine'] = dict(Kind='ACTUAL_SAVED_ARM_ELF32_REL')
        else:
            classification.update(Classification='INTENDED-ARCHIVE-LTO-DUPLICATE', DuplicateSymbols=[MISSING[i]],
                DeclaredArchive=authority['Archive']['Path'], OriginalMember=MEMBERS[3], AddedObject=obj,
                OriginalMemberBasenameDiagnostic=True, ArchiveOwnershipProven=False)
        elf, link_map = out / 'links' / name / 'image.elf', out / 'links' / name / 'image.map'
        index = subject.labels().index('link ' + name)
        commands[index]['Argv'] = subject.link_arguments(route, [entry['Path'] for entry in inputs], elf, link_map)
        row.update(ConsumedInputs=inputs, LinkCommandIndex=index, FinalPath=str(elf), MapPath=str(link_map))
        controls.append(row); compilations.append(copy.deepcopy(compilation))
    original, captured = str(SUBJECT), str(out / 'sources/subject.py')
    hashes = {original: sha(INPUTS[SUBJECT]), captured: sha(INPUTS[SUBJECT])}
    expected = dict(Invocation=dict(OutputDir=str(out)), NativeAuthority=dict(Root=str(item.before.offsets)),
        PolicyAuthority=dict(Root=str(item.bundle['Root'])), Route=copy.deepcopy(route), SelectedArchiveAuthority=copy.deepcopy(authority),
        SelectedHandlerAuthority=handler, SelectedBootAuthority=dict(Member=copy.deepcopy(authority['Members'][4]), ExpectedImport=V1),
        PositiveAuthority=dict(Path=str(own_positive), Map=dict(Path=str(own_map), Sha256=sha(b'map')),
            LoadImageComparison=dict(Identical=True), ExtractionRows=[dict(Member=name) for name in MEMBERS],
            ComparedWith=copy.deepcopy(route['CapturedFinal']), ConsumedInputs=copy.deepcopy(route['Inputs'])),
        Controls=controls, Compilations=compilations, CapturedSources=[dict(Original=original, Captured=captured, Sha256=sha(INPUTS[SUBJECT]))],
        Commands=commands, CommandsSha256=sha(encoded(commands)), InputHashes=hashes,
        InputPhysicalIdentities={path: [1, index, 1, 100] for index, path in enumerate(hashes)}, ClosingFilesVerified=len(hashes))
    report = copy.deepcopy(subject.LITERALS)
    report.update(dict.fromkeys(subject.PHASES, True)); report.update(dict.fromkeys(subject.NONCLAIMS, False))
    report.update(copy.deepcopy(expected))
    return report, expected


def filesystem_suite(name):
    """Real scratch filesystem; startup/admission are synthetic, not Native9."""
    scratch = OUTPUT / 'filesystem' / name
    scratch.mkdir(parents=True, exist_ok=False)
    class Base(MODULES['utility'].Suite):
        def __init__(self):
            self.output, self.api = scratch / 'output', MODULES['replay_api']
            self.watch = self.api.Closure()
            self.modules, self.admitted = dict(recovery=MODULES['recovery']), NS(buffers={})
            self.commands, self.expected, self.identities = [], {}, {}
            self._started = self._finished = False
            self.report = copy.deepcopy(subject.LITERALS)
            self.report.update(dict.fromkeys(subject.PHASES, True), CapturedSources=[])

        def start(self):
            self.api.checked_path(self.output, fresh=True)
            self.output.mkdir(exist_ok=False)
            self._started = True
            info = self.output.stat()
            self.output_identity = info.st_dev, info.st_ino
            self._save('commands.json', self.commands)
            self._save('results.json', self.report)
            return self
    suite = subject.suite_type(Base)()
    suite.start()
    return suite, scratch


class Tests(unittest.TestCase):
    def reject(self, action, name, pattern='.'):
        with self.assertRaisesRegex(ValueError, pattern) as raised: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=name, Error=str(raised.exception)))

    def test_source_pins_exact_bootstrap_and_review_gate(self):
        self.assertEqual(sha(INPUTS[API_FILE]), API_PIN)
        self.assertEqual(MODULES['replay_api'].__executed_source_bytes__, INPUTS[API_FILE])
        for key, (relative, pin) in FILES.items():
            path = ROOT / 'tools/fixtures' / relative
            self.assertEqual(sha(INPUTS[path]), pin)
            self.assertEqual(MODULES[key].__executed_source_bytes__, INPUTS[path])
        self.assertEqual(subject.CONTROLS, NAMES); self.assertEqual(subject.MEMBERS, MEMBERS)
        loader = Mock(return_value=NS(main=Mock(return_value=29)))
        with patch.object(subject, 'load', loader): self.assertEqual(subject.bootstrap(), 29)
        self.assertEqual(loader.call_args.args[1:], (SUBJECT, INPUTS[SUBJECT]))
        loader.return_value.main.assert_called_once_with()
        own = Path(__file__).resolve(); loader = Mock(return_value=NS(main=Mock(return_value=31)))
        with patch.dict(bootstrap.__globals__, inject=loader): self.assertEqual(bootstrap(), 31)
        self.assertEqual(loader.call_args.args[1:], (own, INPUTS[own]))
        argv = []
        for key in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
                'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory', 'inventory-receipt-sha256',
                'inventory-artifacts-sha256', 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256', 'output-dir'):
            argv += ['--' + key, 'invented']
        with patch.object(subject, 'prepare') as prepare: self.assertEqual(subject.main(argv), 1)
        prepare.assert_not_called()

    def test_selected_recipe_exact_global_flags_and_only_verbose_delta(self):
        item = model(); route = item.route
        self.assertEqual(route['OriginalArgv'], item.bundle['Result']['FinalLink']['Argv'])
        position = route['OriginalArgv'].index(item.native['Sources'][8]['Object'])
        self.assertEqual(route['OriginalArgv'][position - 14:position], ['-Wl,--emit-relocs', *RAW, *COUNTER])
        self.assertEqual(route['DiagnosticDelta'], [dict(Removed='-v', Count=1, Reason='CLOSED_LINK_DIAGNOSTIC_GRAMMAR_ONLY')])
        self.assertEqual(route['DiagnosticArgv'], [value for value in route['OriginalArgv'] if value != '-v'])
        self.assertEqual([row['Path'] for row in route['Inputs']], [item.native['Sources'][i]['Object'] for i in (8, 7, 6)] + [item.authority['Archive']['Path']])
        for name, edit in (('selected argv drift', lambda b: b['Result']['FinalLink']['Argv'].insert(1, '-specs=bad')),
                ('command drift', lambda b: b['Result']['Commands'][34]['Argv'].pop()),
                ('provider digest', lambda b: b['Result']['PositiveSources'][3].update(ObjectSha256='0' * 64)),
                ('input order', lambda b: b['Result']['FinalLink']['ConsumedInputs'].reverse())):
            bundle = copy.deepcopy(item.bundle); edit(bundle)
            self.reject(lambda: subject.derive_route(item.native, bundle, MODULES['policy_controls'], MODULES['links']), name)
        native = copy.deepcopy(item.native); native['Commands'][0]['Argv'].insert(-2, '-Wl,--whole-archive')
        self.reject(lambda: subject.derive_route(native, item.bundle, MODULES['policy_controls'], MODULES['links']), 'ordinary forced extraction')
        TRACES.append(dict(Test=self._testMethodName, Route=route))

    def test_link_substitutions_preserve_recipe_and_reject_rescue_or_drift(self):
        item = model(); original = copy.deepcopy(item.route)
        for count in (4, 5):
            inputs = [row['Path'] for row in original['Inputs']] + ([str(item.out / 'added.o')] if count == 5 else [])
            argv = subject.link_arguments(original, inputs, item.out / 'image.elf', item.out / 'image.map')
            self.assertNotIn('-v', argv)
            self.assertEqual([value for value in argv if value.endswith(('.o', '.a'))], inputs)
            self.assertEqual(argv[-2:], ['-o', str(item.out / 'image.elf')])
        self.assertEqual(item.route, original)
        for inputs in ([], ['a.o'] * 4, ['a.o', 'b.o', 'c.o'], ['a.o', 'b.o', 'c.o', 8], ['a.o'] * 6):
            self.reject(lambda: subject.link_arguments(original, inputs, 'own.elf', 'own.map'), 'input cardinality/type/distinctness')
        for key in ('DiagnosticArgv', 'DiagnosticDelta'):
            route = copy.deepcopy(original); route[key].pop()
            self.reject(lambda: subject.link_arguments(route, [row['Path'] for row in original['Inputs']], 'own.elf', 'own.map'), key)

    def test_manifest_owned_selected_raw_members_and_original_substitution_reject(self):
        item = model(); authority = item.authority
        self.assertEqual(authority['Evidence']['ChangedMemberIndices'], [3, 4, 5])
        self.assertEqual([row['Sha256'] for row in authority['Members']], [sha(raw) for raw in item.selected])
        for index in (0, 3, 4, 5):
            bundle = copy.deepcopy(item.bundle); bundle['Result']['SelectedArchive']['Members'][index]['Path'] = item.native['Sources'][index]['Object']
            self.reject(lambda: subject.archive_authority(item.suite, bundle, MODULES), 'foreign member path/%d' % index)
        for relative in ('selected-archive/libcm3_context.a', 'selected-archive/members/' + MEMBERS[3]):
            bundle = copy.deepcopy(item.bundle); bundle['Artifacts'][relative] = '0' * 64
            self.reject(lambda: subject.archive_authority(item.suite, bundle, MODULES), 'manifest hash/' + relative)
        bundle = copy.deepcopy(item.bundle); bundle['Result']['SelectedArchive']['Evidence']['ChangedMemberIndices'] = []
        self.reject(lambda: subject.archive_authority(item.suite, bundle, MODULES), 'old cached evidence')
        item.watch.data[Path(authority['Members'][3]['Path'])] = item.old[3]
        self.reject(lambda: subject.archive_authority(item.suite, item.bundle, MODULES), 'selected payload reverted to original member3')
        TRACES.append(dict(Test=self._testMethodName, Authority=authority))

    def test_reverse_archive_uses_selected_parent_and_real_index_payload_checks(self):
        item = model(); suite = subject.suite_type(object)()
        suite.output, suite.authority, suite.watch = item.out, item.authority, item.watch
        suite.archive, suite.archive_hash = Path(item.authority['Archive']['Path']), item.authority['Archive']['Sha256']
        suite.modules, suite.plugin = MODULES, item.out / 'plugin.dll'
        suite.tools = dict(ar=item.out / 'ar.exe')
        changed = item.out / 'fresh-state-v2.o'; item.watch.data[changed] = b'invented freshly compiled v2 payload'
        written, calls = [], []
        def write(name, raw):
            path = item.out / name; item.watch.data[path] = raw; written.append(path); return path
        def command(argv, label):
            calls.append(dict(Argv=argv, Label=label))
            payloads = [item.watch.read(Path(path)) for path in argv[5:]]
            entries = [(V2 if name == V1 else name, index) for name, index in item.entries]
            item.watch.data[Path(argv[4])] = MODULES['archive_fixture'].archive(payloads, entries=entries).raw
            return NS(stdout=b'', stderr=b'')
        suite.write_input, suite.command, suite.record_output = write, command, Mock()
        archive, proof = suite.reverse_archive(changed)
        self.assertEqual(proof['ParentArchive'], item.authority['Archive'])
        self.assertEqual(calls[0]['Label'], 'create selected reverse-v2 archive')
        self.assertEqual(calls[0]['Argv'][:4], [str(suite.tools['ar']), '--plugin', str(suite.plugin), 'rcsD'])
        for index, path in enumerate(written): self.assertEqual(item.watch.read(path), item.watch.read(changed) if index == 1 else item.selected[index])
        facts, payloads = MODULES['archive_base']._checked_archive(item.watch.read(archive), MODULES['archive_parser'].archive_records)
        self.assertEqual(payloads[3:], item.selected[3:]); self.assertNotEqual(payloads[3:], item.old[3:6])
        bad = list(payloads); bad[3] = item.old[3]
        badraw = MODULES['archive_fixture'].archive(bad, entries=[(V2 if name == V1 else name, i) for name, i in item.entries]).raw
        self.reject(lambda: MODULES['archive_base'].inspect_replacement(item.after.raw, badraw, item.selected,
            item.watch.read(changed), parse_archive=MODULES['archive_parser'].archive_records), 'legacy reverse archive loses selected member3')
        self.assertEqual([row['Name'] for row in facts['Index'] if row['Name'] in (V1, V2)], [V2])
        TRACES.append(dict(Test=self._testMethodName, Proof=proof, Commands=calls))

    def test_actual_selected_handler_queries_and_member_index_authority(self):
        item = model(); suite = subject.suite_type(object)()
        suite.authority = copy.deepcopy(item.authority)
        legacy = MODULES['links'].suite_type(object)
        suite._definitions = legacy._definitions.__get__(suite)
        suite.tools, suite.plugin = dict(nm=item.out / 'nm.exe'), item.out / 'plugin.dll'
        raw = ('SVC_Handler T 0\nPendSV_Handler T 0\n' + PRIVATE + ' D 0\n').encode('ascii')
        suite.command = Mock(return_value=NS(stdout=raw))
        proof = suite.handler_authority()
        self.assertEqual(suite.command.call_args.args[0][-1], item.authority['Members'][3]['Path'])
        self.assertEqual(proof['PrivateIdentity'], PRIVATE)
        for name, data in (('weak', raw.replace(b'SVC_Handler T', b'SVC_Handler W')),
                ('duplicate', raw + b'SVC_Handler T 0\n'), ('missing', raw.replace(b'PendSV_Handler T 0\n', b'')),
                ('wrong cohort', raw.replace(b'_g4_', b'_g5_'))):
            suite.command.return_value.stdout = data
            self.reject(suite.handler_authority, name)
        suite.command.return_value.stdout = raw
        suite.authority['Evidence']['ReplacementArchive']['Index'][-3]['HeaderOffset'] += 2
        self.reject(suite.handler_authority, 'handler index does not point to actual selected member')

    def test_fresh_slim_control_inspection_uses_real_pinned_raw_and_text_parsers(self):
        item = model(); elf = MODULES['elf_fixture'].model(); path = item.out / 'control.o'
        item.watch.data[path] = elf.raw
        suite = subject.suite_type(object)(); suite.watch, suite.slim, suite.transport = item.watch, MODULES['slim'], MODULES['transport']
        suite.tools = dict(readelf=item.out / 'readelf.exe'); suite.command = Mock(return_value=NS(stdout=elf.stdout, stderr=b''))
        proof = suite.inspect_ir(path, 'fresh')
        self.assertIs(proof['SlimIR'], True); self.assertEqual(proof['ObjectSha256'], sha(elf.raw))
        self.assertEqual(suite.command.call_args.args, ([str(suite.tools['readelf']), '-hSW', str(path)], 'inspect slim fresh'))
        suite.command.return_value.stderr = b'warning'
        self.reject(lambda: suite.inspect_ir(path, 'fresh'), 'readelf stderr')
        suite.command.return_value = NS(stdout=elf.stdout.replace(b'.gnu.lto_', b'.bad.lto_', 1), stderr=b'')
        self.reject(lambda: suite.inspect_ir(path, 'fresh'), 'raw/text mismatch')

    def test_closed_diagnostics_sole_missing_or_duplicate_not_archive_provenance(self):
        diagnostics = MODULES['diagnostics']; item = model()
        ld, machine, added, source = (item.out / name for name in ('ld.exe', 'image.elf.ltrans0.ltrans.o', 'added.o', 'added.c'))
        tail = 'collect2.exe: error: ld returned 1 exit status\n'
        for symbol in MISSING[:2]:
            stderr = (str(ld) + ': ' + str(machine) + ":(.fiber_port_context_cohort_expectation+0x0): undefined reference to `" + symbol + "'\n" + tail).encode('ascii')
            result = NS(returncode=1, timed_out=False, stdout=b'', stderr=stderr)
            proof = diagnostics.classify_undefined(result, symbol, ld, machine=machine)
            self.assertEqual(proof['MissingSymbols'], [symbol]); self.assertIs(proof['MachinePathCallerBound'], True)
            result.stderr += b'extra error\n'
            self.reject(lambda: diagnostics.classify_undefined(result, symbol, ld, machine=machine), 'unrelated diagnostic/' + symbol)
        for symbol in ('SVC_Handler', 'PendSV_Handler'):
            stderr = (str(ld) + ': ' + str(added) + " (symbol from plugin): in function `" + symbol + "':\n"
                + "(.text+0x0): multiple definition of `" + symbol + "'; 03-fiber_port.o (symbol from plugin):(.text+0x0): first defined here\n" + tail).encode('ascii')
            result = NS(returncode=1, timed_out=False, stdout=b'', stderr=stderr)
            proof = diagnostics.classify_duplicate(result, symbol, ld, added, Path(item.authority['Archive']['Path']), MEMBERS[3], source)
            self.assertIs(proof['ArchiveOwnershipProven'], False); self.assertIs(proof['ArchivePathPresent'], False)
            self.assertEqual(proof['DuplicateSymbols'], [symbol])
            result.stderr = stderr.replace(b'03-fiber_port.o', b'01-context_runtime_state.o')
            self.reject(lambda: diagnostics.classify_duplicate(result, symbol, ld, added, Path(item.authority['Archive']['Path']), MEMBERS[3], source), 'foreign member/' + symbol)

    def test_five_control_dispatch_fresh_mutation_plan_and_selected_input_positions(self):
        item = model(); suite = subject.suite_type(object)()
        suite.output, suite.watch, suite.authority, suite.archive = item.out, item.watch, item.authority, Path(item.authority['Archive']['Path'])
        suite.objects, suite.sources, suite.modules = item.suite.objects, item.suite.sources, dict(MODULES)
        suite.report, suite.commands, suite._link_count = dict(Controls=[], Compilations=[]), [], 0
        suite.transport, suite.tools, suite.api = MODULES['transport'], dict(ld=item.out / 'ld.exe'), NS(checked_path=Path)
        suite.admitted, suite._save, suite.verify_objects = NS(close=Mock()), Mock(), Mock()
        suite.positive, suite.handler_authority = Mock(return_value=dict(MockImageBoundary=True)), Mock(return_value=dict(PrivateIdentity=PRIVATE))
        expected_plan = MODULES['plan'].control_plan(dict(target=dict(nvic_priority_bits=4)), 'ARM_CM3', 'arm_cm3')
        calls, linked = [], []
        elf_model = MODULES['elf_fixture'].model()
        def compile_tuple(index, **kwargs):
            calls.append((index, kwargs)); name = kwargs['name']
            obj, source = item.out / 'compilations' / name / 'control.o', item.out / 'compilations' / name / 'control.c'
            item.watch.data[obj] = elf_model.raw + name.encode('ascii')
            row = dict(TemplateIndex=index, Object=str(obj), ObjectSha256=sha(item.watch.data[obj]), Source=str(source))
            suite.report['Compilations'].append(copy.deepcopy(row)); return row
        suite.compile_tuple = compile_tuple
        suite.inspect_ir = Mock(side_effect=lambda obj, name: dict(Object=str(obj), ObjectSha256=sha(item.watch.read(obj)), SlimIR=True))
        suite._imports = Mock(side_effect=lambda obj, name, prefix: (V1 if name == 'selected-boot-v1' else MISSING[NAMES.index(name)],
            dict(ExpectedImport=V1 if name == 'selected-boot-v1' else MISSING[NAMES.index(name)])))
        suite._definitions = Mock(side_effect=lambda obj, name: [dict(Name=V2 if name == NAMES[2] else MISSING[NAMES.index(name)], Kind='D' if name == NAMES[2] else 'T')])
        suite._undefined = Mock(return_value=([], dict(Imports=[])))
        replacement = item.out / 'selected-reverse-archive/libcm3_context.a'; item.watch.data[replacement] = b'invented reverse archive for dispatch-only boundary'
        suite.reverse_archive = Mock(return_value=(replacement, dict(ParentArchive=copy.deepcopy(item.authority['Archive']))))
        def link(name, **kwargs):
            linked.append((name, kwargs)); suite._link_count += 1
            elf, link_map = item.out / 'links' / name / 'image.elf', item.out / 'links' / name / 'image.map'
            machine = Path(str(elf) + '.ltrans0.ltrans.o'); item.watch.data[machine] = elf_model.raw
            consumed = [*(str(path) for path in kwargs['explicit']), str(kwargs['archive'])]
            if kwargs['added'] is not None: consumed.append(str(kwargs['added']))
            suite.commands.append(dict(Label='link ' + name))
            return NS(), elf, link_map, consumed
        suite._link = link
        classifier = NS(classify_undefined=Mock(return_value=dict(MockDiagnosticBoundary=True)),
            classify_duplicate=Mock(return_value=dict(MockDiagnosticBoundary=True)))
        suite.modules['diagnostics'] = classifier
        suite.run_controls()
        self.assertTrue(suite._done); self.assertEqual(len(calls), 5); self.assertEqual(len(linked), 5)
        self.assertEqual([index for index, _ in calls], [6, 7, 1, 3, 3])
        for (index, kwargs), spec in zip(calls, expected_plan):
            self.assertEqual(kwargs, dict(name=spec['Name'], mutations=spec['Mutations'], source_bytes=spec['Added']))
        for i, (name, kwargs) in enumerate(linked):
            self.assertEqual(name, NAMES[i]); self.assertIs(kwargs['expected_failure'], True)
            expected = [item.suite.objects[index] for index in (8, 7, 6)]
            obj = Path(suite._compiled[i]['Object'])
            if i < 2: expected[2 if i == 0 else 1] = obj
            self.assertEqual(kwargs['explicit'], expected)
            self.assertEqual(kwargs['archive'], replacement if i == 2 else suite.archive)
            self.assertEqual(kwargs['added'], obj if i >= 3 else None)
        suite.reverse_archive.assert_called_once_with(Path(suite._compiled[2]['Object']))
        self.assertEqual(classifier.classify_undefined.call_count, 3); self.assertEqual(classifier.classify_duplicate.call_count, 2)
        self.assertEqual(suite._boot['Member'], item.authority['Members'][4])
        TRACES.append(dict(Test=self._testMethodName, Scope='MOCKED_EXECUTION_DISPATCH_ONLY',
            CompiledTemplateIndices=[index for index, _ in calls], Controls=suite._controls))

    def test_prepare_uses_only_pinned_admission_and_enrolls_exact_sources(self):
        item = model(); item.watch.data.update(INPUTS)
        self.assertEqual(set(item.bundle), {'Root', 'Result', 'Artifacts', 'Descriptor', 'Nested'})
        self.assertEqual(set(item.bundle['Descriptor']), {'Build', 'ReceiptSha256', 'ArtifactsSha256'})
        admitted = NS(buffers={}, outer_watch=item.watch, close=Mock(), groups=dict(Native=dict(
            Root=Path(item.native['Sources'][0]['Object']).parents[1], ReceiptSha256=sha(b'native receipt'), ManifestSha256=sha(b'native manifest'))))
        class Base:
            def __init__(self, args, admission, modules, sources):
                self.result, self.objects, self.sources = item.native, item.suite.objects, item.suite.sources
                self.watch, self.output, self.admitted = item.watch, item.out, admission
        original = Base(None, admitted, MODULES, {})
        replay = NS(prepare=Mock(return_value=(original, MODULES, MODULES['policy_controls'], None, item.bundle, None, None)), run=Mock())
        original_load = subject.load
        def load(name, path, raw):
            if path.name == 'final_replay.py':
                self.assertEqual(sha(raw), 'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3')
                return replay
            return original_load(name, path, raw)
        args = NS()
        with patch.object(subject, 'load', load): suite, modules = subject.prepare(args)
        self.assertIs(modules, MODULES); replay.prepare.assert_called_once_with(args); replay.run.assert_not_called()
        self.assertEqual(suite.archive, Path(item.authority['Archive']['Path']))
        self.assertEqual(suite.route, item.route)
        expected_policy = dict(Root=str(item.bundle['Root']), ReceiptSha256=sha(b'policy receipt'), ArtifactsSha256=sha(b'policy manifest'))
        self.assertEqual(suite.provenance['PolicyAuthority'], expected_policy)
        self.assertEqual(suite.provenance['NativeAuthority'], dict(Root=str(admitted.groups['Native']['Root']),
            ReceiptSha256=sha(b'native receipt'), ArtifactsSha256=sha(b'native manifest')))
        item.bundle.update(ReceiptSha256=sha(b'foreign top-level receipt'), ManifestSha256=sha(b'foreign top-level manifest'))
        with patch.object(subject, 'load', load): shadowed, _ = subject.prepare(args)
        self.assertEqual(shadowed.provenance['PolicyAuthority'], expected_policy)
        item.bundle['Descriptor']['ReceiptSha256'] = sha(b'later descriptor drift')
        self.assertEqual(suite.provenance['PolicyAuthority'], expected_policy)
        for path in (SUBJECT, CONTRACT, ROOT / subject.PINS['replay'][0], ROOT / subject.PINS['slim'][0]):
            self.assertEqual(admitted.buffers[path], INPUTS[path]); self.assertEqual(item.watch.hashes[path], sha(INPUTS[path]))
        admitted.buffers[SUBJECT] = b'foreign executing bytes'
        with patch.object(subject, 'load', load): self.reject(lambda: subject.prepare(args), 'already captured foreign source buffer')
        replay.run.assert_not_called()

    def test_terminal_detached_expected_full_metadata_literals_and_schema(self):
        report, expected = terminal(); subject.require_report(report, expected)
        self.assertFalse(any(report[name] for name in subject.NONCLAIMS))
        for key in subject.LITERALS:
            bad = copy.deepcopy(report)
            value = bad[key]; bad[key] = (not value) if type(value) is bool else 'mutated'
            self.reject(lambda: subject.require_report(bad, expected), 'literal/' + key)
        for key in subject.PHASES:
            bad = copy.deepcopy(report); bad[key] = False
            self.reject(lambda: subject.require_report(bad, expected), 'phase/' + key)
        for key in subject.NONCLAIMS:
            bad = copy.deepcopy(report); bad[key] = True
            self.reject(lambda: subject.require_report(bad, expected), 'stronger claim/' + key)
        for key in subject.META:
            bad = copy.deepcopy(report); bad[key] = None
            self.reject(lambda: subject.require_report(bad, expected), 'detached/' + key)
        for key in report:
            bad = copy.deepcopy(report); del bad[key]
            self.reject(lambda: subject.require_report(bad, expected), 'missing/' + key)
        bad = copy.deepcopy(report); bad['old PASS'] = True
        self.reject(lambda: subject.require_report(bad, expected), 'unknown key')
        TRACES.append(dict(Test=self._testMethodName, SyntheticSchemaFixture=report))

    def test_semantic_terminal_controls_even_if_both_metadata_copies_are_mutated(self):
        edits = [
            ('bool exit', lambda r: r['Commands'][0].update(Exit=False)),
            ('expected exit bool', lambda r: r['Commands'][0].update(ExpectedExit=False)),
            ('timeout', lambda r: r['Commands'][0].update(TimedOut=True)),
            ('foreign cwd', lambda r: r['Commands'][0].update(Cwd='foreign')),
            ('stream path', lambda r: r['Commands'][0].update(Stdout='../foreign.stdout')),
            ('physical bool', lambda r: r['InputPhysicalIdentities'][next(iter(r['InputPhysicalIdentities']))].__setitem__(0, True)),
            ('weak selected handler', lambda r: r['SelectedHandlerAuthority']['StrongDefinitions'][0].update(Kind='W')),
            ('boot v2', lambda r: r['SelectedBootAuthority'].update(ExpectedImport=V2)),
            ('wrong positive', lambda r: r['PositiveAuthority']['ComparedWith'].update(Path='ordinary.elf')),
            ('positive compare fails', lambda r: r['PositiveAuthority']['LoadImageComparison'].update(Identical=False)),
            ('reverse parent original', lambda r: r['Controls'][2]['ReplacementArchive']['ParentArchive'].update(Path='original.a')),
            ('reverse payload false', lambda r: r['Controls'][2]['ReplacementArchive']['Evidence'].update(OnlyRuntimeStatePayloadChanged=False)),
            ('duplicate ownership claim', lambda r: r['Controls'][3]['Classification'].update(ArchiveOwnershipProven=True)),
            ('duplicate archive original', lambda r: r['Controls'][3]['Classification'].update(DeclaredArchive='original.a')),
            ('missing extra cause', lambda r: r['Controls'][0]['Classification']['MissingSymbols'].append('unrelated')),
            ('control image present', lambda r: r['Controls'][0].update(FinalImageAbsent=False)),
            ('control consumes original archive', lambda r: r['Controls'][0]['ConsumedInputs'][-1].update(Path='original.a')),
            ('command counterflag dropped', lambda r: r['Commands'][0]['Argv'].remove('-fno-stack-protector')),
            ('negative foreign output', lambda r: r['Controls'][0].update(FinalPath='foreign.elf')),
            ('index bool', lambda r: r['Controls'][0].update(LinkCommandIndex=True))]
        for name, edit in edits:
            report, expected = terminal(); edit(report)
            report['CommandsSha256'] = sha(encoded(report['Commands']))
            expected = {key: copy.deepcopy(report[key]) for key in subject.META}
            self.reject(lambda: subject.require_report(report, expected), name)

    def test_journal_errors_absent_or_exact_empty_list_only(self):
        report, expected = terminal()
        subject.require_report(report, expected)
        for value in ([], None, False, 0, '', {}, ['failure']):
            report, _ = terminal()
            report['Commands'][0]['JournalErrors'] = value
            report['CommandsSha256'] = sha(encoded(report['Commands']))
            expected = {key: copy.deepcopy(report[key]) for key in subject.META}
            if type(value) is list and not value: subject.require_report(report, expected)
            else: self.reject(lambda: subject.require_report(report, expected), 'JournalErrors/' + repr(value))

    def test_filesystem_fresh_create_owned_updates_and_watched_input_guard(self):
        suite, scratch = filesystem_suite('owned-writes')
        path = suite._write('nested/metadata.json', b'first')
        identity = path.stat().st_ino
        suite._write('nested/metadata.json', b'updated and longer')
        self.assertEqual(path.stat().st_ino, identity)
        suite._save('nested/metadata.json', dict(Updated=True))
        MODULES['utility'].Suite._save(suite, 'inherited-save.json', dict(Dispatch='selected writer'))
        consumed = suite.write_input('consumed.bin', b'original consumed bytes')
        self.reject(lambda: suite._write('consumed.bin', b'changed'), 'consumed rewrite')
        self.assertEqual(consumed.read_bytes(), b'original consumed bytes')
        self.assertEqual(suite.identities['nested/metadata.json'],
            (path.stat().st_dev, path.stat().st_ino, 1, path.stat().st_size))
        self.assertEqual(suite.expected['nested/metadata.json'], sha(path.read_bytes()))
        TRACES.append(dict(Test=self._testMethodName, Scope='REAL_SCRATCH_FILESYSTEM_SYNTHETIC_STARTUP', Root=str(scratch)))

    def test_filesystem_hardlink_cannot_overwrite_watched_victim(self):
        suite, scratch = filesystem_suite('hardlink-normal')
        victim = scratch / 'watched-victim.bin'
        victim.write_bytes(b'watched bytes must survive all selected writes')
        raw = suite.watch.read(victim)
        target = suite.output / 'commands.json'
        target.rename(scratch / 'original-commands.json')
        os.link(victim, target)
        before = copy.deepcopy((suite.expected, suite.identities))
        for label, action in (
                ('direct write', lambda: suite._write('commands.json', b'bad')),
                ('normal save', lambda: suite._save('commands.json', dict(Bad=True))),
                ('inherited save', lambda: MODULES['utility'].Suite._save(suite, 'commands.json', dict(Bad=True))),
                ('write input', lambda: suite.write_input('commands.json', b'bad'))):
            self.reject(action, label, 'single-linked')
            self.assertEqual(victim.read_bytes(), raw)
            self.assertEqual(target.read_bytes(), raw)
        self.assertEqual((suite.expected, suite.identities), before)
        TRACES.append(dict(Test=self._testMethodName, Scope='REAL_HARDLINK_PREWRITE_REJECTION',
            Victim=str(victim), Destination=str(target), VictimSha256=sha(raw), Links=victim.stat().st_nlink))

    def test_filesystem_foreign_single_link_and_missing_owned_destinations_refused(self):
        suite, scratch = filesystem_suite('foreign-normal')
        fresh = suite.output / 'foreign.json'
        fresh.write_bytes(b'foreign single-linked metadata')
        self.reject(lambda: suite._save('foreign.json', dict(Bad=True)), 'foreign new destination', 'owned selected')
        self.assertEqual(fresh.read_bytes(), b'foreign single-linked metadata')
        owned = suite.output / 'commands.json'
        owned.rename(scratch / 'original-commands.json')
        self.reject(lambda: suite._write('commands.json', b'bad'), 'missing owned destination', 'missing owned')
        self.assertFalse(owned.exists())
        owned.write_bytes(b'foreign replacement')
        self.reject(lambda: suite._write('commands.json', b'bad'), 'foreign replacement', 'owned selected')
        self.assertEqual(owned.read_bytes(), b'foreign replacement')
        path = suite._write('drift.json', b'original')
        path.write_bytes(b'mutated!')
        self.reject(lambda: suite._write('drift.json', b'bad'), 'same inode byte drift', 'before truncate')
        self.assertEqual(path.read_bytes(), b'mutated!')

    def test_filesystem_open_identity_checked_before_truncate_and_fresh_open_exclusive(self):
        suite, scratch = filesystem_suite('open-boundaries')
        original_open = Path.open
        target = suite.output / 'commands.json'
        modes = []
        def swapped_open(path, mode='r', *args, **kwargs):
            if path == target and mode == 'r+b':
                modes.append(mode)
                path.rename(scratch / 'commands-before-open.json')
                with original_open(path, 'xb') as stream: stream.write(b'foreign opened inode')
            return original_open(path, mode, *args, **kwargs)
        with patch.object(Path, 'open', swapped_open):
            self.reject(lambda: suite._write('commands.json', b'bad'), 'opened foreign inode', 'before truncate')
        self.assertEqual(target.read_bytes(), b'foreign opened inode')
        self.assertEqual(modes, ['r+b'])
        linked = suite._write('linked-during-open.json', b'owned bytes before new link')
        def linked_open(path, mode='r', *args, **kwargs):
            if path == linked and mode == 'r+b': os.link(path, scratch / 'new-hardlink.json')
            return original_open(path, mode, *args, **kwargs)
        with patch.object(Path, 'open', linked_open):
            self.reject(lambda: suite._write('linked-during-open.json', b'bad'), 'new link before open', 'single-linked')
        self.assertEqual(linked.read_bytes(), b'owned bytes before new link')
        fresh = suite.output / 'exclusive.json'
        def raced_open(path, mode='r', *args, **kwargs):
            if path == fresh and mode == 'xb':
                modes.append(mode)
                with original_open(path, 'xb') as stream: stream.write(b'appeared before exclusive open')
            return original_open(path, mode, *args, **kwargs)
        with patch.object(Path, 'open', raced_open):
            with self.assertRaises(FileExistsError): suite._write('exclusive.json', b'bad')
        self.assertEqual(fresh.read_bytes(), b'appeared before exclusive open')
        self.assertNotIn('exclusive.json', suite.expected)
        TRACES.append(dict(Test=self._testMethodName, Scope='REAL_FILES_WITH_DETERMINISTIC_MOCKED_OPEN_INTERLEAVING', Modes=modes))

    def test_filesystem_lost_or_replaced_root_refuses_normal_and_recovery_writes(self):
        for replaced in (False, True):
            suite, scratch = filesystem_suite('replaced-root' if replaced else 'lost-root')
            old_receipt = (suite.output / 'results.json').read_bytes()
            moved = scratch / 'original-output'
            suite.output.rename(moved)
            if replaced:
                suite.output.mkdir()
                (suite.output / 'results.json').write_bytes(b'foreign root receipt')
                self.reject(lambda: suite._write('new.json', b'bad'), 'replacement root', 'directory identity')
            else:
                with self.assertRaises(FileNotFoundError): suite._save('new.json', dict(Bad=True))
            subject.revoke_failure(suite, ValueError('synthetic lost-root finalization'))
            self.assertEqual(suite.report['Status'], 'FAIL')
            self.assertTrue(all(suite.report[key] is False for key in subject.PHASES))
            self.assertEqual((moved / 'results.json').read_bytes(), old_receipt)
            self.assertEqual(len(suite.report['ClosingErrors']), 2)
            self.assertFalse((suite.output / 'new.json').exists())
            if replaced: self.assertEqual((suite.output / 'results.json').read_bytes(), b'foreign root receipt')
            else: self.assertFalse(suite.output.exists())
            TRACES.append(dict(Test=self._testMethodName, Scope='REAL_ROOT_RENAME_SYNTHETIC_FAILURE',
                Replaced=replaced, Report=copy.deepcopy(suite.report), UnreachableOldReceiptNotRevoked=True))

    def test_filesystem_foreign_manifest_cannot_block_owned_receipt_revocation(self):
        suite, scratch = filesystem_suite('foreign-manifest')
        suite._save('artifacts.json', dict(Artifacts={}))
        manifest = suite.output / 'artifacts.json'
        manifest.rename(scratch / 'original-artifacts.json')
        foreign = b'foreign single-linked manifest must survive'
        manifest.write_bytes(foreign)
        receipt = suite.output / 'results.json'
        original_inode = receipt.stat().st_ino
        frozen_persist = MODULES['recovery'].persist_failure
        subject.revoke_failure(suite, ValueError('synthetic late manifest drift'))
        self.assertIs(MODULES['recovery'].persist_failure, frozen_persist)
        persisted = json.loads(receipt.read_bytes())
        self.assertEqual(persisted['Status'], 'FAIL')
        self.assertTrue(all(persisted[key] is False for key in subject.PHASES))
        self.assertEqual(receipt.stat().st_ino, original_inode)
        self.assertEqual(manifest.read_bytes(), foreign)
        self.assertEqual(len(suite.report['ClosingErrors']), 2)
        TRACES.append(dict(Test=self._testMethodName, Scope='REAL_FOREIGN_MANIFEST_PINNED_RECOVERY_ORCHESTRATION',
            PersistedReceipt=persisted, Report=copy.deepcopy(suite.report), ForeignManifestSha256=sha(foreign)))

    def test_filesystem_foreign_receipt_and_hardlinked_recovery_targets_refused(self):
        for target_name, hardlink in (('results.json', False), ('results.json', True), ('artifacts.json', True)):
            suite, scratch = filesystem_suite('recovery-' + target_name + ('-hardlink' if hardlink else '-foreign'))
            suite._save('artifacts.json', dict(Artifacts={}))
            victim = scratch / 'watched-victim.bin'
            victim.write_bytes(b'foreign recovery bytes')
            raw = suite.watch.read(victim)
            target = suite.output / target_name
            target.rename(scratch / ('original-' + target_name))
            if hardlink: os.link(victim, target)
            else: target.write_bytes(raw)
            subject.revoke_failure(suite, ValueError('synthetic foreign recovery destination'))
            self.assertEqual(target.read_bytes(), raw)
            self.assertEqual(victim.read_bytes(), raw)
            self.assertEqual(suite.report['Status'], 'FAIL')
            self.assertTrue(all(suite.report[key] is False for key in subject.PHASES))
            self.assertEqual(len(suite.report['ClosingErrors']), 2)
            if target_name == 'artifacts.json':
                self.assertEqual(json.loads((suite.output / 'results.json').read_bytes())['Status'], 'FAIL')
            TRACES.append(dict(Test=self._testMethodName, Scope='REAL_RECOVERY_DESTINATION_OWNERSHIP',
                Target=target_name, Hardlink=hardlink, VictimSha256=sha(raw), Report=copy.deepcopy(suite.report)))

    def test_filesystem_clean_recovery_persists_fail_and_exact_observed_manifest(self):
        suite, _ = filesystem_suite('clean-recovery')
        extra = suite.output / 'partial-tool-output.bin'
        extra.write_bytes(b'invented interrupted native output, no actual process')
        subject.revoke_failure(suite, ValueError('synthetic primary failure'))
        report = json.loads((suite.output / 'results.json').read_bytes())
        manifest = json.loads((suite.output / 'artifacts.json').read_bytes())
        self.assertEqual(report, suite.report)
        self.assertEqual(report['Status'], 'FAIL')
        self.assertTrue(all(report[key] is False for key in subject.PHASES))
        self.assertEqual(manifest['Artifacts'], {name: sha(path.read_bytes())
            for name, path in suite.api.files_under(suite.output).items() if name != 'artifacts.json'})

    def test_symlink_and_reparse_stat_guards_are_explicitly_mocked(self):
        suite, _ = filesystem_suite('reparse-stat-model')
        suite._save('nested/metadata.json', dict(Original=True))
        target = suite.output / 'nested/metadata.json'
        before = target.read_bytes()
        original_stat = Path.lstat
        for kind, path in (('root reparse', suite.output), ('parent reparse', target.parent),
                ('file reparse', target), ('root symlink', suite.output), ('parent symlink', target.parent),
                ('file symlink', target)):
            def modeled_stat(value, *args, **kwargs):
                info = original_stat(value, *args, **kwargs)
                if value != path: return info
                return NS(st_dev=info.st_dev, st_ino=info.st_ino, st_nlink=info.st_nlink, st_size=info.st_size,
                    st_mode=stat.S_IFLNK if kind.endswith('symlink') else info.st_mode,
                    st_file_attributes=0 if kind.endswith('symlink') else 0x400)
            with patch.object(Path, 'lstat', modeled_stat):
                self.reject(lambda: suite._save('nested/metadata.json', dict(Bad=True)), kind, 'plain')
            self.assertEqual(target.read_bytes(), before)
        TRACES.append(dict(Test=self._testMethodName, Scope='MOCKED_LSTAT_SYMLINK_AND_WINDOWS_REPARSE_ATTRIBUTES_ONLY'))

    def test_failure_revocation_precedes_hooks_and_survives_hook_failure(self):
        report, _ = terminal(); snapshots = []
        def failure(error):
            snapshots.append(copy.deepcopy(suite.report)); suite.report.update(Status=subject.PASS, **dict.fromkeys(subject.PHASES, True))
            raise OSError('synthetic failure persistence error')
        def recovery(value, error):
            snapshots.append(copy.deepcopy(value.report)); value._failure(error)
        suite = NS(report=report, _failure=failure, modules=dict(recovery=NS(revoke_failure=recovery)))
        with self.assertRaisesRegex(OSError, 'persistence'): subject.revoke_failure(suite, ValueError('late seal failure'))
        self.assertTrue(snapshots)
        for snapshot in snapshots + [suite.report]:
            self.assertEqual(snapshot['Status'], 'FAIL'); self.assertTrue(all(snapshot[key] is False for key in subject.PHASES))
        TRACES.append(dict(Test=self._testMethodName, Scope='MOCKED_FAILURE_ORCHESTRATION_ONLY', FailureSnapshots=snapshots + [suite.report]))

    def test_finish_late_seal_failure_uses_detached_actual_and_revokes(self):
        report, expected = terminal(); stored, snapshots = {}, []
        class Base:
            def verify_objects(self): pass
            def _failure(self, error):
                self.report.update(Error=str(error)); snapshots.append(copy.deepcopy(self.report))
        suite = subject.suite_type(Base)()
        suite.output, suite.report, suite._finished, suite._started, suite._done = OUTPUT / 'nonexistent-output', {}, False, True, True
        suite._controls, suite._link_count, suite.expected = expected['Controls'], 6, {'commands.json': expected['CommandsSha256']}
        suite.actual_expected = Mock(return_value=copy.deepcopy(expected))
        suite.admitted = NS(close=Mock())
        suite._verify_outputs = Mock(side_effect=[None, OSError('synthetic late output drift')])
        def save(name, value): stored[name] = encoded(value)
        suite._save = save
        def recover(value, error):
            snapshots.append(copy.deepcopy(value.report)); value._failure(error)
            save('results.json', value.report); save('artifacts.json', dict(Artifacts={'results.json': sha(stored['results.json'])}))
        suite.modules = dict(recovery=NS(revoke_failure=recover))
        result = suite._finish()
        self.assertEqual(result['Status'], 'FAIL'); self.assertEqual(suite._verify_outputs.call_count, 2)
        suite.actual_expected.assert_called_once_with()
        self.assertTrue(all(snapshot['Status'] == 'FAIL' and all(snapshot[key] is False for key in subject.PHASES) for snapshot in snapshots))
        self.assertEqual(json.loads(stored['results.json']), result)
        self.assertIn('late output drift', result['Error'])
        self.assertFalse(hasattr(suite, '_expected_terminal'))
        TRACES.append(dict(Test=self._testMethodName, Scope='MOCKED_FINISH_SAVE_RECOVERY_AND_OUTPUT_SEAL_ONLY'))


def main(argv=None):
    global INPUTS, MODULES, subject, OUTPUT
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact executed test buffer')
    OUTPUT = Path(args.output_dir).resolve()
    if OUTPUT.exists(): raise ValueError('fresh host output required')
    OUTPUT.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own, SUBJECT: SUBJECT.read_bytes(), CONTRACT: CONTRACT.read_bytes()}
    INPUTS[API_FILE] = API_FILE.read_bytes()
    if sha(INPUTS[API_FILE]) != API_PIN: raise ValueError('frozen filesystem API source pin')
    for relative, pin in FILES.values():
        path = ROOT / 'tools/fixtures' / relative; INPUTS[path] = path.read_bytes()
        if sha(INPUTS[path]) != pin: raise ValueError('frozen helper source pin: ' + str(path))
    for relative, pin in (('tools/fixtures/cm3_current_lto_archive_port_policy/final_replay.py',
            'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3'),):
        path = ROOT / relative; INPUTS[path] = path.read_bytes()
        if sha(INPUTS[path]) != pin: raise ValueError('frozen admission source pin')
    intended, captured = {}, []
    def put(name, raw):
        path = OUTPUT / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(OUTPUT / name), Sha256=sha(raw)))
    subject = inject('selected_link_controls_host_subject', SUBJECT, INPUTS[SUBJECT])
    stream = io.StringIO()
    original_read = Path.read_bytes
    helper_path = ROOT / 'tools/fixtures/cm3_lto_abi_controls/diagnostics.py'
    def captured_read(path):
        if path == helper_path: return INPUTS[path]
        raise AssertionError('helper loading must use captured source: ' + str(path))
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')):
        MODULES['replay_api'] = inject('selected_link_host_filesystem_api', API_FILE, INPUTS[API_FILE])
        for key, (relative, _) in FILES.items():
            path = ROOT / 'tools/fixtures' / relative
            with patch.object(Path, 'read_bytes', captured_read): MODULES[key] = inject('selected_link_host_' + key, path, INPUTS[path])
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS, Traces=TRACES)))
    for path in (OUTPUT / 'filesystem').rglob('*'):
        if path.is_file(): intended[path.relative_to(OUTPUT).as_posix()] = sha(path.read_bytes())
    closing = []
    for path, raw in INPUTS.items():
        try:
            if original_read(path) != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_SELECTED_ROUTE_CONTROLS_ONLY', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses), DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=not closing, ClosingErrors=closing, CapturedSources=captured,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', NativeCommandsExecuted=0,
        ActualCaptureInspected=False, RequiredCellsSatisfied=0, Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)),
        FrozenSourcePins={**{relative: pin for relative, pin in FILES.values()}, 'tools/freeze_replay.py': API_PIN},
        Boundaries=dict(Inputs='INVENTED_METADATA_AND_GNU_ARCHIVE_BYTES_NOT_ADMITTED_CAPTURES',
            Helpers='UNCHANGED_PINNED_RECIPE_ARCHIVE_DIAGNOSTIC_TRANSPORT_AND_SLIM_PARSERS',
            Execution='COMMAND_AR_NM_READELF_AND_COMPILER_BOUNDARIES_MOCKED_NO_NATIVE_TOOLS',
            Terminal='SCHEMA_FIXTURES_NOT_LINK_RESULTS', PhysicalIdentity='REAL_SCRATCH_STAT_HARDLINKS_AND_ROOT_RENAMES_NOT_ADMITTED_CAPTURES',
            LateSeal='MOCKED_FINISH_ORCHESTRATION_PLUS_REAL_SCRATCH_RECOVERY_DESTINATIONS',
            Reparse='MOCKED_LSTAT_NOT_ACTUAL_JUNCTION_CREATION', Concurrency='NO_OS_ADVERSARY_RACE_PROOF',
            Bootstrap='MOCKED_LOAD_MAIN_CALL_SHAPE'))
    report.update(dict.fromkeys(subject.NONCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (OUTPUT / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(OUTPUT).as_posix(): path for path in OUTPUT.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host output membership/hashes')
    if (OUTPUT / 'results.json').read_bytes() != encoded(report) or (OUTPUT / 'artifacts.json').read_bytes() != manifest:
        raise ValueError('receipt/manifest bytes changed')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors),
        Skipped=len(result.skipped), DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing,
        ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest), Output=str(OUTPUT)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve(); raw = path.read_bytes()
    return inject('selected_link_controls_host_bootstrapped_runtime', path, raw).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
