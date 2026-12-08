"""Retained synthetic archive-link driver tests; no admission, compiler or reader."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'controls.py'
CASE_ROOT = None
BUFFERS = {}
subject = declaration = utility = recovery = None
PASS = 'CURRENT-CM3-LTO-ARCHIVE-LINK-CONTROLS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_POSITIVE_AND_FIVE_LINK_CONTROLS_ONLY'
CONTROLS = ('stale-nvic-expectation', 'stale-storage-application', 'stale-reverse-anchor',
    'duplicate-svc', 'duplicate-pendsv')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'WholeSlotAccessIsolation',
    'PolicyEquivalence', 'ArchiveExtraction', 'ArchiveExtractionQualified', 'TypedDeclarationProbesValidated',
    'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified', 'RequiredCellSatisfied')
FLAGS = ('PositiveLinkRevalidated', 'FiveLinkControlsValidated', 'InputClosureVerified', 'OutputSealVerified')
CLI_NAMES = ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
    'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
    'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir')
LABELS = ('link positive', 'definitions original-runtime', 'imports unchanged-boot-v1',
    'discover stale-nvic-expectation', 'compile stale-nvic-expectation', 'inspect slim stale-nvic-expectation',
    'imports stale-nvic-expectation', 'link stale-nvic-expectation',
    'discover stale-storage-application', 'compile stale-storage-application', 'inspect slim stale-storage-application',
    'imports stale-storage-application', 'link stale-storage-application',
    'discover stale-reverse-anchor', 'compile stale-reverse-anchor', 'inspect slim stale-reverse-anchor',
    'definitions stale-reverse-anchor', 'imports stale-reverse-anchor', 'create reverse-v2 archive',
    'link stale-reverse-anchor', 'discover duplicate-svc', 'compile duplicate-svc', 'inspect slim duplicate-svc',
    'definitions duplicate-svc', 'link duplicate-svc', 'discover duplicate-pendsv', 'compile duplicate-pendsv',
    'inspect slim duplicate-pendsv', 'definitions duplicate-pendsv', 'link duplicate-pendsv')
LTO_FILES = ('image.elf.ltrans.out', 'image.elf.ltrans0.ltrans.args.0', 'image.elf.ltrans0.ltrans.o',
    'image.elf.ltrans0.ltrans.s', 'image.elf.ltrans0.ltrans_args', 'image.elf.ltrans0.o',
    'image.elf.ltrans_args', 'image.elf.res', 'image.elf.wpa.args.0')
RECIPE_PREFIX = ('-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto',
    '-flto-partition=one', '-save-temps=obj', '-v', '-nostdlib', '-Wl,-plugin-opt=-save-temps',
    '-Wl,--gc-sections,--no-undefined,--fatal-warnings,--build-id=none,-z,noexecstack', '-T')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def report_fixture():
    paths = (SUBJECT, HERE / 'CONTRACT.md')
    hashes = {str(path): sha(BUFFERS[path]) for path in paths}
    identities = {}
    for path in paths:
        info = path.stat()
        identities[str(path)] = [info.st_dev, info.st_ino, info.st_nlink, info.st_size]
    modeled = CASE_ROOT / '_modeled_inputs_not_created'
    archive, runtime = str(modeled / 'libcm3_context.a'), str(modeled / '03-fiber_port.o')
    # These byte labels and physical tuples model a report, not files or ELF admission.
    for index, (path, raw) in enumerate(((archive, b'SYNTHETIC RAW ARCHIVE LABEL'),
            (runtime, b'SYNTHETIC RAW RUNTIME PAYLOAD LABEL'))):
        hashes[path] = sha(raw)
        identities[path] = [0, 1000 + index, 1, len(raw)]
    inputs = [str(modeled / ('%02d-synthetic.o' % index)) for index in (8, 7, 6)] + [archive]
    authority = dict(Archive=archive, ArchiveSha256=hashes[archive], Object=runtime,
        ObjectSha256=hashes[runtime], SourceIndex=3, Member='03-fiber_port.o',
        MemberSha256=hashes[runtime], MemberHeaderOffset=256, RawMemberBound=True, Qualification=False,
        StrongDefinitions=[dict(Name=name, Kind='T') for name in ('SVC_Handler', 'PendSV_Handler')],
        IndexBindings=[dict(Name=name, Member='03-fiber_port.o', HeaderOffset=256)
            for name in ('SVC_Handler', 'PendSV_Handler')])
    report = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, FreshLinksExecuted=6,
        IntendedLinkRejects=5, RequiredCellCount=2774, RequiredCellsSatisfied=0,
        Error=None, PrimaryError=None, ClosingErrors=[], InputHashes=hashes,
        InputPhysicalIdentities=identities, ClosingFilesVerified=len(hashes),
        SyntheticInputsModeledOnly=True, OriginalHandlerAuthority=authority,
        PositiveAuthority=dict(LoadImageComparison=dict(Identical=True), Inputs=inputs,
            ExtractionRows=[dict(Member='%02d-synthetic.o' % index) for index in range(6)]),
        Controls=[], Commands=[])
    report.update(dict.fromkeys(NONCLAIMS, False))
    report.update(dict.fromkeys(FLAGS, True))
    for label in LABELS:
        reject = label in ['link ' + name for name in CONTROLS]
        report['Commands'].append(dict(Label=label, State='TERMINAL',
            Status='EXPECTED-NONZERO' if reject else 'PASS', Exit=1 if reject else 0,
            ExpectedExit=1 if reject else 0, TimedOut=False, JournalErrors=[]))
    expected = ('fiber_port_context_cohort_synthetic_g5_x', 'fiber_port_storage_cohort_arm_cm3_v999_r0',
        'fiber_internal_runtime_port_abi_v1_anchor', 'SVC_Handler', 'PendSV_Handler')
    for index, name in enumerate(CONTROLS):
        classification = dict(ClosedGrammarValidated=True,
            Classification='INTENDED-LTO-UNDEFINED' if index < 3 else 'INTENDED-ARCHIVE-LTO-DUPLICATE')
        classification['MissingSymbols' if index < 3 else 'DuplicateSymbols'] = [expected[index]]
        if index < 3:
            classification['MachinePathCallerBound'] = True
        record = dict(Name=name, Expected=expected[index], Status='INTENDED-LINK-REJECTION-PASS',
            FinalImageAbsent=True, Classification=classification, SlimIR=dict(SlimIR=True),
            Compilation=dict(CompileDependenciesVerified=True))
        if index < 3:
            record['DiagnosticMachine'] = dict(Kind='SYNTHETIC_NOT_AN_ELF')
        if index == 2:
            record['ReplacementArchive'] = dict(ReplacementValidated=True)
        if index >= 3:
            added = str(modeled / (name + '.o'))
            classification.update(DeclaredArchive=archive, OriginalMember='03-fiber_port.o',
                OriginalMemberBasenameDiagnostic=True, ArchivePathPresent=False,
                ArchiveOwnershipProven=False, AddedObject=added)
            record['Compilation']['Object'] = added
            record['ArchiveProviderAuthority'] = copy.deepcopy(authority)
            record['ConsumedInputs'] = [dict(Path=path) for path in [*inputs, added]]
        report['Controls'].append(record)
    return report


def recipe_fixture(root):
    objects = tuple(root / ('%02d-synthetic.o' % index) for index in range(9))
    archive, image = root / 'libcm3_context.a', root / 'baseline.elf'
    compiler, seed = root / 'arm-none-eabi-gcc.exe', root / 'synthetic-seed'
    script = seed / 'source/tools/fixtures/classic_final_image/link.ld'
    link_map = root / 'baseline.map'
    inputs = [*(str(objects[index]) for index in (8, 7, 6)), str(archive)]
    argv = [str(compiler), *RECIPE_PREFIX, str(script), *inputs,
        '-Wl,-Map=' + str(link_map), '-o', str(image)]
    return dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        CapturedCompiler=str(compiler), SeedBuild=str(seed),
        Archive=dict(Path=str(archive)), Links=[dict(Path=str(image), Map=str(link_map))],
        Commands=[dict(Label='link ordinary', Argv=argv)]), objects


class ControlsTests(unittest.TestCase):
    def setUp(self):
        self.directory = CASE_ROOT / self._testMethodName
        self.directory.mkdir()
        self.serial = 0
        (self.directory / 'positive-report.json').write_bytes(encoded(report_fixture()))

    def probe(self, name, value, operation, expected):
        directory = self.directory / ('%04d-' % self.serial + name)
        self.serial += 1
        directory.mkdir()
        # repr preserves type mutants (tuple/bool/subclasses) lost in ordinary JSON.
        (directory / 'input.txt').write_text(repr(value) + '\n', encoding='utf-8', newline='\n')
        outcome = dict(Expected=expected, State='ATTEMPT')
        try:
            actual = operation()
            outcome.update(State='RETURNED', Actual=actual)
            self.assertEqual(actual, expected)
        except BaseException as error:
            outcome.update(Error=type(error).__name__ + ': ' + str(error))
            raise
        finally:
            (directory / 'outcome.json').write_bytes(encoded(outcome))

    def reject(self, report, name='report-mutant'):
        self.probe(name, report, lambda: subject.succeeded(report), False)

    def guards(self, phase):
        prefix = 'archive link ' + phase + ' cannot execute '
        if phase == 'finalization':
            prefix = 'archive declaration finalization cannot execute '
        with self.assertRaisesRegex(AssertionError, '^' + re.escape(prefix + 'processes') + '$'):
            subprocess.Popen([sys.executable, '-c', 'raise SystemExit(99)'])
        with self.assertRaisesRegex(AssertionError, '^' + re.escape(prefix + 'shell commands') + '$'):
            os.system('exit 99')

    def empty_suite(self):
        return object.__new__(subject.suite_type(declaration.suite_type(utility)))

    def assert_revoked(self, report):
        self.assertEqual(report['Status'], 'FAIL')
        for field in FLAGS:
            self.assertIs(report[field], False)
        self.assertFalse(subject.succeeded(report))
        self.assertIs(type(report['RequiredCellsSatisfied']), int)
        self.assertEqual(report['RequiredCellsSatisfied'], 0)

    def test_report_exact_counts_nonclaims_and_input_closing(self):
        good = report_fixture()
        before = encoded(good)
        subject.require_report(good)
        self.assertTrue(subject.succeeded(good))
        self.assertEqual(encoded(good), before)
        self.assertEqual(set(subject.NONCLAIMS), set(NONCLAIMS))
        for field in NONCLAIMS:
            for bad in (True, 0, None, 'false'):
                with self.subTest(field=field, bad=bad):
                    self.reject(dict(good, **{field: bad}))
            changed = copy.deepcopy(good)
            del changed[field]
            self.reject(changed)
        for field in ('NativeCommandsReconstructed', 'ReferenceCommandsReconstructed', 'FreshLinksExecuted',
                'IntendedLinkRejects', 'RequiredCellCount', 'RequiredCellsSatisfied', 'ClosingFilesVerified'):
            for bad in (True, False, float(good[field]), str(good[field]), None, good[field] + 1):
                with self.subTest(field=field, bad=bad):
                    self.reject(dict(good, **{field: bad}))
        for field, bad in (('Status', 'PASS'), ('Scope', 'direct'), ('Profile', 'CM4'), ('Mode', 'Os-lto'),
                ('Linkage', 'direct'), ('LTO', 1), ('LTO', False), ('Error', 'early'),
                ('PrimaryError', 'late'), ('ClosingErrors', ['closing'])):
            self.reject(dict(good, **{field: bad}))
        for field in FLAGS:
            for bad in (1, False, None):
                self.reject(dict(good, **{field: bad}))
        for field in ('Error', 'PrimaryError', 'InputHashes', 'InputPhysicalIdentities', 'ClosingFilesVerified'):
            changed = copy.deepcopy(good)
            del changed[field]
            self.reject(changed)
        for bad in (None, [], 'PASS', {}):
            self.reject(bad)
        first, second = list(good['InputHashes'])[:2]
        for field in ('InputHashes', 'InputPhysicalIdentities'):
            for bad in ({}, None, [], 'map', True):
                self.reject(dict(good, **{field: bad}))
            partial = dict(good[field])
            del partial[second]
            self.reject(dict(good, **{field: partial}))
            self.reject(dict(good, **{field: dict(good[field], extra=good[field][first])}))
        self.reject(dict(good, InputHashes={}, InputPhysicalIdentities={}, ClosingFilesVerified=0))
        for bad in ('', 1, None):
            changed = copy.deepcopy(good)
            for field in ('InputHashes', 'InputPhysicalIdentities'):
                changed[field][bad] = changed[field].pop(first)
            self.reject(changed)
        for bad in (None, True, b'A' * 64, '', 'A' * 63, 'A' * 65, 'G' * 64, 'a' * 64, 'A' * 63 + '\n'):
            changed = copy.deepcopy(good)
            changed['InputHashes'][first] = bad
            self.reject(changed)
        for bad in (None, True, {}, (), [], [0, 1, 1], [0, 1, 1, 2, 3],
                tuple(good['InputPhysicalIdentities'][first])):
            changed = copy.deepcopy(good)
            changed['InputPhysicalIdentities'][first] = bad
            self.reject(changed)
        for index in range(4):
            for bad in (-1, True, False, 1.0, '1', None):
                changed = copy.deepcopy(good)
                changed['InputPhysicalIdentities'][first][index] = bad
                self.reject(changed)
        changed = copy.deepcopy(good)
        changed['InputPhysicalIdentities'][first][2] = 0
        self.reject(changed)
        required = [good['OriginalHandlerAuthority'][field] for field in ('Archive', 'Object')]
        minimal = dict(good, InputHashes={path: good['InputHashes'][path] for path in required},
            InputPhysicalIdentities={path: good['InputPhysicalIdentities'][path] for path in required},
            ClosingFilesVerified=2)
        self.probe('minimal-authority-inputs', minimal, lambda: subject.succeeded(minimal), True)
        self.reject(dict(minimal, ClosingFilesVerified=True))

    def test_thirty_command_roles_six_links_and_five_causal_rejects(self):
        good = report_fixture()
        self.assertEqual(subject.expected_labels(), list(LABELS))
        self.assertEqual(sum(row['Label'].startswith('link ') for row in good['Commands']), 6)
        self.assertEqual(sum(row['Exit'] == 1 for row in good['Commands']), 5)
        for commands in ([], tuple(good['Commands']), good['Commands'][:-1],
                list(reversed(good['Commands'])), good['Commands'] + [good['Commands'][0]]):
            self.reject(dict(good, Commands=commands))
        for index, row in enumerate(good['Commands']):
            for field, bad in (('Label', 'direct fallback'), ('State', 'ATTEMPT'), ('Exit', True),
                    ('Exit', float(row['Exit'])), ('ExpectedExit', False), ('TimedOut', 0),
                    ('TimedOut', True), ('JournalErrors', ['late']),
                    ('Status', 'PASS' if row['Exit'] else 'EXPECTED-NONZERO')):
                with self.subTest(index=index, field=field):
                    changed = copy.deepcopy(good)
                    changed['Commands'][index][field] = bad
                    self.reject(changed)
        for index in range(5):
            edits = [(('Name',), 'other'), (('Status',), 'PASS'), (('FinalImageAbsent',), 1),
                (('Classification', 'ClosedGrammarValidated'), 1), (('SlimIR', 'SlimIR'), 1),
                (('Compilation', 'CompileDependenciesVerified'), False),
                (('Classification', 'Classification'), 'INTENDED-DUPLICATE')]
            if index < 3:
                edits += [(('Classification', 'MissingSymbols'), ['other']),
                    (('Classification', 'MachinePathCallerBound'), 1), (('DiagnosticMachine',), None)]
            else:
                edits += [(('Classification', 'DuplicateSymbols'), ['other']),
                    (('Classification', 'Classification'), 'INTENDED-LTO-DUPLICATE'),
                    (('Classification', 'DeclaredArchive'), 'other.a'),
                    (('Classification', 'OriginalMember'), '03-other.o'),
                    (('Classification', 'OriginalMemberBasenameDiagnostic'), 1),
                    (('Classification', 'ArchivePathPresent'), 0),
                    (('Classification', 'ArchivePathPresent'), True),
                    (('Classification', 'ArchiveOwnershipProven'), 0),
                    (('Classification', 'ArchiveOwnershipProven'), True),
                    (('Classification', 'AddedObject'), 'other.o'),
                    (('Compilation', 'Object'), 'other.o'), (('ArchiveProviderAuthority',), None)]
            for keys, bad in edits:
                changed = copy.deepcopy(good)
                row = changed['Controls'][index]
                for key in keys[:-1]:
                    row = row[key]
                row[keys[-1]] = bad
                self.reject(changed)
        for controls in ([], good['Controls'][:-1], list(reversed(good['Controls']))):
            self.reject(dict(good, Controls=controls))
        for field, bad in (('LoadImageComparison', None), ('LoadImageComparison', dict(Identical=1)),
                ('LoadImageComparison', dict(Identical=False)), ('ExtractionRows', []),
                ('ExtractionRows', [{}] * 5), ('ExtractionRows', tuple([{}] * 6))):
            changed = copy.deepcopy(good)
            changed['PositiveAuthority'][field] = bad
            self.reject(changed)
        changed = copy.deepcopy(good)
        changed['Controls'][2]['ReplacementArchive']['ReplacementValidated'] = 1
        self.reject(changed)
        self.check_handler_authority_mutants(good)

    def check_handler_authority_mutants(self, good):
        def mirror(report):
            for row in report['Controls'][3:]:
                row['ArchiveProviderAuthority'] = copy.deepcopy(report['OriginalHandlerAuthority'])
        for field, bad in (('RawMemberBound', 1), ('RawMemberBound', False), ('Qualification', 0),
                ('Qualification', True), ('SourceIndex', 3.0), ('SourceIndex', True), ('SourceIndex', 2),
                ('Member', '03-other.o'), ('Archive', 'unenrolled.a'), ('Object', 'unenrolled.o'),
                ('ArchiveSha256', 'A' * 64), ('ObjectSha256', 'A' * 64), ('MemberSha256', 'A' * 64),
                ('MemberHeaderOffset', 7), ('MemberHeaderOffset', True), ('MemberHeaderOffset', 256.0)):
            changed = copy.deepcopy(good)
            changed['OriginalHandlerAuthority'][field] = bad
            mirror(changed)
            self.reject(changed, 'authority-mutant')
        for field in good['OriginalHandlerAuthority']:
            changed = copy.deepcopy(good)
            del changed['OriginalHandlerAuthority'][field]
            mirror(changed)
            self.reject(changed, 'missing-authority-field')
        for field in ('Archive', 'Object'):
            changed = copy.deepcopy(good)
            path = changed['OriginalHandlerAuthority'][field]
            del changed['InputHashes'][path]
            del changed['InputPhysicalIdentities'][path]
            changed['ClosingFilesVerified'] -= 1
            self.reject(changed, 'unenrolled-authority-input')
        changed = copy.deepcopy(good)
        authority = changed['OriginalHandlerAuthority']
        authority.update(Object=authority['Archive'], ObjectSha256=authority['ArchiveSha256'],
            MemberSha256=authority['ArchiveSha256'])
        mirror(changed)
        self.reject(changed, 'aliased-archive-object')
        for field in ('StrongDefinitions', 'IndexBindings'):
            rows = good['OriginalHandlerAuthority'][field]
            variants = [[], rows[:1], list(reversed(rows)), rows + [rows[0]],
                [dict(rows[0], Name='Other_Handler'), rows[1]]]
            if field == 'StrongDefinitions':
                variants.append([dict(rows[0], Kind='W'), rows[1]])
            else:
                variants += [[dict(rows[0], Member='03-other.o'), rows[1]],
                    [dict(rows[0], HeaderOffset=258), rows[1]]]
            for bad in variants:
                changed = copy.deepcopy(good)
                changed['OriginalHandlerAuthority'][field] = bad
                mirror(changed)
                self.reject(changed, 'authority-symbol-rows')
        inputs = good['PositiveAuthority']['Inputs']
        for bad in (None, [], tuple(inputs), inputs[:-1], inputs + ['rescue.o'], inputs[:-1] + ['other.a']):
            changed = copy.deepcopy(good)
            changed['PositiveAuthority']['Inputs'] = bad
            self.reject(changed, 'positive-archive-inputs')
        for index in (3, 4):
            row = good['Controls'][index]
            consumed = row['ConsumedInputs']
            for bad in (None, [], tuple(consumed), consumed[:-1], list(reversed(consumed)),
                    consumed + [dict(Path='rescue.o')], consumed[:-1] + [dict(Path='other.o')]):
                changed = copy.deepcopy(good)
                changed['Controls'][index]['ConsumedInputs'] = bad
                self.reject(changed, 'duplicate-consumed-inputs')
            changed = copy.deepcopy(good)
            changed['Controls'][index]['ArchiveProviderAuthority']['MemberSha256'] = 'A' * 64
            self.reject(changed, 'unmatched-provider-authority')

    def test_archive_link_recipe_rejects_rescue_order_and_flag_mutants(self):
        good, objects = recipe_fixture(self.directory)
        argv = good['Commands'][0]['Argv']
        expected = [str(objects[index]) for index in (8, 7, 6)] + [good['Archive']['Path']]
        recipe, inputs = subject.link_recipe(good, objects)
        self.assertEqual(len(argv), 21)
        self.assertEqual(len(recipe), 20)
        self.assertEqual(inputs, expected)
        self.assertEqual(recipe, [value for value in argv if value != '-v'])
        mutants = []
        for field, bad in (('Profile', 'CM4'), ('Mode', 'Os-lto'), ('Linkage', 'direct'), ('LTO', 1),
                ('CapturedCompiler', str(self.directory / 'other-gcc.exe')),
                ('SeedBuild', str(self.directory / 'other-seed'))):
            mutants.append((dict(good, **{field: bad}), objects))
        for field in ('CapturedCompiler', 'SeedBuild'):
            changed = copy.deepcopy(good)
            del changed[field]
            mutants.append((changed, objects))
        for field in ('Path', 'Map'):
            changed = copy.deepcopy(good)
            changed['Links'][0][field] = str(self.directory / ('other-' + field))
            mutants.append((changed, objects))
            changed = copy.deepcopy(good)
            del changed['Links'][0][field]
            mutants.append((changed, objects))
        mutants += [(good, objects[:-1]), (good, objects[:-1] + (objects[0],))]
        variants = [argv[:], argv[:], argv[:], argv[:]]
        variants[0][variants[0].index(expected[0]):variants[0].index(expected[0]) + 4] = list(map(str, objects))
        variants[1].insert(-2, str(objects[1]))
        a, b = variants[2].index(expected[0]), variants[2].index(expected[3])
        variants[2][a], variants[2][b] = variants[2][b], variants[2][a]
        variants[3].remove(expected[3])
        for flag in (*RECIPE_PREFIX, '-o'):
            variants += [[value for value in argv if value != flag], [flag] + argv]
        variants += [[value for value in argv if not value.startswith('-Wl,-Map=')],
            ['-Wl,-Map=extra.map'] + argv, argv[:-1] + ['wrong.elf']]
        reordered = argv[:]
        reordered[1], reordered[2] = reordered[2], reordered[1]
        variants.append(reordered)
        wrong_script = argv[:]
        wrong_script[13] = str(self.directory / 'other-script.ld')
        variants.append(wrong_script)
        for flags in (['-Wl,--whole-archive'], ['-Wl,--no-whole-archive'], ['-u', 'SVC_Handler'],
                ['-Wl,-u,SVC_Handler'], ['-Wl,--undefined=SVC_Handler'], ['-fno-lto'],
                ['-flto-partition=balanced'], ['-Xlinker', '--undefined=SVC_Handler'],
                ['-Wl,--allow-multiple-definition'], ['-Wl,--start-group'],
                ['@synthetic.rsp'], ['-specs=synthetic.specs'], ['-unknown-synthetic-flag']):
            variants.append(argv[:-2] + flags + argv[-2:])
        for variant in variants:
            changed = copy.deepcopy(good)
            changed['Commands'][0]['Argv'] = variant
            mutants.append((changed, objects))
        for rows in ([], good['Commands'] * 2):
            mutants.append((dict(good, Commands=rows), objects))
        for index, (report, selected) in enumerate(mutants):
            def rejects():
                try:
                    subject.link_recipe(report, selected)
                except (ValueError, TypeError, KeyError, AttributeError):
                    return True
                return False
            with self.subTest(mutant=index):
                self.probe('recipe-mutant', (report, selected), rejects, True)

    def test_link_substitution_keeps_archive_and_verifies_all_original_objects(self):
        suite = self.empty_suite()
        suite.output = self.directory / 'owned-output'
        suite.output.mkdir()
        suite.result, suite.objects = recipe_fixture(self.directory / 'admitted')
        suite.archive = Path(suite.result['Archive']['Path'])
        payloads = {path: ('SYNTHETIC ORIGINAL %d\n' % index).encode('ascii')
            for index, path in enumerate(suite.objects)}
        payloads[suite.archive] = b'SYNTHETIC ARCHIVE NOT AN AR\n'
        for path, raw in payloads.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        suite.sources = [dict(ObjectSha256=sha(payloads[path])) for path in suite.objects]
        suite.archive_hash = sha(payloads[suite.archive])
        suite.link_argv, suite.link_inputs = subject.link_recipe(suite.result, suite.objects)
        suite.report = dict(FreshLinksExecuted=0)
        reads, recorded, commands = [], [], []
        def read(path, digest=None):
            raw = path.read_bytes()
            reads.append(str(path))
            if digest is not None and sha(raw) != digest:
                raise ValueError('synthetic admitted object changed')
            return raw
        suite.watch = SimpleNamespace(read=read)
        suite.api = SimpleNamespace(files_under=lambda directory: {
            path.relative_to(directory).as_posix(): path for path in directory.rglob('*') if path.is_file()})
        def record(path, required=True):
            if required:
                self.assertTrue(path.is_file())
            if path.exists():
                recorded.append(str(path))
        suite.record_output = record
        bad = dict(mode=None)
        def command(argv, label, expected_failure=False):
            elf = Path(argv[-1])
            commands.append(dict(Argv=argv, Label=label, ExpectedFailure=expected_failure))
            (elf.parent / 'image.map').write_bytes(b'SYNTHETIC MAP\n')
            for name in LTO_FILES:
                (elf.parent / name).write_bytes(('SYNTHETIC ' + name + '\n').encode('ascii'))
            if not expected_failure or bad['mode'] == 'rejected-image':
                elf.write_bytes(b'SYNTHETIC NOT AN ELF\n')
            if bad['mode'] == 'unexpected-file':
                (elf.parent / 'unowned.tmp').write_bytes(b'UNEXPECTED\n')
            if bad['mode'] == 'changed-original':
                suite.objects[0].write_bytes(b'CHANGED ORIGINAL\n')
            return SimpleNamespace(returncode=1 if expected_failure else 0)
        suite.command = command
        default = [str(suite.objects[index]) for index in (8, 7, 6)] + [str(suite.archive)]
        changed = self.directory / 'changed.o'
        changed.write_bytes(b'SYNTHETIC CHANGED TU\n')
        reverse = self.directory / 'reverse.a'
        reverse.write_bytes(b'SYNTHETIC REPLACEMENT ARCHIVE\n')
        cases = [('positive', {}, default), ('alternate-explicit', dict(explicit=[suite.objects[8], changed, suite.objects[6]],
            expected_failure=True), [str(suite.objects[8]), str(changed), str(suite.objects[6]), str(suite.archive)]),
            ('reverse', dict(archive=reverse, expected_failure=True), default[:-1] + [str(reverse)]),
            ('duplicate', dict(added=changed, expected_failure=True), default + [str(changed)])]
        for name, kwargs, wanted in cases:
            reads.clear()
            _, elf, link_map, consumed = suite._link(name, **kwargs)
            self.assertEqual(consumed, wanted)
            actual = commands[-1]['Argv']
            self.assertEqual([value for value in actual if value.endswith(('.o', '.a'))], wanted)
            self.assertEqual(actual, [suite.result['CapturedCompiler'],
                *(flag for flag in RECIPE_PREFIX if flag != '-v'),
                str(Path(suite.result['SeedBuild']) / 'source/tools/fixtures/classic_final_image/link.ld'),
                *wanted, '-Wl,-Map=' + str(link_map), '-o', str(elf)])
            self.assertEqual(actual[-2:], ['-o', str(elf)])
            self.assertIn('-Wl,-Map=' + str(link_map), actual)
            self.assertNotIn('-v', actual)
            self.assertEqual(set(reads), set(map(str, (*suite.objects, suite.archive))))
        for mode in ('unexpected-file', 'rejected-image', 'changed-original'):
            bad['mode'] = mode
            with self.assertRaises(ValueError):
                suite._link(mode, expected_failure=True)
        self.assertEqual(suite.report['FreshLinksExecuted'], 7)
        (self.directory / 'mock-commands.json').write_bytes(encoded(commands))
        (self.directory / 'recorded-outputs.json').write_bytes(encoded(recorded))

    def test_reverse_archive_adapter_requires_raw_schema_not_invented_flag(self):
        fields = ('OriginalPayloadsBound', 'OnlyRuntimeStatePayloadChanged',
            'IndexAnchorSubstitutionChecked', 'OtherIndexRowsIdentical')
        good = dict(Status='CM3-LTO-ARCHIVE-REPLACEMENT-BYTE-CONTROL-PASS-NOT-QUALIFIED',
            **dict.fromkeys(fields, True))
        variants = [good, dict(good, Status='PASS')]
        for field in fields:
            variants += [dict(good, **{field: bad}) for bad in (False, 1, None)]
        for index, evidence in enumerate(variants):
            directory = self.directory / ('adapter-%02d' % index)
            directory.mkdir()
            suite = self.empty_suite()
            suite.output = directory
            suite.archive = directory / 'original.a'
            suite.archive_hash = sha(b'ORIGINAL RAW AR\n')
            suite.archive.write_bytes(b'ORIGINAL RAW AR\n')
            suite.objects = tuple(directory / ('%02d-original.o' % value) for value in range(9))
            original = [b'ORIGINAL MEMBER ' + str(value).encode('ascii') for value in range(6)]
            for path, raw in zip(suite.objects, original):
                path.write_bytes(raw)
            suite.sources = [dict(ObjectSha256=sha(raw)) for raw in original]
            suite.result = dict(Archive=dict(Members=[dict(Name=path.name) for path in suite.objects[:6]]))
            changed = directory / 'changed.o'
            changed_raw = b'CHANGED STATE MEMBER\n'
            changed.write_bytes(changed_raw)
            suite.watch = SimpleNamespace(read=lambda path, digest=None: path.read_bytes())
            suite.tools, suite.plugin = dict(ar=directory / 'ar.exe'), directory / 'plugin.dll'
            def write(name, raw):
                path = directory / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                return path
            suite.write_input = write
            suite.record_output = lambda path: self.assertTrue(path.is_file())
            sentinel = object()
            def inspect(raw, replacement, members, changed_bytes, *, parse_archive):
                self.assertEqual(raw, b'ORIGINAL RAW AR\n')
                self.assertEqual(replacement, b'REPLACEMENT RAW AR\n')
                self.assertEqual(members, original)
                self.assertEqual(changed_bytes, changed_raw)
                self.assertIs(parse_archive, sentinel)
                return copy.deepcopy(evidence)
            suite.modules = dict(archive=SimpleNamespace(inspect_replacement=inspect),
                archive_parser=SimpleNamespace(archive_records=sentinel))
            def command(argv, label):
                self.assertEqual(label, 'create reverse-v2 archive')
                self.assertEqual(argv[:4], [str(suite.tools['ar']), '--plugin', str(suite.plugin), 'rcsD'])
                self.assertEqual([Path(path).read_bytes() for path in argv[5:]],
                    [changed_raw if value == 1 else raw for value, raw in enumerate(original)])
                Path(argv[4]).write_bytes(b'REPLACEMENT RAW AR\n')
                (directory / 'mock-command.json').write_bytes(encoded(argv))
            suite.command = command
            def accepted():
                try:
                    archive, result = suite.reverse_archive(changed)
                except ValueError:
                    return False
                self.assertIs(result['ReplacementValidated'], True)
                self.assertNotIn('ReplacementValidated', evidence)
                self.assertEqual(result['Sha256'], sha(archive.read_bytes()))
                return True
            self.probe('archive-schema', evidence, accepted, index == 0)

    def test_prepare_enrolls_only_buffers_under_real_admission_guards(self):
        enrolled, loaded, constructors = {}, [], []
        def read(path, digest):
            self.assertEqual(digest, sha(BUFFERS[path]))
            enrolled[path] = BUFFERS[path]
            return BUFFERS[path]
        admitted = SimpleNamespace(watch=SimpleNamespace(read=read), buffers={},
            close=lambda: self.guards('admission'))
        def prepare(args):
            self.guards('admission')
            return SimpleNamespace(admitted=admitted), dict(utility=object())
        def fake_load(name, path, raw):
            self.guards('admission')
            self.assertEqual(raw, BUFFERS[path])
            loaded.append(str(path))
            if name == 'archive_link_declaration_admission':
                return SimpleNamespace(prepare=prepare, suite_type=lambda base: base)
            self.assertEqual(path.read_bytes(), raw)
            with self.assertRaisesRegex(ValueError, 'unknown executed helper import'):
                (self.directory / 'unknown.py').read_bytes()
            return SimpleNamespace()
        def constructor(args, candidate, modules, buffers):
            self.guards('admission')
            self.assertIs(candidate, admitted)
            self.assertEqual(buffers, enrolled)
            self.assertEqual(admitted.buffers, enrolled)
            constructors.append(True)
            return 'synthetic-suite'
        with patch.object(subject, 'load', side_effect=fake_load), \
                patch.object(subject, 'suite_type', return_value=constructor):
            suite, _ = subject.prepare(SimpleNamespace())
        self.assertEqual(suite, 'synthetic-suite')
        self.assertEqual(constructors, [True])
        self.assertEqual(len(loaded), len(subject.PINS) + 2)
        self.assertEqual(set(enrolled), {ROOT / row[0] for row in subject.PINS.values()} |
            {SUBJECT, HERE / 'archive.py', HERE / 'diagnostics.py', HERE / 'CONTRACT.md'})
        (self.directory / 'enrollment.json').write_bytes(encoded({str(path): sha(raw) for path, raw in enrolled.items()}))
        (self.directory / 'loaded.json').write_bytes(encoded(loaded))

    def test_early_output_identity_finish_guards_and_postclose_revocation(self):
        suite = self.empty_suite()
        suite.output = self.directory / 'early-output'
        suite._started = suite._finished = False
        suite.admitted = SimpleNamespace(close=lambda: None)
        suite.api = SimpleNamespace(checked_path=lambda path, **kw: path)
        suite.environment, suite.commands, suite.report = {}, [], report_fixture()
        def save(name, value):
            self.assertTrue(suite._started)
            info = suite.output.stat()
            self.assertEqual(suite.output_identity, (info.st_dev, info.st_ino))
            raise OSError('synthetic first journal failure')
        suite._save = save
        with self.assertRaisesRegex(OSError, 'first journal failure'):
            suite.start()
        self.assertTrue(suite._started)
        self.assertEqual(list(suite.output.iterdir()), [])
        events = []
        def hook(error):
            self.guards('finalization')
            events.append('failure-hook')
            suite.report.update(dict.fromkeys(FLAGS, True))
        suite._failure = hook
        def verify():
            self.guards('finalization')
            raise OSError('synthetic closing failure')
        suite.verify_objects = verify
        def recover(candidate, error):
            self.guards('finalization')
            events.append('recovery')
            candidate._failure(error)
        suite.modules = dict(recovery=SimpleNamespace(revoke_failure=recover))
        self.assert_revoked(suite.finish(OSError('synthetic first journal failure')))
        self.assertEqual(events, ['failure-hook', 'recovery', 'failure-hook'])
        (self.directory / 'early-failure-report.json').write_bytes(encoded(suite.report))
        for late in (False, True):
            candidate = self.empty_suite()
            candidate.report = report_fixture()
            candidate.commands = candidate.report['Commands']
            candidate._started, candidate._finished = True, False
            candidate.expected = {'commands.json': sha(b'SYNTHETIC COMMANDS\n')}
            candidate.watch = SimpleNamespace(hashes={Path(path): digest
                for path, digest in candidate.report['InputHashes'].items()})
            identities = {Path(path): tuple(value) for path, value in candidate.report['InputPhysicalIdentities'].items()}
            closes = []
            def close():
                self.guards('finalization')
                closes.append(True)
            candidate.admitted = SimpleNamespace(close=close, outer_watch=SimpleNamespace(identities=identities))
            candidate.verify_objects = lambda: self.guards('finalization')
            output = self.directory / ('finish-late' if late else 'finish-good')
            output.mkdir()
            def save_finish(name, value):
                self.guards('finalization')
                raw = encoded(value)
                (output / name).write_bytes(raw)
                candidate.expected[name] = sha(raw)
            candidate._save = save_finish
            checks = []
            def check():
                self.guards('finalization')
                checks.append(True)
                if late and len(checks) == 2:
                    raise OSError('synthetic post-close output drift')
            candidate._verify_outputs = check
            candidate._failure = lambda error: self.guards('finalization')
            def recovery_hook(target, error):
                self.guards('finalization')
                target._failure(error)
            candidate.modules = dict(recovery=SimpleNamespace(revoke_failure=recovery_hook))
            report = candidate.finish()
            self.assertEqual(len(checks), 2)
            self.assertEqual(len(closes), 2)
            if late:
                self.assert_revoked(report)
            else:
                subject.require_report(report)
                retained = json.loads((output / 'artifacts.json').read_bytes())['Artifacts']
                self.assertNotIn('artifacts.json', retained)
                self.assertEqual(retained['results.json'], sha((output / 'results.json').read_bytes()))
            (output / 'returned-report.json').write_bytes(encoded(report))
        target = self.empty_suite()
        target._started = target._finished = False
        target.report = report_fixture()
        target.output = self.directory / 'failed-mkdir'
        target.admitted = SimpleNamespace(close=lambda: None)
        target.api = SimpleNamespace(checked_path=lambda path, **kw: path)
        with patch.object(Path, 'mkdir', side_effect=OSError('synthetic mkdir failure')):
            with self.assertRaisesRegex(OSError, 'mkdir failure'):
                target.start()
        self.assertFalse(target._started)
        self.assertFalse(target.output.exists())

    def test_revoke_wrapper_forceclears_throwing_and_reenabling_hooks(self):
        for throwing in (False, True):
            report, events = report_fixture(), []
            suite = SimpleNamespace(report=report, _started=False)
            def failure(error):
                events.append('failure')
                report.update(Status=PASS, **dict.fromkeys(FLAGS, True))
                if throwing:
                    raise OSError('synthetic hook failure')
            suite._failure = failure
            original = suite._failure
            subject.revoke_failure(suite, recovery, BrokenPipeError('synthetic pipe failure'))
            self.assertIs(suite._failure, original)
            self.assert_revoked(report)
            self.assertEqual(events, ['failure'])
            self.assertIn('BrokenPipeError', report['PrimaryError'])
            self.assertEqual(bool(report['ClosingErrors']), throwing)
            (self.directory / ('hook-%s.json' % throwing)).write_bytes(encoded(report))
        for calls_hook in (False, True):
            report = report_fixture()
            suite = SimpleNamespace(report=report)
            def failure(error):
                report.update(Status=PASS, **dict.fromkeys(FLAGS, True))
                raise OSError('synthetic hook escape')
            suite._failure = failure
            def malicious(target, error):
                self.assert_revoked(target.report)
                try:
                    if calls_hook:
                        target._failure(error)
                finally:
                    target.report.update(Status=PASS, **dict.fromkeys(FLAGS, True))
                    raise RuntimeError('synthetic recovery escape')
            with self.assertRaisesRegex(RuntimeError, 'recovery escape'):
                subject.revoke_failure(suite, SimpleNamespace(revoke_failure=malicious), ValueError('primary'))
            self.assert_revoked(report)
            (self.directory / ('escape-%s.json' % calls_hook)).write_bytes(encoded(report))

    def test_cli_arguments_summary_guards_and_run_error_dispatch(self):
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'synthetic-' + name)]
        for bad in ([], argv[:-2], argv + ['--mode', 'O2'], argv + ['--linkage', 'direct'],
                argv + ['--recipe', 'anything'], ['--native', 'abbreviated'] + argv[2:]):
            with self.subTest(argv=bad), patch.object(subject, 'prepare') as prepare:
                with self.assertRaises(SystemExit) as caught:
                    subject.main(bad)
                self.assertEqual(caught.exception.code, 2)
                prepare.assert_not_called()
        checked = []
        original = subject.require_report
        def require(report):
            self.guards('completion')
            checked.append(True)
            original(report)
        def prepare(args):
            self.assertEqual(vars(args), {name.replace('-', '_'): 'synthetic-' + name for name in CLI_NAMES})
            return object(), {}
        with patch.object(subject, 'prepare', side_effect=prepare), \
                patch.object(subject, 'run', return_value=report_fixture()), \
                patch.object(subject, 'require_report', side_effect=require), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(subject.main(argv), 0)
        self.assertEqual(checked, [True])
        summary = json.loads(output.getvalue())
        self.assertEqual(summary['FreshLinksExecuted'], 6)
        self.assertEqual(summary['IntendedLinkRejects'], 5)
        self.assertEqual(summary['RequiredCellsSatisfied'], 0)
        (self.directory / 'summary.json').write_bytes(encoded(summary))
        for phase in ('start', 'links', None):
            events = []
            def start():
                events.append('start')
                if phase == 'start':
                    raise OSError('synthetic start failure')
            def links():
                events.append('links')
                if phase == 'links':
                    raise RuntimeError('synthetic link failure')
            def finish(error):
                events.append('finish')
                self.assertEqual(error is None, phase is None)
                return dict(Error=None if error is None else str(error))
            value = subject.run(SimpleNamespace(start=start, run_links=links, finish=finish), {})
            self.assertEqual(events, ['start', 'finish'] if phase == 'start' else ['start', 'links', 'finish'])
            (self.directory / ('run-%s.json' % phase)).write_bytes(encoded(dict(Events=events, Report=value)))

    def test_cli_summary_failure_recovery_guards_and_ambient_negative(self):
        # The outer harness guard must not count as a production guard checkpoint.
        with self.assertRaises(self.failureException):
            self.guards('completion')
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'synthetic-' + name)]
        for throwing in (False, True):
            report, events = report_fixture(), []
            suite = SimpleNamespace(report=report, _started=False)
            def failure(error):
                self.guards('recovery')
                events.append('failure')
                report.update(Status=PASS, **dict.fromkeys(FLAGS, True))
                raise OSError('synthetic failure hook failure')
            suite._failure = failure
            def revoke(target, error):
                self.guards('recovery')
                self.assertIsInstance(error, BrokenPipeError)
                events.append('recovery')
                recovery.revoke_failure(target, error)
                if throwing:
                    report.update(Status=PASS, **dict.fromkeys(FLAGS, True))
                    raise RuntimeError('synthetic recovery failure')
            def printing(*args, **kwargs):
                if kwargs.get('file') is sys.stderr:
                    return None
                self.guards('completion')
                events.append('summary')
                self.assertIs(kwargs.get('flush'), True)
                raise BrokenPipeError('synthetic summary failure')
            with patch.object(subject, 'prepare', return_value=(suite, dict(recovery=SimpleNamespace(revoke_failure=revoke)))), \
                    patch.object(subject, 'run', return_value=report), \
                    patch.object(subject, 'print', side_effect=printing, create=True):
                self.assertEqual(subject.main(argv), 1)
            self.assertEqual(events, ['summary', 'recovery', 'failure'])
            self.assert_revoked(report)
            self.assertIn('BrokenPipeError', report['PrimaryError'])
            (self.directory / ('revoked-%s.json' % throwing)).write_bytes(encoded(report))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    if output.exists() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external retained output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized -I -S -B interpreter required')
    output.mkdir(parents=True, exist_ok=False)
    global CASE_ROOT, BUFFERS, subject, declaration, utility, recovery
    CASE_ROOT = output / 'cases'
    CASE_ROOT.mkdir()
    log = io.StringIO()
    with patch('subprocess.Popen', side_effect=AssertionError('host safety net: processes forbidden')), \
            patch('os.system', side_effect=AssertionError('host safety net: shell forbidden')), \
            redirect_stdout(log), redirect_stderr(log):
        raw = SUBJECT.read_bytes()
        subject = load('_synthetic_current_archive_link_controls', SUBJECT, raw)
        paths = {SUBJECT, Path(__file__).resolve(), HERE / 'archive.py', HERE / 'diagnostics.py', HERE / 'CONTRACT.md'}
        paths.update(ROOT / row[0] for row in subject.PINS.values())
        declaration_path = ROOT / subject.PINS['declaration'][0]
        declaration = load('_synthetic_archive_link_declaration_utilities', declaration_path, declaration_path.read_bytes())
        for name in ('utility', 'recovery'):
            paths.add(ROOT / declaration.PINS[name][0])
        BUFFERS = {path: path.read_bytes() for path in sorted(paths)}
        if BUFFERS[SUBJECT] != raw:
            raise ValueError('driver changed during source capture')
        for relative, expected in (*subject.PINS.values(), declaration.PINS['utility'], declaration.PINS['recovery']):
            if sha(BUFFERS[ROOT / relative]) != expected:
                raise ValueError('pinned helper changed: ' + relative)
        if BUFFERS[declaration_path] != declaration_path.read_bytes():
            raise ValueError('declaration utility changed during source capture')
        utility_path = ROOT / declaration.PINS['utility'][0]
        utility = load('_synthetic_archive_link_generic_utilities', utility_path, BUFFERS[utility_path])
        recovery_path = ROOT / declaration.PINS['recovery'][0]
        recovery = load('_synthetic_archive_link_recovery', recovery_path, BUFFERS[recovery_path])
        sources = []
        for path, source in BUFFERS.items():
            target = output / 'source-buffers' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source)
            sources.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(),
                Sha256=sha(source), Size=len(source)))
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ControlsTests)
        if suite.countTestCases() != 10:
            raise ValueError('exact ten-method bounded controls suite required')
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    (output / 'tests.log').write_text(log.getvalue(), encoding='utf-8', newline='\n')
    def inventory():
        files = {}
        for path in sorted(output.rglob('*')):
            if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('retained reparse/symlink forbidden')
            relative = path.relative_to(output).as_posix()
            if path.is_file() and relative not in ('results.json', 'fixture-manifest.json'):
                data = path.read_bytes()
                files[relative] = dict(Size=len(data), Sha256=sha(data))
        return files
    initial = inventory()
    source_hashes = {str(path): sha(raw) for path, raw in BUFFERS.items()}
    closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    copied = all((output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])] for row in sources)
    second_closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    second_inventory = inventory()
    closed = source_hashes == closing == second_closing
    fixtures_closed = initial == second_inventory
    complete = (result.wasSuccessful() and result.testsRun == 10 and not result.skipped
        and not result.expectedFailures and not result.unexpectedSuccesses and copied and closed and fixtures_closed)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun, Failures=len(result.failures),
        Errors=len(result.errors), Skipped=len(result.skipped), Scope='SYNTHETIC_CURRENT_ARCHIVE_LINK_DRIVER_ONLY',
        SourceBuffers=sources, SourceHashes=source_hashes, ClosingSourceHashes=closing,
        SecondClosingSourceHashes=second_closing, SourceCopiesVerified=copied, SourceClosureVerified=closed,
        FixtureClosureVerified=fixtures_closed, AccountingVerified=copied and closed and fixtures_closed,
        FixtureInventorySha256=sha(encoded(initial)), SecondFixtureInventorySha256=sha(encoded(second_inventory)),
        ManifestArtifactCount=len(initial) + 1, RetainedFileCount=len(initial) + 2,
        FixturesRetained=True, Admission=False, AdmissionMocked=True, ActualCaptureRead=False,
        ReaderExecuted=False, CompilerInvocations=0, CpuExecution=False, BoardExecution=False,
        Qualification=False, RequiredCellsSatisfied=0,
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    receipt = encoded(report)
    (output / 'results.json').write_bytes(receipt)
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', SourceBuffers=sources,
        Artifacts=dict(initial, **{'results.json': dict(Size=len(receipt), Sha256=sha(receipt))})))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (initial != inventory() or (output / 'results.json').read_bytes() != receipt
            or (output / 'fixture-manifest.json').read_bytes() != manifest
            or any(path.read_bytes() != source for path, source in BUFFERS.items())):
        raise ValueError('post-accounting retained artifact/source closing failed')
    print(json.dumps(dict(Status=report['Status'], Tests=report['Tests'], Failures=report['Failures'],
        Errors=report['Errors'], Receipt=str(output / 'results.json'), Sha256=sha(receipt),
        ManifestSha256=sha(manifest), TestedDriverSha256=sha(BUFFERS[SUBJECT]),
        TestSha256=sha(BUFFERS[Path(__file__).resolve()])), sort_keys=True), flush=True)
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
