"""Durable synthetic archive-isolation driver tests, not compiler evidence."""
import argparse
import contextlib
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'controls.py'
CASE_ROOT = None
BUFFERS = {}
subject = links = declaration = utility = recovery = common = probes = replay = None
EXPECTED_METHODS = 12
FROZEN_DRIVER = '08DBC3BEDD162B56B5479AAFEC5635E2610F6E6E9AD2C956E3C646D63F436368'
FROZEN_CONTRACT = '3E4613E8F53DF387A5825EE966AD1FB88210B833FEDB57CFD43089283A86B628'
PASS = 'CURRENT-CM3-LTO-ARCHIVE-ISOLATION-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_CPU_FREE_COMMON_AND_SLOT_ISOLATION_ONLY'
PLAN = ('discover isolated context_core', 'compile isolated context_core', 'inspect slim context_core',
    'discover isolated context_runtime_state', 'compile isolated context_runtime_state',
    'inspect slim context_runtime_state', 'discover isolated context_panic', 'compile isolated context_panic',
    'inspect slim context_panic', 'create isolated-common archive', 'link isolated-common',
    'link isolated-common-emit', 'disassemble isolated-common-emit')
PHASES = ('CpuFreeCommonValidated', 'SourceOwnershipValidated', 'ArchiveReplacementValidated',
    'WholeSlotAccessIsolation', 'PositiveLinkRevalidated', 'InputClosureVerified', 'OutputSealVerified',
    'FrozenEvidenceRecordsValidated')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'RequiredCellSatisfied', 'FullABIProof',
    'FullSemanticABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'PolicyEquivalence', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified',
    'TypedDeclarationProbesValidated', 'FiveLinkControlsValidated', 'RawIRIdentityClaim',
    'CompleteHandlerBodiesValidated', 'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof')
COMMON = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c')
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
CLI_NAMES = ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
    'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
    'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir')
RECIPE_PREFIX = ('-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto',
    '-flto-partition=one', '-save-temps=obj', '-v', '-nostdlib', '-Wl,-plugin-opt=-save-temps',
    '-Wl,--gc-sections,--no-undefined,--fatal-warnings,--build-id=none,-z,noexecstack', '-T')
LTO_FILES = ('image.elf.ltrans.out', 'image.elf.ltrans0.ltrans.args.0', 'image.elf.ltrans0.ltrans.o',
    'image.elf.ltrans0.ltrans.s', 'image.elf.ltrans0.ltrans_args', 'image.elf.ltrans0.o',
    'image.elf.ltrans_args', 'image.elf.res', 'image.elf.wpa.args.0')
FIXED_SOURCES = {
    'links': ('tools/fixtures/cm3_current_lto_archive_links/controls.py',
        '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'declaration': ('tools/fixtures/cm3_current_lto_archive_abi/controls.py',
        '818D758CDD7DABC35BFA62E42EACC24929C8F3E7FC2870238D66B8FD059C2F5D'),
    'utility': ('tools/fixtures/cm0_final_cell/controls.py',
        '9FA3297C5C1D3861F8B422977E876D40B0F6D7275AA4431B0AC579AECB777C9A'),
    'recovery': ('tools/fixtures/cm3_lto_abi_controls/controls.py',
        '7984A228966FC17641BD83D23486DB7E50BC2B7E5BC12D70A712F6E83800F14F'),
    'common': ('tools/fixtures/cm3_lto_isolation/isolation.py',
        '6EC1242D0ABBB120E2D684B30389B81043A67D267DE6F01F63F400FEC3E76524'),
    'probes': ('tools/fixtures/cm0_final_cell/components.py',
        '16490A20B1A75C5DBD2D21A5FED988C5BD82F4DE919350985B33491CE473A5F7'),
    'replay': ('tools/freeze_replay.py',
        '142BDDE647122DB2D66EF66E4C44A33ECEAA9292FFE304EF3C7CBCC740283275'),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_nlink, info.st_size]


def files_under(root):
    result = {}
    for path in root.rglob('*'):
        if path.is_symlink() or path.lstat().st_file_attributes & 0x400:
            raise ValueError('retained reparse/symlink forbidden')
        if path.is_file():
            result[path.relative_to(root).as_posix()] = path
    return result


def recipe_fixture(root):
    objects = tuple(root / ('%02d-synthetic.o' % index) for index in range(9))
    archive, image, link_map = root / 'libcm3_context.a', root / 'baseline.elf', root / 'baseline.map'
    compiler, seed = root / 'arm-none-eabi-gcc.exe', root / 'synthetic-seed'
    inputs = [*(str(objects[index]) for index in (8, 7, 6)), str(archive)]
    argv = [str(compiler), *RECIPE_PREFIX,
        str(seed / 'source/tools/fixtures/classic_final_image/link.ld'), *inputs,
        '-Wl,-Map=' + str(link_map), '-o', str(image)]
    return dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        CapturedCompiler=str(compiler), SeedBuild=str(seed), Archive=dict(Path=str(archive)),
        Links=[dict(Path=str(image), Map=str(link_map))], Commands=[dict(Label='link ordinary', Argv=argv)]), objects


def source_flags(root):
    return ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto', '-fno-fat-lto-objects',
        '-ffreestanding', '-DFIBER_PORT_ARMV7M=1', '-DFIBER_SCHEDULER_BASEPRI=16',
        '-I' + str(root / 'fiber/port/ARM_CM3'), '-I', str(root.parent / 'cmsis'),
        '-include', str(root / 'tools/fixtures/classic_final_image/main.h')]


def slot_fixture(port_source, assembly, image):
    body_names = ('fiber_internal_runtime_load_current_context',
        'fiber_internal_runtime_context_configuration_is_open', 'fiber_internal_runtime_select_scheduler_candidate',
        'fiber_internal_runtime_publish_current_context', 'fiber_internal_runtime_require_current_context',
        'ctxrt_v1_set_dispatcher')
    # Deliberately modeled leaf records; no source protocol or ELF was inspected.
    base = dict(Name='fiber_internal_runtime_scheduler', Provider='SYNTHETIC_LTRANS',
        InputSection='.bss', InputSectionIndex=1, OutputSectionIndex=2, Size=4,
        SymbolOffset=0, Entry=0x20000000)
    offsets = dict(Closed=4, FirstSelection=8, User=92)
    state_names = dict(Closed='fiber_internal_runtime_context_configuration_closed',
        FirstSelection='fiber_internal_runtime_scheduler_first_selection_started',
        User='fiber_internal_runtime_scheduler_user')
    state_objects = {role: dict(base, Name=state_names[role], SymbolOffset=offset,
        Entry=base['Entry'] + offset) for role, offset in offsets.items()}
    proof = dict(Status='CM3-LTO-ARCHIVE-SLOT-ISOLATION-PASS-NOT-QUALIFIED',
        Scope='NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_SECTION_MEDIATED_SLOT_ACCESSES_ONLY',
        Profile='CM3', Mode='O2-lto', Linkage='archive', EmitRelocs=True,
        SlotIsolationValidated=True, RawSectionSymbolsPreserved=True,
        AllSectionMediatedSlotReferencesValidated=True, StateOffsetsBound=True,
        StateLayout=dict(Base=base, Offsets=offsets, Objects=state_objects),
        HandlerLoadPairs=2, ClosedCommonBodies=6,
        CommonLoads=5, CommonStores=1, SlotReferences=8, AppliedSlotReferences=8, RequiredCellsSatisfied=0,
        Publisher='fiber_internal_runtime_publish_current_context', SourceSha256=sha(port_source),
        AssemblySha256=sha(assembly), MachineSha256=sha(image.prelink.data),
        FinalSha256=sha(image.final.data), LinkMapSha256=image.link_map_hash,
        SlotOrigin=dict(Name='fiber_internal_runtime_current_context_slot',
            InputSection='.bss.fiber_runtime_current_context_slot', Size=4, SymbolOffset=0),
        SlotAlias='.LANCHOR_SYNTHETIC', SourcePairs=[], GeneratedPairs=[],
        HandlerLoads=[dict(Owner=name, Register=register) for name, register in
            (('SVC_Handler', 'r0'), ('PendSV_Handler', 'r1'))],
        CommonBodies=[dict(Name=name, CompleteBodyValidated=True,
            MachineBodySha256=sha(b'SYNTHETIC BODY MACHINE ' + name.encode('ascii')),
            FinalBodySha256=sha(b'SYNTHETIC BODY FINAL ' + name.encode('ascii'))) for name in body_names])
    proof.update(dict.fromkeys(('CommonSourceOwnershipValidated', 'CompleteHandlerBodiesValidated',
        'ArbitraryPointerAliasProof', 'WholeProgramMemorySafetyProof', 'FullSemanticABIProof',
        'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated',
        'PolicyEquivalence', 'Qualification', 'CellContractSatisfied', 'CpuExecution', 'BoardExecution',
        'GlobalFreezeQualified', 'RequiredCellSatisfied'), False))
    return proof


class SyntheticWatch:
    """Real byte/identity closing over synthetic files, never capture admission."""
    def __init__(self):
        self.hashes, self.identities = {}, {}
        self.closes = 0

    def read(self, path, digest=None):
        path = Path(path).resolve()
        if path not in BUFFERS and not path.is_relative_to(CASE_ROOT):
            raise AssertionError('synthetic watch cannot read actual evidence: ' + str(path))
        raw = path.read_bytes()
        value = sha(raw)
        if digest is not None and digest != value:
            raise ValueError('synthetic input hash mismatch: ' + str(path))
        if path in self.hashes and (self.hashes[path] != value or self.identities[path] != tuple(identity(path))):
            raise ValueError('synthetic input drift: ' + str(path))
        self.hashes[path], self.identities[path] = value, tuple(identity(path))
        return raw

    def structured(self, path):
        return json.loads(self.read(path))

    def close(self):
        self.closes += 1
        for path, digest in list(self.hashes.items()):
            self.read(path, digest)


def synthetic_constructor(directory):
    """Produce filesystem-backed generic Suite inputs, not an admitted capture."""
    inputs, output = directory / 'modeled-inputs', directory / 'owned-output'
    inputs.mkdir()
    watch = SyntheticWatch()

    def write(path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        watch.read(path)
        return path

    seed, capture = inputs / 'seed', inputs / 'capture'
    source_names = (*COMMON, 'fiber/port/ARM_CM3/fiber_port.c', 'fiber/port/ARM_CM3/fiber_port_boot.c',
        'fiber/port/ARM_CM3/fiber_port_exception.c', 'fiber/port/fiber_port_context_cohort_expectation.c',
        'tools/fixtures/classic_final_image/application.c', 'tools/fixtures/classic_final_image/startup.S')
    header = write(seed / 'source/tools/fixtures/classic_final_image/main.h', b'SYNTHETIC FORCED HEADER\n')
    script = write(seed / 'source/tools/fixtures/classic_final_image/link.ld', b'SYNTHETIC SCRIPT NOT FOR LINKING\n')
    write(seed / 'source/tools/runtime_sources.json', b'{"SyntheticNotARuntimeManifest": true}\n')
    sources, payloads = [], []
    for index, relative in enumerate(source_names):
        source_raw = ('SYNTHETIC SOURCE %d NOT C OR ASSEMBLY\n' % index).encode('ascii')
        source = write(seed / 'source' / relative, source_raw)
        object_raw = ('SYNTHETIC OBJECT %d NOT ELF\n' % index).encode('ascii')
        obj = write(capture / 'objects' / ('%02d-' % index + Path(relative).stem + '.o'), object_raw)
        payloads.append(object_raw)
        sources.append(dict(Source=str(source), SourceSha256=sha(source_raw), Object=str(obj),
            ObjectSha256=sha(object_raw), SlimIR=index != 8, CompileFlags=source_flags(seed / 'source'),
            ActualCompileDependencies=[dict(Path=str(source), Sha256=sha(source_raw)),
                dict(Path=str(header), Sha256=sha(header.read_bytes()))]))
    manifest = {path.relative_to(seed).as_posix(): watch.hashes[path] for path in list(watch.hashes)
        if path.is_relative_to(seed)}
    write(seed / 'artifacts.json', encoded(dict(Artifacts=manifest)))
    tools = {}
    for name in ('gcc', 'nm', 'readelf', 'objdump', 'ar', 'ld'):
        tools[name] = write(capture / 'toolchain/bin' / ('arm-none-eabi-' + name + '.exe'),
            ('SYNTHETIC %s NEVER EXECUTE\n' % name).encode('ascii'))
    plugin = write(capture / 'toolchain/liblto_plugin.dll', b'SYNTHETIC PLUGIN NEVER LOAD\n')
    archive = write(capture / 'archive/libcm3_context.a', b'SYNTHETIC BASELINE NOT AR\n')
    elf = write(capture / 'ordinary/image.elf', b'SYNTHETIC BASELINE NOT ELF\n')
    link_map = write(capture / 'ordinary/image.map', b'SYNTHETIC BASELINE NOT A LINK MAP\n')
    emitted = write(capture / 'emit/image.elf', b'SYNTHETIC ORIGINAL EMITTED NOT ELF\n')
    emitted_map = write(capture / 'emit/image.map', b'SYNTHETIC ORIGINAL EMITTED NOT A LINK MAP\n')
    emitted_machine = write(capture / 'emit/actual-original-machine.o', b'SYNTHETIC ORIGINAL MACHINE NOT ELF\n')
    write(Path(str(emitted) + '.dis'), b'SYNTHETIC ORIGINAL DISASSEMBLY\n')
    write(Path(str(emitted) + '.ltrans0.ltrans.s'), b'SYNTHETIC ORIGINAL LTRANS ASSEMBLY\n')
    write(capture / 'environment.json', encoded(dict(PATH='SYNTHETIC CLOSED PATH', TEMP='SYNTHETIC OLD TEMP',
        TMP='SYNTHETIC OLD TMP')))
    explicit = [sources[index]['Object'] for index in (8, 7, 6)]
    result = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Sources=sources,
        CapturedCompiler=str(tools['gcc']), SeedBuild=str(seed), LTOPlugin=dict(Path=str(plugin)),
        ResolvedWorkers=dict(ld=dict(Path=str(tools['ld']))), Archiver=dict(Captured=str(tools['ar'])),
        Archive=dict(Path=str(archive), Sha256=watch.hashes[archive],
            Members=[dict(Name=name, SourceIndex=index) for index, name in enumerate(MEMBERS)]),
        Links=[dict(Path=str(elf), Map=str(link_map), Sha256=watch.hashes[elf]),
            dict(Path=str(emitted), Map=str(emitted_map), Machine=str(emitted_machine))],
        Commands=[dict(Label='link ordinary', Argv=[str(tools['gcc']), *RECIPE_PREFIX, str(script),
            *explicit, str(archive), '-Wl,-Map=' + str(link_map), '-o', str(elf)])])
    admitted = SimpleNamespace(watch=watch, outer_watch=watch, buffers={},
        replay_api=SimpleNamespace(checked_path=replay.checked_path, files_under=replay.files_under,
            relative_name=replay.relative_name), api=SimpleNamespace(),
        groups=dict(Native=dict(Result=result, Root=capture, Seed=SimpleNamespace(root=seed))),
        close=watch.close, report=dict(CurrentInventory=dict(Synthetic=True),
            CurrentCaptureProducer=dict(Sha256='0007D32D308F9359F28579A0878749A854C444460D51CED1F80AD05572E85045'),
            SourceInventorySha256='69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313',
            CaptureGroups=dict(Native=dict(CommandsReconstructed=66), Reference=dict(CommandsReconstructed=41)),
            Interpreter=dict(Synthetic=True)))
    modules = dict(utility=utility, native=SimpleNamespace(), process=SimpleNamespace(), recovery=recovery,
        probes=probes, links=links, common=common)
    return SimpleNamespace(output_dir=str(output)), admitted, modules, payloads


def report_fixture():
    root = CASE_ROOT / '_modeled_inputs_not_created'
    hashes, identities = {}, {}

    def enroll(path, raw):
        text = str(path)
        hashes[text], identities[text] = sha(raw), [0, 1000 + len(hashes), 1, len(raw)]
        return text

    objects = [enroll(root / 'capture/objects' / ('%02d-synthetic.o' % index),
        ('SYNTHETIC ORIGINAL OBJECT %d' % index).encode('ascii')) for index in range(9)]
    original_archive = enroll(root / 'capture/archive/libcm3_context.a', b'SYNTHETIC ORIGINAL AR NOT AR')
    archive = enroll(root / 'output/isolated-archive/libcm3_context.a', b'SYNTHETIC REPLACEMENT AR NOT AR')
    original_members = [dict(Name=name, Sha256=hashes[objects[index]]) for index, name in enumerate(MEMBERS)]
    new_members, common_rows = copy.deepcopy(original_members), []
    source_root = root / 'seed/source'
    for index, relative in enumerate(COMMON):
        source = enroll(source_root / relative, ('SYNTHETIC COMMON SOURCE %d' % index).encode('ascii'))
        obj = enroll(root / 'output/isolated-common' / (Path(relative).stem + '.o'),
            ('SYNTHETIC COMMON IR %d' % index).encode('ascii'))
        dependencies = [dict(Path=source, Sha256=hashes[source])]
        original_flags = source_flags(source_root)
        flags = common.common_flags(probes, original_flags, source_root)
        common_rows.append(dict(TemplateIndex=index, Source=source, SourceSha256=hashes[source],
            Object=obj, ObjectSha256=hashes[obj], OriginalObject=objects[index],
            OriginalObjectSha256=hashes[objects[index]], OriginalCompileFlags=original_flags, CompileFlags=flags,
            CommandIndices=list(range(index * 3, index * 3 + 3)), CompileDependenciesVerified=True,
            ForcedMainHeaderRemoved=True, CmsisAndSelectedPortIncludesRemoved=True,
            RawIRIdentityClaim=False, SourceToMachineSemanticProof=False,
            Dependencies=dependencies, DiscoveryDependencies=copy.deepcopy(dependencies),
            SlimIR=dict(Object=obj, Sha256=hashes[obj], SlimIR=True,
                Sections=[dict(Index=0, Name='.gnu.lto_synthetic', Flags='', Size=1)])))
        new_members[index]['Sha256'] = hashes[obj]
    index_rows = [dict(Name='synthetic_symbol_' + str(i), Member=name, HeaderOffset=256 + 128 * i)
        for i, name in enumerate(MEMBERS)]
    archive_evidence = dict(Scope='NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_COMMON_PAYLOAD_SUBSTITUTION_BYTES_ONLY',
        Linkage='archive', ExpectedProfile='CM3', ExpectedMode='O2-lto',
        OriginalPayloadsBound=True, CommonPayloadsBound=True, RuntimePayloadsPreserved=True, IndexRowsIdentical=True,
        RequiredCellsSatisfied=0, IndexRows=[dict(Name=row['Name'], Member=row['Member']) for row in index_rows],
        OriginalArchive=dict(Format='GNU-ar-regular-32bit-index', DeterministicHeaderMetadata=True,
            Sha256=hashes[original_archive], Members=original_members, Index=copy.deepcopy(index_rows)),
        ReplacementArchive=dict(Format='GNU-ar-regular-32bit-index', DeterministicHeaderMetadata=True,
            Sha256=hashes[archive], Members=new_members, Index=copy.deepcopy(index_rows)),
        Members=[dict(Name=name, Ordinal=i, Role='common' if i < 3 else 'runtime', PayloadChanged=i < 3,
            OriginalSha256=original_members[i]['Sha256'], ReplacementSha256=new_members[i]['Sha256'])
            for i, name in enumerate(MEMBERS)])
    archive_evidence.update(dict.fromkeys(('Qualification', 'RequiredCellSatisfied', 'ArchiveExtraction',
        'ArchiveExtractionQualified', 'IndexDefinesPayloadSymbolsProven', 'ProviderObjectIdentityProven',
        'SlimIRProven', 'IsolationCompilationProven', 'FinalLinkRevalidated', 'SourceBodyIsolationProven',
        'GeneratedSlotIsolationProven'), False))
    consumed = [dict(Path=value, Sha256=hashes[value]) for value in [*(objects[i] for i in (8, 7, 6)), archive]]
    isolated_links = []
    for kind, name in (('ordinary', 'isolated-common'), ('emit-relocs', 'isolated-common-emit')):
        folder = root / 'output/links' / name
        elf = enroll(folder / 'image.elf', ('SYNTHETIC FINAL ' + kind).encode('ascii'))
        link_map = enroll(folder / 'image.map', ('SYNTHETIC MAP ' + kind).encode('ascii'))
        machine = enroll(folder / 'image.elf.ltrans0.ltrans.o', ('SYNTHETIC MACHINE ' + kind).encode('ascii'))
        isolated_links.append(dict(Kind=kind, Path=elf, Sha256=hashes[elf], Map=link_map,
            MapSha256=hashes[link_map], Machine=machine, MachineSha256=hashes[machine],
            ConsumedInputs=copy.deepcopy(consumed), ExtractionRows=[dict(Member=name) for name in MEMBERS]))
    port_raw = b'SYNTHETIC PORT SOURCE NOT C'
    port = enroll(source_root / 'fiber/port/ARM_CM3/fiber_port.c', port_raw)
    slot_rows = []
    for label in ('Original', 'Isolated'):
        if label == 'Original':
            folder = root / 'capture/emit'
            machine = enroll(folder / 'image.elf.ltrans0.ltrans.o', b'SYNTHETIC ORIGINAL MACHINE')
            final = enroll(folder / 'image.elf', b'SYNTHETIC ORIGINAL FINAL')
            link_map = enroll(folder / 'image.map', b'SYNTHETIC ORIGINAL MAP')
        else:
            machine, final, link_map = (isolated_links[1][key] for key in ('Machine', 'Path', 'Map'))
        asm_raw = ('SYNTHETIC ASSEMBLY ' + label).encode('ascii')
        assembly = enroll(Path(final + '.ltrans0.ltrans.s'), asm_raw)
        image = SimpleNamespace(prelink=SimpleNamespace(data=b''), final=SimpleNamespace(data=b''),
            link_map_hash=hashes[link_map])
        proof = slot_fixture(port_raw, asm_raw, image)
        proof.update(MachineSha256=hashes[machine], FinalSha256=hashes[final])
        slot_rows.append(dict(Kind=label, Proof=proof, Source=port, Assembly=assembly, Machine=machine,
            Final=final, Map=link_map, Startup=objects[8], ProviderObjects=[machine, objects[8]],
            OwnMachineExamined=True, RootProofTransferredByEquality=False))
    result = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, FreshLinksExecuted=2,
        FreshCommonCompilations=3, FreshArchivesCreated=1, IntendedLinkRejects=0,
        RequiredCellCount=2774, RequiredCellsSatisfied=0, BacklogCount=26,
        ScopeBacklog=[dict(SyntheticOnly=i) for i in range(26)], Error=None, PrimaryError=None, ClosingErrors=[],
        SyntheticInputsModeledOnly=True, WholeSlotAccessIsolationScope='SECTION_MEDIATED_CURRENT_CM3_O2_LTO_ARCHIVE_ONLY',
        PositiveSources=[dict(Object=obj, ObjectSha256=hashes[obj]) for obj in objects],
        EmitLinkDelta=['-Wl,--emit-relocs'], InputHashes=hashes, InputPhysicalIdentities=identities,
        ClosingFilesVerified=len(hashes), CommandsSha256=sha(b'SYNTHETIC COMMANDS'),
        Commands=[dict(Label=name, State='TERMINAL', Status='PASS', Exit=0, ExpectedExit=0,
            TimedOut=False, JournalErrors=[]) for name in PLAN], IsolatedCommon=common_rows,
        SourceOwnership=dict(Status='PASS', SourceFactsOnly=True, CanonicalPrivateStorageDeclarations=True,
            RuntimeSourceManifestMatched=True),
        IsolatedArchive=dict(Path=archive, Sha256=hashes[archive], Original=original_archive,
            ReplacementValidated=True, Evidence=archive_evidence), IsolatedLinks=isolated_links, SlotProofs=slot_rows,
        LoadImageComparisons={name: dict(Identical=True, Segments=[dict(SyntheticOnly=True)])
            for name in ('OriginalToIsolated', 'IsolatedTwins', 'OriginalTwins')})
    result.update(dict.fromkeys(NONCLAIMS, False))
    result.update(dict.fromkeys(PHASES, True))
    return result


class ControlsTests(unittest.TestCase):
    def setUp(self):
        methods = unittest.defaultTestLoader.getTestCaseNames(type(self))
        self.directory = CASE_ROOT / ('%02d' % methods.index(self._testMethodName))
        self.directory.mkdir()
        self.serial = 0
        self.note('method', dict(Name=self._testMethodName))

    def check(self, name, value, operation, expected):
        directory = self.directory / ('%03d-' % self.serial + name)
        self.serial += 1
        directory.mkdir()
        (directory / 'input.txt').write_text(repr(value) + '\n', encoding='utf-8', newline='\n')
        outcome = dict(State='ATTEMPT', Expected=expected)
        try:
            actual = operation()
            outcome.update(State='RETURNED', Actual=actual)
            self.assertEqual(actual, expected)
        except BaseException as error:
            outcome.update(Error=type(error).__name__ + ': ' + str(error))
            raise
        finally:
            (directory / 'outcome.json').write_bytes(encoded(outcome))

    def note(self, name, value):
        (self.directory / (name + '.json')).write_bytes(encoded(value))

    def rejected(self, operation):
        try:
            operation()
        except (ValueError, TypeError, KeyError, AttributeError):
            return True
        return False

    def guard_checkpoint(self, phase):
        for kind, operation in (('processes', lambda: subprocess.Popen([sys.executable, '-c', 'pass'])),
                ('shell commands', lambda: os.system('exit 99'))):
            with self.assertRaises(AssertionError) as caught:
                operation()
            message = str(caught.exception)
            self.assertNotIn('host safety net', message)
            self.assertIn('isolation', message)
            self.assertIn(phase, message)
            self.assertIn('cannot execute ' + kind, message)

    def empty_suite(self):
        return object.__new__(subject.suite_type(links.suite_type(declaration.suite_type(utility))))

    def assert_revoked(self, report):
        self.assertEqual(report['Status'], 'FAIL')
        for name in PHASES:
            self.assertIs(report[name], False, name)
        self.assertIs(type(report['RequiredCellsSatisfied']), int)
        self.assertEqual(report['RequiredCellsSatisfied'], 0)
        self.assertFalse(subject.succeeded(report))

    def world(self, name, fail=None):
        directory = self.directory / name
        directory.mkdir()
        args, admitted, modules, original_payloads = synthetic_constructor(directory)
        admitted.buffers = {path: raw for path, raw in BUFFERS.items() if path.suffix == '.py'}
        deps, events, images, slots, comparisons, reader_roles = {}, [], [], [], [], []
        suite = subject.suite_type(links.suite_type(declaration.suite_type(utility)))(
            args, admitted, modules, {SUBJECT: BUFFERS[SUBJECT]})
        suite.native = SimpleNamespace(read_dependencies=lambda file: deps[file],
            require_compile_dependencies=lambda before, after: self.assertEqual(before, after))
        suite.transport = SimpleNamespace(require_elf32le=lambda raw: dict(SectionCount=2),
            section_records=lambda text: [dict(Index=0, Name='', Flags='', Size=0),
                dict(Index=1, Name='.gnu.lto_SYNTHETIC', Flags='', Size=1)])

        def process(argv, *, cwd, env, timeout):
            label = suite.commands[-1]['Label']
            self.assertEqual(suite.commands[-1]['State'], 'ATTEMPT')
            journal = suite.output / ('commands/%03d.json' % (len(suite.commands) - 1))
            self.assertEqual(json.loads(journal.read_bytes())['State'], 'ATTEMPT')
            events.append(label)
            if fail == label:
                raise OSError('synthetic phase failure: ' + label)
            stdout = b''
            if label.startswith('discover isolated '):
                target = Path(argv[argv.index('-MF') + 1])
                deps[target] = [Path(argv[-1])]
                target.write_bytes(b'SYNTHETIC DEPENDENCIES NOT MAKE SYNTAX\n')
            elif label.startswith('compile isolated '):
                target = Path(argv[argv.index('-MF') + 1])
                deps[target] = [Path(argv[argv.index('-c') + 1])]
                target.write_bytes(b'SYNTHETIC DEPENDENCIES NOT MAKE SYNTAX\n')
                Path(argv[-1]).write_bytes(('SYNTHETIC SLIM IR NOT ELF ' + label).encode('ascii'))
            elif label.startswith('inspect slim '):
                stdout = b'SYNTHETIC SECTION TABLE NOT READELF\n'
            elif label == 'create isolated-common archive':
                self.assertEqual(argv[:4], [str(suite.tools['ar']), '--plugin', str(suite.plugin), 'rcsD'])
                self.assertEqual([Path(p).name for p in argv[5:]], list(MEMBERS))
                Path(argv[4]).write_bytes(b'SYNTHETIC FRESH ARCHIVE NOT GNU AR\n')
            elif label.startswith('link '):
                elf = Path(argv[argv.index('-o') + 1])
                elf.write_bytes(('SYNTHETIC FINAL NOT ELF ' + label).encode('ascii'))
                (elf.parent / 'image.map').write_bytes(('SYNTHETIC MAP NOT LD ' + label).encode('ascii'))
                for file in LTO_FILES:
                    (elf.parent / file).write_bytes(('SYNTHETIC AUXILIARY ' + label + ' ' + file).encode('ascii'))
                wrapper = suite.output / (''.join(elf.parts[1:]) + '.lto_wrapper_args')
                wrapper.write_bytes(b'SYNTHETIC WRAPPER ARGUMENTS\n')
            elif label == 'disassemble isolated-common-emit':
                stdout = b'SYNTHETIC DISASSEMBLY NOT INSTRUCTION TEXT\n'
            else:
                raise AssertionError('unexpected managed command: ' + label)
            return SimpleNamespace(returncode=0, stdout=stdout, stderr=b'', timed_out=False, elapsed=0.001)

        suite.process = SimpleNamespace(run=process)
        pure = copy.deepcopy(report_fixture()['IsolatedArchive']['Evidence'])
        parse_marker, checked_marker = object(), object()

        def archive(old, new, original, fresh, *, parse_archive, checked_archive):
            self.assertIs(parse_archive, parse_marker)
            self.assertIs(checked_archive, checked_marker)
            self.assertEqual(original, original_payloads[:6])
            self.assertEqual(fresh, [Path(row['Object']).read_bytes() for row in suite.report['IsolatedCommon']])
            evidence = copy.deepcopy(pure)
            for side, raw, payloads in (('OriginalArchive', old, original),
                    ('ReplacementArchive', new, [*fresh, *original[3:]])):
                evidence[side]['Sha256'] = sha(raw)
                for i, payload in enumerate(payloads):
                    evidence[side]['Members'][i]['Sha256'] = sha(payload)
            for i, row in enumerate(evidence['Members']):
                row.update(OriginalSha256=sha(original[i]), ReplacementSha256=sha((fresh + original[3:])[i]))
            return evidence

        def ownership(buffers):
            if fail == 'ownership':
                raise ValueError('synthetic phase failure: ownership')
            self.assertEqual(set(buffers), set((*COMMON, 'tools/runtime_sources.json')))
            return dict(Status='PASS', SourceFactsOnly=True, CanonicalPrivateStorageDeclarations=True,
                RuntimeSourceManifestMatched=True)

        def compare(left, right):
            comparisons.append([str(left), str(right)])
            return dict(Identical=True, Segments=[dict(SyntheticOnly=True)])

        def image(machine, final, disassembly, *, provider_objects, link_map, float_abi):
            self.assertEqual(float_abi, 'soft')
            self.assertEqual(provider_objects, {str(machine): machine, str(suite.objects[8]): suite.objects[8]})
            images.append(dict(Machine=str(machine), Final=str(final), Map=str(link_map),
                Providers=list(provider_objects)))
            return SimpleNamespace(prelink=SimpleNamespace(data=admitted.watch.read(machine)),
                final=SimpleNamespace(data=admitted.watch.read(final)),
                link_map_hash=sha(admitted.watch.read(link_map)))

        def slot(port, assembly, own_image, core, *, slot_core, emit_relocs):
            self.assertIs(slot_core, slot_marker)
            self.assertIs(emit_relocs, True)
            slots.append(sha(own_image.prelink.data))
            if fail == 'slot isolated' and len(slots) == 2:
                raise ValueError('synthetic phase failure: slot isolated')
            proof = slot_fixture(port, assembly, own_image)
            if fail == 'slot role binding' and len(slots) == 2:
                proof['MachineSha256'] = 'F' * 64
            return proof

        @contextlib.contextmanager
        def reader(candidate, roles):
            self.assertIs(candidate, suite)
            self.assertEqual(len(roles), len(set(roles)))
            reader_roles.extend(str(p) for p in roles)
            yield SimpleNamespace(compare_load_images=compare, FinalImage=image), SimpleNamespace(executed=[])

        slot_marker = object()
        modules.update(isolation=common, archive=SimpleNamespace(inspect_replacement=archive),
            archive_parser=SimpleNamespace(archive_records=parse_marker,
                extraction_rows=lambda text, path, names: [dict(Member=name) for name in names]),
            archive_base=SimpleNamespace(_checked_archive=checked_marker),
            ownership=SimpleNamespace(REQUIRED_SOURCES=(*COMMON, 'tools/runtime_sources.json'),
                validate_common_sources=ownership), slot=SimpleNamespace(inspect=slot), slot_core=slot_marker,
            links=SimpleNamespace(immutable_reader=reader))
        return suite, modules, SimpleNamespace(Events=events, Images=images, Slots=slots,
            Comparisons=comparisons, ReaderRoles=reader_roles, Directory=directory)

    def test_thirteen_command_roles_and_literal_terminal_schema(self):
        good = report_fixture()
        self.assertEqual(subject.command_plan(), PLAN)
        self.assertEqual(len(PLAN), 13)
        self.assertTrue(subject.commands_pass(good['Commands']))
        variants = [('missing', good['Commands'][:-1]), ('duplicate', good['Commands'] + [good['Commands'][0]]),
            ('reordered', list(reversed(good['Commands']))), ('nonlist', tuple(good['Commands']))]
        for field, value in (('Exit', False), ('ExpectedExit', 0.0), ('State', 'ATTEMPT'),
                ('Status', 'EXPECTED-NONZERO'), ('TimedOut', 0), ('JournalErrors', ['writer failed'])):
            rows = copy.deepcopy(good['Commands'])
            rows[9][field] = value
            variants.append((field, rows))
        for name, rows in variants:
            self.check('commands-' + name.lower(), rows, lambda: subject.commands_pass(rows), False)
        self.note('plan', list(PLAN))

    def test_report_typed_shape_and_historical_direct_verdict_rejected(self):
        good = report_fixture()
        before = encoded(good)
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('shape predicate cannot read files')):
            subject.require_report(good)
            self.assertTrue(common.evidence_records_pass(good))
        self.assertEqual(encoded(good), before)
        self.note('valid-modeled-report', good)
        variants = []
        for field, bad in (('Status', 'CURRENT-CM3-LTO-ISOLATION-PASS-NOT-QUALIFIED'), ('Linkage', 'direct'),
                ('NativeCommandsReconstructed', 57), ('ReferenceCommandsReconstructed', 41.0),
                ('RequiredCellsSatisfied', False), ('FreshArchivesCreated', True),
                ('ClosingFilesVerified', len(good['InputHashes']) - 1), ('ScopeBacklog', []),
                ('WholeSlotAccessIsolationScope', 'WHOLE_PROGRAM'), ('EmitLinkDelta', ['-u', 'SVC_Handler']),
                ('Error', 'late error'), ('FrozenEvidenceRecordsValidated', 1)):
            variants.append((field, dict(good, **{field: bad})))
        for field in PHASES[:-1]:
            variants.append((field, dict(good, **{field: False})))
        for field in ('Qualification', 'FullSemanticABIProof', 'FiveLinkControlsValidated'):
            variants.append((field, dict(good, **{field: True})))
        for name, value in variants:
            self.check('report-' + name.lower(), value, lambda: subject.succeeded(value), False)

    def test_archive_and_slot_deep_bindings_cannot_be_projected(self):
        good = report_fixture()
        mutations = [
            (('IsolatedCommon', 0, 'TemplateIndex'), False),
            (('IsolatedCommon', 0, 'CommandIndices'), [False, 1, 2]),
            (('IsolatedCommon', 1, 'SlimIR', 'Object'), 'foreign.o'),
            (('IsolatedCommon', 2, 'DiscoveryDependencies'), []),
            (('IsolatedArchive', 'Sha256'), 'F' * 64),
            (('IsolatedArchive', 'Evidence', 'Members', 0, 'ReplacementSha256'), 'F' * 64),
            (('IsolatedArchive', 'Evidence', 'Members', 4, 'PayloadChanged'), True),
            (('IsolatedArchive', 'Evidence', 'ReplacementArchive', 'Index', 0, 'Member'), MEMBERS[1]),
            (('IsolatedLinks', 1, 'ConsumedInputs'), []),
            (('SlotProofs', 0, 'Proof', 'Linkage'), 'direct'),
            (('SlotProofs', 0, 'Proof', 'AppliedSlotReferences'), True),
            (('SlotProofs', 0, 'Proof', 'StateOffsetsBound'), False),
            (('SlotProofs', 1, 'Proof', 'StateOffsetsBound'), 1),
            (('SlotProofs', 0, 'Proof', 'StateLayout'), None),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Base', 'SymbolOffset'), False),
            (('SlotProofs', 0, 'Proof', 'StateLayout', 'Base', 'Entry'), 536870912.0),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Offsets'), dict(Closed=4, User=92)),
            (('SlotProofs', 0, 'Proof', 'StateLayout', 'Offsets', 'Closed'), True),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Offsets', 'User'), 0),
            (('SlotProofs', 0, 'Proof', 'StateLayout', 'Offsets', 'User'), 128),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Offsets', 'Closed'), 5),
            (('SlotProofs', 0, 'Proof', 'StateLayout', 'Offsets', 'User'), 8),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Objects'), {}),
            (('SlotProofs', 0, 'Proof', 'StateLayout', 'Objects', 'User', 'Size'), True),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Objects', 'Closed', 'Size'), 8),
            (('SlotProofs', 0, 'Proof', 'StateLayout', 'Objects', 'User', 'SymbolOffset'), 16),
            (('SlotProofs', 1, 'Proof', 'StateLayout', 'Objects', 'User', 'Entry'), 0x20000010),
            (('SlotProofs', 1, 'Proof', 'CompleteHandlerBodiesValidated'), True),
            (('SlotProofs', 1, 'Proof', 'MachineSha256'), 'F' * 64),
            (('SlotProofs', 1, 'ProviderObjects'), []),
            (('SlotProofs', 1, 'RootProofTransferredByEquality'), True),
            (('LoadImageComparisons', 'IsolatedTwins', 'Identical'), 1),
        ]
        for index, (route, bad) in enumerate(mutations):
            value = copy.deepcopy(good)
            node = value
            for part in route[:-1]:
                node = node[part]
            node[route[-1]] = bad
            self.check('binding-%02d' % index, dict(Route=route, Report=value),
                lambda: subject.succeeded(value), False)
        value = copy.deepcopy(good)
        for row in value['IsolatedLinks']:
            row['ConsumedInputs'][0], row['ConsumedInputs'][1] = row['ConsumedInputs'][1], row['ConsumedInputs'][0]
        self.check('explicit-order', value, lambda: subject.succeeded(value), False)
        value = copy.deepcopy(good)
        for row in value['SlotProofs']:
            layout = row['Proof']['StateLayout']
            layout['Offsets']['User'] = 16
            layout['Objects']['User'].update(SymbolOffset=layout['Base']['SymbolOffset'] + 16,
                Entry=layout['Base']['Entry'] + 16)
        self.check('metadata-bound-not-hardcoded', value, lambda: subject.succeeded(value), True)

    def test_preserved_common_flags_dependencies_and_exact_captured_recipe(self):
        root = self.directory / 'modeled-source'
        original = source_flags(root)
        self.assertEqual(common.common_flags(probes, original, root),
            original[:9] + ['-I' + str(root / value) for value in ('context', 'fiber', '')])
        good_source, forbidden = root / COMMON[0], root / 'fiber/port/private.h'
        admitted = {good_source: sha(b'SYNTHETIC SOURCE'), forbidden: sha(b'SYNTHETIC CPU HEADER')}
        self.assertEqual(probes.isolated_dependencies([good_source], admitted,
            root=root, cmsis=root.parent / 'cmsis'), [dict(Path=str(good_source), Sha256=admitted[good_source])])
        self.check('cpu-dependency', str(forbidden), lambda: self.rejected(lambda:
            probes.isolated_dependencies([good_source, forbidden], admitted, root=root,
                cmsis=root.parent / 'cmsis')), True)
        recipe, objects = recipe_fixture(self.directory)
        clean, inputs = links.link_recipe(recipe, objects)
        self.assertEqual(len(recipe['Commands'][0]['Argv']), 21)
        self.assertEqual(clean, [arg for arg in recipe['Commands'][0]['Argv'] if arg != '-v'])
        self.assertEqual(inputs, [*(str(objects[i]) for i in (8, 7, 6)), recipe['Archive']['Path']])
        variants = []
        for extra in (['-u', 'SVC_Handler'], ['-Wl,--whole-archive'], ['@foreign.rsp'], [str(objects[1])]):
            value = copy.deepcopy(recipe)
            value['Commands'][0]['Argv'][-2:-2] = extra
            variants.append(value)
        for field, wrong in (('CapturedCompiler', 'foreign-gcc.exe'), ('SeedBuild', 'foreign-seed')):
            variants.append(dict(recipe, **{field: wrong}))
        value = copy.deepcopy(recipe)
        at = value['Commands'][0]['Argv'].index(inputs[0])
        value['Commands'][0]['Argv'][at:at + 2] = list(reversed(inputs[:2]))
        variants.append(value)
        for i, value in enumerate(variants):
            self.check('recipe-%02d' % i, value,
                lambda: self.rejected(lambda: links.link_recipe(value, objects)), True)
        self.note('compile-flags', dict(Original=original, Isolated=common.common_flags(probes, original, root)))

    def test_archive_link_order_emit_only_delta_and_exception_restoration(self):
        suite, _, state = self.world('link-adapter')
        suite.start()
        suite.isolated_archive = suite.write_input('isolated-archive/libcm3_context.a', b'SYNTHETIC PRIVATE AR\n')
        suite.isolated_archive_hash = sha(suite.watch.read(suite.isolated_archive))
        baseline = list(suite.link_argv)
        records = []
        for name, emitted in (('isolated-common', False), ('isolated-common-emit', True)):
            _, elf, link_map, consumed = suite._link(name, emit_relocs=emitted)
            wanted = [*(str(suite.objects[index]) for index in (8, 7, 6)), str(suite.isolated_archive)]
            self.assertEqual(consumed, wanted)
            argv = suite.commands[-1]['Argv']
            self.assertEqual(argv, [suite.result['CapturedCompiler'],
                *(value for value in RECIPE_PREFIX if value != '-v'),
                str(Path(suite.result['SeedBuild']) / 'source/tools/fixtures/classic_final_image/link.ld'),
                *wanted, '-Wl,-Map=' + str(link_map), '-o', str(elf),
                *(['-Wl,--emit-relocs'] if emitted else [])])
            self.assertEqual(suite.link_argv, baseline)
            records.append(copy.deepcopy(suite.commands[-1]))
        self.assertTrue(self.rejected(lambda: suite._link('bad-selector', emit_relocs=1)))
        self.assertTrue(self.rejected(lambda: suite._link('direct-rescue', explicit=suite.objects)))
        original_command = suite.command
        suite.command = Mock(side_effect=OSError('synthetic link writer/launch failure'))
        with self.assertRaisesRegex(OSError, 'writer/launch'):
            suite._link('emitted-failure', emit_relocs=True)
        self.assertEqual(suite.link_argv, baseline)
        suite.command = original_command
        self.note('mocked-link-journals', records)

    def test_archive_builder_binds_six_payloads_before_promoting_pure_facts(self):
        for bad in (False, True):
            suite, modules, state = self.world('archive-bad' if bad else 'archive-good')
            suite.start()
            for index in range(3):
                suite.report['IsolatedCommon'].append(common.compile_common(suite, index))
            pure = modules['archive'].inspect_replacement
            if bad:
                def altered(*args, **kwargs):
                    result = pure(*args, **kwargs)
                    result['RuntimePayloadsPreserved'] = 1
                    return result
                modules['archive'] = SimpleNamespace(inspect_replacement=altered)
                with self.assertRaisesRegex(ValueError, 'archive payload/index'):
                    suite.build_archive()
                self.assertIsNone(suite.isolated_archive)
                self.assertIs(suite.report['ArchiveReplacementValidated'], False)
            else:
                suite.build_archive()
                result = suite.report['IsolatedArchive']
                self.assertNotIn('Status', result['Evidence'])
                self.assertNotIn('ReplacementValidated', result['Evidence'])
                self.assertIs(result['ReplacementValidated'], True)
                self.assertEqual([Path(row['Path']).name for row in result['Members']], list(MEMBERS))
                self.assertEqual([Path(row['Path']).read_bytes() for row in result['Members']],
                    [*(Path(row['Object']).read_bytes() for row in suite.report['IsolatedCommon']),
                        *(suite.watch.read(path) for path in suite.objects[3:6])])
                self.assertNotEqual(identity(suite.archive)[:2], identity(suite.isolated_archive)[:2])
                self.note('archive-adapter', result)

    def test_prepare_enrolls_before_constructor_and_real_start_pins_identity(self):
        enrolled, loaded, constructors = {}, [], []
        admitted = SimpleNamespace(buffers={})
        def read(path, digest):
            self.assertEqual(digest, sha(BUFFERS[path]))
            enrolled[path] = BUFFERS[path]
            return BUFFERS[path]
        admitted.watch = SimpleNamespace(read=read)
        admitted.close = lambda: self.guard_checkpoint('admission')
        class Original:
            def start(self):
                raise AssertionError('old start must not run')
            run = finish = start
        original = Original()
        original.admitted = admitted
        def inherited_prepare(args):
            self.guard_checkpoint('admission')
            return original, dict(UnchangedInheritedToken=True)
        def loading(name, path, raw):
            self.guard_checkpoint('admission')
            self.assertEqual(raw, BUFFERS[path])
            loaded.append(str(path))
            if path == ROOT / subject.PINS['links'][0]:
                return SimpleNamespace(prepare=inherited_prepare)
            self.assertIn(path, admitted.buffers)
            return SimpleNamespace()
        def factory(base):
            self.assertIs(base, Original)
            def construct(args, actual, modules, buffers):
                self.guard_checkpoint('admission')
                self.assertIs(actual, admitted)
                self.assertEqual(enrolled, buffers)
                self.assertEqual(admitted.buffers, buffers)
                constructors.append(True)
                return 'synthetic-constructor'
            return construct
        with patch.object(subject, 'load', side_effect=loading), patch.object(subject, 'suite_type', side_effect=factory):
            value, _ = subject.prepare(SimpleNamespace())
        self.assertEqual(value, 'synthetic-constructor')
        self.assertEqual(constructors, [True])
        expected = {ROOT / row[0] for row in subject.PINS.values()} | {SUBJECT, HERE / 'CONTRACT.md'}
        self.assertEqual(set(enrolled), expected)
        self.note('enrollment', {str(path): sha(raw) for path, raw in enrolled.items()})
        suite, _, state = self.world('real-constructor-api')
        self.assertFalse(suite.output.exists())
        self.assertFalse(suite._started)
        self.assertIs(suite.api.checked_path, replay.checked_path)
        def first_write(name, value):
            self.assertTrue(suite._started)
            self.assertEqual(suite.output_identity, tuple(identity(suite.output)[:2]))
            raise OSError('synthetic first journal write failure')
        suite._save = first_write
        with self.assertRaisesRegex(OSError, 'first journal'):
            suite.start()
        self.assertTrue(suite._started)
        self.assertEqual(list(suite.output.iterdir()), [])
        self.assert_revoked(suite.finish(OSError('synthetic first journal write failure')))

    def test_full_mocked_run_uses_thirteen_journals_and_two_own_machines(self):
        suite, modules, state = self.world('full-mocked-run')
        forbidden = Mock(side_effect=AssertionError('historical direct runner/verdict must not execute'))
        with patch.object(common, 'prepare', forbidden), patch.object(common, 'run', forbidden), \
                patch.object(common, 'succeeded', forbidden):
            result = subject.run(suite, modules)
        self.assertTrue(subject.succeeded(result), result.get('PrimaryError'))
        self.assertEqual(state.Events, list(PLAN))
        self.assertEqual([row['Label'] for row in result['Commands']], list(PLAN))
        self.assertEqual(len(files_under(suite.output / 'commands')), 39)
        self.assertEqual(len(state.Images), 2)
        self.assertEqual(state.Images[0]['Machine'], suite.result['Links'][1]['Machine'])
        self.assertEqual(state.Images[1]['Machine'], result['IsolatedLinks'][1]['Machine'])
        self.assertNotEqual(state.Slots[0], state.Slots[1])
        self.assertEqual(len(state.Comparisons), 3)
        self.assertEqual(len(state.ReaderRoles), len(set(state.ReaderRoles)))
        self.assertEqual(result['NativeCommandsReconstructed'], 66)
        self.assertEqual(result['ReferenceCommandsReconstructed'], 41)
        for i, row in enumerate(result['Commands']):
            stem = suite.output / ('commands/%03d' % i)
            self.assertEqual(json.loads(stem.with_suffix('.json').read_bytes()), row)
            self.assertEqual(sha(stem.with_suffix('.stdout').read_bytes()), row['StdoutSha256'])
            self.assertEqual(sha(stem.with_suffix('.stderr').read_bytes()), row['StderrSha256'])
        self.note('mocked-orchestration', dict(Events=state.Events, Images=state.Images,
            ReaderRoles=state.ReaderRoles, Comparisons=state.Comparisons,
            CompilerExecuted=False, ReaderMocked=True, SlotPredicateMocked=True))
        self.note('returned-synthetic-report', result)

    def test_phase_failures_and_late_fact_writer_revoke_without_tool_retry(self):
        phases = ('ownership', 'compile isolated context_runtime_state', 'create isolated-common archive',
            'link isolated-common-emit', 'slot isolated', 'slot role binding', 'facts writer')
        expected_commands = (0, 5, 10, 12, 13, 13, 13)
        for index, phase in enumerate(phases):
            suite, modules, state = self.world('phase-%02d' % index, fail=phase)
            if phase == 'facts writer':
                original = suite.write_input
                def writing(name, raw):
                    if name == 'component-facts.json':
                        self.assertIs(suite.report['FrozenEvidenceRecordsValidated'], True)
                        raise OSError('synthetic phase failure: facts writer')
                    return original(name, raw)
                suite.write_input = writing
            result = subject.run(suite, modules)
            self.assert_revoked(result)
            self.assertIs(suite._isolation_done, False)
            self.assertIsNotNone(result['PrimaryError'])
            self.assertEqual(len(state.Events), expected_commands[index], result['PrimaryError'])
            expected_cause = ('slot result binds the actually examined own image' if phase == 'slot role binding'
                else 'synthetic phase failure: ' + phase)
            self.assertIn(expected_cause, result['PrimaryError'])
            self.assertEqual(state.Events, list(PLAN[:len(state.Events)]))
            self.assertEqual(len(state.Events), len(suite.commands))
            retained = json.loads((suite.output / 'results.json').read_bytes())
            self.assert_revoked(retained)
            manifest = json.loads((suite.output / 'artifacts.json').read_bytes())['Artifacts']
            self.assertEqual(manifest['results.json'], sha((suite.output / 'results.json').read_bytes()))
            self.note('phase-%02d' % index, dict(Phase=phase, Events=state.Events, Report=result))

    def test_finish_writer_postclose_and_output_identity_failures(self):
        for mode in ('good', 'receipt-writer', 'manifest-writer', 'post-close-drift', 'wrong-output-identity'):
            candidate = self.empty_suite()
            candidate.report = report_fixture()
            candidate.commands = candidate.report['Commands']
            candidate._started, candidate._finished, candidate._isolation_done = True, False, True
            candidate.output = self.directory / mode
            candidate.output.mkdir()
            candidate.output_identity = tuple(identity(candidate.output)[:2])
            candidate.api = SimpleNamespace(checked_path=replay.checked_path, files_under=replay.files_under,
                relative_name=replay.relative_name)
            candidate.expected, candidate.identities = {}, {}
            candidate.watch = SimpleNamespace(hashes={Path(path): digest
                for path, digest in candidate.report['InputHashes'].items()})
            physical = {Path(path): tuple(value) for path, value in candidate.report['InputPhysicalIdentities'].items()}
            closes = []
            def close():
                self.guard_checkpoint('finalization')
                closes.append(True)
                if mode == 'post-close-drift' and len(closes) == 2:
                    (candidate.output / 'commands.json').write_bytes(b'{"IntentionalSyntheticDrift": true}\n')
            candidate.admitted = SimpleNamespace(close=close, outer_watch=SimpleNamespace(identities=physical))
            candidate.modules = dict(recovery=recovery)
            candidate.verify_objects = lambda: self.guard_checkpoint('finalization')
            candidate._save('commands.json', candidate.commands)
            save = candidate._save
            writes = []
            def writing(name, value):
                self.guard_checkpoint('finalization')
                writes.append(name)
                if ((mode == 'receipt-writer' and name == 'results.json')
                        or (mode == 'manifest-writer' and name == 'artifacts.json')):
                    raise OSError('synthetic ' + mode)
                return save(name, value)
            candidate._save = writing
            if mode == 'wrong-output-identity':
                candidate.output_identity = (candidate.output_identity[0], candidate.output_identity[1] + 1)
            result = candidate.finish()
            if mode == 'good':
                self.assertTrue(subject.succeeded(result))
                self.assertEqual(len(closes), 2)
                receipt = (candidate.output / 'results.json').read_bytes()
                artifacts = json.loads((candidate.output / 'artifacts.json').read_bytes())['Artifacts']
                self.assertEqual(artifacts['results.json'], sha(receipt))
                self.assertNotIn('artifacts.json', artifacts)
                self.assertEqual(receipt, encoded(result))
            else:
                self.assert_revoked(result)
                self.assertIsNotNone(result['PrimaryError'])
                if mode == 'wrong-output-identity':
                    self.assertFalse((candidate.output / 'results.json').exists())
                else:
                    self.assert_revoked(json.loads((candidate.output / 'results.json').read_bytes()))
            self.note(mode, dict(Writes=writes, ClosingCalls=len(closes), Report=result))

    def test_recovery_revokes_frozen_shape_even_when_hooks_restore_or_throw(self):
        for throwing in (False, True):
            report = report_fixture()
            report.update(PrimaryError='ValueError: preserved primary', Error='ValueError: preserved primary')
            suite = SimpleNamespace(report=report, modules=dict(recovery=recovery),
                _started=False, _isolation_done=True)
            def hook(error):
                self.guard_checkpoint('recovery')
                report.update(Status=PASS, **dict.fromkeys(PHASES, True))
                suite._isolation_done = True
                if throwing:
                    raise OSError('synthetic recovery hook failure')
            suite._failure = hook
            subject.revoke_failure(suite, BrokenPipeError('synthetic secondary pipe error'))
            self.assertIs(suite._failure, hook)
            self.assert_revoked(report)
            self.assertFalse(suite._isolation_done)
            self.assertEqual(report['PrimaryError'], 'ValueError: preserved primary')
            self.assertEqual(bool(report['ClosingErrors']), throwing)
            self.note('hook-%s' % throwing, report)
        report = report_fixture()
        suite = SimpleNamespace(report=report, _started=False, _isolation_done=True)
        suite._failure = lambda error: report.update(Status=PASS, **dict.fromkeys(PHASES, True))
        def malicious(target, error):
            self.guard_checkpoint('recovery')
            self.assert_revoked(target.report)
            target.report.update(Status=PASS, **dict.fromkeys(PHASES, True))
            raise OSError('synthetic recovery escape')
        suite.modules = dict(recovery=SimpleNamespace(revoke_failure=malicious))
        with self.assertRaisesRegex(OSError, 'recovery escape'):
            subject.revoke_failure(suite, ValueError('primary'))
        self.assert_revoked(report)
        self.assertFalse(suite._isolation_done)
        self.note('throwing-recovery', report)

    def test_cli_guards_argument_closure_and_summary_flush_revocation(self):
        argv = [part for name in CLI_NAMES for part in ('--' + name, 'synthetic-' + name)]
        for bad in ([], argv[:-2], argv + ['--linkage', 'direct'], argv + ['--recipe', 'rescue']):
            with patch.object(subject, 'prepare') as preparing:
                with self.assertRaises(SystemExit) as caught:
                    subject.main(bad)
                self.assertEqual(caught.exception.code, 2)
                preparing.assert_not_called()
        with self.assertRaises(self.failureException):
            self.guard_checkpoint('completion')
        original = subject.require_report
        checkpoints = []
        def requiring(report):
            self.guard_checkpoint('completion')
            checkpoints.append('completion')
            original(report)
        with patch.object(subject, 'prepare', return_value=(object(), {})), \
                patch.object(subject, 'run', return_value=report_fixture()), \
                patch.object(subject, 'require_report', side_effect=requiring), redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(subject.main(argv), 0)
        self.assertEqual(checkpoints, ['completion'])
        self.note('summary', json.loads(stream.getvalue()))
        report = report_fixture()
        suite = SimpleNamespace(report=report, modules=dict(recovery=recovery), _started=False, _isolation_done=True)
        def hook(error):
            self.guard_checkpoint('recovery')
            report.update(Status=PASS, **dict.fromkeys(PHASES, True))
            raise OSError('synthetic failure hook throw')
        suite._failure = hook
        def printing(*args, **kwargs):
            if kwargs.get('file') is sys.stderr:
                return None
            self.guard_checkpoint('completion')
            self.assertIs(kwargs.get('flush'), True)
            raise BrokenPipeError('synthetic summary flush failure')
        with patch.object(subject, 'prepare', return_value=(suite, {})), \
                patch.object(subject, 'run', return_value=report), patch.object(subject, 'print', side_effect=printing, create=True):
            self.assertEqual(subject.main(argv), 1)
        self.assert_revoked(report)
        self.assertIn('BrokenPipeError', report['PrimaryError'])
        self.note('summary-flush-revoked', report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    temporary = [Path(value).resolve() for key in ('TEMP', 'TMP') if (value := os.environ.get(key))]
    if (not args.output_dir.is_absolute() or output.exists() or args.output_dir.is_symlink()
            or output.is_relative_to(ROOT) or ROOT.is_relative_to(output)
            or any(output.is_relative_to(path) for path in temporary)):
        parser.error('fresh absolute external non-TEMP retained output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized -I -S -B interpreter required')
    output.mkdir(parents=True, exist_ok=False)
    global CASE_ROOT, BUFFERS, subject, links, declaration, utility, recovery, common, probes, replay
    CASE_ROOT = output / 'cases'
    CASE_ROOT.mkdir()
    log, result, failure = io.StringIO(), None, None
    sources, opening_identities = [], {}
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('host safety net: processes forbidden')), \
                patch('os.system', side_effect=AssertionError('host safety net: shell forbidden')), \
                redirect_stdout(log), redirect_stderr(log):
            paths = {SUBJECT, Path(__file__).resolve(), HERE / 'archive.py', HERE / 'slot.py', HERE / 'CONTRACT.md',
                ROOT / 'tools/freeze_cohorts.json'}
            paths.update(ROOT / row[0] for row in FIXED_SOURCES.values())
            BUFFERS = {path: path.read_bytes() for path in sorted(paths)}
            if sha(BUFFERS[SUBJECT]) != FROZEN_DRIVER or sha(BUFFERS[HERE / 'CONTRACT.md']) != FROZEN_CONTRACT:
                raise ValueError('reviewed driver/contract freeze changed before host run')
            subject = load('_host_archive_isolation_subject', SUBJECT, BUFFERS[SUBJECT])
            for row in subject.PINS.values():
                path = ROOT / row[0]
                if (not path.is_relative_to(ROOT) or any(name in str(path).lower()
                        for name in ('cm33f_secure_transfer_reference', 'm55_secure_closed_parity'))):
                    raise ValueError('unexpected helper source path')
                BUFFERS.setdefault(path, path.read_bytes())
                if sha(BUFFERS[path]) != row[1]:
                    raise ValueError('driver helper pin mismatch: ' + row[0])
            loaded = {}
            for name, (relative, expected) in FIXED_SOURCES.items():
                path = ROOT / relative
                if sha(BUFFERS[path]) != expected:
                    raise ValueError('fixed test dependency changed: ' + relative)
                loaded[name] = load('_host_archive_isolation_' + name, path, BUFFERS[path])
            links, declaration, utility, recovery, common, probes, replay = (
                loaded[name] for name in ('links', 'declaration', 'utility', 'recovery', 'common', 'probes', 'replay'))
            opening_identities = {str(path): identity(path) for path in BUFFERS}
            for path, raw in sorted(BUFFERS.items()):
                target = output / 'source-buffers' / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                sources.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(),
                    Sha256=sha(raw), Size=len(raw)))
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(ControlsTests)
            if not EXPECTED_METHODS or suite.countTestCases() != EXPECTED_METHODS:
                raise ValueError('exact focused host method count required')
            result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    except BaseException:
        failure = traceback.format_exc()
        log.write(failure)
    (output / 'tests.log').write_text(log.getvalue(), encoding='utf-8', newline='\n')

    def inventory():
        return {name: dict(Size=path.stat().st_size, Sha256=sha(path.read_bytes()))
            for name, path in sorted(files_under(output).items())
            if name not in ('results.json', 'fixture-manifest.json')}

    initial = inventory()
    source_hashes = {str(path): sha(raw) for path, raw in BUFFERS.items()}
    closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    closing_identities = {str(path): identity(path) for path in BUFFERS}
    copied = bool(sources) and len(sources) == len(BUFFERS) and all(
        (output / row['Captured']).read_bytes() == BUFFERS[Path(row['Original'])] for row in sources)
    second_closing = {str(path): sha(path.read_bytes()) for path in BUFFERS}
    second_inventory = inventory()
    closed = bool(BUFFERS) and source_hashes == closing == second_closing and opening_identities == closing_identities
    fixtures_closed = initial == second_inventory
    successful = (result is not None and result.wasSuccessful() and result.testsRun == EXPECTED_METHODS
        and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
    complete = successful and failure is None and copied and closed and fixtures_closed
    report = dict(Status='PASS' if complete else 'FAIL', Scope='SYNTHETIC_CURRENT_ARCHIVE_ISOLATION_DRIVER_ONLY',
        Tests=0 if result is None else result.testsRun, ExpectedTests=EXPECTED_METHODS,
        Failures=0 if result is None else len(result.failures), Errors=1 if failure else len(result.errors),
        Skipped=0 if result is None else len(result.skipped), HarnessError=failure,
        FailureDetails=[] if result is None else [dict(Test=str(case), Detail=detail)
            for case, detail in result.failures + result.errors], SourceBuffers=sources,
        SourceHashes=source_hashes, ClosingSourceHashes=closing, SecondClosingSourceHashes=second_closing,
        SourcePhysicalIdentities=opening_identities, ClosingSourcePhysicalIdentities=closing_identities,
        SourceCopiesVerified=copied, SourceClosureVerified=closed, FixtureClosureVerified=fixtures_closed,
        AccountingVerified=copied and closed and fixtures_closed,
        FixtureInventorySha256=sha(encoded(initial)), SecondFixtureInventorySha256=sha(encoded(second_inventory)),
        ManifestArtifactCount=len(initial) + 1, RetainedFileCount=len(initial) + 2, FixturesRetained=True,
        Admission=False, AdmissionMocked=True, ActualCaptureRead=False, ActualELFTested=False,
        ReaderExecuted=False, CompilerInvocations=0, CpuExecution=False, BoardExecution=False,
        Qualification=False, RequiredCellsSatisfied=0)
    receipt = encoded(report)
    (output / 'results.json').write_bytes(receipt)
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', SourceBuffers=sources,
        Artifacts=dict(initial, **{'results.json': dict(Size=len(receipt), Sha256=sha(receipt))})))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (initial != inventory() or (output / 'results.json').read_bytes() != receipt
            or (output / 'fixture-manifest.json').read_bytes() != manifest
            or any(path.read_bytes() != raw or identity(path) != opening_identities.get(str(path))
                for path, raw in BUFFERS.items())):
        raise ValueError('post-accounting source or fixture closure changed; retained evidence preserved')
    print(json.dumps(dict(Status=report['Status'], Tests=report['Tests'], Failures=report['Failures'],
        Errors=report['Errors'], Receipt=str(output / 'results.json'), Sha256=sha(receipt),
        ManifestSha256=sha(manifest), TestedDriverSha256=sha(BUFFERS[SUBJECT]),
        TestSha256=sha(BUFFERS[Path(__file__).resolve()])), sort_keys=True), flush=True)
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
