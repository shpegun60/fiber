"""Synthetic composition joins plus a real pure effects leaf; no actual ELF census/admission."""
import argparse
import ast
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
CALLER = HERE / 'compiler_experiments_replay.py'
subject = inherited = None
RUN_BODY = None
PROVIDERS = DECLARATIONS = SELECTED_MODEL = COMPILE_MODEL = THREAD_MODEL = COMMON_MODEL = OUTPUT_DIR = None
HOST_MODEL_PIN = '95D334E8E79A8A6C81968AE4AE56111B85F0A750448C815A05D585679AD573FC'
COMPILE_MODEL_PIN = '046EEF4671439CAED59EE31FF2E2F0D9EE5526065D85F584F2172E8DFCB37777'
FINAL_REPLAY_PIN = 'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3'
THREAD_MODEL_PIN = '14D4D69CFE9C96001406C6392D35A3B499608E7928949A48CBE55F3E683CDDDA'
COMMON_MODEL_PIN = '44717169A97B595A6CEF15290A5B7B191E642BC905D4CA9708DA6A69408224BC'
COMMON_LEAF_PIN = 'BACEF2D40D8BBBB43639CE1AAA27A221D2C34CC2E4319EEAE4C8B8D740B91D5E'
CONTROL_LEAF_PIN = '487B5D9BF92E5D73CD63200E14F666482572101E592D434C8D158484EB1A289E'
CONTROL_PHASES = ('SelectedLinkControlSourcesRecomputed', 'SelectedLinkControlDependenciesRecomputed',
    'SelectedLinkControlSlimIRRecomputed', 'SelectedLinkControlSymbolsRecomputed',
    'SelectedLinkControlDiagnosticsRecomputed', 'SelectedLinkControlFactsJoined')
PRIVATE_PHASES = ('FreshNegativeControlsExecuted', 'PrivateTransportControlsRecomputed',
    'PrivateCanonicalControlsRecomputed', 'PrivateControlFilesClosed', 'PrivateControlFactsJoined')
PRIVATE_COUNTERS = ('PrivateTransportControlsExecuted', 'PrivateCanonicalControlsExecuted', 'PrivateControlFilesVerified')
REAL_FILESYSTEM_TESTS = frozenset((
    'test_close_provenance_rechecks_real_negative_absence_and_distinct_provider_roles',
    'test_owned_output_real_hardlink_guards_and_foreign_manifest_revokes_receipt',
    'test_owned_output_lost_root_refuses_recovery_and_never_recreates'))
PRIVATE_CATALOGS = {}
IMAGE_REPLAY_PINS = {
    'binding_replay': ('bindings_replay.py', '98D11A148C252BE53BCD93C09310BC159A8BCB283C1445A5BFB532A47D64B1A5'),
    'isolation_replay': ('isolation_replay.py', '08FAF95AD6F59C49F33295525024D9ACD67F733674198727CBF4AC4564D7A440'),
    'effect_replay': ('effects_replay.py', '9243177E4AE9AD004409F07B0062B3C0BA4E6336462D70D5DB3C601D97AC61C0'),
}
LEAVES, INPUTS, EVENTS = {}, {}, []
SYNTHETIC = None
GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic', 'stress-protected', 'stress-unprotected')
CATALOG = (tuple(('Isolation', 'isolated', i) for i in range(3))
           + tuple(('Attributes', 'positive', i) for i in range(3))
           + (('Attributes', 'mutant-engine', 0), ('Attributes', 'mutant-state', 1),
              ('Attributes', 'mutant-panic', 2), ('Attributes', 'stress-protected', 0),
              ('Attributes', 'stress-unprotected', 0)))
ORIGINAL_PRODUCER_CATALOG = (
    ('Native', 'ordinary', 'MachineAttributes', 53, 'readelf', 'Machine'),
    ('Native', 'ordinary', 'Attributes', 56, 'readelf', 'Final'),
    ('Native', 'ordinary', 'Disassembly', 57, 'objdump', 'Final'),
    ('Native', 'emit-relocs', 'MachineAttributes', 60, 'readelf', 'Machine'),
    ('Native', 'emit-relocs', 'Attributes', 63, 'readelf', 'Final'),
    ('Native', 'emit-relocs', 'MachineDisassembly', 61, 'objdump', 'Machine'),
    ('Native', 'emit-relocs', 'Disassembly', 64, 'objdump', 'Final'),
    ('Reference', 'emit-relocs', 'MachineDisassembly', 36, 'objdump', 'Machine'),
    ('Reference', 'emit-relocs', 'Disassembly', 39, 'objdump', 'Final'),
)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def fixture():
    """These are MOCK leaf proofs and virtual inputs, never actual ELF/dep files."""
    m = NS(raw={}, seed=SYNTHETIC / 'selected/native/source', root=SYNTHETIC / 'attributes')

    def put(path, raw=None):
        path = Path(path); raw = ('MOCK ' + str(path)).encode('ascii') if raw is None else raw
        m.raw[path] = raw
        return dict(Path=str(path), Sha256=sha(raw))
    m.put = put
    m.roles = {name: put(m.seed / name) for name in subject.SOURCE_PATHS}
    m.facts = dict(SourcePaths=list(subject.SOURCE_PATHS), SourceHashes={name: row['Sha256'] for name, row in m.roles.items()})
    native = SYNTHETIC / 'selected/native'
    m.tools = {name: put(native / relative, raw) for name, relative, raw in (
        ('gcc', 'tools/arm-none-eabi-gcc.exe', b'compiler identity, never executed'),
        ('readelf', 'tools/arm-none-eabi-readelf.exe', b'synthetic/readelf'),
        ('lto1', 'workers/lto1.exe', b'synthetic/lto1'), ('as', 'workers/as.exe', b'synthetic/as'))}
    m.c = dict(SeedRoot=str(m.seed), CmsisRoot=str(m.seed.parent / 'cmsis'),
        BaselineSources=copy.deepcopy(m.roles), ExternalHeaders={}, Tools={name: m.tools[name] for name in ('gcc', 'readelf')}, Plans=[])
    compiled_rows = []
    flags = ['-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2', '-flto',
             '-finstrument-functions', '-fstack-protector-all', '-fprofile-arcs', '-ftest-coverage',
             '-fsanitize=undefined', '-fsanitize-coverage=trace-pc', '-I' + str(m.seed)]
    for experiment, group, index in CATALOG:
        private = group not in ('isolated', 'positive')
        name = 'stress.c' if group.startswith('stress-') else subject.COMMON[index]
        root = m.root / 'private' / group if private else m.seed
        source = put(root / name) if private else m.roles[name]
        directory = SYNTHETIC / 'isolation/isolated-common' if experiment == 'Isolation' else m.root / 'ir' / group
        obj = put(directory / (Path(name).stem + '.o'))
        deps = [copy.deepcopy(source)]
        row = dict(Experiment=experiment, Group=group, TemplateIndex=index, SourceName=name, SourceRoot=str(root),
            Source=source, Object=obj, DependencyFiles=[put(Path(obj['Path']).with_suffix(suffix)) for suffix in ('.discovery.d', '.compile.d')],
            Dependencies=deps, PrivateSources={name: source} if private else {}, CompileFlags=list(flags),
            OriginalCompileFlags=['MOCK original flags'], Commands=[], CommandIndices=[])
        if private: row['CompileFlags'][-1] = '-I' + str(root)
        m.c['Plans'].append(row)
        compiled_rows.append(dict(Experiment=experiment, Group=group, TemplateIndex=index, Source=copy.deepcopy(source),
            Object=copy.deepcopy(obj), CompileFlags=list(row['CompileFlags']), DiscoveryDependencies=copy.deepcopy(deps),
            CompileDependencies=copy.deepcopy(deps), SlimIR=dict(ObjectSha256=obj['Sha256']), PrivateSourcesReproduced=private))
    m.compiled = dict(Compilations=11, DependencyFiles=22, ReadelfInspections=11, PrivateSourceGroups=5,
        RequiredCellsSatisfied=0, UnresolvedAttribution=[], Results=compiled_rows,
        FreshDependencyMembershipRecomputed=True, CompileFlagsRecomputed=True, PrivateSourceCopiesReproduced=True,
        SlimIRStructureRecomputed=True, **dict.fromkeys(LEAVES['compile'].NONCLAIMS, False))
    m.w = dict(Specs=put(m.root / 'driver/no-auto-gcov.specs'), OriginalSpecs=put(m.root / 'driver/original.specs'),
        DumpSpecs=put(m.root / 'commands/000.stdout'), Workers={name: m.tools[name] for name in ('lto1', 'as')}, Plans=[])
    m.e, worker_results, effect_results = [], [], []
    positives = [row['Object'] for row in m.c['Plans'][3:6]]
    mutations = (None, 'ctxrt_v1_current', 'fiber_internal_runtime_load_current_context',
                 'fiber_panic', None, 'ctxrt_attribute_stress')
    for ordinal, group in enumerate(GROUPS):
        lowered = m.root / 'lowered' / group / 'aggregate.o'
        files = [put(str(lowered) + suffix) for suffix in subject.SUFFIXES]
        cohort = copy.deepcopy(positives)
        if 1 <= ordinal <= 3: cohort[ordinal - 1] = m.c['Plans'][5 + ordinal]['Object']
        elif ordinal >= 4: cohort = [m.c['Plans'][5 + ordinal]['Object']]
        start = (13, 19, 25, 31, 37, 43)[ordinal]
        streams = {role: put(m.root / ('commands/%03d.%s' % (start, suffix)))
                   for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr'))}
        argv = [m.tools['gcc']['Path'], *flags, '-specs=' + m.w['Specs']['Path'], '-v', '-flto-partition=one',
            '-save-temps=obj', '-Wl,-plugin-opt=-save-temps', '-nostdlib', '-r', '-flinker-output=nolto-rel',
            *(item['Path'] for item in cohort), '-o', str(lowered)]
        m.w['Plans'].append(dict(Group=group, Lowered=str(lowered), Inputs=cohort, Files=files, Streams=streams,
            CommandIndex=start, Command=dict(Argv=argv, Cwd=str(m.root), Label='lower ' + group)))
        ep = dict(Group=group, Mutation=mutations[ordinal], Stress=ordinal >= 4, Object=files[0], Worker=files[7])
        m.e.append(ep)
        invocations = [dict(Stage=stage, Executable=m.tools['lto1']['Path'], ExecutableSha256=m.tools['lto1']['Sha256'],
            Response=files[3 + i]['Path'], ResponseSha256=files[3 + i]['Sha256']) for i, stage in enumerate(('-fwpa', '-fltrans'))]
        proof = dict(WpaInputs=copy.deepcopy(cohort), Machine=files[7]['Path'], MachineSha256=files[7]['Sha256'],
            Intermediate=files[6]['Path'], IntermediateSha256=files[6]['Sha256'], DriverSpecs=m.w['Specs']['Path'],
            DriverSpecsSha256=m.w['Specs']['Sha256'], Execution=dict(TranscriptSha256=streams['Stderr']['Sha256'],
                WorkerInvocations=invocations, Assembler=dict(Executable=m.tools['as']['Path'],
                    ExecutableSha256=m.tools['as']['Sha256'], Argv=[m.tools['as']['Path'], '-o', files[7]['Path'], files[8]['Path']])))
        worker_results.append(dict(Group=group, CommandIndex=start, Worker=proof))
        effect_results.append(dict(copy.deepcopy(ep), Effects=dict(ObjectSha256=files[0]['Sha256']),
            WorkerEffects=dict(ObjectSha256=files[7]['Sha256']), OriginalCleanPredicateRejected=mutations[ordinal] is not None,
            WorkerCleanPredicateRejected=mutations[ordinal] is not None))
    m.chains = dict(WorkerChains=6, WorkerInvocations=12, AssemblerInvocations=6, RequiredCellsSatisfied=0,
        FreshWorkerOptionsRecomputed=True, CompilerReportedExecutionRecomputed=True, SpecsAdaptationRecomputed=True,
        UnresolvedAttribution=[], Results=worker_results, **dict.fromkeys(LEAVES['workers'].NONCLAIMS, False))
    m.effects = dict(MachineCount=12, CleanPredicateRejects=8, RequiredCellsSatisfied=0, FreshEffectsRecomputed=True,
        UnresolvedAttribution=[], Results=effect_results, **dict.fromkeys(LEAVES['effects'].NONCLAIMS, False))
    return m


def join(m):
    return subject.join_facts(m.c, m.w, m.e, m.compiled, m.chains, m.effects, m.tools, m.roles, m.facts, LEAVES)


def union(m):
    return subject.input_union(m.c, m.w, m.e, LEAVES['compile'], getattr(m, 's', None), getattr(m, 'sc', None),
        provenance=getattr(m, 'p', None), leaves=LEAVES, final_worker=getattr(m, 'fw', None), auxiliary=getattr(m, 'aux', None),
        selected_final=getattr(m, 'sf', None), selected_image=getattr(m, 'si', None),
        original_images=getattr(m, 'oi', None), selected_controls=getattr(m, 'controls', None))


def with_selected(m):
    item = SELECTED_MODEL.model()
    m.s, m.selected_fixture = item.plan, item
    m.sp = SELECTED_MODEL.inspect(item)
    m.raw.update(item.raw)
    return m


def with_compile(m, *, provenance=False):
    item = COMPILE_MODEL.model()
    for name, entry in m.roles.items():
        path = Path(entry['Path'])
        if path in item.raw:
            m.roles[name] = dict(Path=str(path), Sha256=sha(item.raw[path]))
        else: item.raw[path] = m.raw[path]
        for hashes in (item.native['InputHashes'], item.bundle['Result']['InputHashes']):
            hashes[str(path)] = m.roles[name]['Sha256']
    for index, name in enumerate(subject.COMMON):
        item.native['Sources'][index].update(Source=m.roles[name]['Path'], SourceSha256=m.roles[name]['Sha256'])
    item.bundle['Result']['PositiveSources'] = copy.deepcopy(item.native['Sources'])
    m.facts['SourceHashes'] = {name: row['Sha256'] for name, row in m.roles.items()}
    annotations = THREAD_MODEL.fixture().facts
    annotations['SourceHashes'] = copy.deepcopy(m.facts['SourceHashes'])
    for row in annotations['SourceAnnotations']['Records']:
        row['SourceSha256'] = annotations['SourceHashes'][row['Path']]
    m.facts = annotations
    m.c['BaselineSources'] = copy.deepcopy(m.roles)
    for row, result in zip(m.c['Plans'], m.compiled['Results']):
        if row['Group'] in ('isolated', 'positive'):
            source = m.roles[subject.COMMON[row['TemplateIndex']]]
            row['Source'], row['Dependencies'] = copy.deepcopy(source), [copy.deepcopy(source)]
            result.update(Source=copy.deepcopy(source), DiscoveryDependencies=[copy.deepcopy(source)],
                CompileDependencies=[copy.deepcopy(source)])
    for row in item.bundle['Result']['Lowerings']:
        row['ActualWorker']['WpaInputs'] = copy.deepcopy(row['Inputs'])
    if provenance: provenance_fixture(m, item)
    COMPILE_MODEL.refresh(item)
    m.sc, m.s, m.compile_fixture = item.plan, item.selected_plan, item
    m.scp = COMPILE_MODEL.inspect(item)
    item.plan = m.s
    try: m.sp = SELECTED_MODEL.inspect(item)
    finally: item.plan = m.sc
    m.raw.update(item.raw)
    m.scj = subject.join_selected_compiles(m.s, m.sc, m.scp, LEAVES, m.tools, LEAVES['slim'])
    if provenance:
        provenance_facts(m)
        m.fwj = final_join(m)
    return m


def provenance_fixture(m, item):
    """Real frozen planners over synthetic bytes; declaration/provider inspectors are not run."""
    root, native = SYNTHETIC / 'declarations', item.native
    artifacts, commands, probes = {}, [], {}
    def own(name, raw):
        entry = m.put(root / name, raw); artifacts[name] = entry['Sha256']; return entry
    def command(argv, label, *, rejected=False):
        index = len(commands)
        record = dict(Argv=argv, Cwd=str(root), Exit=int(rejected), ExpectedExit=int(rejected), Label=label,
            Seconds=0.01, State='TERMINAL', Status='EXPECTED-NONZERO' if rejected else 'PASS', TimedOut=False)
        for role, suffix, raw in (('Stdout', 'stdout', b''), ('Stderr', 'stderr', b'synthetic diagnostic' if rejected else b'')):
            name = 'commands/%03d.%s' % (index, suffix); entry = own(name, raw)
            record[role], record[role + 'Sha256'] = name, entry['Sha256']
        own('commands/%03d.json' % index, encoded(record)); commands.append(record)
    native_tail = ('expectation.c', 'application.c', 'startup.S')
    for index, name in enumerate(native_tail, 6):
        path = m.seed / name; raw = ('MOCK Native source/' + name).encode('ascii')
        item.raw[path] = raw
        native['Sources'][index].update(Source=str(path), SourceSha256=sha(raw))
        native['InputHashes'][str(path)] = sha(raw)
    project_names = (*subject.SOURCE_PATHS, *PROVIDERS.HEADERS, 'fiber/fiber_runtime_port_abi.h', *PROVIDERS.SELECTED, *native_tail)
    project = {name: dict(Path=str(m.seed / name), Sha256=sha(item.raw[m.seed / name])) for name in project_names}
    for row in native['Sources']:
        obj = m.put(row['Object']); item.raw[Path(obj['Path'])] = m.raw[Path(obj['Path'])]
        row['ObjectSha256'] = obj['Sha256']; native['InputHashes'][obj['Path']] = obj['Sha256']
    for key in DECLARATIONS.SHARED: item.bundle['Result'][key] = 'synthetic/' + key
    item.bundle['Result']['PositiveSources'] = copy.deepcopy(native['Sources'])
    for ordinal, name in enumerate(DECLARATIONS.PROBES):
        stem, accepted = Path(name).stem.replace('_', '-'), ordinal < 2
        source = own('abi/' + name, ('synthetic declaration source/' + name).encode('ascii'))
        obj = root / 'abi' / (stem + '.o')
        deps = sorted([source, project['context/context_port_abi.h'], project['context/context_runtime_port_abi.h']], key=lambda row: row['Path'])
        dfiles = [own('abi/' + stem + suffix, b'synthetic dependency file; byte inspector mocked')
                  for suffix in ('.discovery.d', '.compile.d')]
        flags = ['MOCK declaration compile flags']; start = len(commands)
        command([m.tools['gcc']['Path'], *flags, '-M', '-MF', dfiles[0]['Path'], source['Path']], 'discover probe ' + stem)
        command([m.tools['gcc']['Path'], *flags, '-MD', '-MF', dfiles[1]['Path'], '-c', source['Path'], '-o', str(obj)],
            'compile probe ' + stem, rejected=not accepted)
        slim = None
        if accepted:
            owned_object = own('abi/' + stem + '.o', b'synthetic declaration container')
            own('abi/' + stem + '.i', b'synthetic preprocessed declaration')
            own('abi/' + stem + '.s', b'synthetic declaration assembly')
            command([m.tools['readelf']['Path'], '-hSW', str(obj)], 'inspect slim ' + stem)
            slim = dict(Object=str(obj), Sha256=owned_object['Sha256'], SlimIR=True, Sections=[])
        probes[name] = dict(Source=source['Path'], SourceSha256=source['Sha256'], Object=str(obj) if accepted else None,
            Preprocessed=str(obj.with_suffix('.i')) if accepted else None, SlimIR=slim,
            DiscoveryDependencyFile=dfiles[0]['Path'], CompileDependencyFile=dfiles[1]['Path'],
            Dependencies=deps, DiscoveryFlags=flags, CompileFlags=flags, CommandIndices=[start, start + 1],
            Classification=dict(AcceptedCompile=accepted, MockByteInspector=True))
    source_inspection = dict(MockByteInspector=True, Sources=sorted(project))
    declared = dict(MockByteInspector=True, SourceInspection=source_inspection, Providers=list(range(9)),
        DeclaredProviderDependenciesBound=True, SeedDiscoveryDependencySetCompared=False)
    cpp = dict(MockByteInspector=True, ForwardDeclarations=8, ReverseDeclarations=4)
    aggregate = own('commands.json', encoded(commands))
    result = dict(Commands=commands, CommandsSha256=aggregate['Sha256'], ABIProbes=probes,
        InputHashes={entry['Path']: entry['Sha256'] for name in probes for entry in probes[name]['Dependencies']})
    receipt = own('results.json', encoded(result)); manifest = m.put(root / 'artifacts.json', encoded(dict(Artifacts=artifacts)))
    descriptor = dict(Build=str(root), ReceiptSha256=receipt['Sha256'], ArtifactsSha256=manifest['Sha256'])
    m.declaration_bundle = dict(Root=root, Result=result, Artifacts=artifacts, Descriptor=descriptor)
    dcommands = DECLARATIONS.command_inputs(m.declaration_bundle, lambda path, digest: m.raw[path])
    native_receipt = m.put(SYNTHETIC / 'selected/native/results.json', b'synthetic Native receipt')
    native_manifest = m.put(SYNTHETIC / 'selected/native/artifacts.json', b'synthetic Native manifest')
    reference_root = SYNTHETIC / 'reference-native'
    reference_twin = dict(Identical=True, MockByteInspector=True, Geometry='Reference', LoadedBytes=4096)
    reference_receipt = m.put(reference_root / 'results.json', encoded(dict(MockByteInspector=True, TwinLoadImages=reference_twin)))
    reference_manifest = m.put(reference_root / 'artifacts.json', encoded(dict(Artifacts={})))
    item.bundle['Result']['CaptureGroups'] = dict(Native=dict(Build=str(SYNTHETIC / 'selected/native'),
        ReceiptSha256=native_receipt['Sha256'], ArtifactsSha256=native_manifest['Sha256'], CommandsReconstructed=66),
        Reference=dict(Build=str(reference_root), ReceiptSha256=reference_receipt['Sha256'],
            ArtifactsSha256=reference_manifest['Sha256'], CommandsReconstructed=41))
    inventory_root = SYNTHETIC / 'current-inventory'
    inventory_receipt = m.put(inventory_root / 'results.json', encoded(dict(MockByteInspector=True)))
    inventory_manifest = m.put(inventory_root / 'artifacts.json', encoded(dict(Artifacts={'results.json': inventory_receipt['Sha256']})))
    item.bundle['Result']['CurrentInventory'] = dict(Build=str(inventory_root), ReceiptSha256=inventory_receipt['Sha256'],
        ArtifactsSha256=inventory_manifest['Sha256'])
    dp = dict(ProjectSources=project, NativeDependencies=[entry for row in native['Sources'] for entry in row['ActualCompileDependencies']],
        Tools={name: m.tools[name] for name in ('gcc', 'readelf')}, NativeReceipt=native_receipt,
        BundleFiles=[receipt, manifest, aggregate], Probes=DECLARATIONS.probe_inputs(m.declaration_bundle, dcommands),
        RecordedProviders=declared, RecordedCPP=cpp)
    original = m.put(SYNTHETIC / 'selected/native/archive/libcontext.a', b'synthetic original archive')
    item.raw[Path(original['Path'])] = m.raw[Path(original['Path'])]
    native['Archive'] = copy.deepcopy(original); native['InputHashes'][original['Path']] = original['Sha256']
    native_root = SYNTHETIC / 'selected/native'
    native_machine = m.put(native_root / 'emit-relocs/image.elf.ltrans0.ltrans.o')
    native_final = m.put(native_root / 'emit-relocs/image.elf', b'synthetic final; no effect credit')
    emitted = dict(Kind='emit-relocs', Path=native_final['Path'], Sha256=native_final['Sha256'],
        Machine=native_machine['Path'], MachineSha256=native_machine['Sha256'], EntireDirectoryArtifacts={})
    native['Links'] = [dict(Kind='ordinary', Path=str(native_root / 'ordinary/image.elf')), emitted]
    native['Commands'] = [dict(Label='MOCK Native command %d' % index, Argv=['MOCK Native command']) for index in range(66)]
    native['Commands'][0] = dict(Label='link ordinary', Argv=['MOCK ordinary link'])
    for role, obj, index in (('Machine', native_machine, 60), ('Final', native_final, 63)):
        basename = Path(obj['Path']).name; text = ('MOCK original attributes/' + role).encode('ascii')
        attribute = m.put(native_root / 'emit-relocs' / (basename + '.readelf'), text)
        emitted['EntireDirectoryArtifacts'][basename + '.readelf'] = attribute['Sha256']
        command = dict(Argv=[str(native_root / 'toolchain/bin/arm-none-eabi-readelf.exe'), '-hSWsrA', '-lW', obj['Path']],
            Cwd=str(native_root), Exit=0, State='TERMINAL', Status='PASS', TimedOut=False, Error=None, ClosingErrors=[],
            FailurePhase=None, StdoutCaptured=True, StderrCaptured=True, Seconds=0.1, Label='inspect ' + basename + '.readelf')
        native['Commands'][index] = command
        for suffix, raw in (('json', encoded(command)), ('stdout', text), ('stderr', b'')):
            m.put(native_root / ('command-%04d.%s' % (index, suffix)), raw)
    tools = {name: copy.deepcopy(m.tools[name]) for name in ('gcc', 'readelf')}
    tools['nm'] = dict(Path=str(SYNTHETIC / 'selected/native/tools/arm-none-eabi-nm.exe'),
        Sha256=native['InputHashes'][str(SYNTHETIC / 'selected/native/tools/arm-none-eabi-nm.exe')])
    tools['ar'] = m.put(SYNTHETIC / 'selected/native/tools/arm-none-eabi-ar.exe', b'synthetic/ar')
    item.raw[Path(tools['ar']['Path'])] = m.raw[Path(tools['ar']['Path'])]
    native['InputHashes'][tools['ar']['Path']] = tools['ar']['Sha256']
    linker = m.put(Path(tools['gcc']['Path']).parents[1] / 'arm-none-eabi/bin/ld.exe', b'synthetic/linker; never executed')
    native['ResolvedWorkers']['ld'] = copy.deepcopy(linker)
    native['InputHashes'][linker['Path']] = linker['Sha256']
    item.raw[Path(linker['Path'])] = m.raw[Path(linker['Path'])]
    archive = item.own('selected-archive/libcm3_context.a', b'synthetic selected archive')
    payloads = [dict(Path=row['Object'], Sha256=row['ObjectSha256']) for row in native['Sources'][:3]]
    payloads += [dict(Path=row['Object'], Sha256=row['ObjectSha256']) for row in item.bundle['Result']['Compilations'][:3]]
    members = [item.own('selected-archive/members/' + name, item.raw[Path(payload['Path'])])
        for name, payload in zip(PROVIDERS.MEMBERS, payloads)]
    final = item.own('final-supported/image.elf', b'synthetic final; no effect credit')
    link_map = item.own('final-supported/image.map', b'synthetic extraction map')
    wpa = item.own('final-supported/image.elf.ltrans_args', b'synthetic saved WPA argv')
    response = item.own('final-supported/image.elf.wpa.args.0', b'synthetic saved WPA response')
    consumed = [dict(Path=native['Sources'][index]['Object'], Sha256=native['Sources'][index]['ObjectSha256']) for index in (8, 7, 6)] + [archive]
    final_argv = [tools['gcc']['Path'], '-v', *(row['Path'] for row in consumed), '-o', final['Path']]
    report = item.bundle['Result']
    report['SelectedArchive'] = dict(**archive, Original=original['Path'], Members=[dict(Name=name, **entry)
        for name, entry in zip(PROVIDERS.MEMBERS, members)], Evidence=dict(MockByteInspector=True))
    report['FinalLink'] = dict(**final, Map=link_map['Path'], MapSha256=link_map['Sha256'], Argv=final_argv,
        ConsumedInputs=consumed, ExtractionRows=[dict(MockByteInspector=True)], ActualWorker=dict(
            WpaArguments=wpa['Path'], WpaResponse=response['Path'], WpaResponseSha256=response['Sha256'],
            ArchiveInputs=dict(MockByteInspector=True)))
    for index, label, argv in ((33, 'create selected-policy archive', [tools['ar']['Path'], '--plugin', native['LTOPlugin']['Path'],
            'rcsD', archive['Path'], *(entry['Path'] for entry in members)]), (34, 'link final-supported', final_argv)):
        command_row = report['Commands'][index]; command_row.update(Label=label, Argv=argv)
        SELECTED_MODEL.change(item, item.root / command_row['Stderr'], b'synthetic verbose final link' if index == 34 else b'')
    final_worker_target(item, payloads)
    originals = NS(raw=m.raw, roots=dict(Native=native_root, Reference=reference_root),
        reports=dict(Native=native, Reference=dict(ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878',
            TwinLoadImages=copy.deepcopy(reference_twin), Sources=[])), artifacts=dict(Native={}, Reference={}))
    for index in range(4):
        obj = m.put(reference_root / ('objects/%02d-startup.o' % index))
        originals.reports['Reference']['Sources'].append(dict(Object=obj['Path'], ObjectSha256=obj['Sha256']))
    m.put(reference_root / 'emit-relocs/image.elf', b'MOCK reference final')
    def original_own(side, name, raw=None):
        entry = m.put(originals.roots[side] / name, raw)
        originals.artifacts[side][name] = entry['Sha256']; return entry
    originals.own = original_own
    populate_original_captures(originals)
    originals.captures = {}
    for side in ('Native', 'Reference'):
        for path, data in m.raw.items():
            if path.is_relative_to(originals.roots[side]) and path.name != 'artifacts.json':
                originals.artifacts[side][path.relative_to(originals.roots[side]).as_posix()] = sha(data)
        receipt_row = original_own(side, 'results.json', encoded(originals.reports[side]))
        manifest_row = m.put(originals.roots[side] / 'artifacts.json', encoded(dict(Artifacts=originals.artifacts[side])))
        originals.captures[side] = dict(Root=str(originals.roots[side]), Result=originals.reports[side],
            ReceiptSha256=receipt_row['Sha256'], ManifestSha256=manifest_row['Sha256'])
        item.bundle['Result']['CaptureGroups'][side] = dict(Build=str(originals.roots[side]),
            ReceiptSha256=receipt_row['Sha256'], ArtifactsSha256=manifest_row['Sha256'],
            CommandsReconstructed=66 if side == 'Native' else 41)
        if side == 'Native': native_receipt, native_manifest = receipt_row, manifest_row
    dp['NativeReceipt'] = copy.deepcopy(native_receipt)
    m.original_capture_model = originals
    original_paths = {Path(row['Path']) for roles in originals.original_native.values() for row in roles.values()}
    original_paths.update(Path(row['Path']) for row in originals.original_reference.values())
    original_paths.update(Path(row['Path']) for pair in originals.original_tools.values() for row in pair.values())
    original_paths.update(Path(row['Path']) for producer in originals.original_producers for row in producer['Files'].values())
    original_paths.update(root / name for root in originals.roots.values() for name in ('results.json', 'artifacts.json'))
    item.raw.update({path: m.raw[path] for path in original_paths})
    SELECTED_MODEL.refresh(item)
    policy_receipt = item.own('results.json', encoded(report))
    policy_manifest = encoded(dict(Artifacts=item.bundle['Artifacts']))
    item.raw[item.root / 'artifacts.json'] = policy_manifest
    item.bundle['Descriptor'] = dict(Build=str(item.root), ReceiptSha256=policy_receipt['Sha256'], ArtifactsSha256=sha(policy_manifest))
    pp = PROVIDERS.inputs(item.bundle, native, dp, tools, native['LTOPlugin'],
        lambda path, digest: dict(Path=path, Sha256=digest), lambda path, digest: item.raw[path], DECLARATIONS)
    authority = dict(Declaration=descriptor, NativeAuthority=dict(Root=str(SYNTHETIC / 'selected/native'),
        ReceiptSha256=native_receipt['Sha256'], ManifestSha256=native_manifest['Sha256']),
        Shared={key: copy.deepcopy(report[key]) for key in DECLARATIONS.SHARED},
        NativeSources=copy.deepcopy(native['Sources']), SourceRoot=str(m.seed), ToolAuthority=copy.deepcopy(dp['Tools']),
        PolicyAuthority=copy.deepcopy(item.bundle['Descriptor']), ProviderTools=copy.deepcopy(tools), ProviderPlugin=copy.deepcopy(native['LTOPlugin']))
    m.p = dict(Authority=authority, Declaration=dp, Provider=pp, Absence=[dict(Name=row['Name'], Object=row['ExpectedObject'], Absent=True)
        for row in dp['Probes'][2:]])
    leaf = LEAVES['final_worker']
    m.fw = leaf.inputs(item.bundle, native, lambda path, digest: dict(Path=path, Sha256=digest))
    m.fwfacts = dict(Scope=leaf.SCOPE, ActualWorker=copy.deepcopy(report['FinalLink']['ActualWorker']),
        **leaf.COUNTS, **dict.fromkeys(leaf.PHASES, True), **dict.fromkeys(leaf.NONCLAIMS, False))


def final_worker_target(item, payloads):
    """MOCK final parser output for composition joins; standalone tests run real parsers."""
    leaf, report = LEAVES['final_worker'], item.bundle['Result']
    final, native = report['FinalLink'], item.native
    prefix = final['Path']
    saved = {suffix: item.own('final-supported/image.elf' + suffix, ('MOCK final/' + suffix).encode('ascii'))
        for suffix in leaf.SUFFIXES}
    wrapper = item.own('final-supported/image.elf.lto_wrapper_args', b'MOCK wrapper bytes')
    archive = report['SelectedArchive']
    rows = [dict(Kind='Explicit', Ordinal=index, Path=native['Sources'][role]['Object'],
        Sha256=native['Sources'][role]['ObjectSha256']) for index, role in enumerate((7, 6))]
    for ordinal, (name, payload) in enumerate(zip(leaf.MEMBERS, payloads)):
        offset = 128 + ordinal * 128
        rows.append(dict(Kind='ArchivePayload', Ordinal=ordinal + 2, MemberOrdinal=ordinal, Name=name,
            DataOffset=offset, Path=archive['Path'] + '@0x' + format(offset, 'x'), Sha256=payload['Sha256']))
    archive_inputs = dict(MockByteInspector=True, ArchivePath=archive['Path'], ArchiveSha256=archive['Sha256'], Inputs=rows)
    execution = dict(CompilerReportedWorkerExecutionVerified=True, OsProcessTraceVerified=False,
        TranscriptSha256=sha(item.raw[item.root / report['Commands'][34]['Stderr']]),
        WorkerInvocations=[dict(Stage=stage, Executable=native['ResolvedWorkers']['lto1']['Path'],
            ExecutableSha256=native['ResolvedWorkers']['lto1']['Sha256'], Response=saved[suffix]['Path'],
            ResponseSha256=saved[suffix]['Sha256']) for stage, suffix in
            (('-fwpa', '.wpa.args.0'), ('-fltrans', '.ltrans0.ltrans.args.0'))],
        Assembler=copy.deepcopy(dict(Executable=native['ResolvedWorkers']['as']['Path'],
            ExecutableSha256=native['ResolvedWorkers']['as']['Sha256'])))
    final.update(CommandIndices=[34, 35, 36], WrapperArgs=wrapper['Path'],
        OriginalFinalStageArgv=copy.deepcopy(native['Commands'][0]['Argv']), ActualWorker=dict(
            WpaArguments=saved['.ltrans_args']['Path'], LtransArguments=saved['.ltrans0.ltrans_args']['Path'],
            WpaResponse=saved['.wpa.args.0']['Path'], WpaResponseSha256=saved['.wpa.args.0']['Sha256'],
            Intermediate=saved['.ltrans0.o']['Path'], IntermediateSha256=saved['.ltrans0.o']['Sha256'],
            Machine=saved['.ltrans0.ltrans.o']['Path'], MachineSha256=saved['.ltrans0.ltrans.o']['Sha256'],
            ArchiveInputs=archive_inputs, Execution=execution))
    dumps = {role: item.own(Path(path).relative_to(item.root).as_posix(), ('MOCK ' + path).encode('ascii'))
        for role, path in (('Disassembly', final['Path'] + '.dis'),
                           ('MachineDisassembly', saved['.ltrans0.ltrans.o']['Path'] + '.dis'))}
    final.update(Disassembly=copy.deepcopy(dumps['Disassembly']), WorkerDisassembly=copy.deepcopy(dumps['MachineDisassembly']))
    dump_journals(item.root, dict(Machine=saved['.ltrans0.ltrans.o'], Final=dict(Path=final['Path'], Sha256=final['Sha256']),
        **dumps), report['Commands'], item.own, lambda path: item.raw[Path(path)],
        executable=item.selected_plan['Tools']['objdump']['Path'])


def final_join(m):
    return subject.join_final_worker(m.fw, m.fwfacts, m.s, m.sc, m.p, m.pf, m.tools, LEAVES)


def provenance_facts(m):
    """Explicit mock inspection outputs; the caller's joins and frozen source joins stay real."""
    dp, pp = m.p['Declaration'], m.p['Provider']
    source_join = DECLARATIONS.join_sources(m.p['Authority'], m.roles, m.facts, dp['ProjectSources'])
    m.df = dict(Scope=DECLARATIONS.SCOPE, ProbesInspected=5, DependencyFilesInspected=10, CommandsAuthenticated=12,
        SlimContainersInspected=2, CPPDeclarationsInspected=12, ProviderDeclarationsInspected=9, FixedSourcePinsChecked=18,
        RetainedProbeAccepts=2, RetainedProbeRejects=3, SeedDiscoveryDependencySetCompared=False,
        SourceJoin=copy.deepcopy(source_join), Providers=copy.deepcopy(dp['RecordedProviders']), CPP=copy.deepcopy(dp['RecordedCPP']),
        Results=[dict(Name=row['Name'], Source=copy.deepcopy(row['Source']), Object=copy.deepcopy(row['Object']),
            DiscoveryDependencies=copy.deepcopy(row['Dependencies']), CompileDependencies=copy.deepcopy(row['Dependencies']),
            Classification=copy.deepcopy(row['Recorded']['Classification'])) for row in dp['Probes']],
        RequiredCellsSatisfied=0, **dict.fromkeys(DECLARATIONS.NOCLAIMS, False))
    m.pf = dict(Scope=PROVIDERS.SCOPE, ProvidersInspected=3, ProviderDependencyFilesInspected=6,
        ProviderCommandsAuthenticated=15, ArchiveFinalCommandsAuthenticated=2, ProviderSlimContainersInspected=3,
        PublicFunctions=29, CohortObjects=2, FixedSourcePinsChecked=18, DependencyCounts=list(PROVIDERS.COUNTS),
        SourceJoin=copy.deepcopy(source_join), SourceInspection=copy.deepcopy(dp['RecordedProviders']['SourceInspection']),
        IRDefinitionSurface=copy.deepcopy(m.sp['IRDefinitionSurface']), Results=[], RequiredCellsSatisfied=0,
        **dict.fromkeys(PROVIDERS.NOCLAIMS, False))
    for result, plan in zip(m.scp['Results'], pp['Plans']):
        row = {key: copy.deepcopy(result[key]) for key in ('Role', 'TemplateIndex', 'Source', 'Object', 'CompileFlags',
            'DiscoveryDependencies', 'CompileDependencies', 'SlimIR')}
        row['IRDefinitions'] = copy.deepcopy(plan['IRDefinitions']); m.pf['Results'].append(row)
    for key, role in (('ArchivePayloads', 'RecordedArchive'), ('FinalWpaInputs', 'RecordedWpa'), ('ExtractionRows', 'RecordedExtraction'),
                      ('FinalConsumedInputs', 'FinalConsumedInputs'), ('Final', 'Final'), ('LinkMap', 'LinkMap')):
        m.pf[key] = copy.deepcopy(pp[role])
    m.pj = provenance_join(m)


def provenance_join(m):
    return subject.join_provenance(m.p, m.df, m.pf, m.s, m.scp, m.sp, m.roles, m.facts, m.tools, LEAVES)


def with_auxiliary(m):
    """Mock byte-inspector results; real auxiliary planners and cross-corpus joins."""
    leaf, census = LEAVES['auxiliary'], LEAVES['census']
    pp, authority = m.p['Provider'], m.p['Authority']
    bundles = {}
    tools = subject.composition_tools(m.s, m.p)
    for role, count in (('Collector', 2), ('LinkControls', 30)):
        root = SYNTHETIC / ('auxiliary-' + role)
        artifacts, commands = {}, []
        def own(name, raw):
            entry = m.put(root / name, raw); artifacts[name] = entry['Sha256']; return entry
        for index in range(count):
            if role == 'Collector': label, tool = 'MOCK collector %d' % index, 'objdump'
            else:
                label = LEAVES['selected_controls'].labels()[index]
                tool = ('gcc' if label.startswith(('link ', 'discover ', 'compile ')) else
                    'readelf' if label.startswith('inspect slim ') else
                    'nm' if label.startswith(('definitions ', 'imports ')) else 'ar')
            argv = [tools[tool]['Path']]
            if tool in ('nm', 'ar'): argv += ['--plugin', tools['plugin']['Path']]
            row = dict(Argv=argv, Cwd=str(root), Label=label)
            for key, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
                name = 'commands/%03d.%s' % (index, suffix)
                row[key], row[key + 'Sha256'] = name, own(name, b'')['Sha256']
            own('commands/%03d.json' % index, encoded(row)); commands.append(row)
        report = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True, Commands=commands)
        if role == 'LinkControls':
            report['CommandsSha256'] = own('commands.json', encoded(commands))['Sha256']
            native, policy = authority['NativeAuthority'], authority['PolicyAuthority']
            rows = m.fwfacts['ActualWorker']['ArchiveInputs']['Inputs'][2:]
            members = [dict(Ordinal=i, Name=row['Name'], **entry, HeaderOffset=row['DataOffset'] - 60,
                DataOffset=row['DataOffset']) for i, (row, entry) in enumerate(zip(rows, pp['SelectedMembers']))]
            report.update(NativeAuthority=dict(Root=native['Root'], ReceiptSha256=native['ReceiptSha256'],
                ArtifactsSha256=native['ManifestSha256']), PolicyAuthority=dict(Root=policy['Build'],
                ReceiptSha256=policy['ReceiptSha256'], ArtifactsSha256=policy['ArtifactsSha256']),
                Route=dict(Inputs=copy.deepcopy(pp['FinalConsumedInputs']), CapturedFinal=copy.deepcopy(pp['Final']),
                    CapturedMap=copy.deepcopy(pp['LinkMap']), OriginalArgv=copy.deepcopy(pp['FinalArgv']),
                    DiagnosticArgv=[arg for arg in pp['FinalArgv'] if arg != '-v'],
                    DiagnosticDelta=copy.deepcopy(LEAVES['selected_controls'].DELTA),
                    NativeOrdinaryArgv=copy.deepcopy(pp['OriginalLinkCommand']['Argv'])),
                SelectedArchiveAuthority=dict(Archive=copy.deepcopy(pp['SelectedArchive']), Members=members,
                    Evidence=copy.deepcopy(pp['RecordedArchive'])),
                SelectedHandlerAuthority=dict(Archive=copy.deepcopy(pp['SelectedArchive']), Member=copy.deepcopy(members[3]),
                    StrongDefinitions=[dict(Name=name, Kind='T') for name in ('SVC_Handler', 'PendSV_Handler')]),
                SelectedBootAuthority=dict(Member=copy.deepcopy(members[4]), ExpectedImport='fiber_internal_runtime_port_abi_v1_anchor'),
                InputHashes={entry['Path']: entry['Sha256'] for entry in tools.values()})
            control_report_shape(report, root, own, pp)
        own('results.json', encoded(report))
        manifest = m.put(root / 'artifacts.json', encoded(dict(Artifacts=artifacts)))
        bundles[role] = dict(Root=root, Result=report, Artifacts=artifacts, Descriptor=dict(Build=str(root),
            ReceiptSha256=artifacts['results.json'], ArtifactsSha256=manifest['Sha256']))
    collector = bundles['Collector']
    collector_files = [dict(Path=str(collector['Root'] / 'artifacts.json'), Sha256=collector['Descriptor']['ArtifactsSha256'])]
    collector_files += [dict(Path=str(collector['Root'] / name), Sha256=digest) for name, digest in sorted(collector['Artifacts'].items())]
    cp = dict(SourceRoot=authority['SourceRoot'], ProjectSources=copy.deepcopy(pp['ProjectSources']),
        Machine=m.put(Path(authority['NativeAuthority']['Root']) / 'emit-relocs/image.elf.ltrans0.ltrans.o'),
        OriginalArchive=copy.deepcopy(pp['OriginalArchive']),
        OriginalObjects=copy.deepcopy(pp['NativeObjects'][:6]), SelectedFinal=copy.deepcopy(pp['Final']),
        SelectedReceipt=dict(Path=str(Path(m.s['Authority']['Root']) / 'results.json'),
            Sha256=sha(m.raw[Path(m.s['Authority']['Root']) / 'results.json'])),
        SelectedManifest=dict(Path=str(Path(m.s['Authority']['Root']) / 'artifacts.json'),
            Sha256=sha(m.raw[Path(m.s['Authority']['Root']) / 'artifacts.json'])),
        CollectorRoot=str(collector['Root']), CollectorFiles=collector_files, Definitions=[], Sides={},
        Tools={name: copy.deepcopy(m.s['Tools'][name]) for name in ('nm', 'objdump')}, Plugin=copy.deepcopy(m.s['Plugin']))
    ca = dict(SourceRoot=authority['SourceRoot'], Captures=dict(Native=copy.deepcopy(authority['NativeAuthority'])),
        Policy=copy.deepcopy(authority['PolicyAuthority']), Collector=copy.deepcopy(collector['Descriptor']))
    for side, root in (('Native', Path(authority['NativeAuthority']['Root'])), ('Reference', SYNTHETIC / 'reference-native')):
        twin = dict(Identical=True, MockByteInspector=True, Geometry=side, LoadedBytes=4096)
        receipt = (copy.deepcopy(m.p['Declaration']['NativeReceipt']) if side == 'Native'
                   else dict(Path=str(root / 'results.json'), Sha256=sha(m.raw[root / 'results.json'])))
        manifest = (dict(Path=str(root / 'artifacts.json'), Sha256=authority['NativeAuthority']['ManifestSha256'])
                    if side == 'Native' else dict(Path=str(root / 'artifacts.json'), Sha256=sha(m.raw[root / 'artifacts.json'])))
        cp['Sides'][side] = dict(Receipt=receipt, Manifest=manifest,
            Ordinary=m.put(root / 'ordinary/image.elf'),
            Emitted=m.put(root / 'emit-relocs/image.elf', m.raw[Path(pp['Final']['Path'])] if side == 'Native' else b'MOCK reference final'),
            LoadImages=m.put(root / 'load-image.json', encoded(twin)))
        ca['Captures'][side] = dict(Root=str(root), ReceiptSha256=receipt['Sha256'], ManifestSha256=manifest['Sha256'])
    for ordinal, (role, command_index) in enumerate(zip(census.ROLES, (22, 26, 30))):
        native_row = pp['NativeSources'][ordinal + 3]
        obj = copy.deepcopy(cp['OriginalObjects'][ordinal + 3])
        definitions = [{key: value for key, value in row.items() if key != 'Role'}
                       for row in m.pf['IRDefinitionSurface']['Definitions'] if row['Role'] == role]
        stdout = ''.join('%s %s 0\n' % (row['Name'], row['Kind']) for row in definitions).encode('ascii')
        root = Path(authority['NativeAuthority']['Root'])
        files = {name: m.put(root / ('command-%04d.%s' % (command_index, suffix)), data)
                 for name, suffix, data in (('Journal', 'json', b'MOCK original NM journal'),
                                           ('Stdout', 'stdout', stdout), ('Stderr', 'stderr', b''))}
        cp['Definitions'].append(dict(Role=role, TemplateIndex=ordinal + 3, CommandIndex=command_index,
            Source=dict(Path=native_row['Source'], Sha256=native_row['SourceSha256']), Object=obj,
            Nm=m.put(obj['Path'] + '.nm', stdout), Files=files))
    m.aux = leaf.inputs(collector, bundles['LinkControls'], cp, ca, lambda p, h: dict(Path=p, Sha256=h), census=census)
    proof = dict(MockByteInspector=True, InputFiles=7, CopiedInputs=6, InspectionCommandsExecuted=2,
        CollectorLaunchCwdBound=False, CollectorInterpreterBytesAuthenticated=False, Commands=copy.deepcopy(collector['Result']['Commands']))
    m.auxfacts = dict(Scope=leaf.SCOPE, Collector=proof, NegativeFinals=copy.deepcopy(m.aux['NegativeFinals']),
        **leaf.COUNTS, **dict.fromkeys(leaf.PHASES, True), **dict.fromkeys(leaf.NONCLAIMS, False))
    m.auxj = subject.join_auxiliary(m.aux, m.auxfacts, m.p, m.s, m.fw, m.fwfacts, LEAVES)
    return m


def control_report_shape(report, root, own, provider):
    """Invented byte-inspector evidence for real control constructors/closed joins only."""
    leaf = LEAVES['control_facts']
    report.update(TypedDeclarationProbesValidated=False, Compilations=[], Controls=[])
    definitions = copy.deepcopy(report['SelectedHandlerAuthority']['StrongDefinitions'])
    report['SelectedHandlerAuthority']['Definitions'] = definitions
    report['SelectedBootAuthority'].update(Object=copy.deepcopy(provider['SelectedMembers'][4]),
        Plugin=copy.deepcopy(provider['Plugin']), RawNmSha256=sha(b'MOCK boot NM'), Imports=[leaf.V1])
    positive = own('links/positive/image.elf', b'MOCK positive final; never compared')
    positive_map = own('links/positive/image.map', b'MOCK positive map; never parsed')
    report['PositiveAuthority'] = dict(**positive, Map=positive_map,
        LoadImageComparison=dict(Identical=True, MockByteInspector=True),
        ExtractionRows=[dict(MockByteInspector=True)], ArchiveWorkerInputs=dict(MockByteInspector=True),
        WpaOptions=dict(MockByteInspector=True), LtransOptions=dict(MockByteInspector=True))
    expected = ('MOCK nvic import', 'MOCK storage import', leaf.V1, 'SVC_Handler', 'PendSV_Handler')
    for (name, template_index, _, _), symbol in zip(leaf.CASES, expected):
        source = own('private/' + name + '/control.c', ('MOCK control source/' + name).encode('ascii'))
        obj = own('ir/' + name + '/control.o', ('MOCK control object/' + name).encode('ascii'))
        template = provider['NativeSources'][template_index]
        dependency = dict(Path=template['Source'], Sha256=template['SourceSha256'])
        dfiles = [own('ir/' + name + '/control' + suffix, b'MOCK dependency grammar; not parsed')
            for suffix in ('.discovery.d', '.compile.d')]
        compiled = dict(Name=name, Source=source['Path'], SourceSha256=source['Sha256'],
            Object=obj['Path'], ObjectSha256=obj['Sha256'], SourceDeltas=[dict(MockByteInspector=True)],
            Dependencies=[source, dependency], DependencyFiles=dfiles)
        link_map = own('links/' + name + '/image.map', b'MOCK failed-link map')
        control = dict(Name=name, Expected=symbol, SlimIR=dict(Object=obj['Path'], ObjectSha256=obj['Sha256'],
            MockByteInspector=True), Classification=dict(MockByteInspector=True),
            ConsumedInputs=copy.deepcopy(report['Route']['Inputs']), FinalPath=str(root / 'links' / name / 'image.elf'),
            MapPath=link_map['Path'])
        if name in ('stale-nvic-expectation', 'stale-storage-application'):
            control['ImportEvidence'] = dict(Imports=[symbol], MockByteInspector=True)
        else:
            control['ChangedDefinitions'] = [dict(Name=symbol, Kind='T')]
            if name == 'stale-reverse-anchor':
                control.update(ChangedImports=[leaf.V2], ReplacementArchive=dict(Evidence=dict(MockByteInspector=True)))
        report['Compilations'].append(compiled); report['Controls'].append(control)


def mock_selected_control_facts(plan):
    """MOCK raw inspect output, deliberately not evidence of parsed controls or causes."""
    leaf, report = LEAVES['control_facts'], plan['Report']
    results = []
    for (_, _, _, link_index), compiled, control in zip(leaf.CASES, report['Compilations'], report['Controls']):
        slim = copy.deepcopy(control['SlimIR']); slim.pop('Object')
        if control['Name'] in ('stale-nvic-expectation', 'stale-storage-application'):
            cause = dict(Imports=copy.deepcopy(control['ImportEvidence']))
        else:
            cause = dict(Definitions=copy.deepcopy(control['ChangedDefinitions']))
            if control['Name'] == 'stale-reverse-anchor':
                cause.update(ChangedImports=copy.deepcopy(control['ChangedImports']),
                    ReplacementArchive=copy.deepcopy(control['ReplacementArchive']['Evidence']))
        results.append(dict(Name=control['Name'], Expected=control['Expected'],
            Source=dict(Path=compiled['Source'], Sha256=compiled['SourceSha256']),
            Object=dict(Path=compiled['Object'], Sha256=compiled['ObjectSha256']),
            SourceDeltas=copy.deepcopy(compiled['SourceDeltas']), Dependencies=copy.deepcopy(compiled['Dependencies']),
            SlimIR=slim, Cause=cause, Classification=copy.deepcopy(control['Classification']),
            ConsumedInputs=copy.deepcopy(control['ConsumedInputs']), LinkCommandIndex=link_index,
            FinalPath=control['FinalPath'], Map=dict(Path=control['MapPath'],
                Sha256=plan['Artifacts'][Path(control['MapPath']).relative_to(plan['Descriptor']['Build']).as_posix()])))
    positive, boot = report['PositiveAuthority'], report['SelectedBootAuthority']
    return dict(Scope=leaf.SCOPE, Results=results,
        RuntimeDefinitions=copy.deepcopy(report['SelectedHandlerAuthority']['Definitions']),
        BootImports={key: copy.deepcopy(boot[key]) for key in ('Object', 'Plugin', 'RawNmSha256', 'Imports', 'ExpectedImport')},
        Positive=dict(Final=dict(Path=positive['Path'], Sha256=positive['Sha256']), Map=copy.deepcopy(positive['Map']),
            Comparison=copy.deepcopy(positive['LoadImageComparison']), ExtractionRows=copy.deepcopy(positive['ExtractionRows']),
            ArchiveWorkerInputs=copy.deepcopy(positive['ArchiveWorkerInputs']), WpaOptions=copy.deepcopy(positive['WpaOptions']),
            LtransOptions=copy.deepcopy(positive['LtransOptions'])),
        ArchiveSha256=plan['Archive']['Sha256'], NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        ControlCompiles=5, DependencyFiles=10, SlimIRContainers=5, IntendedUndefinedCauses=3, IntendedDuplicateCauses=2,
        **dict.fromkeys(leaf.PHASES, True), **dict.fromkeys(leaf.NONCLAIMS, False))


def with_selected_controls(m):
    native = m.original_capture_model.reports['Native']
    m.controls = subject.selected_control_inputs(m.aux, m.p, m.s, native,
        lambda p, h: dict(Path=p, Sha256=h), LEAVES)
    m.controlfacts = mock_selected_control_facts(m.controls)
    m.controljoin = selected_control_join(m)
    return m


def selected_control_join(m):
    return subject.join_selected_controls(m.controls, m.controlfacts, m.aux, m.p, m.s, m.oi, m.oifacts, LEAVES)


def original_census_facts(m):
    """MOCK unchanged inspector schema; no original ELF/source/archive predicate executes."""
    census = LEAVES['census']; cp = m.aux['Authority']['CensusInputs']
    surface = copy.deepcopy(m.pf['IRDefinitionSurface'])
    cohort = []
    for row in cp['Definitions']:
        record = {key: copy.deepcopy(row[key]) for key in ('Role', 'TemplateIndex', 'CommandIndex', 'Source', 'Object', 'Nm')}
        record['Definitions'] = [{key: value for key, value in definition.items() if key != 'Role'}
            for definition in surface['Definitions'] if definition['Role'] == row['Role']]
        cohort.append(record)
    vector = dict(VectorSha256=sha(b'MOCK vector table'), Words=256, Entry=0x08000101,
        SVC=0x08000201, PendSV=0x08000301, AllocatedFileBackedLoadValidated=True, CanonicalRootProtocolsValidated=False)
    proofs = []
    for index, image in enumerate((cp['Machine'], cp['Sides']['Native']['Emitted'])):
        proofs.append(dict(Status='CM3-LTO-PORT-POLICY-MACHINE-PASS',
            Scope='CM3_O2_LTO_SUPPORTED_PORT_POLICY_COMPONENT_ONLY', ObjectSha256=image['Sha256'],
            DisassemblySha256=m.auxfacts['Collector']['Commands'][index]['StdoutSha256'], FinalELF=bool(index),
            FunctionsAudited=2 + index, FunctionEvidence=[dict(MockByteInspector=True) for _ in range(2 + index)],
            DefinitionsFromIR=[], DefinitionSurface=copy.deepcopy(surface), Undefined=[], AllowedMemoryHelpers=['memcpy', 'memset'],
            References=[dict(MockByteInspector=True) for _ in range(1 + index)], Padding=[], UnownedMappedPools=[],
            ExecutableInstructionBytes=16 + index * 4, ExecutableMappedDataBytes=8 + index * 4,
            CompleteExecutableCensus=True, ForbiddenDependenciesAbsent=True, RecognizedForbiddenFormsAbsent=True,
            RecognizedForbiddenForms=[], FullInstructionSemantics=False, SourceIRSemantics=False,
            OriginalTranslationUnitOwnership=False, AttributeOnlyProtection=False, GeneralRegistersOnlyEffectProved=False,
            CPUExecution=False, BoardExecution=False, GlobalQualification=False, RequiredCellsSatisfied=0))
    lower, final = proofs
    final['FinalRootVectorBindings'] = {key: value for key, value in vector.items() if key != 'AllocatedFileBackedLoadValidated'}
    twins = {side: json.loads(m.raw[Path(rows['LoadImages']['Path'])]) for side, rows in cp['Sides'].items()}
    counts = dict(InputFilesRead=len(census.records(cp)), MachineFunctions=lower['FunctionsAudited'],
        FinalFunctions=final['FunctionsAudited'], MachineReferenceRows=len(lower['References']), FinalReferenceRows=len(final['References']),
        MachineInstructionBytes=lower['ExecutableInstructionBytes'], FinalInstructionBytes=final['ExecutableInstructionBytes'],
        MachineMappedDataBytes=lower['ExecutableMappedDataBytes'], FinalMappedDataBytes=final['ExecutableMappedDataBytes'])
    m.originalfacts = dict(Scope=census.SCOPE, SourceInspection=copy.deepcopy(m.pf['SourceInspection']), SourceCohort=cohort,
        DefinitionSurface=surface, OriginalArchive=dict(MockByteInspector=True, Sha256=cp['OriginalArchive']['Sha256'],
            Members=[dict(Name=name, Sha256=row['Sha256']) for name, row in zip(census.MEMBERS, cp['OriginalObjects'])]),
        Collector=copy.deepcopy(m.auxfacts['Collector']), OriginalMachine=lower, OriginalFinal=final, VectorLoadBinding=vector,
        OwnSideTwins=twins, SelectedEmittedLoadImages=copy.deepcopy(twins['Native']),
        OriginalEmittedFinal=copy.deepcopy(cp['Sides']['Native']['Emitted']), SelectedFinal=copy.deepcopy(cp['SelectedFinal']),
        SameEmittedFinalBytes=True, ActualCounts=counts, RequiredCellsSatisfied=0, **dict.fromkeys(census.NOCLAIMS, False))
    m.originaljoin = original_census_join(m)
    return m


def original_census_join(m):
    return subject.join_original_census(m.aux, m.originalfacts, m.p, m.pf, m.auxfacts, LEAVES)


def selected_final_proof(plan, leaf):
    """MOCK final.inspect return schema; no transport or canonical predicate executes."""
    names = dict(Native=('SVC_Handler', 'PendSV_Handler', 'fiber_port_start_first_context'),
        Reference=('prvPortStartFirstTask', 'vPortSVCHandler', 'xPortPendSVHandler'))
    roots, canonical, raw_transports = {}, {}, {}
    for side in leaf.SIDES:
        machine, link_map = plan['Roles'][side]['Machine'], plan['Roles'][side]['LinkMap']
        roots[side] = [dict(Name=name, MockByteInspector=True, GeneratedMachineBoundRootPreservation=True,
            CanonicalProtocolValidated=False, OriginalTranslationUnitOwnership=False, FinalReferenceParity=False,
            FullABIProof=False, PolicyEquivalence=False, MachineBodySha256=sha(('MOCK machine/' + side + '/' + name).encode('ascii')),
            BodySha256=sha(('MOCK final/' + side + '/' + name).encode('ascii')),
            RootOrigin=dict(Name=name, Provider=machine['Path'].replace('\\', '/').casefold(), ProviderSha256=machine['Sha256'],
                LinkMapSha256=link_map['Sha256'], GeneratedMachineOriginBound=True, OriginalTranslationUnitOwnership=False))
            for name in names[side]]
        canonical[side] = [dict(Name=row['Name'], MockByteInspector=True, TransportRecord=copy.deepcopy(row),
            MachineProviderSha256=machine['Sha256'], MachineBodySha256=row['MachineBodySha256'], FinalBodySha256=row['BodySha256'])
            for row in (reversed(roots[side]) if side == 'Native' else roots[side])]
        raw_transports[side] = copy.deepcopy(list(reversed(roots[side])))
    reads = [dict(Side=side, Role=role, **copy.deepcopy(plan['Roles'][side][role]))
             for side in leaf.SIDES for role in leaf.ROLES]
    return dict(Scope=leaf.SCOPE, Inputs=copy.deepcopy(plan['Roles']), TransportRoots=roots,
        CanonicalJoin=dict(MockByteInspector=True, CanonicalProtocolValidated=True, ClosedBodies=6, RequiredCellsSatisfied=0,
            MachineSha256={side: plan['Roles'][side]['Machine']['Sha256'] for side in leaf.SIDES},
            MasterLedgerSha256=plan['Ledgers']['Master']['Sha256'], PolicyLedgerSha256=plan['Ledgers']['Policy']['Sha256'],
            Roots=canonical, RawTransportRoots=raw_transports),
        ReadInputs=reads, ReadFiles=12, MasterLedgerSha256=plan['Ledgers']['Master']['Sha256'],
        PolicyLedgerSha256=plan['Ledgers']['Policy']['Sha256'], OwnFinalInputsBound=True,
        FreshFinalCanonicalRootsRecomputed=True, CanonicalProtocolValidated=True, TransportControlsExecuted=0,
        CanonicalControlsExecuted=0, RequiredCellsSatisfied=0, **dict.fromkeys(leaf.NONCLAIMS, False))


def final_files(plan):
    rows = [row for side in plan['Roles'].values() for row in side.values()]
    rows += [row for pair in plan['Receipts'].values() for row in pair.values()] + list(plan['Ledgers'].values())
    by_path = {row['Path']: copy.deepcopy(row) for row in rows}
    return [by_path[name] for name in sorted(by_path)]


def with_selected_final(m):
    """Canonical detached composition plan; the real planner is tested separately below."""
    cp, ca = m.aux['Authority']['CensusInputs'], m.aux['Authority']['CensusAuthority']
    native = dict(Machine=copy.deepcopy(m.fw['Saved']['.ltrans0.ltrans.o']), Final=copy.deepcopy(m.fw['Final']),
        Disassembly=m.put(m.fw['Final']['Path'] + '.dis'), LinkMap=copy.deepcopy(m.fw['LinkMap']),
        Startup=copy.deepcopy(m.fw['NativeObjects'][8]), MachineDisassembly=m.put(m.fw['Saved']['.ltrans0.ltrans.o']['Path'] + '.dis'))
    ref_root = Path(ca['Captures']['Reference']['Root'])
    reference = dict(Machine=m.put(ref_root / 'emit-relocs/image.elf.ltrans0.ltrans.o'),
        Final=copy.deepcopy(cp['Sides']['Reference']['Emitted']), Disassembly=m.put(ref_root / 'emit-relocs/image.elf.dis'),
        LinkMap=m.put(ref_root / 'emit-relocs/image.map'), Startup=m.put(ref_root / 'objects/03-startup.o'),
        MachineDisassembly=m.put(ref_root / 'emit-relocs/image.elf.ltrans0.ltrans.o.dis'))
    authority = dict(Policy=copy.deepcopy(m.p['Authority']['PolicyAuthority']), Captures=copy.deepcopy(ca['Captures']),
        Inventory=copy.deepcopy(m.p['Authority']['Shared']['CurrentInventory']))
    receipts = dict(Policy=dict(Receipt=copy.deepcopy(cp['SelectedReceipt']), Manifest=copy.deepcopy(cp['SelectedManifest'])))
    for side in LEAVES['final'].SIDES:
        receipts[side] = {name: copy.deepcopy(cp['Sides'][side][name]) for name in ('Receipt', 'Manifest')}
    policy_path = subject.ROOT / subject.POLICY_LEDGER[0]
    if policy_path not in INPUTS or sha(INPUTS[policy_path]) != subject.POLICY_LEDGER[1]:
        raise ValueError('exact supplied frozen policy ledger buffer required')
    ledgers = dict(Master=m.put(Path(authority['Inventory']['Build']) / 'inputs/FREERTOS_ASM_PARITY.md', b'MOCK captured master ledger'),
        Policy=m.put(policy_path, INPUTS[policy_path]))
    m.sf = dict(Authority=authority, Roles=dict(Native=native, Reference=reference), Receipts=receipts, Ledgers=ledgers)
    m.sf['Files'] = final_files(m.sf)
    subject.selected_final_records(m.sf)
    m.sffacts = selected_final_proof(m.sf, LEAVES['final'])
    m.sfj = selected_final_join(m)
    return m


def selected_final_join(m):
    return subject.join_selected_final(m.sf, m.sffacts, m.p, m.aux, m.fw, LEAVES)


def final_fixture():
    """Real role planner and recipe/manifest ownership over wholly invented raw reports."""
    m = NS(raw={}, roots={side: SYNTHETIC / 'final-planner-model' / side.lower() for side in ('Policy', 'Native', 'Reference')})
    m.artifacts = {side: {} for side in m.roots}
    def own(side, name, data=None):
        path = m.roots[side] / name
        data = ('MOCK ' + str(path)).encode('ascii') if data is None else data
        m.raw[path] = data; m.artifacts[side][name] = sha(data)
        return dict(Path=str(path), Sha256=sha(data))
    m.own = own
    sources = {side: [own(side, 'objects/%02d.o' % index) for index in range(count)]
               for side, count in (('Native', 9), ('Reference', 4))}
    reference = {role: own('Reference', relative) for role, relative in (
        ('Machine', 'emit-relocs/image.elf.ltrans0.ltrans.o'), ('Final', 'emit-relocs/image.elf'),
        ('Disassembly', 'emit-relocs/image.elf.dis'), ('LinkMap', 'emit-relocs/image.map'),
        ('MachineDisassembly', 'emit-relocs/image.elf.ltrans0.ltrans.o.dis'))}
    ref_link = dict(Kind='emit-relocs', Path=reference['Final']['Path'], Sha256=reference['Final']['Sha256'],
        Map=reference['LinkMap']['Path'], MapSha256=reference['LinkMap']['Sha256'],
        Machine=reference['Machine']['Path'], MachineSha256=reference['Machine']['Sha256'],
        EntireDirectoryArtifacts={Path(reference[name]['Path']).name: reference[name]['Sha256']
                                 for name in ('Disassembly', 'MachineDisassembly')})
    m.reports = {side: dict(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        Sources=[dict(Object=row['Path'], ObjectSha256=row['Sha256']) for row in sources[side]]) for side in sources}
    m.reports['Reference'].update(Links=[ref_link], ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878')
    m.captures = {}
    for side in ('Native', 'Reference'):
        receipt = own(side, 'results.json', encoded(m.reports[side]))
        manifest = encoded(dict(Artifacts=m.artifacts[side])); m.raw[m.roots[side] / 'artifacts.json'] = manifest
        m.captures[side] = dict(Root=str(m.roots[side]), Result=m.reports[side],
            ReceiptSha256=receipt['Sha256'], ManifestSha256=sha(manifest))
    native = {role: own('Policy', relative) for role, relative in (
        ('Machine', 'final-supported/image.elf.ltrans0.ltrans.o'), ('Final', 'final-supported/image.elf'),
        ('Disassembly', 'final-supported/image.elf.dis'), ('LinkMap', 'final-supported/image.map'),
        ('MachineDisassembly', 'final-supported/image.elf.ltrans0.ltrans.o.dis'))}
    assembly = own('Policy', 'final-supported/image.elf.ltrans0.ltrans.s')
    argv = ['MOCK gcc', '-Wl,-Map=' + native['LinkMap']['Path'], '-o', native['Final']['Path']]
    commands = [{} for _ in range(37)]
    commands[34] = dict(Argv=copy.deepcopy(argv))
    commands[35] = dict(Argv=['MOCK objdump', '-drwC', '-z', native['Final']['Path']])
    commands[36] = dict(Argv=['MOCK objdump', '-drwC', '-z', native['Machine']['Path']])
    inventory_root = SYNTHETIC / 'final-planner-model/inventory'
    m.reports['Policy'] = dict(PositiveSources=copy.deepcopy(m.reports['Native']['Sources']), Commands=commands,
        CurrentInventory=dict(Build=str(inventory_root), ReceiptSha256=sha(b'MOCK inventory receipt'), ArtifactsSha256=sha(b'MOCK inventory manifest')),
        CaptureGroups={side: dict(Build=group['Root'], ReceiptSha256=group['ReceiptSha256'],
            ArtifactsSha256=group['ManifestSha256'], CommandsReconstructed=count)
            for (side, group), count in zip(m.captures.items(), (66, 41))},
        FinalLink=dict(Path=native['Final']['Path'], Sha256=native['Final']['Sha256'],
            Map=native['LinkMap']['Path'], MapSha256=native['LinkMap']['Sha256'], Disassembly=native['Disassembly'],
            WorkerDisassembly=native['MachineDisassembly'], Argv=argv, ActualWorker=dict(Machine=native['Machine']['Path'],
                MachineSha256=native['Machine']['Sha256'], Execution=dict(Assembler=dict(Argv=['MOCK as', '-o', native['Machine']['Path'], assembly['Path']])))))
    m.policy = dict(Root=m.roots['Policy'], Result=m.reports['Policy'], Artifacts=m.artifacts['Policy'])
    m.ledgers = {}
    for role, name in (('Master', 'inputs/FREERTOS_ASM_PARITY.md'), ('Policy', 'inputs/POLICY_DIFFERENCES.md')):
        path = inventory_root / name; data = ('MOCK ' + role + ' ledger').encode('ascii'); m.raw[path] = data
        m.ledgers[role] = dict(Path=str(path), Sha256=sha(data))
    m.require_policy = Mock(return_value=None)
    m.core = NS(MockCore=True)
    m.helpers = {'final_' + name: NS(MockHelper=name) for name in LEAVES['final'].HELPERS}
    m.helpers['provider_controls'] = NS(require_report=m.require_policy)
    final_refresh(m)
    return m


def final_refresh(m, *, side='Policy'):
    root = m.roots[side]
    m.own(side, 'results.json', encoded(m.reports[side]))
    manifest = encoded(dict(Artifacts=m.artifacts[side])); m.raw[root / 'artifacts.json'] = manifest
    if side == 'Policy':
        m.policy['Descriptor'] = dict(Build=str(root), ReceiptSha256=m.artifacts[side]['results.json'], ArtifactsSha256=sha(manifest))
    else:
        m.captures[side].update(ReceiptSha256=m.artifacts[side]['results.json'], ManifestSha256=sha(manifest))
        m.reports['Policy']['CaptureGroups'][side].update(ReceiptSha256=m.artifacts[side]['results.json'], ArtifactsSha256=sha(manifest))
        return final_refresh(m)
    m.plan = subject.selected_final_inputs(m.policy, m.captures, m.ledgers,
        lambda p, h: dict(Path=p, Sha256=h), leaf=LEAVES['final'], require_policy=m.require_policy)
    m.proof = selected_final_proof(m.plan, LEAVES['final'])
    return m.plan


def image_fixture():
    """Synthetic receipts for real original-role, slot-role and producer planners."""
    m = final_fixture(); root = m.roots['Native']; native = m.reports['Native']
    original = {role: m.own('Native', relative) for role, relative in (
        ('Machine', 'emit-relocs/image.elf.ltrans0.ltrans.o'), ('Final', 'emit-relocs/image.elf'))}
    link = dict(Kind='emit-relocs', Path=original['Final']['Path'], Sha256=original['Final']['Sha256'],
        Machine=original['Machine']['Path'], MachineSha256=original['Machine']['Sha256'], EntireDirectoryArtifacts={})
    native['Commands'] = [{} for _ in range(66)]
    for role, index in (('Machine', 60), ('Final', 63)):
        image = original[role]; basename = Path(image['Path']).name
        text = ('MOCK original attribute text/' + role).encode('ascii')
        attributes = m.own('Native', 'emit-relocs/' + basename + '.readelf', text)
        link['EntireDirectoryArtifacts'][basename + '.readelf'] = attributes['Sha256']
        command = dict(Argv=[str(root / 'toolchain/bin/arm-none-eabi-readelf.exe'), '-hSWsrA', '-lW', image['Path']],
            Cwd=str(root), Exit=0, State='TERMINAL', Status='PASS', TimedOut=False, Error=None, ClosingErrors=[],
            FailurePhase=None, StdoutCaptured=True, StderrCaptured=True, Seconds=0.1, Label='inspect ' + basename + '.readelf')
        native['Commands'][index] = command
        for suffix, data in (('json', encoded(command)), ('stdout', text), ('stderr', b'')):
            m.own('Native', 'command-%04d.%s' % (index, suffix), data)
    native['Links'] = [link]
    port = LEAVES['final_isolation'].PORT_SOURCE
    for index, row in enumerate(native['Sources']):
        relative = port if index == 3 else 'synthetic/provider%02d.c' % index
        source = m.own('Native', 'source/' + relative, ('MOCK source/' + relative).encode('ascii'))
        row.update(Source=source['Path'], SourceSha256=source['Sha256'])
    m.reports['Policy']['PositiveSources'] = copy.deepcopy(native['Sources'])
    m.reports['Policy']['SelectedSourceHashes'] = {port: native['Sources'][3]['SourceSha256']}
    m.reports['Policy']['IRDefinitionSurface'] = dict(ReceiptOnlyBoolean=True)
    m.reports['Policy']['FinalLink']['ActualWorker']['Execution']['CompilerReportedWorkerExecutionVerified'] = True
    dump_journals(m.roots['Policy'], m.plan['Roles']['Native'], m.reports['Policy']['Commands'],
        lambda name, raw: m.own('Policy', name, raw), lambda path: m.raw[Path(path)])
    final_refresh(m, side='Native')
    m.read = lambda path, digest=None: m.raw[Path(path)]
    m.image_plan = subject.selected_image_inputs(m.policy, m.captures, m.artifacts['Native'], m.plan,
        lambda p, h: dict(Path=p, Sha256=h), m.read, leaves=LEAVES, require_policy=m.require_policy)
    m.source_facts = THREAD_MODEL.fixture().facts
    m.provider_facts = dict(IRDefinitionSurface=dict(FreshSyntheticSurface=True, Definitions=[]))
    m.image_facts = image_proofs(m.image_plan, m.proof, m.source_facts, m.provider_facts)
    return m


def dump_journals(root, roles, commands, own, read, *, executable=None):
    """Invented raw streams for the real frozen dump-producer parser, never objdump."""
    for index, role, output in ((35, 'Final', 'Disassembly'), (36, 'Machine', 'MachineDisassembly')):
        command = commands[index]
        command.update(Argv=[executable or str(root / 'toolchain/bin/arm-none-eabi-objdump.exe'),
            '-drwC', '-z', roles[role]['Path']], Cwd=str(root), Exit=0, ExpectedExit=0,
            State='TERMINAL', Status='PASS', TimedOut=False, Seconds=0.1, Error=None,
            ClosingErrors=[], JournalErrors=[], FailurePhase=None, StdoutCaptured=True, StderrCaptured=True,
            Stdout='commands/%03d.stdout' % index, Stderr='commands/%03d.stderr' % index)
        raw = read(Path(roles[output]['Path']))
        stdout, stderr = own(command['Stdout'], raw), own(command['Stderr'], b'')
        command.update(StdoutSha256=stdout['Sha256'], StderrSha256=stderr['Sha256'])
        own('commands/%03d.json' % index, encoded(command))


def image_files(plan):
    rows = [*plan['Final'].values(), *plan['Originals'].values(), *plan['Slot'].values()]
    rows += [row for pair in plan['Receipts'].values() for row in pair.values()]
    rows += [row for producer in plan['Producers'] for row in producer['Files'].values()]
    rows += [row for producer in plan['DumpProducers'] for row in producer['Files'].values()]
    by_path = {row['Path']: copy.deepcopy(row) for row in rows}
    return [by_path[name] for name in sorted(by_path)]


def image_replan(m):
    final_refresh(m, side='Native')
    m.image_plan = subject.selected_image_inputs(m.policy, m.captures, m.artifacts['Native'], m.plan,
        lambda p, h: dict(Path=p, Sha256=h), m.read, leaves=LEAVES, require_policy=m.require_policy)
    return m.image_plan


def image_proofs(plan, final_facts, source_facts, provider_facts):
    """Mock byte-inspection proofs; unchanged origin joins and Thread parser are real."""
    binding_leaf, isolation_leaf, thread = (LEAVES[name] for name in ('final_bindings', 'final_isolation', 'final_thread'))
    item = THREAD_MODEL.fixture(); bp, sp = item.binding, item.slot
    image = {field: plan['Final'][role]['Sha256'] for field, role in
        (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('LinkMapSha256', 'LinkMap'))}
    provider = plan['Final']['Machine']['Path'].replace('\\', '/').casefold()
    original_threads = {name: copy.deepcopy(bp['MandatoryDefinitions'][name]) for name in thread.THREAD[:2]}
    original_threads[thread.THREAD[2]] = copy.deepcopy(sp['CommonBodies'][0]['Origin'])
    def origin(name):
        row = copy.deepcopy(original_threads.get(name, original_threads[thread.THREAD[0]]))
        row['Name'], row['Provider'] = name, provider
        for site in ('Original', 'Final'): row[site]['name'] = name
        return row
    binding_validator, slot_validator = LEAVES['image_binding_validator'], LEAVES['image_slot_validator']
    consumer_names = ('fiber_port_scheduler_pick_first_from_start', 'fiber_port_scheduler_pick_next_from_pendsv', 'fiber_port_init_context_frame')
    required = list(dict.fromkeys(name for name in (*thread.THREAD[:2], *binding_leaf.SHARED, *isolation_leaf.SHARED,
        *binding_validator.FORWARD, *binding_validator.REVERSE, *LEAVES['effect_replay'].BOUND_COMMON) if name not in consumer_names))
    mandatory = {name: origin(name) for name in required}
    mandatory.update({'MOCK-definition-%02d' % index: origin('MOCK-definition-%02d' % index)
                      for index in range(30 - len(mandatory))})
    bp.update(image, MachineProvider=provider, StartupProvider=plan['Final']['Startup']['Path'].replace('\\', '/').casefold(),
        StartupSha256=plan['Final']['Startup']['Sha256'], MandatoryDefinitions=mandatory,
        AdditionalConsumerOrigins=[origin(name) for name in consumer_names], MockByteInspector=True)
    bp.update(Status='CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED',
        Scope='NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_RUNTIME_BINDINGS_ONLY',
        FinalLinkContractValidated=True, OriginalStartupVectorRelocationsAudited=True,
        MandatoryDefinitionCount=30, AdditionalConsumerCount=3, ForwardProviderCount=8, ReverseProviderCount=4,
        ReverseReferenceCount=5, ReverseBLReferences=4, TaskReturnABS32References=1, ColdAnchorReadCount=2,
        StartupVectorReferenceCount=3, OriginalBindingRelocations=10, AppliedBindingRelocations=10,
        ForwardProviders=[copy.deepcopy(mandatory[name]) for name in binding_validator.FORWARD],
        ReverseProviders=[copy.deepcopy(mandatory[name]) for name in binding_validator.REVERSE],
        ReverseReferences=[dict(MockByteInspector=True) for _ in range(5)], ColdAnchorReads=[dict(MockByteInspector=True) for _ in range(2)],
        StartupVectors=[dict(MockByteInspector=True) for _ in range(3)])
    link_nonclaims = ('Qualification', 'FullABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof',
        'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated', 'InstructionEquivalence', 'PolicyEquivalence',
        'FinalReferenceParity', 'CompleteObjectProof', 'KernelRuntimeProof', 'CpuExecution', 'BoardExecution',
        'GlobalFreezeQualified', 'RequiredCellSatisfied')
    bp['LinkContract'] = dict(Status='CM3-LTO-ARCHIVE-LINK-CONTRACT-PASS-NOT-QUALIFIED',
        Scope='NATIVE_CM3_O2_LTO_ARCHIVE_FINAL_LINK_CONTRACT_ONLY', Profile='CM3', Mode='O2-lto', Linkage='archive',
        EmitRelocs=True, FinalLinkContractValidated=True, LinkMapSha256=image['LinkMapSha256'],
        Symbols={name: copy.deepcopy(row) for name, row in mandatory.items() if name not in binding_validator.REVERSE},
        OriginalPointerRelocations=7, AppliedPointerRelocations=7, RequiredCellsSatisfied=0, **dict.fromkeys(link_nonclaims, False))
    bp.update(dict.fromkeys((*binding_validator.NONCLAIMS, 'AllStartupVectorRelocationsAudited', 'OtherReverseConsumersAudited',
        'CallerBodySemanticsProven', 'CalleeRegisterPreservationProven', 'ControlFlowOrDominanceProven', 'ArchiveExtraction'), False))
    common = []
    for name in isolation_leaf.COMMON:
        row = origin(name)
        common.append(dict(Name=name, CompleteBodyValidated=True, MachineBodySha256=sha(('MOCK machine/' + name).encode('ascii')),
                           FinalBodySha256=sha(('MOCK final/' + name).encode('ascii')),
                           Origin={key: copy.deepcopy(row[key]) for key in isolation_leaf.ORIGIN_FIELDS}))
    sp.update(image, MockByteInspector=True, SlotOrigin={key: copy.deepcopy(mandatory[isolation_leaf.SLOT][key])
        for key in isolation_leaf.ORIGIN_FIELDS}, CommonBodies=common,
        SourceSha256=plan['Slot']['PortSource']['Sha256'], AssemblySha256=plan['Slot']['GeneratedAssembly']['Sha256'])
    sp.update(Status=slot_validator.SLOT_PASS, Scope=slot_validator.SLOT_SCOPE, RawSectionSymbolsPreserved=True,
        AllSectionMediatedSlotReferencesValidated=True, StateOffsetsBound=True, HandlerLoadPairs=2, ClosedCommonBodies=6,
        CommonLoads=5, CommonStores=1, SlotReferences=8, AppliedSlotReferences=8,
        Publisher='fiber_internal_runtime_publish_current_context', HandlerLoads=[dict(MockByteInspector=True) for _ in range(2)],
        StateLayout=dict(Base=dict(SymbolOffset=0, Entry=0x08001000), Offsets=dict(Closed=4, FirstSelection=8, User=12),
            Objects={name: dict(Size=4, SymbolOffset=offset, Entry=0x08001000 + offset)
                     for name, offset in (('Closed', 4), ('FirstSelection', 8), ('User', 12))}))
    sp.update(dict.fromkeys(slot_validator.SLOT_NONCLAIMS, False))
    transport_origins = {}
    for name in (*binding_leaf.SHARED, *binding_leaf.UNSHARED):
        row = origin(name)
        row.update(ProviderSha256=image['MachineSha256'], LinkMapSha256=image['LinkMapSha256'],
            GeneratedMachineOriginBound=True, OriginalTranslationUnitOwnership=False)
        transport_origins[name] = row
    roots = final_facts['TransportRoots']['Native']
    for index, row in enumerate(roots):
        row['RootOrigin'] = copy.deepcopy(transport_origins[row['Name']])
        row['DefinitionOrigins'] = ([copy.deepcopy(value) for name, value in transport_origins.items()
                                    if name != row['Name']] if index == 0 else [])
    canonical = final_facts['CanonicalJoin']
    canonical['RawTransportRoots']['Native'] = copy.deepcopy(list(reversed(roots)))
    for row in canonical['Roots']['Native']:
        row['TransportRecord'] = copy.deepcopy(next(root for root in roots if root['Name'] == row['Name']))
    transfers = {}
    for role in ('Machine', 'Final'):
        header = dict(sh_type='SHT_ARM_ATTRIBUTES', sh_flags=0, sh_addr=0, sh_size=8,
                      sh_link=0, sh_info=0, sh_addralign=1, sh_entsize=0)
        section = dict(Header=header, FileOffset=52, Sha256=sha(b'MOCK raw ARM attributes'))
        transfers[role] = dict(Selected=dict(copy.deepcopy(section), ElfSha256=plan['Final'][role]['Sha256']),
            Original=dict(copy.deepcopy(section), ElfSha256=plan['Originals']['Original' + role]['Sha256']),
            OriginalReadelfSha256=plan['Originals'][role + 'Attributes']['Sha256'], AttributeBytesIdentical=True,
            OnlyAttributeTextTransferred=True, OtherReadelfFieldsTrusted=False)
    bindings = dict(Scope=binding_leaf.SCOPE, RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True,
        ExactAttributeTransferValidated=True, AttributeTransfers=transfers, BindingProof=bp, RequiredCellsSatisfied=0,
        **dict.fromkeys(binding_leaf.NONCLAIMS, False))
    slot_join = isolation_leaf.join_origins(sp, bp)
    isolation = dict(Scope=isolation_leaf.SCOPE, SlotIsolationValidated=True, SameFinalBindingOriginsValidated=True,
        SlotProof=sp, BindingOriginJoin=slot_join, RequiredCellsSatisfied=0, **dict.fromkeys(isolation_leaf.NONCLAIMS, False))
    placement = thread.inspect(source_facts, bp, sp)
    common_effects = mock_common_effects(plan, bp, sp, placement, provider_facts['IRDefinitionSurface'])
    return dict(Bindings=bindings, RootBindingJoin=binding_leaf.join_origins(roots, bp), Isolation=isolation,
        ThreadPlacement=placement, CommonEffects=common_effects,
        CommonOriginJoin=LEAVES['effect_replay'].join_origins(common_effects, bp, sp, placement),
        IRDefinitionSurface=copy.deepcopy(provider_facts['IRDefinitionSurface']))


def mock_common_effects(plan, binding, slot, placement, surface):
    """MOCKED BYTE INSPECTOR: hashes/catalogs are invented; no ELF/policy parsing."""
    leaf = LEAVES['final_common_effects']
    catalog = {row['Name']: copy.deepcopy(row) for row in (*binding['MandatoryDefinitions'].values(),
        *binding['AdditionalConsumerOrigins'], *(row['Origin'] for row in slot['CommonBodies']), *placement['Origins'])}
    template = next(iter(catalog.values()))
    origins, bodies = [], []
    for name in leaf.PROTECTED:
        origin = copy.deepcopy(catalog.get(name, template)); origin['Name'] = name
        for site in ('Original', 'Final'): origin[site]['name'] = name
        origins.append(origin)
        bodies.append(dict(Name=name, OriginalBodySha256=sha(('MOCK machine/' + name).encode('ascii')),
            FinalBodySha256=sha(('MOCK final/' + name).encode('ascii')), Size=origin['Size'],
            InstructionCount=1, MappedData=[], References=[], CompleteBodyPreserved=True, NamedCompilerEffects=0))
    def census(role, dump, final):
        rows = [dict(Name=origin['Name'], Symbol=copy.deepcopy(origin['Final' if final else 'Original']),
            BodySha256=body['FinalBodySha256' if final else 'OriginalBodySha256'], Instructions=body['InstructionCount'],
            DataBytes=0, References=[])
            for origin, body in zip(origins, bodies)]
        result = dict(Status='CM3-LTO-PORT-POLICY-MACHINE-PASS', Scope='CM3_O2_LTO_SUPPORTED_PORT_POLICY_COMPONENT_ONLY',
            FunctionsAudited=14, DefinitionSurface=copy.deepcopy(surface), RequiredCellsSatisfied=0,
            DefinitionsFromIR=[], Undefined=[], AllowedMemoryHelpers=['memcpy', 'memset'],
            References=[], Padding=[], UnownedMappedPools=[], ExecutableInstructionBytes=28,
            ExecutableMappedDataBytes=0, RecognizedForbiddenForms=[],
            **dict.fromkeys(('FullInstructionSemantics', 'SourceIRSemantics', 'OriginalTranslationUnitOwnership',
                'AttributeOnlyProtection', 'GeneralRegistersOnlyEffectProved', 'CPUExecution', 'BoardExecution', 'GlobalQualification'), False),
            CompleteExecutableCensus=True, ForbiddenDependenciesAbsent=True,
            RecognizedForbiddenFormsAbsent=True, FinalELF=final, ObjectSha256=plan['Final'][role]['Sha256'],
            DisassemblySha256=plan['Final'][dump]['Sha256'], FunctionEvidence=rows)
        if final:
            result['FinalRootVectorBindings'] = dict(VectorSha256=sha(b'MOCK vector'), Words=256,
                Entry=0x08000001, SVC=0x08000005, PendSV=0x08000009, CanonicalRootProtocolsValidated=False)
        return result
    return dict(Scope=leaf.SCOPE, CommonBodyEffectsInspected=True, ProtectedFunctions=14,
        CompleteCommonBodiesPreserved=True, WholeImageNamedCompilerArtifactsAbsent=True, ProtectedCloneNamesAbsent=True,
        Origins=origins, Bodies=bodies, MachineCensus=census('Machine', 'MachineDisassembly', False),
        FinalCensus=census('Final', 'Disassembly', True), AppliedCommonReferences=0,
        MachineSha256=plan['Final']['Machine']['Sha256'], FinalSha256=plan['Final']['Final']['Sha256'],
        LinkMapSha256=plan['Final']['LinkMap']['Sha256'], RequiredCellsSatisfied=0, **dict.fromkeys(leaf.NONCLAIMS, False))


def with_selected_image(m):
    """Detached same-caller plan; standalone image_fixture executes the real planner."""
    native = m.sf['Authority']['Captures']['Native']; root = Path(native['Root'])
    original_native = m.fw['Authority']['Native']
    originals = LEAVES['final_bindings'].original_roles(dict(Root=str(root), Result=original_native),
        binding=lambda p, h: dict(Path=p, Sha256=h))
    artifacts = {'command-%04d.%s' % (index, suffix): sha(m.raw[root / ('command-%04d.%s' % (index, suffix))])
                 for index in (60, 63) for suffix in ('json', 'stdout', 'stderr')}
    producers = LEAVES['binding_replay'].producer_bindings(dict(Root=root, Result=original_native, Artifacts=artifacts),
        originals, NS(read=lambda path, digest: m.raw[path]))
    policy_root = Path(m.sf['Authority']['Policy']['Build'])
    dump_artifacts = {'commands/%03d.%s' % (index, suffix): sha(m.raw[policy_root / ('commands/%03d.%s' % (index, suffix))])
                     for index in (35, 36) for suffix in ('json', 'stdout', 'stderr')}
    for name, digest in dump_artifacts.items():
        m.fw['Authority']['Artifacts'].setdefault(name, digest)
    dumps = LEAVES['effect_replay'].dump_producers(NS(watch=NS(read=lambda path, digest: m.raw[path])),
        dict(Root=policy_root, Result=m.fw['Authority']['Report'], Artifacts=dump_artifacts), m.sf['Roles']['Native'])
    m.si = dict(Authority=dict(Policy=copy.deepcopy(m.sf['Authority']['Policy']), Native=copy.deepcopy(native)),
        Receipts={name: copy.deepcopy(m.sf['Receipts'][name]) for name in ('Policy', 'Native')},
        Final=copy.deepcopy(m.sf['Roles']['Native']), Originals=originals, Producers=producers, DumpProducers=dumps,
        Slot=dict(PortSource=copy.deepcopy(m.p['Provider']['ProjectSources'][LEAVES['final_isolation'].PORT_SOURCE]),
                  GeneratedAssembly=copy.deepcopy(m.fw['Saved']['.ltrans0.ltrans.s'])))
    m.si['Files'] = image_files(m.si); subject.selected_image_records(m.si)
    m.sifacts = image_proofs(m.si, m.sffacts, m.facts, m.pf)
    m.sfj = selected_final_join(m)
    m.sij = selected_image_join(m)
    return m


def selected_image_join(m):
    return subject.join_selected_image(m.si, m.sifacts, m.p, m.sf, m.sffacts, m.facts, m.fw, LEAVES, m.pf,
        subject.composition_tools(m.s, m.p))


def populate_original_captures(m):
    """Invented owned artifacts; retain existing source/object and original image bytes."""
    m.original_native, m.original_reference, m.original_tools = {}, {}, {}
    def own(side, name, raw=None):
        if raw is None: raw = m.raw.get(m.roots[side] / name)
        return m.own(side, name, raw)
    for side in ('Native', 'Reference'):
        report, root = m.reports[side], m.roots[side]
        report.update(Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True)
        report.setdefault('Commands', [{} for _ in range(66 if side == 'Native' else 41)])
        report['Links'] = []; report.setdefault('InputHashes', {})
        tools = ('readelf', 'objdump') if side == 'Native' else ('objdump',)
        m.original_tools[side] = {}
        for name in tools:
            tool = own(side, 'toolchain/bin/arm-none-eabi-' + name + '.exe',
                ('MOCK never executed tool/' + side + '/' + name).encode('ascii'))
            m.original_tools[side][name] = tool
            report['InputHashes'][tool['Path']] = tool['Sha256']
        for kind in ('ordinary', 'emit-relocs'):
            roles = {role: own(side, kind + '/' + name) for role, name in (
                ('Machine', 'image.elf.ltrans0.ltrans.o'), ('Final', 'image.elf'),
                ('Disassembly', 'image.elf.dis'), ('LinkMap', 'image.map'))}
            startup = report['Sources'][8 if side == 'Native' else 3]
            roles['Startup'] = dict(Path=startup['Object'], Sha256=startup['ObjectSha256'])
            if kind == 'emit-relocs':
                roles['MachineDisassembly'] = own(side, kind + '/image.elf.ltrans0.ltrans.o.dis')
            if side == 'Native':
                for role, name in (('Attributes', 'image.elf.readelf'),
                                   ('MachineAttributes', 'image.elf.ltrans0.ltrans.o.readelf')):
                    roles[role] = own(side, kind + '/' + name,
                        m.raw.get(root / kind / name, ('MOCK raw attribute bytes/' + kind + '/' + role).encode('ascii')))
                m.original_native[kind] = roles
            elif kind == 'emit-relocs': m.original_reference = roles
            report['Links'].append(dict(Kind=kind, Path=roles['Final']['Path'], Sha256=roles['Final']['Sha256'],
                Machine=roles['Machine']['Path'], MachineSha256=roles['Machine']['Sha256'],
                Map=roles['LinkMap']['Path'], MapSha256=roles['LinkMap']['Sha256'],
                EntireDirectoryArtifacts={Path(row['Path']).name: row['Sha256']
                    for row in roles.values() if Path(row['Path']).parent == root / kind}))
    m.original_producers = []
    for side, kind, role, index, tool, target in ORIGINAL_PRODUCER_CATALOG:
        root = m.roots[side]
        roles = m.original_native[kind] if side == 'Native' else m.original_reference
        flags = ['-hSWsrA', '-lW'] if tool == 'readelf' else ['-drwC', '-Mreg-names-std']
        command = dict(Argv=[m.original_tools[side][tool]['Path'], *flags, roles[target]['Path']],
            Cwd=str(root), Exit=0, State='TERMINAL', Status='PASS', TimedOut=False, Error=None,
            ClosingErrors=[], JournalErrors=[], FailurePhase=None, StdoutCaptured=True,
            StderrCaptured=True, Seconds=0.1,
            Label='inspect ' + Path(roles[role]['Path']).name)
        m.reports[side]['Commands'][index] = command
        files = {name: own(side, 'command-%04d.%s' % (index, suffix), raw)
                 for name, suffix, raw in (('Journal', 'json', encoded(command)),
                    ('Stdout', 'stdout', m.raw[Path(roles[role]['Path'])]), ('Stderr', 'stderr', b''))}
        m.original_producers.append(dict(Side=side, Kind=kind, Role=role, CommandIndex=index,
            Command=copy.deepcopy(command), Files=files, Output=copy.deepcopy(roles[role])))
    return m


def original_image_fixture():
    """Independent expected roles beside the real pure original-image planner."""
    m = populate_original_captures(final_fixture())
    final_refresh(m, side='Reference'); final_refresh(m, side='Native')
    m.original_receipts = {side: dict(Receipt=dict(Path=str(m.roots[side] / 'results.json'),
        Sha256=m.captures[side]['ReceiptSha256']), Manifest=dict(Path=str(m.roots[side] / 'artifacts.json'),
        Sha256=m.captures[side]['ManifestSha256'])) for side in ('Native', 'Reference')}
    m.original_metadata = {side: {name: m.raw[Path(row['Path'])].decode('ascii') for name, row in pair.items()}
                           for side, pair in m.original_receipts.items()}
    m.expected_original_plan = dict(Authority=dict(Captures={side: {key: copy.deepcopy(value)
        for key, value in m.captures[side].items() if key != 'Result'} for side in ('Native', 'Reference')}),
        Receipts=copy.deepcopy(m.original_receipts), Native=copy.deepcopy(m.original_native),
        Reference=copy.deepcopy(m.original_reference), Tools=copy.deepcopy(m.original_tools),
        Ledgers=copy.deepcopy(m.ledgers), Producers=copy.deepcopy(m.original_producers))
    m.expected_original_plan['Files'] = original_image_files(m.expected_original_plan)
    m.original_plan = subject.original_image_inputs(m.captures,
        {side: m.artifacts[side] for side in ('Native', 'Reference')}, m.ledgers,
        lambda p, h: dict(Path=p, Sha256=h))
    return m


def original_image_files(plan):
    """Independent expected union, not a replacement for the caller's validator."""
    rows = [row for roles in plan['Native'].values() for row in roles.values()]
    rows += list(plan['Reference'].values()) + list(plan['Ledgers'].values())
    rows += [row for pairs in (plan['Receipts'], plan['Tools']) for pair in pairs.values() for row in pair.values()]
    rows += [row for producer in plan['Producers'] for row in producer['Files'].values()]
    unique = {row['Path']: copy.deepcopy(row) for row in rows}
    return [unique[path] for path in sorted(unique)]


def original_binding_fixture(m):
    """MOCK ELF inspection outputs; real frozen nested validators and origin joins."""
    plan = m.expected_original_plan
    native = {role: copy.deepcopy(plan['Native']['emit-relocs'][role]) for role in LEAVES['final'].ROLES}
    canonical_plan = dict(Roles=dict(Native=native, Reference=copy.deepcopy(plan['Reference'])),
        Ledgers=copy.deepcopy(plan['Ledgers']))
    m.original_canonical_facts = selected_final_proof(canonical_plan, LEAVES['final'])
    selected = dict(Final=native,
        Originals={name: copy.deepcopy(plan['Native']['emit-relocs'][role]) for name, role in (
            ('OriginalMachine', 'Machine'), ('OriginalFinal', 'Final'),
            ('MachineAttributes', 'MachineAttributes'), ('FinalAttributes', 'Attributes'))},
        Slot=dict(PortSource=dict(Path=str(SYNTHETIC / 'original/mock-port.c'), Sha256=sha(b'MOCK port')),
            GeneratedAssembly=dict(Path=str(SYNTHETIC / 'original/mock-machine.s'), Sha256=sha(b'MOCK assembly'))))
    proofs = image_proofs(selected, m.original_canonical_facts, THREAD_MODEL.fixture().facts,
        dict(IRDefinitionSurface=dict(MockOriginalSurface=True, Definitions=[])))
    emitted = proofs['Bindings']['BindingProof']
    emitted.update(Profile='CM3', Mode='O2-lto', Linkage='archive', EmitRelocs=True)
    for name in ('Reset_Handler', 'pilot_vectors'):
        if name not in emitted['MandatoryDefinitions']:
            placeholder = next(key for key in emitted['MandatoryDefinitions'] if key.startswith('MOCK-definition-'))
            origin = emitted['MandatoryDefinitions'].pop(placeholder)
            origin['Name'] = name
            for site in ('Original', 'Final'): origin[site]['name'] = name
            emitted['MandatoryDefinitions'][name] = origin
    m.original_runtime_bindings = []
    for kind in ('ordinary', 'emit-relocs'):
        roles, proof = plan['Native'][kind], copy.deepcopy(emitted)
        retained = kind == 'emit-relocs'
        proof.update(EmitRelocs=retained, MachineProvider=roles['Machine']['Path'].replace('\\', '/').casefold(),
            StartupProvider=roles['Startup']['Path'].replace('\\', '/').casefold(),
            **{field: roles[role]['Sha256'] for field, role in (('MachineSha256', 'Machine'),
                ('FinalSha256', 'Final'), ('StartupSha256', 'Startup'), ('LinkMapSha256', 'LinkMap'))})
        proof['AppliedBindingRelocations'] = 10 if retained else 0
        proof['OriginalPointerRelocations'], proof['AppliedPointerRelocations'] = 7, 7 if retained else 0
        for name, row in proof['MandatoryDefinitions'].items():
            row['Provider'] = proof['StartupProvider'] if name in ('Reset_Handler', 'pilot_vectors') else proof['MachineProvider']
        for row in proof['AdditionalConsumerOrigins']: row['Provider'] = proof['MachineProvider']
        proof['ForwardProviders'] = [copy.deepcopy(proof['MandatoryDefinitions'][name]) for name in LEAVES['image_binding_validator'].FORWARD]
        proof['ReverseProviders'] = [copy.deepcopy(proof['MandatoryDefinitions'][name]) for name in LEAVES['image_binding_validator'].REVERSE]
        link = proof['LinkContract']
        link.update(EmitRelocs=retained, AppliedPointerRelocations=7 if retained else 0,
            LinkMapSha256=proof['LinkMapSha256'], Symbols={name: copy.deepcopy(row)
                for name, row in proof['MandatoryDefinitions'].items() if name not in LEAVES['image_binding_validator'].REVERSE})
        m.original_runtime_bindings.append(dict(Kind=kind, Proof=proof))
    m.original_root_binding_join = LEAVES['final_bindings'].join_origins(
        m.original_canonical_facts['TransportRoots']['Native'], m.original_runtime_bindings[1]['Proof'])
    canonical = m.original_canonical_facts['CanonicalJoin']
    canonical.update(dict.fromkeys((*[name for name in subject.ORIGINAL_NONCLAIMS if name != 'HostedCIQualified'],
        'RequiredCellSatisfied', 'FinalElfProof', 'CompleteObjectProof', 'InstructionEquivalence', 'PolicyEquivalence',
        'SourceIRProof', 'SourceToIRSemanticProof', 'KernelRuntimeProof', 'HandlerRoutingProven'), False))
    validator = LEAVES['canonical_validator']
    mechanisms = validator.expected_mechanisms()
    canonical['ProtocolProof'] = dict(Verdict='CM3-CLOSED-ROOTS-PASS',
        ProofScope='CM3_P4_B16_SIX_CLOSED_ROOT_PROTOCOLS_ONLY', ClosedBodies=6,
        Roots=list(validator.NATIVE_ROOTS), Mechanisms=mechanisms,
        DifferenceIds=list(dict.fromkeys(identity for row in mechanisms for identity in row['DifferenceIds'])),
        DifferenceSource=dict(Spec='tools/freertos_asm_parity.ps1:Assert-Cm3Mechanisms', Ledger='FREERTOS_ASM_PARITY.md'),
        ReferenceSvcObligation=dict(StartRoot=validator.REFERENCE_ROOTS[0], RestoreRoot=validator.REFERENCE_ROOTS[1],
            FirstContextExcReturnProtocolMatched=True, HandlerRoutingProven=False, UnreachabilityProven=False),
        RootEvidence=[dict(Side=side, Name=name, Tokens=1, LiteralIslands=1, TailNops=0,
            BodySha256=sha(('MOCK canonical tokens/' + side + '/' + name).encode('ascii')))
            for side, names in (('Native', validator.NATIVE_ROOTS), ('Reference', validator.REFERENCE_ROOTS)) for name in names],
        **dict.fromkeys(('RequiredCellSatisfied', 'CompleteObjectProof', 'InstructionEquivalence', 'CpuExecution',
            'FinalElfProof', 'GlobalFreezeQualified'), False))
    validator._proof(canonical['ProtocolProof'])
    m.original_facts = dict(Scope=subject.ORIGINAL_SCOPE, Metadata=copy.deepcopy(m.original_metadata),
        RuntimeBindings=copy.deepcopy(m.original_runtime_bindings),
        TransportRoots=copy.deepcopy(m.original_canonical_facts['TransportRoots']),
        CanonicalJoin=copy.deepcopy(canonical), RootBindingJoin=copy.deepcopy(m.original_root_binding_join),
        Producers=[dict(copy.deepcopy(row), JournalEqualsCommand=True, StdoutEqualsOutput=True, EmptyStderr=True)
            for row in plan['Producers']], ReadFiles=56, RequiredCellsSatisfied=0,
        OriginalRuntimeBindingsRecomputed=True, OriginalCanonicalRootsRecomputed=True,
        OriginalInspectionProducersRecomputed=True, **dict.fromkeys(subject.ORIGINAL_NONCLAIMS, False))
    return m


def with_original_images(m):
    """Real planner/rejoins over synthetic authenticated metadata; byte proofs mocked."""
    item = m.original_capture_model
    item.original_metadata = {side: {role: m.raw[Path(m.sf['Receipts'][side][role]['Path'])].decode('ascii')
        for role in ('Receipt', 'Manifest')} for side in ('Native', 'Reference')}
    m.oi = subject.original_image_inputs(item.captures, item.artifacts, m.sf['Ledgers'],
        lambda p, h: dict(Path=p, Sha256=h))
    item.expected_original_plan = copy.deepcopy(m.oi)
    original_binding_fixture(item)
    m.oifacts = copy.deepcopy(item.original_facts)
    m.oij = original_image_join(m)
    return m


def original_image_join(m):
    return subject.join_original_images(m.oi, m.oifacts, m.p, m.sf, m.originalfacts, m.fw, LEAVES)


def original_inspection_mocks(m):
    """MOCK raw-byte inspectors only; caller planner, JSON and frozen validators real."""
    facts = m.original_facts
    core = NS(FinalImage=Mock(side_effect=lambda *args, **kwargs: NS(MockRuntimeImage=True)))
    helpers = {name: NS(MockHelper=name) for name in (
        'image_binding_link_audit', 'image_binding_original_bindings', 'final_checker', 'final_join')}
    def runtime(*args, **kwargs):
        index = 1 if kwargs['emit_relocs'] else 0
        return copy.deepcopy(facts['RuntimeBindings'][index]['Proof'])
    helpers['image_binding_archive_bindings'] = NS(inspect=Mock(side_effect=runtime))
    for side in ('Native', 'Reference'):
        roots = facts['TransportRoots'][side]
        def image(*args, roots=roots, **kwargs):
            return NS(function=Mock(side_effect=lambda name: copy.deepcopy(next(row for row in roots if row['Name'] == name))))
        helpers['final_' + side.lower() + '_roots'] = NS(ROOTS=tuple(row['Name'] for row in roots),
            **{side + 'CM3LTOImage': Mock(side_effect=image)})
        helpers['final_' + side.lower() + '_protocol'] = NS(**{side + 'ProtocolView': Mock(return_value=NS(MockProtocolSide=side))})
    helpers['final_decoder'] = NS(Object=Mock(side_effect=lambda *args: NS(MockDecoder=True)))
    helpers['final_archive_join'] = NS(check_archive_pair=Mock(return_value=copy.deepcopy(facts['CanonicalJoin'])))
    return core, helpers


def original_fact_mutants(facts):
    """Fact-relative mutations; terminal tests refresh expected evidence independently."""
    for field, value in (('Scope', 'foreign'), ('ReadFiles', True), ('ReadFiles', 55),
                          ('RequiredCellsSatisfied', False), ('Extra', False)):
        yield field, (field,), value
    for field in (*subject.ORIGINAL_NONCLAIMS, 'OriginalRuntimeBindingsRecomputed',
                  'OriginalCanonicalRootsRecomputed', 'OriginalInspectionProducersRecomputed'):
        yield 'literal/' + field, (field,), True if field in subject.ORIGINAL_NONCLAIMS else 1
    yield 'binding-order', ('RuntimeBindings',), list(reversed(facts['RuntimeBindings']))
    yield 'binding-tuple', ('RuntimeBindings',), tuple(facts['RuntimeBindings'])
    for index in range(2):
        base = ('RuntimeBindings', index, 'Proof')
        for field, value in (('EmitRelocs', index == 0), ('FullABIProof', True),
                ('MachineSha256', '0' * 64), ('FinalSha256', '0' * 64), ('StartupSha256', '0' * 64),
                ('LinkMapSha256', '0' * 64), ('MachineProvider', 'foreign'), ('StartupProvider', 'foreign')):
            yield '%d/%s' % (index, field), (*base, field), value
        for name in ('Reset_Handler', 'pilot_vectors'):
            yield '%d/startup-owner/%s' % (index, name), (*base, 'MandatoryDefinitions', name, 'Provider'), facts['RuntimeBindings'][index]['Proof']['MachineProvider']
        yield '%d/nested-link-claim' % index, (*base, 'LinkContract', 'SourceIRProof'), True
    for index in range(9):
        for flag in ('JournalEqualsCommand', 'StdoutEqualsOutput', 'EmptyStderr'):
            yield '%d/producer/%s' % (index, flag), ('Producers', index, flag), 1
    canonical = ('CanonicalJoin',)
    for field in ('SourceIRProof', 'SourceToIRSemanticProof', 'KernelRuntimeProof', 'HandlerRoutingProven'):
        yield 'canonical-stronger/' + field, (*canonical, field), True
    yield 'canonical-protocol-tuple', (*canonical, 'ProtocolProof', 'Roots'), tuple(facts['CanonicalJoin']['ProtocolProof']['Roots'])
    for field, value in (('ClosedBodies', True), ('RequiredCellsSatisfied', False), ('HostedCIQualified', True)):
        yield 'canonical/' + field, (*canonical, field), value
    for side in ('Native', 'Reference'):
        yield side + '/canonical-machine', (*canonical, 'MachineSha256', side), '0' * 64
        yield side + '/transport-order', ('TransportRoots', side), list(reversed(facts['TransportRoots'][side]))
        yield side + '/raw-copy', (*canonical, 'RawTransportRoots', side, 0, 'BodySha256'), '0' * 64
        yield side + '/canonical-body', (*canonical, 'Roots', side, 0, 'MachineBodySha256'), '0' * 64
        yield side + '/root-map', ('TransportRoots', side, 0, 'RootOrigin', 'LinkMapSha256'), '0' * 64
    yield 'root-binding-origin-join', ('RootBindingJoin', 'SharedOriginCount'), 4


def common_mutants(facts):
    """Paths are relative to the seven selected-image fact groups, not receipts."""
    root = ('CommonEffects',)
    for field, value in (('Scope', 'foreign'), ('ProtectedFunctions', True), ('ProtectedFunctions', 13),
            ('RequiredCellsSatisfied', False), ('AppliedCommonReferences', True), ('AppliedCommonReferences', 1),
            ('MachineSha256', '0' * 64), ('FinalSha256', '0' * 64), ('LinkMapSha256', '0' * 64)):
        yield field + '/' + str(value), (*root, field), value
    for field in ('CommonBodyEffectsInspected', 'CompleteCommonBodiesPreserved',
                  'WholeImageNamedCompilerArtifactsAbsent', 'ProtectedCloneNamesAbsent'):
        yield field, (*root, field), 1
    for field in LEAVES['final_common_effects'].NONCLAIMS:
        yield 'nonclaim/' + field, (*root, field), True
    for field in ('Bodies', 'Origins'):
        rows = facts['CommonEffects'][field]
        yield field + '/missing', (*root, field), rows[:-1]
        yield field + '/order', (*root, field), list(reversed(rows))
        yield field + '/duplicate', (*root, field), [rows[0], *rows[:-1]]
    for field, value in (('CompleteBodyPreserved', 1), ('NamedCompilerEffects', False), ('Size', True),
            ('InstructionCount', True), ('InstructionCount', 0), ('References', ()), ('Extra', False)):
        yield 'body/' + field, (*root, 'Bodies', 0, field), value
    for index in range(14):
        yield 'body-digest/%d' % index, (*root, 'Bodies', index, 'OriginalBodySha256'), '0' * 64
    for name, final in (('MachineCensus', False), ('FinalCensus', True)):
        for field, value in (('Scope', 'foreign'), ('Status', 'PASS'), ('FinalELF', int(final)),
                ('FunctionsAudited', True), ('FunctionsAudited', 15), ('RequiredCellsSatisfied', False),
                ('ObjectSha256', '0' * 64), ('DisassemblySha256', '0' * 64), ('DefinitionSurface', {}),
                ('FullABIProof', False)):
            yield name + '/' + field, (*root, name, field), value
        for field in ('CompleteExecutableCensus', 'ForbiddenDependenciesAbsent', 'RecognizedForbiddenFormsAbsent'):
            yield name + '/' + field, (*root, name, field), 1
        for field in ('FullInstructionSemantics', 'SourceIRSemantics', 'OriginalTranslationUnitOwnership',
                      'AttributeOnlyProtection', 'GeneralRegistersOnlyEffectProved', 'CPUExecution', 'BoardExecution', 'GlobalQualification'):
            yield name + '/nonclaim/' + field, (*root, name, field), True
        for field, value in (('Extra', False), ('Instructions', True), ('Instructions', 2), ('DataBytes', True),
                ('BodySha256', '0' * 64), ('Symbol', {})):
            yield name + '/function/' + field + '/' + str(value), (*root, name, 'FunctionEvidence', 0, field), value
        rows = facts['CommonEffects'][name]['FunctionEvidence']
        yield name + '/duplicate', (*root, name, 'FunctionEvidence'), [rows[0], *rows[:-1]]
    yield 'fresh-surface', ('IRDefinitionSurface',), dict(ReceiptBooleanIsNotFreshSurface=True)
    yield 'origin-join', ('CommonOriginJoin', 'Catalogs', 0, 'Names'), []
    yield 'vector-nonclaim', (*root, 'FinalCensus', 'FinalRootVectorBindings', 'CanonicalRootProtocolsValidated'), True


def replace_fact(facts, path, value):
    for key in path[:-1]: facts = facts[key]
    facts[path[-1]] = copy.deepcopy(value)


def auxiliary_replan(m):
    authority = m.aux['Authority']
    bundles = [dict(Descriptor=copy.deepcopy(authority[role]['Descriptor']), Result=copy.deepcopy(authority[role]['Report']),
        Artifacts=copy.deepcopy(authority[role]['Artifacts'])) for role in LEAVES['auxiliary'].ROLES]
    m.aux = LEAVES['auxiliary'].inputs(*bundles, authority['CensusInputs'], authority['CensusAuthority'],
        lambda p, h: dict(Path=p, Sha256=h), census=LEAVES['census'])


class SyntheticOriginalRead:
    """Deepcopy-safe live original-byte lookup; no physical reader claim."""
    def __init__(self, raw):
        self.raw, self.calls = raw, []

    def __call__(self, path, digest=None):
        path = Path(path)
        self.calls.append((path, digest))
        return self.raw[path]


class SyntheticPrivateReader:
    """Independent synthetic admission bytes/identities, not OwnedOutput or OS I/O."""
    def __init__(self, output, raw):
        self.output, self.raw = output, dict(raw)
        self.identities = {path: (73, 1000 + index, 1, len(data))
                           for index, (path, data) in enumerate(raw.items())}
        self.admitted = {path: (sha(data), self.identities[path]) for path, data in raw.items()}

    def read(self, path, digest, physical=None):
        path = Path(path)
        if path not in self.admitted:
            raise ValueError('synthetic private reader: undeclared path')
        original_digest, original_identity = self.admitted[path]
        data = self.raw[path]
        if digest != original_digest or sha(data) != original_digest or self.identities[path] != original_identity:
            raise ValueError('synthetic private reader: admitted byte/hash/identity drift')
        if physical is not None and (type(physical) is not dict
                or physical != dict(Device=original_identity[0], FileId=original_identity[1], Links=original_identity[2])
                or any(type(value) is not int for value in physical.values())):
            raise ValueError('synthetic private reader: physical identity drift')
        return data


class SyntheticPrivateWriter:
    """Small terminal fixture only; ownership methods are NOT executed here."""
    def __init__(self, output, declared, raw):
        self.output, self.paths = output, {str(path): path for path in declared}
        self.private = SyntheticPrivateReader(output, raw)
        self.frozen = {path: sha(raw[path]) for path in declared}
        self.output.expected = {path.relative_to(output.path).as_posix(): digest
                                for path, digest in self.frozen.items()}
        self.failure, self.checks, self.fail_at, self.events = None, 0, None, None

    def verify(self):
        self.checks += 1
        if self.events is not None:
            self.events.append(('private-close', self.checks))
        if self.fail_at == self.checks:
            raise self.failure
        if self.failure is not None:
            if self.fail_at is None:
                raise self.failure
        if set(self.paths.values()) != set(self.private.admitted) or set(self.frozen) != set(self.private.admitted):
            raise ValueError('synthetic private writer: complete admission set')
        for path, digest in self.frozen.items():
            self.private.read(path, digest)
            if self.output.expected[path.relative_to(self.output.path).as_posix()] != digest:
                raise ValueError('synthetic private writer: owner expected drift')


def with_private_controls(m):
    """Real frozen path/bind/edit validation; image verdicts and identities MOCKED."""
    leaf = LEAVES['final_controls']
    catalogs = {side: NS(CASES=tuple(PRIVATE_CATALOGS[side])) for side in ('Native', 'Reference')}
    declared = leaf.private_paths(m.output.path, m.sf['Roles'], catalogs)
    raw, controls = {}, {}
    for side in ('Native', 'Reference'):
        originals = {role: m.raw[Path(item['Path'])] for role, item in m.sf['Roles'][side].items()}
        groups = {}
        for canonical, cases, roles in ((False, catalogs[side].CASES, leaf.TRANSPORT),
                                       (True, (('coherent-svc-immediate', 'CM3-CLOSED-ROOTS'),), leaf.CANONICAL)):
            rows = []
            for name, reason in cases:
                directory = m.output.path / 'controls' / side / ('protocol-mutants' if canonical else 'mutants') / name
                paths = {role: directory / (role + Path(m.sf['Roles'][side][role]['Path']).suffix) for role in roles}
                for role, path in paths.items():
                    raw[path] = originals[role]
                raw[paths['Machine']] = b'X' + originals['Machine'][1:]
                if raw[paths['Machine']] == originals['Machine']:
                    raise ValueError('synthetic edit must change original byte')
                actual_reason = {'LTO-(ORIGIN|SYMBOL)': 'LTO-ORIGIN', '(LTO-)?ORIGIN': 'LTO-ORIGIN'}.get(reason, reason)
                rejection = 'REJECT:' + actual_reason + ':synthetic-image-verdict'
                flags = {}
                if canonical:
                    prefix = ('Native/fiber_port_start_first_context/' if side == 'Native'
                              else 'Reference/prvPortStartFirstTask/')
                    rejection = 'REJECT:CM3-CLOSED-ROOTS:' + prefix + 'synthetic-image-verdict'
                    flags.update(TransportPreservationAccepted=True, TwinComparisonExecuted=False,
                                 SourceAuthorityPreserved=False)
                elif name in ('coherent-slot-in-bss', 'coherent-callee-entry'):
                    flags['ImmutableOriginControlCoherenceChecked'] = True
                rows.append(dict(Name=name, Expected=reason, Status='PASS', Error=None,
                    ImmutableInputBuffersConsumed=True, ClosingFilesVerified=len(roles), Rejection=rejection,
                    Files=[dict(Role=role, Path=str(path), Sha256=sha(raw[path])) for role, path in paths.items()],
                    Edits=[dict(Role='Machine', FileOffset=0, Before=originals['Machine'][:1].hex(), After='58')], **flags))
            groups['Canonical' if canonical else 'Transport'] = rows
        controls[side] = groups
    writer = SyntheticPrivateWriter(m.output, declared, raw)
    for group in controls.values():
        for records in group.values():
            for record in records:
                for row in record['Files']:
                    identity = writer.private.identities[Path(row['Path'])]
                    row['PhysicalIdentity'] = dict(Device=identity[0], FileId=identity[1], Links=identity[2])
    m.private_state = NS(writer=writer, read=SyntheticOriginalRead(m.raw), catalogs=catalogs,
                         positive=copy.deepcopy(m.sffacts))
    m.private_controls = controls
    m.private_files = subject.private_control_files(m.private_state)
    m.private_join = subject.join_private_controls(m.sf, m.sffacts, controls, m.private_files,
                                                   m.private_state, LEAVES, m.output.path)
    return m


def terminal(m):
    with_selected_controls(with_original_images(with_selected_image(with_selected_final(original_census_facts(with_auxiliary(with_compile(m, provenance=True)))))))
    records = union(m)
    m.output = NS(path=SYNTHETIC / 'output', put=Mock())
    with_private_controls(m)
    copies = subject.copy_inputs(records, subject.composition_tools(m.s, m.p), lambda path, digest: m.raw[path], m.output)
    invocation = dict(Synthetic=True, Arguments=dict(output_dir=str(m.output.path)))
    admission = dict(SourceInputs=copy.deepcopy(m.roles), SourceFacts=copy.deepcopy(m.facts),
        InputHashes={item['Path']: item['Sha256'] for item in records}, Invocation=copy.deepcopy(invocation),
        PolicyAuthority=copy.deepcopy(m.p['Authority']['PolicyAuthority']),
        OriginalNativeAuthority=copy.deepcopy(m.p['Authority']['NativeAuthority']))
    evidence = dict(ExperimentAdmission=admission, CompileInputs=copy.deepcopy(m.c), WorkerInputs=copy.deepcopy(m.w),
        EffectInputs=copy.deepcopy(m.e), CompileFacts=copy.deepcopy(m.compiled), WorkerChains=copy.deepcopy(m.chains),
        LoweringEffects=copy.deepcopy(m.effects), CompositionJoin=join(m), InputCopies=copies,
        SelectedInputs=copy.deepcopy(m.s), SelectedExperiments=copy.deepcopy(m.sp),
        SelectedJoin=subject.join_selected(m.s, m.sp, m.tools, LEAVES['selected'], compile_join=m.scj),
        SelectedCompileInputs=copy.deepcopy(m.sc), SelectedCompileFacts=copy.deepcopy(m.scp), SelectedCompileJoin=copy.deepcopy(m.scj),
        ProvenanceInputs=copy.deepcopy(m.p), DeclarationFacts=copy.deepcopy(m.df), ProviderFacts=copy.deepcopy(m.pf), ProvenanceJoin=copy.deepcopy(m.pj),
        FinalWorkerInputs=copy.deepcopy(m.fw), FinalWorkerFacts=copy.deepcopy(m.fwfacts), FinalWorkerJoin=copy.deepcopy(m.fwj),
        AuxiliaryInputs=copy.deepcopy(m.aux), AuxiliaryFacts=copy.deepcopy(m.auxfacts), AuxiliaryJoin=copy.deepcopy(m.auxj),
        OriginalCensusFacts=copy.deepcopy(m.originalfacts), OriginalCensusJoin=copy.deepcopy(m.originaljoin),
        SelectedFinalInputs=copy.deepcopy(m.sf), SelectedFinalFacts=copy.deepcopy(m.sffacts), SelectedFinalJoin=copy.deepcopy(m.sfj),
        SelectedImageInputs=copy.deepcopy(m.si), SelectedImageFacts=copy.deepcopy(m.sifacts), SelectedImageJoin=copy.deepcopy(m.sij),
        OriginalImageInputs=copy.deepcopy(m.oi), OriginalImageFacts=copy.deepcopy(m.oifacts), OriginalImageJoin=copy.deepcopy(m.oij),
        SelectedControlInputs=copy.deepcopy(m.controls), SelectedControlFacts=copy.deepcopy(m.controlfacts), SelectedControlJoin=copy.deepcopy(m.controljoin),
        PrivateControls=copy.deepcopy(m.private_controls), PrivateControlFiles=copy.deepcopy(m.private_files),
        PrivateControlJoin=copy.deepcopy(m.private_join),
        ToolAuthority=copy.deepcopy(m.tools), ExecutedReaderBuffers=[], Invocation=invocation)
    m.expected = copy.deepcopy(evidence); m.report = dict(copy.deepcopy(evidence), **subject.literals())
    m.authority = copy.deepcopy(m.tools); m.admission_expected = copy.deepcopy(admission)
    m.base = NS(require_report=Mock())
    return m


def require(m):
    return subject.require_report(m.report, m.expected, m.base, m.admission_expected, LEAVES, m.authority, m.private_state)


class Tests(unittest.TestCase):
    def reject(self, action, label, pattern='.', exception=(ValueError, KeyError, TypeError, RuntimeError)):
        with self.assertRaisesRegex(exception, pattern) as caught: action()
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(caught.exception)))

    def test_pins_and_valid_join_without_mutation(self):
        self.assertEqual(sha(INPUTS[HERE / 'compiles_replay.py']), subject.BASE_SHA)
        for name, pin in subject.LEAVES.values(): self.assertEqual(sha(INPUTS[HERE / name]), pin)
        for name, pin in inherited.LEAF_PINS.items(): self.assertEqual(sha(INPUTS[HERE / name]), pin)
        for relative, pin in (*inherited.HELPERS.values(), subject.RUNNER): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        for name, pin in (subject.SELECTED_CONTRACT, subject.SELECTED_COMPILE_CONTRACT, subject.FINAL_WORKER_CONTRACT,
                         subject.FINAL_CONTRACT, subject.CONTROL_FACTS_CONTRACT, subject.PRIVATE_WRITES_CONTRACT, subject.OUTPUT,
                         *subject.PROVENANCE_CONTRACTS, *subject.AUXILIARY_CONTRACTS):
            self.assertEqual(sha(INPUTS[HERE / name]), pin)
        self.assertIs(LEAVES['providers'], PROVIDERS)
        self.assertIs(LEAVES['declarations'], DECLARATIONS)
        for relative, pin in (*subject.SELECTED_HELPERS.values(), *subject.AUXILIARY_HELPERS.values()): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        for relative, pin in LEAVES['census'].HELPERS.values(): self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        self.assertEqual(subject.census_helper_catalog(LEAVES), {'census_' + name: value
            for name, value in LEAVES['census'].HELPERS.items() if name not in ('ordinary', 'cm0')})
        self.assertEqual(sha(INPUTS[HERE / 'final_replay.py']), FINAL_REPLAY_PIN)
        self.assertEqual(subject.final_helper_catalog(LEAVES), {'final_' + name: value for name, value in LEAVES['final_replay'].HELPERS.items()})
        for relative, pin in (*LEAVES['final_replay'].HELPERS.values(), subject.POLICY_LEDGER):
            self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        self.assertEqual(sha(INPUTS[HERE / 'test_final_thread_placement.py']), THREAD_MODEL_PIN)
        for name, (filename, pin) in IMAGE_REPLAY_PINS.items():
            self.assertEqual(sha(INPUTS[HERE / filename]), pin)
            for relative, digest in getattr(LEAVES[name], 'HELPERS', {}).values():
                self.assertEqual(sha(INPUTS[subject.ROOT / relative]), digest)
        self.assertEqual(subject.IMAGE_REPLAYS, IMAGE_REPLAY_PINS)
        self.assertEqual(subject.LEAVES['final_common_effects'], ('final_common_effects.py', COMMON_LEAF_PIN))
        self.assertEqual(subject.LEAVES['control_facts'], ('selected_control_facts.py', CONTROL_LEAF_PIN))
        self.assertEqual(subject.selected_control_helper_catalog(LEAVES),
            {'control_' + name: value for name, value in LEAVES['control_facts'].HELPERS.items()})
        for relative, pin in LEAVES['control_facts'].HELPERS.values():
            self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)
        self.assertEqual(sha(INPUTS[HERE / 'test_final_common_effects.py']), COMMON_MODEL_PIN)
        for filename, pin in subject.IMAGE_CONTRACTS: self.assertEqual(sha(INPUTS[HERE / filename]), pin)
        m = fixture(); before = encoded([m.c, m.w, m.e, m.compiled, m.chains, m.effects, m.tools, m.roles, m.facts])
        result = join(m)
        self.assertIs(result['RetainedCompilerExperimentFactsJoined'], True)
        self.assertEqual([row['Group'] for row in result['Cohorts']], list(GROUPS))
        self.assertEqual([len(row['Inputs']) for row in result['Cohorts']], [3, 3, 3, 3, 1, 1])
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        self.assertEqual(before, encoded([m.c, m.w, m.e, m.compiled, m.chains, m.effects, m.tools, m.roles, m.facts]))

    def test_compile_key_catalog_sources_roots_flags_and_fresh_results(self):
        for label in ('input-order', 'proof-order', 'bool-key', 'missing', 'source', 'object', 'flags',
                      'discovery', 'compile-deps', 'slim-hash', 'private', 'cmsis-root', 'source-hash', 'source-catalog', 'source-role'):
            m = fixture()
            if label == 'input-order': m.c['Plans'].reverse()
            elif label == 'proof-order': m.compiled['Results'].reverse()
            elif label == 'bool-key': m.c['Plans'][0]['TemplateIndex'] = False
            elif label == 'missing': m.compiled['Results'].pop()
            elif label in ('source', 'object'): m.compiled['Results'][0][label.title()] = m.compiled['Results'][4][label.title()]
            elif label == 'flags': m.compiled['Results'][0]['CompileFlags'].append('-O3')
            elif label == 'discovery': m.compiled['Results'][0]['DiscoveryDependencies'] = []
            elif label == 'compile-deps': m.compiled['Results'][0]['CompileDependencies'] = []
            elif label == 'slim-hash': m.compiled['Results'][0]['SlimIR']['ObjectSha256'] = '0' * 64
            elif label == 'private': m.compiled['Results'][0]['PrivateSourcesReproduced'] = 0
            elif label == 'cmsis-root': m.c['CmsisRoot'] = str(SYNTHETIC / 'cmsis')
            elif label == 'source-hash': m.facts['SourceHashes'][subject.SOURCE_PATHS[0]] = '0' * 64
            elif label == 'source-catalog': m.facts['SourcePaths'].reverse()
            else: del m.roles[subject.SOURCE_PATHS[-1]]
            self.reject(lambda: join(m), label)

    def test_each_fixed_cohort_and_actual_wpa_path_hash_order(self):
        for index in range(6):
            for location in ('plan', 'fresh'):
                for drift in ('path', 'hash', 'extra', 'missing'):
                    m = fixture()
                    parent = m.w['Plans'][index] if location == 'plan' else m.chains['Results'][index]['Worker']
                    key = 'Inputs' if location == 'plan' else 'WpaInputs'
                    parent[key] = copy.deepcopy(parent[key]); rows = parent[key]
                    if drift == 'path': rows[0]['Path'] += '.foreign'
                    elif drift == 'hash': rows[0]['Sha256'] = '0' * 64
                    elif drift == 'extra': rows.append(copy.deepcopy(rows[0]))
                    else: rows.pop()
                    self.reject(lambda: join(m), '%d/%s/%s' % (index, location, drift))
            if index < 4:
                m = fixture(); m.w['Plans'][index]['Inputs'] = list(reversed(m.w['Plans'][index]['Inputs']))
                self.reject(lambda: join(m), str(index) + '/order')

    def test_worker_outputs_effect_pairs_intermediates_responses_and_producers(self):
        for index in range(6):
            for label in ('aggregate', 'effect-worker', 'fresh-machine', 'intermediate', 'specs', 'response',
                          'lto1', 'assembler', 'transcript', 'assembly-source', 'file-count', 'file-order',
                          'command-index', 'bool-command-index', 'cwd', 'label', 'effect-hash', 'clean-reject'):
                m = fixture(); wp = m.w['Plans'][index]; ep = m.e[index]; wr = m.chains['Results'][index]; worker = wr['Worker']
                er = m.effects['Results'][index]; execution = worker['Execution']
                if label == 'aggregate': ep['Object'] = copy.deepcopy(m.e[(index + 1) % 6]['Object'])
                elif label == 'effect-worker': er['Worker'] = copy.deepcopy(m.e[(index + 1) % 6]['Worker'])
                elif label == 'fresh-machine': worker['MachineSha256'] = '0' * 64
                elif label == 'intermediate': worker['IntermediateSha256'] = '0' * 64
                elif label == 'specs': worker['DriverSpecsSha256'] = '0' * 64
                elif label == 'response': execution['WorkerInvocations'][0]['ResponseSha256'] = '0' * 64
                elif label == 'lto1': execution['WorkerInvocations'][0]['Executable'] += '.foreign'
                elif label == 'assembler': execution['Assembler']['ExecutableSha256'] = '0' * 64
                elif label == 'transcript': execution['TranscriptSha256'] = '0' * 64
                elif label == 'assembly-source': execution['Assembler']['Argv'][-1] += '.foreign'
                elif label == 'file-count': wp['Files'].pop()
                elif label == 'file-order': wp['Files'][3], wp['Files'][4] = wp['Files'][4], wp['Files'][3]
                elif label == 'command-index': wr['CommandIndex'] += 1
                elif label == 'bool-command-index': wr['CommandIndex'] = True
                elif label == 'cwd': wp['Command']['Cwd'] += '/foreign'
                elif label == 'label': wp['Command']['Label'] += '-foreign'
                elif label == 'effect-hash': er['Effects']['ObjectSha256'] = '0' * 64
                else: er['OriginalCleanPredicateRejected'] = not er['OriginalCleanPredicateRejected']
                self.reject(lambda: join(m), str(index) + '/' + label)

    def test_lower_flags_are_positive_engine_not_private_compile_flags(self):
        m = fixture(); self.assertNotEqual(m.compiled['Results'][6]['CompileFlags'], m.compiled['Results'][3]['CompileFlags'])
        self.assertIs(join(m)['RetainedCompilerExperimentFactsJoined'], True)
        for index in range(6):
            for label in ('compiler', 'flag', 'cohort-argv', 'output'):
                m = fixture(); argv = m.w['Plans'][index]['Command']['Argv']
                if label == 'compiler': argv[0] += '.foreign'
                elif label == 'flag': argv[1] = '-mcpu=cortex-m55'
                elif label == 'cohort-argv': argv[-3] += '.foreign'
                else: argv[-1] += '.foreign'
                self.reject(lambda: join(m), str(index) + '/' + label, 'lower argv')
        for name in ('gcc', 'readelf', 'lto1', 'as'):
            m = fixture(); m.tools = copy.deepcopy(m.tools); m.tools[name]['Sha256'] = '0' * 64
            self.reject(lambda: join(m), 'tool/' + name, 'authority')

    def test_literal_leaf_counts_phases_and_all_nonclaims(self):
        for category, proof_name, counts, phases in (
            ('compile', 'compiled', ('Compilations', 'DependencyFiles', 'ReadelfInspections', 'PrivateSourceGroups', 'RequiredCellsSatisfied'),
             ('FreshDependencyMembershipRecomputed', 'CompileFlagsRecomputed', 'PrivateSourceCopiesReproduced', 'SlimIRStructureRecomputed')),
            ('workers', 'chains', ('WorkerChains', 'WorkerInvocations', 'AssemblerInvocations', 'RequiredCellsSatisfied'),
             ('FreshWorkerOptionsRecomputed', 'CompilerReportedExecutionRecomputed', 'SpecsAdaptationRecomputed')),
            ('effects', 'effects', ('MachineCount', 'CleanPredicateRejects', 'RequiredCellsSatisfied'), ('FreshEffectsRecomputed',))):
            for key in (*counts, *phases, *LEAVES[category].NONCLAIMS, 'UnresolvedAttribution'):
                m = fixture(); proof = getattr(m, proof_name)
                if key in counts: proof[key] = False if proof[key] == 0 else proof[key] + 1
                elif key == 'UnresolvedAttribution': proof[key] = ['unresolved']
                else: proof[key] = 1 if key in phases else 0
                self.reject(lambda: join(m), category + '/' + key)

    def test_complete_union_includes_both_workers_and_shared_hash_conflicts(self):
        m = fixture(); records = union(m); paths = {item['Path'] for item in records}
        expected = set(m.raw)
        self.assertEqual(paths, {str(path) for path in expected})
        self.assertEqual(len(records), len(paths))
        for name in ('gcc', 'readelf', 'lto1', 'as'): self.assertIn(m.tools[name]['Path'], paths)
        for label in ('hash-conflict', 'case-alias', 'relative', 'lowercase-hash'):
            m = fixture(); extra = copy.deepcopy(m.w['Specs'])
            if label == 'hash-conflict': extra['Sha256'] = '0' * 64
            elif label == 'case-alias': extra['Path'] = extra['Path'].upper()
            elif label == 'relative': extra['Path'] = 'relative-input'
            else: extra['Sha256'] = extra['Sha256'].lower()
            m.c['ExternalHeaders']['extra'] = extra
            self.reject(lambda: union(m), label)

    def test_copies_read_every_union_byte_and_exclude_only_four_tools(self):
        m = fixture(); records = union(m); emitted = {}; output = NS(path=SYNTHETIC / 'output', put=lambda name, raw: emitted.update({name: raw}))
        read = Mock(side_effect=lambda path, digest: m.raw[path])
        copies = subject.copy_inputs(records, m.tools, read, output)
        self.assertEqual(read.call_count, len(records)); self.assertEqual(len(copies), len(records) - 4)
        self.assertEqual(len(emitted), len(copies))
        self.assertEqual({row['Original'] for row in copies}, {item['Path'] for item in records} - {item['Path'] for item in m.tools.values()})
        for row in copies:
            self.assertEqual(sha(m.raw[Path(row['Original'])]), row['Sha256'])
        for label in ('bytes', 'type', 'exception', 'duplicate-tool'):
            read = Mock(return_value=b'drift')
            if label == 'type': read.return_value = bytearray(b'drift')
            elif label == 'exception': read.side_effect = RuntimeError('mock reader refusal')
            tools = copy.deepcopy(m.tools)
            if label == 'duplicate-tool': tools['as'] = tools['lto1']
            self.reject(lambda: subject.copy_inputs(records, tools, read, output), label)

    def test_reader_enrollment_skips_only_identical_source_buffers(self):
        m = fixture(); records = union(m); first = records[0]; path = Path(first['Path'])
        self.assertEqual(subject.reader_paths(records, {}), [Path(item['Path']) for item in records])
        self.assertEqual(subject.reader_paths(records, {path: m.raw[path]}), [Path(item['Path']) for item in records[1:]])
        self.reject(lambda: subject.reader_paths(records, {path: b'drift'}), 'source-buffer-drift')

    def test_twelve_physical_effect_files_reject_alias_missing_and_drift(self):
        m = fixture(); items = [row[role] for row in m.e for role in ('Object', 'Worker')]
        hashes = {Path(item['Path']): item['Sha256'] for item in items}
        identities = {Path(item['Path']): NS(st_dev=7, st_ino=index + 1) for index, item in enumerate(items)}
        read = Mock(side_effect=lambda path, digest: m.raw[path]); checked = Mock(side_effect=Path)
        with patch.object(Path, 'stat', lambda path: identities[path]):
            self.assertIsNone(subject.distinct_effect_files(m.e, hashes, checked, read))
        for label in ('physical-alias', 'missing-hash', 'byte-drift', 'checked-path', 'missing-file'):
            changed_ids = dict(identities); changed_hashes = dict(hashes); changed_read = Mock(side_effect=lambda path, digest: m.raw[path])
            changed_checked = Mock(side_effect=Path)
            if label == 'physical-alias': changed_ids[Path(items[1]['Path'])] = changed_ids[Path(items[0]['Path'])]
            elif label == 'missing-hash': changed_hashes.pop(Path(items[0]['Path']))
            elif label == 'byte-drift': changed_read.side_effect = None; changed_read.return_value = b'drift'
            elif label == 'checked-path': changed_checked.side_effect = lambda path: Path(path + '.foreign')
            else: changed_ids.pop(Path(items[0]['Path']))
            with patch.object(Path, 'stat', lambda path: changed_ids[path]):
                self.reject(lambda: subject.distinct_effect_files(m.e, changed_hashes, changed_checked, changed_read), label)

    def test_exact_terminal_schema_independent_expected_and_embedded_validation(self):
        baseline = terminal(fixture())
        m = copy.deepcopy(baseline); before = copy.deepcopy(m.report)
        self.assertIsNone(require(m)); self.assertEqual(m.report, before)
        m.base.require_report.assert_called_once_with(m.report['ExperimentAdmission'], m.admission_expected)
        for key in before:
            for label in ('missing', 'mutated'):
                m = copy.deepcopy(baseline)
                if label == 'missing': del m.report[key]
                else:
                    value = m.report[key]
                    if type(value) is dict: value['Extra'] = True
                    elif type(value) is list: value.append('drift')
                    elif type(value) is bool: m.report[key] = int(value)
                    elif type(value) is int: m.report[key] = True if value == 0 else value + 1
                    elif value is None: m.report[key] = 'error'
                    else: m.report[key] += '-drift'
                self.reject(lambda: require(m), label + '/' + key)
        m = copy.deepcopy(baseline); m.report['Extra'] = True; self.reject(lambda: require(m), 'extra-schema')
        m = copy.deepcopy(baseline); m.base.require_report.side_effect = RuntimeError('mock embedded admission refusal')
        self.reject(lambda: require(m), 'embedded-validator')

    def test_terminal_rejoins_and_requires_complete_copy_and_hash_closure(self):
        for label in ('cohort', 'proof-count', 'missing-copy', 'extra-copy', 'copy-hash', 'copy-order', 'hash-closure', 'tool-authority'):
            m = terminal(fixture())
            if label == 'cohort': m.report['WorkerChains']['Results'][0]['Worker']['WpaInputs'].reverse()
            elif label == 'proof-count': m.report['CompileFacts']['Compilations'] = 12
            elif label == 'missing-copy': m.report['InputCopies'].pop()
            elif label == 'extra-copy': m.report['InputCopies'].append(copy.deepcopy(m.report['InputCopies'][0]))
            elif label == 'copy-hash': m.report['InputCopies'][0]['Sha256'] = '0' * 64
            elif label == 'copy-order': m.report['InputCopies'].reverse()
            elif label == 'hash-closure': m.report['ExperimentAdmission']['InputHashes'].pop(next(iter(m.report['ExperimentAdmission']['InputHashes'])))
            else: m.report['ToolAuthority']['gcc']['Sha256'] = '0' * 64
            # Refresh the synthetic expected copy to exercise the additional guards,
            # not merely report-versus-detached-expected comparison.
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), label)

    def test_selected_five_compiles_33_journals_and_complete_same_union(self):
        m = with_selected(fixture()); before = encoded([m.s, m.sp])
        result = subject.join_selected(m.s, m.sp, m.tools, LEAVES['selected'])
        self.assertEqual(len(result['Compilations']), 5)
        self.assertEqual([len(row['Inputs']) for row in result['Cohorts']], [3, 1, 1])
        self.assertEqual(len(m.s['Journals']), 33)
        self.assertFalse(result['SelectedDependenciesRecomputed']); self.assertFalse(result['SelectedSlimIRRecomputed'])
        self.assertEqual(before, encoded([m.s, m.sp]))
        records = union(m)
        self.assertTrue({row['Path'] for row in m.s['Files']} <= {row['Path'] for row in records})
        copied = subject.copy_inputs(records, subject.selected_tools(m.s), lambda path, digest: m.raw[path], m.output if hasattr(m, 'output') else NS(path=SYNTHETIC / 'output', put=Mock()))
        self.assertEqual(len(copied), len(records) - 7)
        for row in copied: self.assertEqual(sha(m.raw[Path(row['Original'])]), row['Sha256'])

    def test_selected_fresh_proof_roles_counts_and_pending_claims_reject_drift(self):
        for index in range(3):
            for label in ('object', 'worker', 'dump', 'worker-dump', 'wpa', 'intermediate', 'effect', 'indices', 'clean', 'reason'):
                m = with_selected(fixture()); result = m.sp['Results'][index]
                if label in ('object', 'worker', 'dump', 'worker-dump'):
                    role = dict(object='Object', worker='WorkerObject', dump='Disassembly', **{'worker-dump': 'WorkerDisassembly'})[label]
                    result[role]['Sha256'] = '0' * 64
                elif label == 'wpa': result['ActualWorker']['WpaInputs'].pop()
                elif label == 'intermediate': result['ActualWorker']['IntermediateSha256'] = '0' * 64
                elif label == 'effect':
                    proof = result['Effects'] if index == 0 else result['Effects']['Effects']
                    proof['ObjectSha256'] = '0' * 64
                elif label == 'indices': result['CommandIndices'][0] = True
                elif label == 'clean': result['WorkerCleanPredicateRejected'] = not result['WorkerCleanPredicateRejected']
                else: result['WorkerRawCleanRejection'] = dict(Class='ValueError', Reason='unrelated')
                self.reject(lambda: subject.join_selected(m.s, m.sp, m.tools, LEAVES['selected']), '%d/%s' % (index, label))
        for label in ('plan-object', 'plan-files', 'count-bool', 'pending-deps', 'pending-slim', 'tool'):
            m = with_selected(fixture())
            if label == 'plan-object': m.s['Compilations'][0]['Object']['Path'] += '.foreign'
            elif label == 'plan-files': m.s['Files'].pop()
            elif label == 'count-bool': m.sp['MachineCount'] = True
            elif label == 'pending-deps': m.sp['CompileDependenciesRecomputed'] = True
            elif label == 'pending-slim': m.sp['SlimIRRecomputed'] = True
            else: m.tools['gcc'] = dict(m.tools['gcc'], Sha256='0' * 64)
            self.reject(lambda: subject.join_selected(m.s, m.sp, m.tools, LEAVES['selected']), label)

    def test_selected_terminal_rejoins_even_if_expected_evidence_is_refreshed(self):
        for label in ('object', 'count', 'pending', 'copy-destination', 'policy-root', 'journal-index', 'missing-union'):
            m = terminal(fixture())
            if label == 'object': m.report['SelectedExperiments']['Results'][0]['Object']['Sha256'] = '0' * 64
            elif label == 'count': m.report['SelectedExperiments']['RetainedCommandsBound'] = 32
            elif label == 'pending': m.report['SelectedJoin']['SelectedDependenciesRecomputed'] = False
            elif label == 'copy-destination': m.report['InputCopies'][0]['Captured'] += '.foreign'
            elif label == 'policy-root': m.report['SelectedInputs']['Authority']['Root'] += '-foreign'
            elif label == 'journal-index': m.report['SelectedInputs']['Journals'][0]['Index'] = True
            else:
                path = m.report['SelectedInputs']['Plans'][0]['Dumps'][0]['Path']
                del m.report['ExperimentAdmission']['InputHashes'][path]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), label)

    def test_all_eighteen_physical_outputs_include_selected_and_reject_cross_alias(self):
        m = with_selected(fixture())
        items = [row[role] for row in m.e + subject.selected_machines(m.s) for role in ('Object', 'Worker')]
        hashes = {Path(row['Path']): row['Sha256'] for row in items}
        identities = {Path(row['Path']): NS(st_dev=8, st_ino=index + 1) for index, row in enumerate(items)}
        read = lambda path, digest: m.raw[path]
        with patch.object(Path, 'stat', lambda path: identities[path]):
            subject.distinct_effect_files(m.e, hashes, Path, read, m.s)
        identities[Path(items[-1]['Path'])] = identities[Path(items[0]['Path'])]
        with patch.object(Path, 'stat', lambda path: identities[path]):
            self.reject(lambda: subject.distinct_effect_files(m.e, hashes, Path, read, m.s), 'selected/common physical alias')

    def test_one_reader_and_core_class_for_fourteen_inspectors_including_selected_controls(self):
        m = with_selected_controls(with_original_images(with_selected_image(with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))))))
        active, calls, images, order = [], [], [], []
        class Image:
            def __init__(self, path, kind):
                self.path, self.kind = path, kind
                self.data, self.final = m.raw[path], False
                images.append(self)
        core = NS(_ELF=Image)
        helpers = {name: NS() for name in (*inherited.HELPERS, 'utils', *subject.SELECTED_HELPERS,
            *subject.provenance_helper_catalog(LEAVES), *subject.AUXILIARY_HELPERS, *subject.census_helper_catalog(LEAVES),
            *subject.final_helper_catalog(LEAVES), *subject.image_helper_catalog(LEAVES),
            *subject.selected_control_helper_catalog(LEAVES), *subject.private_control_helper_catalog(LEAVES))}
        helpers['transport'].require_elf32le = Mock()
        undefined = Mock()
        helpers['selected_imports'].suite_type = Mock(return_value=NS(_undefined=undefined))
        graph = NS(executed=[dict(MockReader=True)])
        def load(name, path):
            self.assertTrue(active)
            key = name.removeprefix('composition_frozen_')
            return helpers[key]
        graph.load = Mock(side_effect=load)
        @contextlib.contextmanager
        def reader(suite, paths):
            calls.append(paths); active.append(True)
            try: yield core, graph
            finally: active.pop()
        def predicate(result):
            def inspect(*args, **kwargs):
                self.assertTrue(active)
                order.append(result)
                if result in ('effects', 'selected'):
                    supplied = args[1] if result == 'effects' else args[2]
                    self.assertTrue(all(type(image) is core._ELF for image in supplied.values()))
                    self.assertEqual(len(supplied), 12 if result == 'effects' else 6)
                return copy.deepcopy(getattr(m, dict(compile='compiled', workers='chains', effects='effects', selected='sp',
                    selected_compile='scp', declarations='df', providers='pf', final_worker='fwfacts', auxiliary='auxfacts',
                    census='originalfacts', selected_final='sffacts', selected_image='sifacts', original_images='oifacts',
                    control_facts='controlfacts')[result]))
            return Mock(side_effect=inspect)
        inspector_names = ('compile', 'workers', 'effects', 'selected', 'selected_compile', 'declarations', 'providers',
            'final_worker', 'auxiliary', 'census', 'control_facts')
        leaves = {name: NS(inspect=predicate(name)) for name in inspector_names}
        leaves.update(final=LEAVES['final'], final_replay=LEAVES['final_replay'])
        leaves.update({name: LEAVES[name] for name in ('final_bindings', 'final_isolation', 'final_thread', 'final_common_effects',
            'binding_replay', 'isolation_replay', 'effect_replay', 'image_binding_validator', 'image_slot_validator', 'canonical_validator')})
        leaves['selected'].NONCLAIMS = LEAVES['selected'].NONCLAIMS
        leaves['declarations'].HELPERS, leaves['providers'].HELPERS = DECLARATIONS.HELPERS, PROVIDERS.HELPERS
        for name in ('HELPERS', 'NOCLAIMS', 'ROLES', 'MEMBERS', 'records'):
            setattr(leaves['census'], name, getattr(LEAVES['census'], name))
        leaves['control_facts'].HELPERS = LEAVES['control_facts'].HELPERS
        leaves['slim'] = LEAVES['slim']
        leaves['final_controls'] = LEAVES['final_controls']
        private_result = (dict(MockPrivateControls=True), [dict(MockPrivateFile=True)],
                          dict(MockPrivateJoin=True), NS(MockPrivateState=True))
        output = NS(path=SYNTHETIC / 'routing-output')

        def inspect_private(*args):
            self.assertTrue(active)
            self.assertIs(args[1], core)
            self.assertIs(args[2], graph)
            order.append('private_controls')
            graph.executed.append(dict(MockNestedPrivateReader=True))
            return private_result

        suite = NS(watch=NS(read=lambda path, digest=None: m.raw[path]),
            admitted=NS(buffers={}, base=NS(stable=Path)), api=NS(checked_path=Path))
        with patch.object(subject, 'join_facts', return_value=dict(MockCommonJoin=True)), \
                patch.object(subject, 'join_selected', return_value=dict(MockSelectedJoin=True)), \
                patch.object(subject, 'join_selected_compiles', return_value=dict(MockCompileJoin=True)), \
                patch.object(subject, 'join_provenance', return_value=dict(MockProvenanceJoin=True)), \
                patch.object(subject, 'join_final_worker', return_value=dict(MockFinalJoin=True)), \
                patch.object(subject, 'join_auxiliary', return_value=dict(MockAuxiliaryJoin=True)), \
                patch.object(subject, 'join_original_census', return_value=dict(MockOriginalCensusJoin=True)) as census_join, \
                patch.object(subject, 'inspect_selected_final', predicate('selected_final')) as final_inspect, \
                patch.object(subject, 'join_selected_final', return_value=dict(MockSelectedFinalJoin=True)) as final_join, \
                patch.object(subject, 'inspect_selected_image', predicate('selected_image')) as image_inspect, \
                patch.object(subject, 'join_selected_image', return_value=dict(MockSelectedImageJoin=True)) as image_join, \
                patch.object(subject, 'inspect_original_images', predicate('original_images')) as original_inspect, \
                patch.object(subject, 'join_original_images', return_value=dict(MockOriginalImageJoin=True)) as original_join, \
                patch.object(subject, 'join_selected_controls', return_value=dict(MockSelectedControlJoin=True)) as control_join, \
                patch.object(subject, 'inspect_private_controls', side_effect=inspect_private) as private_inspect:
            result = subject.inspect_corpus(suite, dict(links=NS(immutable_reader=reader)), NS(immutable_text=Mock()),
                inherited, leaves, leaves['slim'], m.c, m.w, m.e, m.s, m.sc, m.tools, m.roles, m.facts, union(m), m.p, m.fw, m.aux,
                m.sf, m.si, m.oi, m.controls, output)
        self.assertEqual(len(calls), 1); self.assertEqual(len(images), 18); self.assertFalse(active)
        self.assertEqual(len(order), 15)
        self.assertEqual(order[-7:], ['auxiliary', 'census', 'selected_final', 'selected_image', 'original_images', 'control_facts', 'private_controls'])
        for name in inspector_names: self.assertEqual(leaves[name].inspect.call_count, 1)
        selected_call = leaves['selected'].inspect.call_args.args
        self.assertIs(selected_call[3], core)
        self.assertIs(selected_call[4], helpers['selected_utils'])
        self.assertIs(selected_call[5], helpers['selected_policy'])
        self.assertIs(selected_call[7], helpers['utils'])
        compile_call = leaves['selected_compile'].inspect.call_args
        self.assertIs(compile_call.args[0], m.sc)
        self.assertIs(leaves['compile'].inspect.call_args.kwargs['slim_ir'], leaves['slim'])
        self.assertIs(compile_call.kwargs['slim_ir'], leaves['slim'])
        self.assertIs(compile_call.kwargs['selected'], leaves['selected'])
        self.assertIs(compile_call.kwargs['utils'], helpers['selected_utils'])
        self.assertIs(compile_call.kwargs['native'], helpers['native'])
        self.assertIs(compile_call.kwargs['transport'], helpers['transport'])
        self.assertIs(compile_call.kwargs['undefined'], undefined)
        helpers['selected_imports'].suite_type.assert_called_once_with(object)
        declaration_call = leaves['declarations'].inspect.call_args.args
        self.assertIs(declaration_call[0], m.p['Declaration'])
        self.assertIs(declaration_call[-1], m.p['Absence'])
        self.assertIs(declaration_call[-2], m.p['Authority'])
        self.assertEqual(declaration_call[2], {name: helpers['declaration_' + name] for name in DECLARATIONS.HELPERS})
        provider_call = leaves['providers'].inspect.call_args.args
        self.assertIs(provider_call[0], m.p['Provider']); self.assertIs(provider_call[3], leaves['declarations'])
        self.assertIs(provider_call[-1], m.p['Authority'])
        self.assertEqual(provider_call[2], dict({name: helpers['provider_' + name] for name in PROVIDERS.HELPERS},
            **{name: helpers['declaration_' + name] for name in ('abi', 'native', 'transport')}))
        final_call = leaves['final_worker'].inspect.call_args
        self.assertIs(final_call.args[0], m.fw)
        self.assertIs(final_call.args[1], suite.watch.read)
        for name in ('controls', 'utils', 'policy', 'workers', 'archive_parser', 'archive_base'):
            self.assertIs(final_call.kwargs[name], helpers['provider_' + name])
        self.assertIs(final_call.kwargs['transport'], helpers['declaration_transport'])
        auxiliary_call = leaves['auxiliary'].inspect.call_args
        self.assertIs(auxiliary_call.args[0], m.aux)
        self.assertIs(auxiliary_call.args[1], suite.watch.read)
        self.assertEqual(auxiliary_call.kwargs, dict(census=helpers['auxiliary_census'],
            collector=helpers['auxiliary_collector'], selected=helpers['auxiliary_selected']))
        census_call = leaves['census'].inspect.call_args
        self.assertIs(census_call.args[0], m.aux['Authority']['CensusInputs'])
        self.assertIs(census_call.args[1], suite.watch.read)
        self.assertIs(census_call.args[2], core)
        self.assertEqual(census_call.args[3], {name: helpers['census_' + name]
            for name in LEAVES['census'].HELPERS if name not in ('ordinary', 'cm0')})
        self.assertIs(census_call.args[4], m.aux['Authority']['CensusAuthority'])
        self.assertFalse(census_call.kwargs)
        census_join.assert_called_once_with(m.aux, m.originalfacts, m.p, m.pf, m.auxfacts, leaves)
        final_inspect.assert_called_once_with(m.sf, suite.watch.read, core, leaves, helpers)
        final_join.assert_called_once_with(m.sf, m.sffacts, m.p, m.aux, m.fw, leaves)
        image_inspect.assert_called_once_with(m.si, suite.watch.read, core, m.facts, m.sffacts, leaves, helpers, m.pf)
        image_join.assert_called_once_with(m.si, m.sifacts, m.p, m.sf, m.sffacts, m.facts, m.fw, leaves,
            m.pf, subject.composition_tools(m.s, m.p))
        original_inspect.assert_called_once_with(m.oi, suite.watch.read, core, leaves, helpers)
        original_join.assert_called_once_with(m.oi, m.oifacts, m.p, m.sf, m.originalfacts, m.fw, leaves)
        control_call = leaves['control_facts'].inspect.call_args
        self.assertIs(control_call.args[0], m.controls)
        self.assertIs(control_call.args[1], suite.watch.read)
        self.assertIs(control_call.args[2], core)
        self.assertEqual(control_call.kwargs, dict(helpers=dict(
            {name: helpers['control_' + name] for name in LEAVES['control_facts'].HELPERS},
            selected=helpers['auxiliary_selected']), slim=leaves['slim']))
        control_join.assert_called_once_with(m.controls, m.controlfacts, m.aux, m.p, m.s, m.oi, m.oifacts, leaves)
        private_inspect.assert_called_once_with(suite, core, graph, helpers, leaves, m.sf, m.sffacts, output)
        self.assertEqual(len(result), 30)
        self.assertEqual(result[8:11], (m.df, m.pf, dict(MockProvenanceJoin=True)))
        self.assertEqual(result[11:13], (m.fwfacts, dict(MockFinalJoin=True)))
        self.assertEqual(result[13:15], (m.auxfacts, dict(MockAuxiliaryJoin=True)))
        self.assertEqual(result[15:17], (m.originalfacts, dict(MockOriginalCensusJoin=True)))
        self.assertEqual(result[17:19], (m.sffacts, dict(MockSelectedFinalJoin=True)))
        self.assertEqual(result[19:21], (m.sifacts, dict(MockSelectedImageJoin=True)))
        self.assertEqual(result[21:23], (m.oifacts, dict(MockOriginalImageJoin=True)))
        self.assertEqual(result[23:25], (m.controlfacts, dict(MockSelectedControlJoin=True)))
        self.assertEqual(result[25:29], private_result)
        self.assertEqual(result[-1], graph.executed)

    def test_all_five_complete_compile_facts_real_parsers_and_cohorts(self):
        m = with_compile(fixture()); before = encoded([m.s, m.sc, m.scp])
        joined = subject.join_selected_compiles(m.s, m.sc, m.scp, LEAVES, m.tools, LEAVES['slim'])
        self.assertEqual(before, encoded([m.s, m.sc, m.scp]))
        self.assertEqual([len(row['Dependencies']) for row in joined['Compilations']], [38, 39, 36, 11, 11])
        self.assertEqual(sum(len(row['Dependencies']) for row in joined['Compilations']), 135)
        self.assertEqual([len(row['Inputs']) for row in joined['Cohorts']], [3, 1, 1])
        for key in ('SelectedDependenciesRecomputed', 'SelectedSlimIRRecomputed', 'SelectedIRImportListsRecomputed'):
            self.assertIs(joined[key], True)
        self.assertEqual(m.compile_fixture.slim.inspect.call_count, 5)
        self.assertEqual(m.compile_fixture.undefined.call_count, 5)
        self.assertEqual(m.compile_fixture.native_helpers.require_compile_dependencies.call_count, 5)
        records = union(m)
        self.assertTrue({row['Path'] for row in m.sc['Files']} <= {row['Path'] for row in records})
        self.assertEqual(len(records), len({row['Path'] for row in records}))
        self.assertTrue(any(row['Path'].endswith('stress.gcno') for row in records))
        self.assertEqual(joined['Compilations'][3]['IRImports']['Imports'], [])
        self.assertEqual(joined['Compilations'][4]['IRImports']['Imports'], ['__gcov_exit', '__gcov_init', '__gcov_merge_add'])

    def test_all_five_compile_join_rejects_own_role_inventory_slim_and_import_drift(self):
        m = with_compile(fixture())
        for ordinal in range(5):
            for label in ('source', 'object', 'flags', 'discovery', 'dependencies', 'slim-object', 'slim-readelf', 'slim-sections',
                          'normalization-file', 'normalization-count', 'normalization-target', 'import-object', 'import-plugin',
                          'import-transcript', 'imports', 'coverage', 'indices', 'key-bool'):
                proof = copy.deepcopy(m.scp); row = proof['Results'][ordinal]
                if label in ('source', 'object'): row[label.title()]['Sha256'] = '0' * 64
                elif label == 'flags': row['CompileFlags'].append('-Dforeign')
                elif label == 'discovery': row['DiscoveryDependencies'].pop()
                elif label == 'dependencies': row['CompileDependencies'][0]['Sha256'] = '0' * 64
                elif label == 'slim-object': row['SlimIR']['ObjectSha256'] = '0' * 64
                elif label == 'slim-readelf': row['SlimIR']['ReadelfSha256'] = '0' * 64
                elif label == 'slim-sections': row['SlimIR']['Sections'].pop()
                elif label == 'normalization-file': row['DependencyNormalization'][0]['DependencyFile']['Sha256'] = '0' * 64
                elif label == 'normalization-count': row['DependencyNormalization'][0]['RawPrerequisiteVisits'] = True
                elif label == 'normalization-target': row['DependencyNormalization'][0]['Spellings'][0]['Canonical'] += '.foreign'
                elif label == 'import-object': row['IRImports']['Object'] += '.foreign'
                elif label == 'import-plugin': row['IRImports']['Plugin'] += '.foreign'
                elif label == 'import-transcript': row['IRImports']['RawNmSha256'] = '0' * 64
                elif label == 'imports': row['IRImports']['Imports'].append('foreign_import')
                elif label == 'coverage': row['CoverageNotes'] = None if ordinal == 4 else dict(Path='foreign', Sha256='0' * 64)
                elif label == 'indices': row['CommandIndices'][0] = True
                else: row['TemplateIndex'] = True
                self.reject(lambda: subject.join_selected_compiles(m.s, m.sc, proof, LEAVES, m.tools, LEAVES['slim']), '%d/%s' % (ordinal, label))

    def test_complete_compile_counts_phases_nonclaims_and_same_plan_required(self):
        m = with_compile(fixture())
        counts = ('Compilations', 'DependencyFiles', 'DependencyMemberships', 'ReadelfInspections', 'ImportLists',
                  'RetainedCommandsBound', 'BoundCoverageNotes', 'NativeCommandsExecuted', 'RequiredCellsSatisfied')
        phases = ('FreshCompileDependenciesRecomputed', 'FreshSlimContainersRecomputed', 'FreshFiveIRImportListsRecomputed',
                  'SelectedConsumedHeadersJoined', 'PairedConsumedHeadersJoined')
        for key in (*counts, *phases, *LEAVES['selected_compile'].NONCLAIMS, 'Scope', 'Results', 'UnresolvedAttribution'):
            proof = copy.deepcopy(m.scp)
            if key in counts: proof[key] = True if proof[key] == 0 else proof[key] + 1
            elif key in phases: proof[key] = 1
            elif key == 'Results': proof[key].reverse()
            elif key == 'Scope': proof[key] = 'foreign'
            elif key == 'UnresolvedAttribution': proof[key] = ['unresolved']
            else: proof[key] = 0
            self.reject(lambda: subject.join_selected_compiles(m.s, m.sc, proof, LEAVES, m.tools, LEAVES['slim']), 'compile proof/' + key)
        for label in ('authority', 'compile-order', 'catalog-hash', 'required-headers', 'tool'):
            plan = copy.deepcopy(m.sc)
            if label == 'authority': plan['Authority']['Root'] += '-foreign'
            elif label == 'compile-order': plan['Compilations'].reverse()
            elif label == 'catalog-hash': plan['Files'][-1]['Sha256'] = '0' * 64
            elif label == 'required-headers': plan['Compilations'][0]['RequiredPaths'].clear()
            else: plan['Tools']['gcc']['Sha256'] = '0' * 64
            self.reject(lambda: subject.join_selected_compiles(m.s, plan, m.scp, LEAVES, m.tools, LEAVES['slim']), label)

    def test_compile_catalog_union_rejects_conflicting_shared_bytes_and_case_alias(self):
        m = with_compile(fixture())
        for label in ('hash', 'case', 'relative'):
            plan = copy.deepcopy(m.sc); extra = copy.deepcopy(plan['Files'][0])
            if label == 'hash': extra['Sha256'] = '0' * 64
            elif label == 'case': extra['Path'] = extra['Path'].upper()
            else: extra['Path'] = 'relative.gcno'
            plan['Files'].append(extra)
            self.reject(lambda: subject.input_union(m.c, m.w, m.e, LEAVES['compile'], m.s, plan), 'new catalog/' + label)

    def test_terminal_recomputes_complete_compile_join_and_closure(self):
        baseline = terminal(fixture())
        for label in ('missing-result', 'imports', 'dependencies', 'slim', 'flag', 'cohort', 'copy', 'hash-closure'):
            m = copy.deepcopy(baseline)
            if label == 'missing-result': m.report['SelectedCompileFacts']['Results'].pop()
            elif label == 'imports': m.report['SelectedCompileFacts']['Results'][0]['IRImports']['Imports'].append('foreign')
            elif label == 'dependencies': m.report['SelectedCompileJoin']['SelectedDependenciesRecomputed'] = False
            elif label == 'slim': m.report['SelectedCompileFacts']['Results'][4]['SlimIR']['ReadelfSha256'] = '0' * 64
            elif label == 'flag': m.report['SelectedSlimIRRecomputed'] = False
            elif label == 'cohort': m.report['SelectedJoin']['Cohorts'][0]['Inputs'].reverse()
            elif label == 'copy': m.report['InputCopies'][0]['Captured'] += '.foreign'
            else:
                path = m.sc['Compilations'][0]['Dependencies'][0]['Path']
                del m.report['ExperimentAdmission']['InputHashes'][path]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'complete terminal/' + label)

    def test_provenance_planners_real_joins_and_eight_tool_union_without_byte_inspection(self):
        with patch.object(DECLARATIONS, 'inspect', side_effect=AssertionError('declaration inspector explicitly mocked')), \
                patch.object(PROVIDERS, 'inspect', side_effect=AssertionError('provider inspector explicitly mocked')):
            m = with_compile(fixture(), provenance=True)
        before = encoded([m.p, m.df, m.pf, m.s, m.scp, m.sp, m.roles, m.facts])
        self.assertEqual(provenance_join(m), m.pj)
        self.assertEqual(before, encoded([m.p, m.df, m.pf, m.s, m.scp, m.sp, m.roles, m.facts]))
        self.assertEqual(set(m.p), {'Authority', 'Declaration', 'Provider', 'Absence'})
        self.assertEqual(len(m.p['Declaration']['ProjectSources']), 21)
        self.assertEqual(m.p['Authority']['NativeSources'], m.s['Authority']['Native']['Sources'])
        self.assertEqual(m.p['Authority']['SourceRoot'], str(m.seed))
        self.assertTrue(m.pj['DeclarationFactsJoined']); self.assertTrue(m.pj['SelectedProviderProvenanceJoined'])
        tools = subject.composition_tools(m.s, m.p)
        self.assertEqual(set(tools), {'gcc', 'readelf', 'objdump', 'nm', 'lto1', 'as', 'plugin', 'ar'})
        records = union(m); by_path = {row['Path']: row['Sha256'] for row in records}
        for row in subject.provenance_records(m.p, LEAVES): self.assertEqual(by_path[row['Path']], row['Sha256'])
        calls, writes = [], []
        def read(path, digest): calls.append((str(path), digest)); return m.raw[path]
        copies = subject.copy_inputs(records, tools, read, NS(path=SYNTHETIC / 'copy-output', put=lambda name, raw: writes.append((name, raw))))
        self.assertEqual(calls, [(row['Path'], row['Sha256']) for row in records])
        self.assertEqual(len(copies), len(writes)); self.assertEqual(len(copies), len(records) - 8)
        self.assertFalse({row['Original'] for row in copies} & {row['Path'] for row in tools.values()})

    def test_all_29_provenance_journals_require_closed_schema_literal_errors_and_finite_seconds(self):
        m = with_compile(fixture(), provenance=True)
        inputs = dict(Declaration=dict(Probes=[dict(Commands=copy.deepcopy(row['Commands'])) for row in m.p['Declaration']['Probes']]),
            Provider=dict(Commands=copy.deepcopy(m.p['Provider']['Commands'])))
        journals = [row for probe in inputs['Declaration']['Probes'] for row in probe['Commands']]
        journals += list(inputs['Provider']['Commands'].values())
        self.assertEqual(len(journals), 29)
        for ordinal, row in enumerate(journals):
            original = copy.deepcopy(row['Command'])
            for valid in ('absent', 'empty'):
                row['Command'] = copy.deepcopy(original)
                if valid == 'empty': row['Command']['JournalErrors'] = []
                subject.provenance_commands(inputs, LEAVES['selected'])
            for key, invalids in (('JournalErrors', (None, False, 0, '', {}, ['error'])),
                                  ('Seconds', (True, None, '', -1, float('inf'), float('nan')))):
                for invalid in invalids:
                    row['Command'] = copy.deepcopy(original); row['Command'][key] = invalid
                    self.reject(lambda: subject.provenance_commands(inputs, LEAVES['selected']),
                        '%d/%s/%r' % (ordinal, key, invalid))
            for label in ('extra-key', 'missing-key', 'argv-null'):
                row['Command'] = copy.deepcopy(original)
                if label == 'extra-key': row['Command']['Foreign'] = True
                elif label == 'missing-key': del row['Command']['Seconds']
                else: row['Command']['Argv'].append('bad\0arg')
                self.reject(lambda: subject.provenance_commands(inputs, LEAVES['selected']), '%d/%s' % (ordinal, label))
            row['Command'] = original
        for label in ('declaration-order', 'provider-order'):
            altered = copy.deepcopy(inputs)
            if label == 'declaration-order': altered['Declaration']['Probes'][0]['Commands'][0]['Index'] = 1
            else: altered['Provider']['Commands']['33']['Index'] = 34
            self.reject(lambda: subject.provenance_commands(altered, LEAVES['selected']), label)

    def test_provenance_authority_source_absence_and_shared_tool_joins_reject_drift(self):
        baseline = with_compile(fixture(), provenance=True)
        labels = ('input-keys', 'authority-keys', 'native-cohort', 'native-root', 'native-receipt', 'native-manifest',
            'shared-count', 'shared-keys', 'policy-root', 'source-root', 'project-common', 'project-selected',
            'declaration-tool', 'provider-tool', 'plugin', 'ar-alias', 'receipt-role', 'manifest-role',
            'absence-missing', 'absence-false', 'absence-foreign-object')
        for label in labels:
            m = NS(**vars(baseline)); m.p = copy.deepcopy(baseline.p)
            p, authority = m.p, m.p['Authority']
            if label == 'input-keys': p['Foreign'] = None
            elif label == 'authority-keys': authority['Foreign'] = None
            elif label == 'native-cohort': authority['NativeSources'][0]['SourceSha256'] = '0' * 64
            elif label == 'native-root': authority['NativeAuthority']['Root'] += '-foreign'
            elif label == 'native-receipt': authority['NativeAuthority']['ReceiptSha256'] = '0' * 64
            elif label == 'native-manifest': authority['NativeAuthority']['ManifestSha256'] = '0' * 64
            elif label == 'shared-count': authority['Shared']['CaptureGroups']['Native']['CommandsReconstructed'] = 65
            elif label == 'shared-keys': del authority['Shared']['SourceInventorySha256']
            elif label == 'policy-root': authority['PolicyAuthority']['Build'] += '-foreign'
            elif label == 'source-root': authority['SourceRoot'] += '-foreign'
            elif label == 'project-common': p['Declaration']['ProjectSources'][subject.COMMON[0]]['Sha256'] = '0' * 64
            elif label == 'project-selected': p['Provider']['ProjectSources'][PROVIDERS.SELECTED[0]]['Sha256'] = '0' * 64
            elif label == 'declaration-tool': p['Declaration']['Tools']['gcc']['Sha256'] = '0' * 64
            elif label == 'provider-tool': p['Provider']['Tools']['nm']['Sha256'] = '0' * 64
            elif label == 'plugin': p['Provider']['Plugin']['Sha256'] = '0' * 64
            elif label == 'ar-alias':
                p['Provider']['Tools']['ar'] = copy.deepcopy(p['Provider']['Tools']['nm'])
                authority['ProviderTools']['ar'] = copy.deepcopy(p['Provider']['Tools']['ar'])
            elif label == 'receipt-role': authority['Declaration']['ReceiptSha256'] = '0' * 64
            elif label == 'manifest-role': authority['Declaration']['ArtifactsSha256'] = '0' * 64
            elif label == 'absence-missing': p['Absence'].pop()
            elif label == 'absence-false': p['Absence'][0]['Absent'] = False
            else: p['Absence'][0]['Object'] += '.foreign'
            self.reject(lambda: provenance_join(m), label)

    def test_provenance_literal_counts_nonclaims_and_fresh_role_results_reject_drift(self):
        baseline = with_compile(fixture(), provenance=True)
        for attribute, leaf, counts in (
            ('df', DECLARATIONS, ('ProbesInspected', 'DependencyFilesInspected', 'CommandsAuthenticated', 'SlimContainersInspected',
                'CPPDeclarationsInspected', 'ProviderDeclarationsInspected', 'FixedSourcePinsChecked', 'RetainedProbeAccepts', 'RetainedProbeRejects', 'RequiredCellsSatisfied')),
            ('pf', PROVIDERS, ('ProvidersInspected', 'ProviderDependencyFilesInspected', 'ProviderCommandsAuthenticated',
                'ArchiveFinalCommandsAuthenticated', 'ProviderSlimContainersInspected', 'PublicFunctions', 'CohortObjects', 'FixedSourcePinsChecked', 'RequiredCellsSatisfied'))):
            for name in (*counts, *leaf.NOCLAIMS, 'Scope', 'SourceJoin'):
                m = NS(**vars(baseline)); proof = copy.deepcopy(getattr(m, attribute)); setattr(m, attribute, proof)
                proof[name] = True if name in leaf.NOCLAIMS else 'foreign' if name == 'Scope' else {} if name == 'SourceJoin' else False
                self.reject(lambda: provenance_join(m), attribute + '/' + name)
        for index in range(5):
            for key in ('Source', 'Object', 'DiscoveryDependencies', 'CompileDependencies', 'Classification'):
                m = NS(**vars(baseline)); m.df = copy.deepcopy(baseline.df)
                m.df['Results'][index][key] = [] if 'Dependencies' in key else dict(Foreign=True)
                self.reject(lambda: provenance_join(m), 'probe%d/%s' % (index, key))
        for index in range(3):
            for key in ('Source', 'Object', 'CompileFlags', 'DiscoveryDependencies', 'CompileDependencies', 'SlimIR', 'IRDefinitions', 'Role', 'TemplateIndex'):
                m = NS(**vars(baseline)); m.pf = copy.deepcopy(baseline.pf)
                m.pf['Results'][index][key] = 'foreign' if key == 'Role' else False if key == 'TemplateIndex' else [] if key.endswith(('Dependencies', 'Flags', 'Definitions')) else dict(Foreign=True)
                self.reject(lambda: provenance_join(m), 'provider%d/%s' % (index, key))
        for key in ('SourceInspection', 'IRDefinitionSurface', 'ArchivePayloads', 'FinalWpaInputs', 'ExtractionRows', 'FinalConsumedInputs', 'Final', 'LinkMap', 'DependencyCounts'):
            m = NS(**vars(baseline)); m.pf = copy.deepcopy(baseline.pf); m.pf[key] = dict(Foreign=True)
            self.reject(lambda: provenance_join(m), 'provider/' + key)

    def test_provenance_union_and_terminal_refreshed_expectations_reject_drift(self):
        baseline = terminal(fixture())
        for label in ('hash', 'case', 'relative', 'no-leaves'):
            p = copy.deepcopy(baseline.p)
            extra = copy.deepcopy(p['Declaration']['BundleFiles'][0])
            if label == 'hash': extra['Sha256'] = '0' * 64
            elif label == 'case': extra['Path'] = extra['Path'].upper()
            elif label == 'relative': extra['Path'] = 'relative-provenance.json'
            p['Declaration']['BundleFiles'].append(extra)
            self.reject(lambda: subject.input_union(baseline.c, baseline.w, baseline.e, LEAVES['compile'], baseline.s, baseline.sc,
                provenance=p, leaves=None if label == 'no-leaves' else LEAVES), 'provenance union/' + label)
        for label in ('probe-source', 'provider-slim', 'absence', 'native-authority', 'policy-authority', 'join', 'count', 'phase', 'ar-copy', 'closure'):
            m = NS(**vars(baseline)); m.report = copy.deepcopy(baseline.report)
            if label == 'probe-source': m.report['DeclarationFacts']['Results'][0]['Source']['Sha256'] = '0' * 64
            elif label == 'provider-slim': m.report['ProviderFacts']['Results'][0]['SlimIR']['ObjectSha256'] = '0' * 64
            elif label == 'absence': m.report['ProvenanceInputs']['Absence'][0]['Absent'] = False
            elif label == 'native-authority': m.report['ProvenanceInputs']['Authority']['NativeAuthority']['ReceiptSha256'] = '0' * 64
            elif label == 'policy-authority': m.report['ProvenanceInputs']['Authority']['PolicyAuthority']['Build'] += '.foreign'
            elif label == 'join': m.report['ProvenanceJoin']['DeclarationFactsJoined'] = False
            elif label == 'count': m.report['RetainedJournalsInspected'] = 91
            elif label == 'phase': m.report['SelectedProviderProvenanceJoined'] = False
            elif label == 'ar-copy':
                ar = baseline.p['Provider']['Tools']['ar']; m.report['InputCopies'].append(dict(Original=ar['Path'], Captured='foreign', Sha256=ar['Sha256']))
            else: del m.report['ExperimentAdmission']['InputHashes'][baseline.p['Declaration']['BundleFiles'][0]['Path']]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'provenance terminal/' + label)

    def test_close_provenance_rechecks_real_negative_absence_and_distinct_provider_roles(self):
        m = with_compile(fixture(), provenance=True); pp = m.p['Provider']
        records = [*pp['NativeObjects'], pp['OriginalArchive'], pp['SelectedArchive'], *pp['SelectedMembers'],
            pp['Final'], pp['LinkMap'], pp['WpaArguments'], pp['WpaResponse']]
        for row in pp['Plans']: records += [row['Object'], *row['DependencyFiles']]
        identities = {Path(row['Path']): NS(st_dev=3, st_ino=index + 1) for index, row in enumerate(records)}
        original_stat = Path.stat
        def stat(path, *args, **kwargs): return identities[path] if path in identities else original_stat(path, *args, **kwargs)
        for ordinal in range(4):
            root = OUTPUT_DIR / ('filesystem/provenance-absence-%d' % ordinal); root.mkdir(parents=True, exist_ok=False)
            (root / 'artifacts.json').write_bytes(b'{}')
            bundle = dict(Root=root, Artifacts={}, Result=dict(Synthetic=True))
            absence = [dict(Name=name, Object=str(root / 'abi' / (Path(name).stem.replace('_', '-') + '.o')), Absent=True)
                for name in DECLARATIONS.PROBES[2:]]
            state = dict(Bundle=bundle, Inputs=dict(Provider=pp, Absence=absence))
            api = NS(checked_path=Path, files_under=lambda path: {value.relative_to(path).as_posix(): None for value in path.rglob('*') if value.is_file()})
            suite, replay = NS(api=api, watch=NS()), NS(require_physical_closure=Mock())
            if ordinal:
                victim = Path(absence[ordinal - 1]['Object']); victim.parent.mkdir(); victim.write_bytes(b'retained unexpected negative object')
            with patch.object(Path, 'stat', stat):
                if ordinal: self.reject(lambda: subject.close_provenance(state, suite, replay, LEAVES), 'negative object present/%d' % ordinal)
                else: subject.close_provenance(state, suite, replay, LEAVES)
            replay.require_physical_closure.assert_called_once_with(bundle['Result'], suite.watch)
        identities[Path(records[-1]['Path'])] = identities[Path(records[0]['Path'])]
        with patch.object(Path, 'stat', stat):
            self.reject(lambda: PROVIDERS.require_distinct_outputs(pp, Path), 'provider physical role alias')

    def test_single_constructor_and_reviewed_owned_output_delegation(self):
        tree = ast.parse(INPUTS[CALLER])
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        prepare_calls = [node for node in ast.walk(functions['prepare']) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Attribute) and node.func.attr == 'prepare']
        self.assertEqual(len(prepare_calls), 1)
        self.assertEqual(prepare_calls[0].func.value.id, 'inherited')
        output_calls = [node for node in ast.walk(functions['run']) if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and node.func.attr in ('Output', 'OwnedOutput')]
        self.assertEqual(len(output_calls), 1); self.assertEqual(output_calls[0].func.attr, 'OwnedOutput')
        self.assertEqual(output_calls[0].keywords[0].arg, 'phases')
        self.assertEqual(sha(INPUTS[HERE / subject.OUTPUT[0]]), subject.OUTPUT[1])
        self.assertNotIn('test_selected_experiments.py', INPUTS[CALLER].decode('ascii'))
        prepare_return = [node for node in ast.walk(functions['prepare']) if isinstance(node, ast.Return)]
        self.assertEqual(len(prepare_return), 1); self.assertEqual(len(prepare_return[0].value.elts), 20)
        self.assertEqual(prepare_return[0].value.elts[-1].id, 'selected_controls')
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute): continue
            if node.func.attr in ('prepare', 'run') and isinstance(node.func.value, ast.Name):
                self.assertNotIn(node.func.value.id, ('declarations', 'providers', 'output_module'))
        arguments = []
        for node in ast.walk(functions['main']):
            if isinstance(node, ast.Tuple) and all(isinstance(value, ast.Constant) and isinstance(value.value, str) for value in node.elts):
                values = [value.value for value in node.elts]
                if 'native-build' in values: arguments = values
        self.assertEqual(len(arguments), 28)
        self.assertEqual({name for name in arguments if name.startswith('declarations-')},
            {'declarations-build', 'declarations-receipt-sha256', 'declarations-artifacts-sha256'})

    def test_final_worker_join_uses_same_provider_compile_tools_and_union(self):
        m = with_compile(fixture(), provenance=True)
        joined = final_join(m)
        self.assertIs(joined['FinalWorkerInputsJoined'], True)
        self.assertEqual(joined['RequiredCellsSatisfied'], 0)
        self.assertEqual(joined['ArchiveInputs'], m.pf['FinalWpaInputs']['Inputs'])
        self.assertEqual(joined['Final'], m.pf['Final'])
        by_path = {item['Path']: item['Sha256'] for item in union(m)}
        for item in LEAVES['final_worker'].records(m.fw):
            self.assertEqual(by_path[item['Path']], item['Sha256'])

    def test_final_worker_join_rejects_independent_provider_and_tool_drift(self):
        baseline = with_compile(fixture(), provenance=True)
        for label in ('provider-root', 'artifact-catalog', 'native-authority', 'native-objects', 'original-archive',
                'members', 'final', 'map', 'ordinary', 'ordinary-output', 'command', 'streams', 'argv',
                'consumed', 'compile', 'wpa', 'response', 'fresh-wpa', 'gcc', 'lto1', 'as'):
            m = copy.deepcopy(baseline)
            pp = m.p['Provider']
            if label == 'provider-root': m.p['Authority']['PolicyAuthority']['Build'] += '-foreign'
            elif label == 'artifact-catalog': m.s['Authority']['Artifacts']['foreign.bin'] = '0' * 64
            elif label == 'native-authority': m.s['Authority']['Native']['CapturedCompiler'] += '-foreign'
            elif label == 'native-objects': pp['NativeObjects'][0]['Sha256'] = '0' * 64
            elif label == 'original-archive': pp['OriginalArchive']['Sha256'] = '0' * 64
            elif label == 'members': pp['SelectedMembers'][0]['Sha256'] = '0' * 64
            elif label == 'final': pp['Final']['Sha256'] = '0' * 64
            elif label == 'map': pp['LinkMap']['Sha256'] = '0' * 64
            elif label == 'ordinary': pp['OriginalLinkCommand']['Argv'].append('-foreign')
            elif label == 'ordinary-output': pp['OriginalFinal'] += '-foreign'
            elif label == 'command': pp['Commands']['34']['Command']['Label'] = 'foreign'
            elif label == 'streams': pp['Commands']['34']['Files']['Stderr']['Sha256'] = '0' * 64
            elif label == 'argv': pp['FinalArgv'].append('-foreign')
            elif label == 'consumed': pp['FinalConsumedInputs'][0]['Sha256'] = '0' * 64
            elif label == 'compile': m.sc['Compilations'][0]['Object']['Sha256'] = '0' * 64
            elif label == 'wpa': pp['WpaArguments']['Sha256'] = '0' * 64
            elif label == 'response': pp['WpaResponse']['Sha256'] = '0' * 64
            elif label == 'fresh-wpa': m.pf['FinalWpaInputs']['Inputs'][0]['Sha256'] = '0' * 64
            else: m.tools[label]['Sha256'] = '0' * 64
            self.reject(lambda: final_join(m), 'final independent join/' + label)

    def test_final_worker_terminal_rejoins_after_expected_evidence_is_refreshed(self):
        baseline = terminal(fixture())
        require(baseline)
        for label in ('phase', 'count', 'nonclaim', 'provider-wpa', 'compile-object', 'tool', 'join', 'copy'):
            m = copy.deepcopy(baseline)
            if label == 'phase': m.report['FinalWorkerFacts']['FinalWorkerInputsJoined'] = 1
            elif label == 'count': m.report['FinalWorkerFacts']['FinalWorkerChains'] = True
            elif label == 'nonclaim': m.report['FinalWorkerFacts']['Qualification'] = True
            elif label == 'provider-wpa': m.report['ProviderFacts']['FinalWpaInputs']['Inputs'].reverse()
            elif label == 'compile-object': m.report['FinalWorkerInputs']['SelectedObjects'][0]['Sha256'] = '0' * 64
            elif label == 'tool': m.report['FinalWorkerInputs']['Workers']['lto1']['Sha256'] = '0' * 64
            elif label == 'join': m.report['FinalWorkerJoin']['Machine']['Sha256'] = '0' * 64
            else:
                machine = m.report['FinalWorkerInputs']['Saved']['.ltrans0.ltrans.o']['Path']
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != machine]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal final/' + label)

    def test_auxiliary_join_and_union_do_not_credit_link_causes(self):
        m = with_auxiliary(with_compile(fixture(), provenance=True))
        before = encoded([m.aux, m.auxfacts, m.p, m.s, m.fw, m.fwfacts])
        result = subject.join_auxiliary(m.aux, m.auxfacts, m.p, m.s, m.fw, m.fwfacts, LEAVES)
        self.assertIs(result['AuxiliaryCorpusAuthenticated'], True)
        self.assertEqual(result['JournalsAuthenticated'], 32)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        by_path = {row['Path']: row['Sha256'] for row in union(m)}
        for row in LEAVES['auxiliary'].records(m.aux, census=LEAVES['census']):
            self.assertEqual(by_path[row['Path']], row['Sha256'])
        self.assertEqual(before, encoded([m.aux, m.auxfacts, m.p, m.s, m.fw, m.fwfacts]))

    def test_auxiliary_independent_authorities_routes_members_and_tools(self):
        baseline = with_auxiliary(with_compile(fixture(), provenance=True))
        cases = ('source-root', 'source-catalog', 'native', 'policy', 'collector', 'selected-final',
            'original-objects', 'original-archive', 'nm', 'objdump', 'plugin', 'control-native', 'control-policy',
            'route-inputs', 'route-final', 'route-map', 'route-argv', 'route-delta', 'route-ordinary',
            'archive', 'archive-evidence', 'member-offset', 'member-hash', 'handler-member', 'handler-kind',
            'boot-member', 'boot-version', 'command-tool', 'tool-hash', 'command-plugin', 'plugin-hash')
        for label in cases:
            m = copy.deepcopy(baseline)
            a = m.aux['Authority']; cp, ca, control = a['CensusInputs'], a['CensusAuthority'], a['LinkControls']['Report']
            if label == 'source-root': cp['SourceRoot'] += '-foreign'
            elif label == 'source-catalog': next(iter(cp['ProjectSources'].values()))['Sha256'] = '0' * 64
            elif label == 'native': ca['Captures']['Native']['ReceiptSha256'] = '0' * 64
            elif label == 'policy': ca['Policy']['Build'] += '-foreign'
            elif label == 'collector': ca['Collector']['ReceiptSha256'] = '0' * 64
            elif label == 'selected-final': cp['SelectedFinal']['Sha256'] = '0' * 64
            elif label == 'original-objects': cp['OriginalObjects'].reverse()
            elif label == 'original-archive': cp['OriginalArchive']['Sha256'] = '0' * 64
            elif label in ('nm', 'objdump'): cp['Tools'][label]['Sha256'] = '0' * 64
            elif label == 'plugin': cp['Plugin']['Sha256'] = '0' * 64
            elif label == 'control-native': control['NativeAuthority']['ReceiptSha256'] = '0' * 64
            elif label == 'control-policy': control['PolicyAuthority']['ArtifactsSha256'] = '0' * 64
            elif label == 'route-inputs': control['Route']['Inputs'].reverse()
            elif label == 'route-final': control['Route']['CapturedFinal']['Sha256'] = '0' * 64
            elif label == 'route-map': control['Route']['CapturedMap']['Sha256'] = '0' * 64
            elif label == 'route-argv': control['Route']['OriginalArgv'] += ['-v']
            elif label == 'route-delta': control['Route']['DiagnosticDelta'][0]['Count'] = 2
            elif label == 'route-ordinary': control['Route']['NativeOrdinaryArgv'] += ['foreign']
            elif label == 'archive': control['SelectedArchiveAuthority']['Archive']['Sha256'] = '0' * 64
            elif label == 'archive-evidence': control['SelectedArchiveAuthority']['Evidence']['foreign'] = True
            elif label == 'member-offset': control['SelectedArchiveAuthority']['Members'][0]['DataOffset'] += 2
            elif label == 'member-hash': control['SelectedArchiveAuthority']['Members'][0]['Sha256'] = '0' * 64
            elif label == 'handler-member': control['SelectedHandlerAuthority']['Member']['Ordinal'] = 4
            elif label == 'handler-kind': control['SelectedHandlerAuthority']['StrongDefinitions'][0]['Kind'] = 'W'
            elif label == 'boot-member': control['SelectedBootAuthority']['Member']['Ordinal'] = 3
            elif label == 'boot-version': control['SelectedBootAuthority']['ExpectedImport'] += '2'
            elif label == 'command-tool': control['Commands'][0]['Argv'][0] += '-foreign'
            elif label == 'tool-hash': control['InputHashes'][m.tools['gcc']['Path']] = '0' * 64
            elif label == 'command-plugin':
                row = next(row for row in control['Commands'] if '--plugin' in row['Argv'])
                row['Argv'][row['Argv'].index('--plugin') + 1] += '-foreign'
            else: control['InputHashes'][m.s['Plugin']['Path']] = '0' * 64
            def reject_drift():
                auxiliary_replan(m)
                subject.join_auxiliary(m.aux, m.auxfacts, m.p, m.s, m.fw, m.fwfacts, LEAVES)
            self.reject(reject_drift, 'independent auxiliary/' + label)

    def test_auxiliary_closure_guards_and_four_checkpoint_routing(self):
        root = SYNTHETIC / 'closure'
        source = SYNTHETIC / 'external/source.h'; digest = '1' * 64
        bundles = {role: dict(Root=root / role, Artifacts={'results.json': '2' * 64}, Result={})
            for role in ('Collector', 'LinkControls')}
        bundles['Collector']['Result'] = dict(InputHashes={str(source): digest},
            InputPhysicalIdentities={str(source): [1, 2, 3, 4]})
        negative = root / 'LinkControls/links/duplicate-svc/image.elf'
        state = dict(Bundles=bundles, Inputs=dict(NegativeFinals=[str(negative)]))
        for mutation in ('clean', 'extra', 'missing', 'identity', 'negative', 'symlink'):
            files = {'results.json', 'artifacts.json'}
            if mutation == 'extra': files.add('foreign.bin')
            elif mutation == 'missing': files.remove('results.json')
            identity = (1, 2, 3, 5 if mutation == 'identity' else 4)
            suite = NS(api=NS(files_under=Mock(return_value=files)), watch=NS(read=Mock(return_value=b'x')),
                admitted=NS(outer_watch=NS(identities={source: identity})))
            replay = NS(require_physical_closure=Mock())
            with patch.object(Path, 'exists', return_value=mutation == 'negative'), \
                    patch.object(Path, 'is_symlink', return_value=mutation == 'symlink'):
                if mutation == 'clean':
                    subject.close_auxiliary(state, suite, replay)
                    suite.watch.read.assert_called_once_with(source, digest)
                    replay.require_physical_closure.assert_called_once_with(bundles['LinkControls']['Result'], suite.watch)
                else: self.reject(lambda: subject.close_auxiliary(state, suite, replay), 'auxiliary closing/' + mutation)
        functions = {node.name: node for node in ast.parse(INPUTS[CALLER]).body if isinstance(node, ast.FunctionDef)}
        def calls(name):
            return [node for node in ast.walk(functions[name]) if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == 'close_auxiliary']
        self.assertEqual(len(calls('prepare_auxiliary')), 1)
        self.assertEqual(len(calls('run')), 3)

    def test_auxiliary_terminal_rejoins_even_when_expected_evidence_is_refreshed(self):
        baseline = terminal(fixture()); require(baseline)
        for label in ('count', 'phase', 'nonclaim', 'join', 'copy'):
            m = copy.deepcopy(baseline)
            if label == 'count': m.report['AuxiliaryFacts']['AuxiliaryJournalsAuthenticated'] = True
            elif label == 'phase': m.report['AuxiliaryFacts']['SelectedControlShapeAuthenticated'] = 1
            elif label == 'nonclaim': m.report['AuxiliaryFacts']['DiagnosticCausesRecomputed'] = True
            elif label == 'join': m.report['AuxiliaryJoin']['JournalsAuthenticated'] = 31
            else:
                name = m.report['AuxiliaryInputs']['Bundles']['LinkControls']['Receipt']['Path']
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != name]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal auxiliary/' + label)

    def test_original_census_positive_join_union_counts_and_nonclaims(self):
        m = original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))
        before = encoded([m.aux, m.originalfacts, m.p, m.pf, m.auxfacts])
        result = original_census_join(m)
        cp = m.aux['Authority']['CensusInputs']
        self.assertIs(result['OriginalImageCensusJoined'], True)
        self.assertEqual((result['CensusImages'], result['OwnSideTwinComparisons'], result['SelectedEmittedComparisons']), (2, 2, 1))
        self.assertEqual(result['ActualCounts']['InputFilesRead'], len(LEAVES['census'].records(cp)))
        self.assertEqual(result['OriginalMachine'], cp['Machine'])
        self.assertEqual(result['OriginalFinal'], cp['Sides']['Native']['Emitted'])
        self.assertNotEqual(result['OriginalFinal']['Path'], result['SelectedFinal']['Path'])
        self.assertEqual(result['OriginalFinal']['Sha256'], result['SelectedFinal']['Sha256'])
        self.assertNotEqual(result['OriginalMachine']['Path'], m.fw['Saved']['.ltrans0.ltrans.o']['Path'])
        self.assertTrue(all(m.originalfacts[key] is False for key in LEAVES['census'].NOCLAIMS))
        paths = {row['Path']: row['Sha256'] for row in union(m)}
        for row in LEAVES['census'].records(cp): self.assertEqual(paths[row['Path']], row['Sha256'])
        self.assertEqual([row['CommandIndex'] for row in cp['Definitions']], [22, 26, 30])
        self.assertEqual(before, encoded([m.aux, m.originalfacts, m.p, m.pf, m.auxfacts]))
        report = terminal(fixture()); require(report)
        self.assertEqual(report.report['RetainedJournalsInspected'], 151)
        for name, value in dict(OriginalCensusImagesInspected=2, OriginalLoadTwinComparisons=2,
                                SelectedOriginalEmittedComparisons=1).items():
            self.assertIs(type(report.report[name]), int); self.assertEqual(report.report[name], value)
        for name in ('OriginalImageCensusRecomputed', 'OriginalImageCensusJoined'):
            self.assertIs(report.report[name], True)

    def test_original_census_sources_definitions_collectors_and_cohorts_drift(self):
        baseline = original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))
        cases = ('scope', 'source-inspection', 'surface', 'collector', 'cohort-order', 'cohort-count',
            'role', 'template', 'command', 'source', 'object', 'nm', 'definitions', 'provider-object', 'declaration-receipt')
        for label in cases:
            m = copy.deepcopy(baseline); facts = m.originalfacts
            row = facts['SourceCohort'][0]
            if label == 'scope': facts['Scope'] += '-foreign'
            elif label == 'source-inspection': facts['SourceInspection']['foreign'] = True
            elif label == 'surface': facts['DefinitionSurface']['PublicFunctions'] += 1
            elif label == 'collector': facts['Collector']['CopiedInputs'] += 1
            elif label == 'cohort-order': facts['SourceCohort'].reverse()
            elif label == 'cohort-count': facts['SourceCohort'].pop()
            elif label == 'role': row['Role'] = 'exception'
            elif label == 'template': row['TemplateIndex'] = True
            elif label == 'command': row['CommandIndex'] = 23
            elif label in ('source', 'object', 'nm'): row[label.title()]['Sha256'] = '0' * 64
            elif label == 'definitions': row['Definitions'][0]['Kind'] = 'W'
            elif label == 'provider-object': m.p['Provider']['NativeObjects'][3]['Sha256'] = '0' * 64
            else: m.p['Declaration']['NativeReceipt']['Sha256'] = '0' * 64
            self.reject(lambda: original_census_join(m), 'original census provenance/' + label)
        for name in LEAVES['census'].NOCLAIMS:
            m = copy.deepcopy(baseline); m.originalfacts[name] = True
            self.reject(lambda: original_census_join(m), 'original census nonclaim/' + name)

    def test_original_census_sides_require_independent_shared_authority(self):
        baseline = original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))
        for side in ('Native', 'Reference'):
            for name in ('Receipt', 'Manifest', 'Ordinary', 'Emitted', 'LoadImages'):
                m = copy.deepcopy(baseline); cp = m.aux['Authority']['CensusInputs']
                cp['Sides'][side][name]['Path'] += '-foreign'
                self.reject(lambda: original_census_join(m), side + '/own path/' + name)
            for name in ('ReceiptSha256', 'ManifestSha256'):
                m = copy.deepcopy(baseline); ca = m.aux['Authority']['CensusAuthority']
                ca['Captures'][side][name] = '0' * 64
                self.reject(lambda: original_census_join(m), side + '/independent hash/' + name)
            m = copy.deepcopy(baseline); m.aux['Authority']['CensusInputs']['Sides'][side]['Extra'] = {}
            self.reject(lambda: original_census_join(m), side + '/closed side roles')
        for location in ('CensusInputs', 'CensusAuthority'):
            m = copy.deepcopy(baseline)
            del m.aux['Authority'][location]['Sides' if location == 'CensusInputs' else 'Captures']['Reference']
            self.reject(lambda: original_census_join(m), 'missing independent Reference/' + location)
        m = copy.deepcopy(baseline); authority = m.aux['Authority']
        old = Path(authority['CensusAuthority']['Captures']['Reference']['Root'])
        foreign = SYNTHETIC / 'self-consistent-foreign-reference'
        authority['CensusAuthority']['Captures']['Reference']['Root'] = str(foreign)
        for row in authority['CensusInputs']['Sides']['Reference'].values():
            row['Path'] = str(foreign / Path(row['Path']).relative_to(old))
        auxiliary_replan(m)
        self.reject(lambda: original_census_join(m), 'self-consistent foreign Reference unchanged Shared',
                    'independent original census capture authority/Reference')

    def test_original_census_archive_image_and_dump_bindings(self):
        baseline = original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))
        for label in ('archive-hash', 'member-name', 'member-hash', 'member-count', 'original-role', 'selected-role', 'same-bytes'):
            m = copy.deepcopy(baseline); facts = m.originalfacts
            if label == 'archive-hash': facts['OriginalArchive']['Sha256'] = '0' * 64
            elif label == 'member-name': facts['OriginalArchive']['Members'][0]['Name'] += '-foreign'
            elif label == 'member-hash': facts['OriginalArchive']['Members'][0]['Sha256'] = '0' * 64
            elif label == 'member-count': facts['OriginalArchive']['Members'].pop()
            elif label == 'original-role': facts['OriginalEmittedFinal']['Sha256'] = '0' * 64
            elif label == 'selected-role': facts['SelectedFinal']['Sha256'] = '0' * 64
            else: facts['SameEmittedFinalBytes'] = 1
            self.reject(lambda: original_census_join(m), 'original census binding/' + label)
        for role in ('OriginalMachine', 'OriginalFinal'):
            for key in ('ObjectSha256', 'DisassemblySha256', 'DefinitionSurface', 'CompleteExecutableCensus',
                        'ForbiddenDependenciesAbsent', 'RecognizedForbiddenFormsAbsent', 'FullInstructionSemantics',
                        'OriginalTranslationUnitOwnership'):
                m = copy.deepcopy(baseline); proof = m.originalfacts[role]
                if key.endswith('Sha256'): proof[key] = '0' * 64
                elif key == 'DefinitionSurface': proof[key] = {}
                else: proof[key] = not proof[key]
                self.reject(lambda: original_census_join(m), role + '/proof/' + key)

    def test_original_census_vector_twins_and_exact_count_accounting(self):
        baseline = original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))
        for key in baseline.originalfacts['VectorLoadBinding']:
            m = copy.deepcopy(baseline); vector = m.originalfacts['VectorLoadBinding']
            if type(vector[key]) is bool: vector[key] = not vector[key]
            elif type(vector[key]) is int: vector[key] += 1
            else: vector[key] = '0' * 64
            self.reject(lambda: original_census_join(m), 'original vector/' + key)
        for side in ('Native', 'Reference'):
            m = copy.deepcopy(baseline); m.originalfacts['OwnSideTwins'][side]['Identical'] = 1
            self.reject(lambda: original_census_join(m), 'literal own twin/' + side)
        m = copy.deepcopy(baseline); m.originalfacts['OwnSideTwins']['Extra'] = dict(Identical=True)
        self.reject(lambda: original_census_join(m), 'closed twin side names')
        m = copy.deepcopy(baseline); m.originalfacts['SelectedEmittedLoadImages']['LoadedBytes'] += 1
        self.reject(lambda: original_census_join(m), 'independent selected load geometry')
        for key in baseline.originalfacts['ActualCounts']:
            m = copy.deepcopy(baseline); m.originalfacts['ActualCounts'][key] += 1
            self.reject(lambda: original_census_join(m), 'actual census accounting/' + key)
        for role in ('OriginalMachine', 'OriginalFinal'):
            for key in ('FunctionsAudited', 'ExecutableInstructionBytes', 'ExecutableMappedDataBytes'):
                for value in (True, -1):
                    m = copy.deepcopy(baseline); m.originalfacts[role][key] = value
                    self.reject(lambda: original_census_join(m), role + '/literal count/' + key + '/' + repr(value))
        for label in ('missing', 'unknown'):
            m = copy.deepcopy(baseline)
            if label == 'missing': del m.originalfacts['ActualCounts']['FinalMappedDataBytes']
            else: m.originalfacts['ActualCounts']['Unknown'] = 0
            self.reject(lambda: original_census_join(m), 'exact actual count fields/' + label)

    def test_original_census_terminal_rejoins_even_after_expected_refresh(self):
        baseline = terminal(fixture()); require(baseline)
        for label in ('count', 'phase', 'nonclaim', 'source', 'image', 'collector', 'join', 'copy', 'unknown'):
            m = copy.deepcopy(baseline); facts = m.report['OriginalCensusFacts']
            if label == 'count': m.report['OriginalCensusImagesInspected'] = True
            elif label == 'phase': m.report['OriginalImageCensusRecomputed'] = 1
            elif label == 'nonclaim': facts['FullInstructionSemantics'] = True
            elif label == 'source': facts['SourceInspection']['foreign'] = True
            elif label == 'image': facts['OriginalMachine']['ObjectSha256'] = '0' * 64
            elif label == 'collector': facts['Collector']['Commands'][0]['Label'] = 'foreign'
            elif label == 'join': m.report['OriginalCensusJoin']['ActualCounts']['MachineFunctions'] += 1
            elif label == 'copy':
                name = m.report['AuxiliaryInputs']['Authority']['CensusInputs']['Machine']['Path']
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != name]
            else: facts['Unexpected'] = None
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal original census/' + label)

    def test_selected_final_real_planner_records_and_ownership_route(self):
        m = final_fixture(); leaf, replay = LEAVES['final'], LEAVES['final_replay']
        m.require_policy.assert_called_once_with(m.reports['Policy'])
        self.assertEqual(len(subject.selected_final_records(m.plan)), 20)
        self.assertEqual(sum(len(rows) for rows in m.plan['Roles'].values()), 12)
        before = encoded(m.plan); reads = []
        def read(path, digest):
            reads.append((str(path), digest)); return m.raw[path]
        def inspect(core, snapshot, policy, captures, helpers, master, policy_ledger, *, require_policy):
            self.assertIs(core, m.core); self.assertEqual(policy, m.reports['Policy'])
            self.assertEqual(captures, m.captures)
            self.assertEqual(helpers, {name: m.helpers['final_' + name] for name in leaf.HELPERS})
            self.assertIs(require_policy, m.require_policy)
            self.assertEqual(master, m.raw[Path(m.ledgers['Master']['Path'])])
            self.assertEqual(policy_ledger, m.raw[Path(m.ledgers['Policy']['Path'])])
            for rows in m.plan['Roles'].values():
                for row in rows.values(): self.assertEqual(snapshot(row['Path']), m.raw[Path(row['Path'])])
            return copy.deepcopy(m.proof)
        with patch.object(leaf, 'inspect', side_effect=inspect) as byte_inspector, \
                patch.object(replay, 'require_native_output_ownership', wraps=replay.require_native_output_ownership) as ownership, \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('no physical final reads')):
            facts = subject.inspect_selected_final(m.plan, read, m.core, LEAVES, m.helpers)
        self.assertEqual(facts, m.proof); self.assertEqual(byte_inspector.call_count, 1)
        self.assertEqual(ownership.call_count, 1)
        self.assertEqual(reads, [(row['Path'], row['Sha256']) for row in m.plan['Files']])
        self.assertEqual(encoded(m.plan), before)
        records = subject.selected_final_records(m.plan); records[0]['Sha256'] = '0' * 64
        self.assertEqual(encoded(m.plan), before)

    def test_selected_final_records_and_preflight_reject_drift(self):
        for label in ('missing-file', 'unknown-plan', 'missing-role', 'extra-ledger', 'case-alias', 'conflicting-hash'):
            m = final_fixture()
            if label == 'missing-file': m.plan['Files'].pop()
            elif label == 'unknown-plan': m.plan['Extra'] = None
            elif label == 'missing-role': del m.plan['Roles']['Native']['Startup']
            elif label == 'extra-ledger': m.plan['Ledgers']['Extra'] = copy.deepcopy(m.plan['Ledgers']['Master'])
            else:
                a, b = (m.plan['Roles']['Native'][name] for name in ('Final', 'Disassembly'))
                b['Path'] = a['Path'].upper() if label == 'case-alias' else a['Path']
                if label == 'conflicting-hash': b['Sha256'] = '0' * 64
                m.plan['Files'] = final_files(m.plan)
            self.reject(lambda: subject.selected_final_records(m.plan), 'final catalog/' + label)
        m = final_fixture()
        for row in m.plan['Files']:
            def read(path, digest):
                data = m.raw[path]; return data + b'!' if str(path) == row['Path'] else data
            self.reject(lambda: subject.inspect_selected_final(m.plan, read, m.core, LEAVES, m.helpers),
                        'selected final byte preflight/' + row['Path'])
        for label in ('raw-role', 'raw-inventory', 'duplicate-json'):
            m = final_fixture()
            if label == 'raw-role':
                m.plan['Roles']['Native']['Disassembly'] = copy.deepcopy(m.plan['Roles']['Reference']['Disassembly'])
            elif label == 'raw-inventory': m.plan['Authority']['Inventory']['Build'] += '-foreign'
            else:
                row = m.plan['Receipts']['Policy']['Receipt']; data = b'{"FinalLink": {}, "FinalLink": {}}'
                m.raw[Path(row['Path'])] = data; row['Sha256'] = sha(data)
            m.plan['Files'] = final_files(m.plan)
            self.reject(lambda: subject.inspect_selected_final(m.plan, lambda p, h: m.raw[p], m.core, LEAVES, m.helpers),
                        'selected final raw receipt/' + label)

    def test_selected_final_frozen_output_ownership_and_manifest_membership(self):
        cases = ('final-output', 'map-output', 'command34', 'assembler', 'disassembler35', 'disassembler36',
                 'policy-member', 'native-startup-member', 'reference-final-member')
        for label in cases:
            m = final_fixture(); report = m.reports['Policy']; final = report['FinalLink']
            if label == 'final-output': final['Argv'][-1] += '-foreign'
            elif label == 'map-output': final['Argv'][1] += '-foreign'
            elif label == 'command34': report['Commands'][34]['Argv'][-1] += '-foreign'
            elif label == 'assembler': final['ActualWorker']['Execution']['Assembler']['Argv'][-2] += '-foreign'
            elif label.startswith('disassembler'): report['Commands'][int(label[-2:])]['Argv'][-1] += '-foreign'
            elif label == 'policy-member': del m.artifacts['Policy']['final-supported/image.elf']
            elif label == 'native-startup-member': del m.artifacts['Native']['objects/08.o']
            else: del m.artifacts['Reference']['emit-relocs/image.elf']
            side = 'Native' if label == 'native-startup-member' else 'Reference' if label == 'reference-final-member' else 'Policy'
            final_refresh(m, side=side)
            with patch.object(LEAVES['final'], 'inspect', side_effect=AssertionError('ownership must reject before byte inspector')):
                self.reject(lambda: subject.inspect_selected_final(m.plan, lambda p, h: m.raw[p], m.core, LEAVES, m.helpers),
                            'real final ownership/' + label)

    def test_selected_final_join_authorities_roles_ledgers_and_union(self):
        baseline = with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True))))
        before = encoded([baseline.sf, baseline.sffacts, baseline.p, baseline.aux, baseline.fw])
        joined = selected_final_join(baseline)
        self.assertIs(joined['SelectedFinalCanonicalRootsJoined'], True)
        self.assertEqual((joined['ReadFiles'], joined['ClosedBodies'], joined['RequiredCellsSatisfied']), (12, 6, 0))
        hashes = {row['Path']: row['Sha256'] for row in union(baseline)}
        for row in subject.selected_final_records(baseline.sf): self.assertEqual(hashes[row['Path']], row['Sha256'])
        self.assertEqual(before, encoded([baseline.sf, baseline.sffacts, baseline.p, baseline.aux, baseline.fw]))
        for label in ('policy', 'native', 'reference', 'inventory', 'master-path', 'policy-ledger',
                      'machine', 'final', 'map', 'startup', 'reference-final', 'receipt', 'manifest'):
            m = copy.deepcopy(baseline)
            if label == 'policy': m.sf['Authority']['Policy']['ReceiptSha256'] = '0' * 64
            elif label in ('native', 'reference'): m.sf['Authority']['Captures'][label.title()]['ReceiptSha256'] = '0' * 64
            elif label == 'inventory': m.sf['Authority']['Inventory']['ReceiptSha256'] = '0' * 64
            elif label == 'master-path': m.sf['Ledgers']['Master']['Path'] += '-foreign'
            elif label == 'policy-ledger': m.sf['Ledgers']['Policy']['Sha256'] = '0' * 64
            elif label in ('machine', 'final', 'map', 'startup'):
                role = 'LinkMap' if label == 'map' else label.title(); m.sf['Roles']['Native'][role]['Sha256'] = '0' * 64
            elif label == 'reference-final': m.sf['Roles']['Reference']['Final']['Sha256'] = '0' * 64
            else: m.sf['Receipts']['Policy'][label.title()]['Sha256'] = '0' * 64
            m.sf['Files'] = final_files(m.sf); m.sffacts = selected_final_proof(m.sf, LEAVES['final'])
            self.reject(lambda: selected_final_join(m), 'selected final independent join/' + label)

    def test_selected_final_proof_nested_domains_origins_and_nonclaims(self):
        baseline = with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True))))
        for side in LEAVES['final'].SIDES:
            for label in ('nested-machine', 'machine-body', 'final-body', 'transport-record', 'raw-transport',
                          'origin-name', 'origin-provider', 'origin-hash', 'origin-map', 'origin-bound', 'origin-ownership',
                          'root-name', 'root-count', 'canonical-count', 'raw-count'):
                m = copy.deepcopy(baseline); facts = m.sffacts; proof = facts['CanonicalJoin']
                root = facts['TransportRoots'][side][0]
                canonical = next(row for row in proof['Roots'][side] if row['Name'] == root['Name'])
                if label == 'nested-machine': proof['MachineSha256'][side] = '0' * 64
                elif label == 'machine-body': canonical['MachineBodySha256'] = '0' * 64
                elif label == 'final-body': canonical['FinalBodySha256'] = '0' * 64
                elif label == 'transport-record': canonical['TransportRecord']['MockByteInspector'] = False
                elif label == 'raw-transport': proof['RawTransportRoots'][side][0]['MockByteInspector'] = False
                elif label.startswith('origin-'):
                    key = dict(name='Name', provider='Provider', hash='ProviderSha256', map='LinkMapSha256',
                               bound='GeneratedMachineOriginBound', ownership='OriginalTranslationUnitOwnership')[label[7:]]
                    root['RootOrigin'][key] = not root['RootOrigin'][key] if type(root['RootOrigin'][key]) is bool else 'foreign'
                    canonical['TransportRecord'] = copy.deepcopy(root)
                    for row in proof['RawTransportRoots'][side]:
                        if row['Name'] == root['Name']: row['RootOrigin'] = copy.deepcopy(root['RootOrigin'])
                elif label == 'root-name': root['Name'] = 'foreign-root'
                elif label == 'root-count': facts['TransportRoots'][side].pop()
                elif label == 'canonical-count': proof['Roots'][side].pop()
                else: proof['RawTransportRoots'][side].pop()
                self.reject(lambda: selected_final_join(m), side + '/nested final/' + label)
        for role in ('Master', 'Policy'):
            for nested in (False, True):
                m = copy.deepcopy(baseline); target = m.sffacts['CanonicalJoin'] if nested else m.sffacts
                target[role + 'LedgerSha256'] = '0' * 64
                self.reject(lambda: selected_final_join(m), 'final ledger/' + role + '/nested=' + str(nested))
        for key in (*LEAVES['final'].NONCLAIMS, 'OwnFinalInputsBound', 'FreshFinalCanonicalRootsRecomputed', 'CanonicalProtocolValidated'):
            m = copy.deepcopy(baseline); m.sffacts[key] = not m.sffacts[key]
            self.reject(lambda: selected_final_join(m), 'selected final bounded flag/' + key)
        for key in ('ReadFiles', 'TransportControlsExecuted', 'CanonicalControlsExecuted', 'RequiredCellsSatisfied'):
            m = copy.deepcopy(baseline); m.sffacts[key] = True
            self.reject(lambda: selected_final_join(m), 'selected final literal count/' + key)
        for key in ('ClosedBodies', 'RequiredCellsSatisfied'):
            m = copy.deepcopy(baseline); m.sffacts['CanonicalJoin'][key] = True
            self.reject(lambda: selected_final_join(m), 'nested final literal/' + key)
        for label in ('read-order', 'inputs', 'schema', 'scope'):
            m = copy.deepcopy(baseline)
            if label == 'read-order': m.sffacts['ReadInputs'].reverse()
            elif label == 'inputs': m.sffacts['Inputs']['Native']['Machine']['Sha256'] = '0' * 64
            elif label == 'schema': m.sffacts['Extra'] = None
            else: m.sffacts['Scope'] += '-foreign'
            self.reject(lambda: selected_final_join(m), 'selected final proof/' + label)

    def test_selected_final_both_seed_ledgers_and_ownership_source_contract(self):
        functions = {node.name: node for node in ast.parse(INPUTS[CALLER]).body if isinstance(node, ast.FunctionDef)}
        loops = [node for node in ast.walk(functions['prepare']) if isinstance(node, ast.For)
            and ast.unparse(node.iter) == "('Native', 'Reference')"
            and any(isinstance(child, ast.Attribute) and child.attr == 'originals' for child in ast.walk(node))]
        self.assertEqual(len(loops), 1)
        expressions = {ast.dump(node, include_attributes=False) for node in ast.walk(loops[0])}
        for source in ("suite.admitted.groups[side]['Seed']", "seed.inventory / 'inputs/FREERTOS_ASM_PARITY.md'",
                       "path in seed.originals", "seed.originals[path]['Sha256']",
                       "suite.watch.read(path, item['Sha256']) == suite.admitted.master"):
            self.assertIn(ast.dump(ast.parse(source, mode='eval').body, include_attributes=False), expressions)
        calls = [node for node in ast.walk(functions['prepare']) if isinstance(node, ast.Call)]
        masters = [node for node in calls if isinstance(node.func, ast.Name) and node.func.id == 'same'
            and len(node.args) >= 2 and ast.unparse(node.args[0]) == 'masters[0]' and ast.unparse(node.args[1]) == 'masters[1]']
        self.assertEqual(len(masters), 1)
        planners = [node for node in calls if isinstance(node.func, ast.Name) and node.func.id == 'selected_final_inputs']
        self.assertEqual(len(planners), 1)
        self.assertEqual({key.arg: ast.unparse(key.value) for key in planners[0].keywords},
                         dict(leaf="leaves['final']", require_policy='state[2].require_report'))
        for name in ('prepare', 'inspect_selected_final'):
            ownership = [node for node in ast.walk(functions[name]) if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute) and node.func.attr == 'require_native_output_ownership']
            self.assertEqual(len(ownership), 1)

    def test_selected_final_terminal_rejoins_after_expected_refresh(self):
        baseline = terminal(fixture()); require(baseline)
        self.assertIn('SelectedFinalImageInspected', subject.PHASES)
        self.assertNotIn('SelectedFinalImageInspected', subject.NOCLAIMS)
        for label in ('phase', 'count', 'bodies', 'nonclaim', 'nested-ledger', 'nested-machine', 'join', 'copy'):
            m = copy.deepcopy(baseline)
            if label == 'phase': m.report['SelectedFinalImageInspected'] = False
            elif label == 'count': m.report['SelectedFinalReadFiles'] = True
            elif label == 'bodies': m.report['SelectedFinalCanonicalBodies'] = 5
            elif label == 'nonclaim': m.report['SelectedFinalFacts']['FinalReferenceParity'] = True
            elif label == 'nested-ledger': m.report['SelectedFinalFacts']['CanonicalJoin']['MasterLedgerSha256'] = '0' * 64
            elif label == 'nested-machine': m.report['SelectedFinalFacts']['CanonicalJoin']['MachineSha256']['Reference'] = '0' * 64
            elif label == 'join': m.report['SelectedFinalJoin']['ClosedBodies'] = 5
            else:
                path = m.report['SelectedFinalInputs']['Roles']['Reference']['Machine']['Path']
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != path]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal selected final/' + label)

    def test_selected_image_real_planner_producers_and_same_core_inspection(self):
        m = image_fixture(); before = encoded(m.image_plan)
        self.assertEqual(len(subject.selected_image_records(m.image_plan)), 28)
        self.assertEqual([row['CommandIndex'] for row in m.image_plan['Producers']], [60, 63])
        self.assertEqual([(row['Role'], row['CommandIndex']) for row in m.image_plan['DumpProducers']], [('Final', 35), ('Machine', 36)])
        reads, images = [], []
        image = NS(MockFinalImage=True)
        def elf(path, kind):
            result = NS(data=m.raw[path], final=kind == 'ET_EXEC', path=path); images.append(result); return result
        core = NS(FinalImage=Mock(return_value=image), _ELF=Mock(side_effect=elf))
        helpers = {'provider_controls': NS(require_report=m.require_policy)}
        helpers.update({name: NS(MockHelper=name) for name in subject.image_helper_catalog(LEAVES)})
        helpers.update(attributes=NS(MockHelper='attributes'), provider_policy=NS(MockHelper='policy'))
        def read(path, digest): reads.append((str(path), digest)); return m.raw[path]
        with patch.object(LEAVES['final_bindings'], 'inspect', return_value=copy.deepcopy(m.image_facts['Bindings'])) as bindings, \
                patch.object(LEAVES['final_isolation'], 'inspect', return_value=copy.deepcopy(m.image_facts['Isolation'])) as isolation, \
                patch.object(LEAVES['final_common_effects'], 'inspect', return_value=copy.deepcopy(m.image_facts['CommonEffects'])) as effects, \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('no image filesystem reads')):
            result = subject.inspect_selected_image(m.image_plan, read, core, m.source_facts, m.proof, LEAVES, helpers, m.provider_facts)
        self.assertEqual(result, m.image_facts); self.assertEqual(len(images), 2)
        self.assertEqual(reads, [(row['Path'], row['Sha256']) for row in m.image_plan['Files']])
        final = m.image_plan['Final']
        core.FinalImage.assert_called_once_with(Path(final['Machine']['Path']), Path(final['Final']['Path']),
            Path(final['Disassembly']['Path']), provider_objects={final['Machine']['Path']: Path(final['Machine']['Path']),
            final['Startup']['Path']: Path(final['Startup']['Path'])}, link_map=Path(final['LinkMap']['Path']), float_abi='soft')
        call = bindings.call_args.args
        self.assertIs(call[0], image); self.assertIs(call[1], core)
        self.assertIs(call[2]['Machine'], images[0]); self.assertIs(call[2]['Final'], images[1])
        self.assertEqual(call[3], {role: m.raw[Path(m.image_plan['Originals'][role + 'Attributes']['Path'])] for role in ('Machine', 'Final')})
        self.assertEqual(call[4], {name: helpers['image_binding_' + name] for name in LEAVES['final_bindings'].HELPERS})
        call = isolation.call_args.args
        self.assertEqual(call[:2], tuple(m.raw[Path(m.image_plan['Slot'][name]['Path'])] for name in ('PortSource', 'GeneratedAssembly')))
        self.assertIs(call[2], image); self.assertIs(call[3], core)
        self.assertEqual(call[4], m.image_facts['Bindings']['BindingProof'])
        self.assertEqual(call[5], {name: helpers['image_slot_' + name] for name in LEAVES['final_isolation'].HELPERS})
        effects.assert_called_once()
        call = effects.call_args.args
        self.assertIs(call[0], image); self.assertIs(call[1], core)
        self.assertEqual(call[2], dict(attributes=helpers['attributes'], slot_core=helpers['image_slot_slot_core'], policy=helpers['provider_policy']))
        self.assertEqual(call[3:5], tuple(m.raw[Path(final[name]['Path'])] for name in ('MachineDisassembly', 'Disassembly')))
        self.assertEqual(call[5], m.provider_facts['IRDefinitionSurface'])
        self.assertNotEqual(call[5], m.reports['Policy']['IRDefinitionSurface'])
        self.assertIsNot(call[5], m.provider_facts['IRDefinitionSurface'])
        self.assertEqual(set(result), {'Bindings', 'RootBindingJoin', 'Isolation', 'ThreadPlacement',
            'CommonEffects', 'CommonOriginJoin', 'IRDefinitionSurface'})
        self.assertEqual(before, encoded(m.image_plan))

    def test_selected_image_records_preflight_and_raw_rederivation_reject_drift(self):
        for label in ('schema', 'missing-file', 'missing-role', 'producer-count', 'missing-stream', 'case-alias',
                      'dump-count', 'dump-tuple', 'dump-stream', 'dump-conflict'):
            m = image_fixture(); plan = m.image_plan
            if label == 'schema': plan['Extra'] = None
            elif label == 'missing-file': plan['Files'].pop()
            elif label == 'missing-role': del plan['Originals']['OriginalMachine']
            elif label == 'producer-count': plan['Producers'].pop()
            elif label == 'missing-stream': del plan['Producers'][0]['Files']['Stderr']
            elif label == 'case-alias':
                plan['Originals']['MachineAttributes']['Path'] = plan['Originals']['FinalAttributes']['Path'].upper()
                plan['Files'] = image_files(plan)
            elif label == 'dump-count': plan['DumpProducers'].pop()
            elif label == 'dump-tuple': plan['DumpProducers'] = tuple(plan['DumpProducers'])
            elif label == 'dump-stream': del plan['DumpProducers'][0]['Files']['Journal']
            else:
                plan['DumpProducers'][0]['Files']['Stdout'] = dict(plan['Final']['Disassembly'], Sha256='0' * 64)
            self.reject(lambda: subject.selected_image_records(plan), 'selected image catalog/' + label)
        m = image_fixture(); helpers = dict(provider_controls=NS(require_report=m.require_policy))
        for item in m.image_plan['Files']:
            def read(path, digest):
                raw = m.raw[path]; return raw + b'!' if str(path) == item['Path'] else raw
            self.reject(lambda: subject.inspect_selected_image(m.image_plan, read, NS(), m.source_facts, m.proof, LEAVES, helpers, m.provider_facts),
                        'selected image independent byte hash/' + item['Path'])
        for label in ('producer-command', 'producer-flag', 'original-hash', 'slot-source', 'dump-command', 'dump-flag', 'dump-disassembly'):
            m = image_fixture()
            if label == 'producer-command': m.image_plan['Producers'][0]['Command']['Argv'][0] += '-foreign'
            elif label == 'producer-flag': m.image_plan['Producers'][0]['JournalEqualsCommand'] = 1
            elif label == 'original-hash': m.image_plan['Originals']['OriginalMachine']['Sha256'] = '0' * 64
            elif label == 'slot-source': m.image_plan['Slot']['PortSource']['Sha256'] = '0' * 64
            elif label == 'dump-command': m.image_plan['DumpProducers'][0]['Command']['Argv'][0] += '-foreign'
            elif label == 'dump-flag': m.image_plan['DumpProducers'][0]['StdoutEqualsDisassembly'] = 1
            else: m.image_plan['DumpProducers'][0]['Disassembly']['Sha256'] = '0' * 64
            m.image_plan['Files'] = image_files(m.image_plan)
            self.reject(lambda: subject.inspect_selected_image(m.image_plan, m.read, NS(), m.source_facts, m.proof, LEAVES, helpers, m.provider_facts),
                        'selected image raw plan rederivation/' + label)

    def test_selected_image_real_producer_ownership_journals_and_slot_recipe(self):
        for label in ('journal', 'duplicate-json', 'stdout', 'stderr', 'original-owner', 'port-hash', 'worker-flag', 'assembly-owner'):
            m = image_fixture(); root = m.roots['Native']
            if label == 'journal': m.own('Native', 'command-0060.json', b'{}')
            elif label == 'duplicate-json': m.own('Native', 'command-0060.json', b'{"Argv": [], "Argv": []}')
            elif label == 'stdout': m.own('Native', 'command-0060.stdout', b'foreign readelf stdout')
            elif label == 'stderr': m.own('Native', 'command-0060.stderr', b'warning')
            elif label == 'original-owner': del m.artifacts['Native']['emit-relocs/image.elf.ltrans0.ltrans.o']
            elif label == 'port-hash': m.reports['Policy']['SelectedSourceHashes'][LEAVES['final_isolation'].PORT_SOURCE] = '0' * 64
            elif label == 'worker-flag': m.reports['Policy']['FinalLink']['ActualWorker']['Execution']['CompilerReportedWorkerExecutionVerified'] = False
            else: del m.artifacts['Policy']['final-supported/image.elf.ltrans0.ltrans.s']
            self.reject(lambda: image_replan(m), 'real image planner/' + label)
        for key, values in (('JournalErrors', (None, False, 0, '', {}, ['failure'])),
                            ('Seconds', (True, -1, '0.1', float('inf'), float('nan')))):
            for value in values:
                m = image_fixture(); m.reports['Native']['Commands'][60][key] = value
                def replan():
                    m.own('Native', 'command-0060.json', encoded(m.reports['Native']['Commands'][60])); image_replan(m)
                if isinstance(value, float) and value != value or value == float('inf'):
                    plan = copy.deepcopy(m.image_plan); plan['Producers'][0]['Command'][key] = value
                    baseline = with_selected_image(with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))))
                    baseline.si['Producers'][0]['Command'][key] = value
                    self.reject(lambda: selected_image_join(baseline), 'nonfinite image journal/' + repr(value))
                else: self.reject(replan, 'image journal/' + key + '/' + repr(value))
        m = image_fixture(); m.reports['Native']['Commands'][60]['JournalErrors'] = []
        m.own('Native', 'command-0060.json', encoded(m.reports['Native']['Commands'][60])); image_replan(m)

    def test_selected_image_real_nested_validators_origins_and_thread(self):
        m = with_selected_image(with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))))
        bp = m.sifacts['Bindings']['BindingProof']; sp = m.sifacts['Isolation']['SlotProof']
        self.assertIs(LEAVES['image_binding_validator'].require_proof(bp, emit_relocs=True), bp)
        self.assertIsNone(LEAVES['image_slot_validator'].require_slot_result(sp))
        for target, field in (('binding', 'FullABIProof'), ('link', 'FullABIProof'), ('slot', 'FullSemanticABIProof')):
            bad = copy.deepcopy(bp if target in ('binding', 'link') else sp)
            if target == 'link': bad['LinkContract'][field] = True
            else: bad[field] = True
            validator = (lambda: LEAVES['image_slot_validator'].require_slot_result(bad)) if target == 'slot' else (
                lambda: LEAVES['image_binding_validator'].require_proof(bad, emit_relocs=True))
            self.reject(validator, 'real nested validator/' + target + '/' + field)
        added = copy.deepcopy(sp); added['FullABIProof'] = True
        self.assertIsNone(LEAVES['image_slot_validator'].require_slot_result(added))
        m.sifacts['Isolation']['SlotProof'] = added
        self.reject(lambda: selected_image_join(m), 'caller rejects added nested slot FullABIProof claim')

    def test_selected_image_positive_join_and_independent_authorities(self):
        baseline = with_selected_image(with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))))
        before = encoded([baseline.si, baseline.sifacts, baseline.sf, baseline.sffacts, baseline.p, baseline.fw, baseline.facts])
        joined = selected_image_join(baseline)
        self.assertIs(joined['SelectedImageFactsJoined'], True)
        for key, value in dict(AttributeTransfers=2, MandatoryDefinitions=30, AdditionalConsumerOrigins=3,
            SharedRootOrigins=5, SlotCommonBodies=6, SharedSlotOrigins=5, ThreadFunctions=3, RequiredCellsSatisfied=0).items():
            self.assertEqual(joined[key], value)
        hashes = {row['Path']: row['Sha256'] for row in union(baseline)}
        for row in subject.selected_image_records(baseline.si): self.assertEqual(hashes[row['Path']], row['Sha256'])
        self.assertEqual(before, encoded([baseline.si, baseline.sifacts, baseline.sf, baseline.sffacts, baseline.p, baseline.fw, baseline.facts]))
        for label in ('policy', 'native', 'final-role', 'original-role', 'producer-command', 'producer-flag', 'producer-stream',
                      'port', 'assembly', 'transfer-header', 'transfer-original', 'transfer-trust', 'binding-provider',
                      'slot-source', 'root-join', 'slot-join', 'thread-origin', 'thread-anchor', 'native-readelf-command'):
            m = copy.deepcopy(baseline); facts = m.sifacts; bp = facts['Bindings']['BindingProof']; sp = facts['Isolation']['SlotProof']
            if label == 'policy': m.si['Authority']['Policy']['ReceiptSha256'] = '0' * 64
            elif label == 'native': m.si['Authority']['Native']['ReceiptSha256'] = '0' * 64
            elif label == 'final-role': m.si['Final']['Machine']['Sha256'] = '0' * 64
            elif label == 'original-role': m.si['Originals']['OriginalMachine']['Sha256'] = '0' * 64
            elif label == 'producer-command': m.si['Producers'][0]['Command']['Argv'][0] += '-foreign'
            elif label == 'producer-flag': m.si['Producers'][0]['EmptyStderr'] = 1
            elif label == 'producer-stream': m.si['Producers'][0]['Files']['Stdout']['Sha256'] = '0' * 64
            elif label == 'port': m.si['Slot']['PortSource']['Sha256'] = '0' * 64
            elif label == 'assembly':
                m.si['Slot']['GeneratedAssembly']['Sha256'] = '0' * 64; sp['AssemblySha256'] = '0' * 64
            elif label == 'transfer-header': facts['Bindings']['AttributeTransfers']['Machine']['Original']['Header']['sh_size'] += 1
            elif label == 'transfer-original': facts['Bindings']['AttributeTransfers']['Machine']['Original']['ElfSha256'] = '0' * 64
            elif label == 'transfer-trust': facts['Bindings']['AttributeTransfers']['Machine']['OtherReadelfFieldsTrusted'] = True
            elif label == 'binding-provider': bp['MachineProvider'] += '-foreign'
            elif label == 'slot-source': sp['SourceSha256'] = '0' * 64
            elif label == 'root-join': facts['RootBindingJoin']['SharedOriginCount'] = 4
            elif label == 'slot-join': facts['Isolation']['BindingOriginJoin']['SharedOriginCount'] = 4
            elif label == 'thread-origin': facts['ThreadPlacement']['Origins'][0]['Entry'] += 2
            elif label == 'thread-anchor': facts['ThreadPlacement']['SourceAnnotationAnchors'][0]['AnchorSha256'] = '0' * 64
            else: m.fw['Authority']['Native']['Commands'][60]['Argv'][0] += '-foreign'
            m.si['Files'] = image_files(m.si)
            self.reject(lambda: selected_image_join(m), 'independent selected image/' + label)

    def test_selected_image_exact_outer_schemas_nonclaims_and_terminal_refresh(self):
        baseline = terminal(fixture()); require(baseline)
        self.assertEqual(baseline.report['RetainedJournalsInspected'], 151)
        for key, value in dict(SelectedImageReadFiles=28, SelectedOriginalAttributeJournalsAuthenticated=2,
            SelectedDisassemblyJournalsAuthenticated=2, SelectedWholeImageCensusesInspected=2, SelectedProtectedCommonBodiesInspected=14,
            SelectedRuntimeDefinitions=30, SelectedAdditionalConsumers=3, SelectedSlotCommonBodies=6, SelectedThreadFunctions=3).items():
            self.assertIs(type(baseline.report[key]), int); self.assertEqual(baseline.report[key], value)
        for group, leaf in (('Bindings', 'final_bindings'), ('Isolation', 'final_isolation'), ('ThreadPlacement', 'final_thread'),
                            ('CommonEffects', 'final_common_effects')):
            for label in ('extra', *LEAVES[leaf].NONCLAIMS):
                m = copy.deepcopy(baseline)
                m.report['SelectedImageFacts'][group]['Extra' if label == 'extra' else label] = True
                m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
                self.reject(lambda: require(m), 'terminal image schema/nonclaim/' + group + '/' + label)
        for label in ('phase', 'count', 'nested-new-claim', 'nested-known-claim', 'join', 'copy'):
            m = copy.deepcopy(baseline)
            if label == 'phase': m.report['SelectedSlotIsolationRecomputed'] = False
            elif label == 'count': m.report['SelectedImageReadFiles'] = True
            elif label == 'nested-new-claim': m.report['SelectedImageFacts']['Isolation']['SlotProof']['FullABIProof'] = True
            elif label == 'nested-known-claim': m.report['SelectedImageFacts']['Isolation']['SlotProof']['FullSemanticABIProof'] = True
            elif label == 'join': m.report['SelectedImageJoin']['ThreadFunctions'] = 2
            else:
                path = m.report['SelectedImageInputs']['Producers'][0]['Files']['Journal']['Path']
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != path]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal selected image/' + label)

    def test_original_fixture_has_independent_twins_reference_and_56_distinct_inputs(self):
        m = original_image_fixture(); plan = m.expected_original_plan
        self.assertEqual(set(plan), {'Authority', 'Receipts', 'Native', 'Reference', 'Tools', 'Ledgers', 'Producers', 'Files'})
        ordinary = {'Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'Attributes', 'MachineAttributes'}
        self.assertEqual(set(plan['Native']), {'ordinary', 'emit-relocs'})
        self.assertEqual(set(plan['Native']['ordinary']), ordinary)
        self.assertEqual(set(plan['Native']['emit-relocs']), ordinary | {'MachineDisassembly'})
        self.assertEqual(set(plan['Reference']), set(LEAVES['final'].ROLES))
        self.assertEqual(set(plan['Receipts']), {'Native', 'Reference'})
        self.assertEqual(set(plan['Tools']['Native']), {'readelf', 'objdump'})
        self.assertEqual(set(plan['Tools']['Reference']), {'objdump'})
        self.assertEqual(plan['Reference'], m.plan['Roles']['Reference'])
        self.assertEqual(plan['Native']['ordinary']['Startup'], plan['Native']['emit-relocs']['Startup'])
        self.assertEqual(len(plan['Files']), 56)
        self.assertEqual(plan['Files'], sorted(plan['Files'], key=lambda row: row['Path']))
        self.assertEqual(len({row['Path'].casefold() for row in plan['Files']}), 56)
        selected = {row['Path'] for row in m.plan['Roles']['Native'].values() if row != m.plan['Roles']['Native']['Startup']}
        self.assertFalse(selected.intersection(row['Path'] for row in plan['Files']))
        for role in ('Machine', 'Final', 'LinkMap', 'Disassembly', 'Attributes', 'MachineAttributes'):
            twins = [plan['Native'][kind][role] for kind in ('ordinary', 'emit-relocs')]
            self.assertNotEqual(twins[0]['Path'], twins[1]['Path'])
            self.assertNotEqual(twins[0]['Sha256'], twins[1]['Sha256'])
        for row in plan['Files']:
            self.assertEqual(set(row), {'Path', 'Sha256'})
            self.assertEqual(sha(m.raw[Path(row['Path'])]), row['Sha256'])
        for side, pair in plan['Receipts'].items():
            self.assertEqual(set(pair), {'Receipt', 'Manifest'})
            self.assertEqual(pair['Receipt']['Sha256'], plan['Authority']['Captures'][side]['ReceiptSha256'])
            self.assertEqual(pair['Manifest']['Sha256'], plan['Authority']['Captures'][side]['ManifestSha256'])

    def test_original_fixture_exact_nine_producers_and_seven_new_journals(self):
        m = original_image_fixture(); plan = m.expected_original_plan
        catalog = [(side, kind, role, index) for side, kind, role, index, _, _ in ORIGINAL_PRODUCER_CATALOG]
        self.assertEqual([(row['Side'], row['Kind'], row['Role'], row['CommandIndex']) for row in plan['Producers']], catalog)
        reused = {('Native', 60), ('Native', 63)}
        self.assertEqual(len({(row['Side'], row['CommandIndex']) for row in plan['Producers']} - reused), 7)
        journals = []
        for producer, (_, _, _, _, tool, target) in zip(plan['Producers'], ORIGINAL_PRODUCER_CATALOG):
            self.assertEqual(set(producer), {'Side', 'Kind', 'Role', 'CommandIndex', 'Command', 'Files', 'Output'})
            side, kind = producer['Side'], producer['Kind']
            roles = plan['Native'][kind] if side == 'Native' else plan['Reference']
            self.assertEqual(producer['Output'], roles[producer['Role']])
            self.assertEqual(producer['Command']['Argv'], [plan['Tools'][side][tool]['Path'],
                *(['-hSWsrA', '-lW'] if tool == 'readelf' else ['-drwC', '-Mreg-names-std']), roles[target]['Path']])
            self.assertEqual(set(producer['Files']), {'Journal', 'Stdout', 'Stderr'})
            data = {name: m.raw[Path(row['Path'])] for name, row in producer['Files'].items()}
            self.assertEqual(LEAVES['census'].parsed(data['Journal']), producer['Command'])
            self.assertEqual(data['Stdout'], m.raw[Path(producer['Output']['Path'])])
            self.assertEqual(data['Stderr'], b'')
            journals.append(producer['Files']['Journal']['Path'])
        self.assertEqual(len(set(journals)), 9)

    def test_original_metadata_raw_strings_and_real_strict_json_parser(self):
        m = original_image_fixture(); plan = m.expected_original_plan
        for side in ('Native', 'Reference'):
            for role in ('Receipt', 'Manifest'):
                raw = m.original_metadata[side][role]
                self.assertIs(type(raw), str)
                self.assertEqual(sha(raw.encode('ascii')), plan['Receipts'][side][role]['Sha256'])
                value = LEAVES['census'].parsed(raw.encode('ascii'))
                expected = m.reports[side] if role == 'Receipt' else dict(Artifacts=m.artifacts[side])
                self.assertEqual(value, expected)
                spaced = (raw + ' \n').encode('ascii')
                self.assertEqual(LEAVES['census'].parsed(spaced), value)
                self.assertNotEqual(sha(spaced), plan['Receipts'][side][role]['Sha256'])
        for raw in (b'{"Root":1,"Root":2}', b'{"a":{"Sha256":"x","Sha256":"y"}}',
                    b'{"a":[{"CommandIndex":53,"CommandIndex":60}]}', b'{"x":NaN}',
                    b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e999}', b'{"x":-1e999}',
                    b'{"x":0} trailing', b'{"x":', b'\xff'):
            self.reject(lambda: LEAVES['census'].parsed(raw), 'original metadata strict parse/' + repr(raw))

    def test_original_emitted_frozen_role_ownership_and_real_producer_parser(self):
        m = original_image_fixture(); before = encoded(m.expected_original_plan)
        capture = m.captures['Native']
        group = dict(Root=m.roots['Native'], Result=m.reports['Native'], Artifacts=m.artifacts['Native'])
        def replay():
            originals = LEAVES['final_bindings'].original_roles(capture, binding=lambda p, h: dict(Path=p, Sha256=h))
            LEAVES['binding_replay'].original_ownership(group, originals)
            producers = LEAVES['binding_replay'].producer_bindings(group, originals,
                NS(read=lambda path, digest: m.raw[path]))
            return originals, producers
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('original fixture is memory only')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no original fixture opens')):
            originals, producers = replay()
        emitted = m.expected_original_plan['Native']['emit-relocs']
        for name, role in (('OriginalMachine', 'Machine'), ('OriginalFinal', 'Final'),
                           ('MachineAttributes', 'MachineAttributes'), ('FinalAttributes', 'Attributes')):
            self.assertEqual(originals[name], emitted[role])
        self.assertEqual([row['CommandIndex'] for row in producers], [60, 63])
        for producer in producers:
            for flag in ('JournalEqualsCommand', 'StdoutEqualsAttributeBytes', 'EmptyStderr'):
                self.assertIs(producer[flag], True)
        self.assertEqual(before, encoded(m.expected_original_plan))
        for label in ('journal-command', 'duplicate-json', 'stdout', 'stderr', 'ownership', 'selected-substitution'):
            m = original_image_fixture(); capture = m.captures['Native']
            group = dict(Root=m.roots['Native'], Result=m.reports['Native'], Artifacts=m.artifacts['Native'])
            if label == 'journal-command': m.own('Native', 'command-0060.json', b'{}')
            elif label == 'duplicate-json': m.own('Native', 'command-0060.json', b'{"Argv":[],"Argv":[]}')
            elif label == 'stdout': m.own('Native', 'command-0060.stdout', b'MOCK foreign stdout')
            elif label == 'stderr': m.own('Native', 'command-0060.stderr', b'MOCK warning')
            elif label == 'ownership': del m.artifacts['Native']['emit-relocs/image.elf.ltrans0.ltrans.o']
            else:
                link = next(row for row in m.reports['Native']['Links'] if row['Kind'] == 'emit-relocs')
                link.update(Machine=m.plan['Roles']['Native']['Machine']['Path'],
                    MachineSha256=m.plan['Roles']['Native']['Machine']['Sha256'])
            self.reject(replay, 'original frozen role/producer/' + label)

    def test_original_mock_binding_twins_use_real_frozen_nested_validators(self):
        m = original_binding_fixture(original_image_fixture()); validator = LEAVES['image_binding_validator']
        for row in m.original_runtime_bindings:
            emitted = row['Kind'] == 'emit-relocs'; proof = row['Proof']
            self.assertIs(validator.require_proof(proof, emit_relocs=emitted), proof)
            roles = m.expected_original_plan['Native'][row['Kind']]
            for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'),
                                ('StartupSha256', 'Startup'), ('LinkMapSha256', 'LinkMap')):
                self.assertEqual(proof[field], roles[role]['Sha256'])
            for label, path, value in (
                ('kind', ('EmitRelocs',), not emitted), ('kind-bool', ('EmitRelocs',), int(emitted)),
                ('relocations', ('AppliedBindingRelocations',), 0 if emitted else 10),
                ('bool-count', ('OriginalBindingRelocations',), True),
                ('link-kind', ('LinkContract', 'EmitRelocs'), not emitted),
                ('link-relocations', ('LinkContract', 'AppliedPointerRelocations'), 0 if emitted else 7),
                ('link-cell', ('LinkContract', 'RequiredCellsSatisfied'), False),
                ('link-claim', ('LinkContract', 'FullABIProof'), True),
                ('claim', ('CanonicalProtocolValidated',), True),
                ('additional-consumers', ('AdditionalConsumerCount',), 2)):
                bad = copy.deepcopy(proof); replace_fact(bad, path, value)
                self.reject(lambda: validator.require_proof(bad, emit_relocs=emitted),
                    'original real nested validator/' + row['Kind'] + '/' + label)

    def test_original_emitted_binding_canonical_origins_join_without_selected_substitution(self):
        m = original_binding_fixture(original_image_fixture())
        roots = m.original_canonical_facts['TransportRoots']['Native']
        proof = m.original_runtime_bindings[1]['Proof']; leaf = LEAVES['final_bindings']
        before = encoded([roots, proof])
        joined = leaf.join_origins(roots, proof)
        self.assertEqual(joined, m.original_root_binding_join)
        self.assertIs(joined['SharedBindingOriginsValidated'], True)
        self.assertEqual(joined['SharedOriginCount'], 5)
        self.assertEqual(before, encoded([roots, proof]))
        self.reject(lambda: leaf.join_origins(roots, m.original_runtime_bindings[0]['Proof']),
            'original ordinary proof cannot stand in for emitted canonical machine')
        self.reject(lambda: leaf.join_origins(m.original_canonical_facts['TransportRoots']['Reference'], proof),
            'original Reference roots cannot stand in for Native roots')
        for label in ('machine', 'map', 'provider', 'extent', 'duplicate-origin', 'missing-shared-origin'):
            changed, bound = copy.deepcopy(roots), copy.deepcopy(proof)
            if label == 'machine': changed[0]['RootOrigin']['ProviderSha256'] = '0' * 64
            elif label == 'map': changed[0]['RootOrigin']['LinkMapSha256'] = '0' * 64
            elif label == 'provider': changed[0]['RootOrigin']['Provider'] = m.plan['Roles']['Native']['Machine']['Path']
            elif label == 'extent': bound['MandatoryDefinitions']['SVC_Handler']['Size'] += 2
            elif label == 'duplicate-origin':
                extra = copy.deepcopy(changed[0]['RootOrigin']); extra['Entry'] += 2
                changed[0]['DefinitionOrigins'].append(extra)
            else:
                for root in changed:
                    root['DefinitionOrigins'] = [row for row in root['DefinitionOrigins'] if row['Name'] != leaf.SHARED[-1]]
            self.reject(lambda: leaf.join_origins(changed, bound), 'original real canonical-origin join/' + label)

    def test_original_images_real_planner_metadata_and_complete_records_are_pure(self):
        m = original_binding_fixture(original_image_fixture())
        before = encoded([m.captures, m.artifacts, m.ledgers, m.original_metadata])
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no original planner reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no original planner opens')):
            plan = subject.original_image_inputs(m.captures,
                {side: m.artifacts[side] for side in ('Native', 'Reference')}, m.ledgers,
                lambda p, h: dict(Path=p, Sha256=h))
            self.assertEqual(plan, m.expected_original_plan)
            self.assertEqual(subject.original_image_records(plan), m.expected_original_plan['Files'])
            self.assertEqual(subject.original_image_metadata(plan, m.original_metadata, LEAVES), m.captures)
        self.assertEqual(before, encoded([m.captures, m.artifacts, m.ledgers, m.original_metadata]))
        self.assertEqual(subject.ORIGINAL_INSPECTIONS, ORIGINAL_PRODUCER_CATALOG)
        for row in m.original_runtime_bindings:
            proof = row['Proof']
            for name in ('Reset_Handler', 'pilot_vectors'):
                self.assertEqual(proof['MandatoryDefinitions'][name]['Provider'], proof['StartupProvider'])

    def test_original_images_planner_rejects_independent_ownership_recipes_and_journals(self):
        baseline = original_image_fixture()
        for side in ('Native', 'Reference'):
            for label in ('descriptor-extra', 'receipt-owner', 'tool-owner', 'tool-input-hash', 'startup-owner',
                          'link-order', 'link-digest', 'directory-owner', 'selected-substitution'):
                m = copy.deepcopy(baseline); group, report = m.captures[side], m.captures[side]['Result']
                artifacts = m.artifacts[side]; link = report['Links'][1]
                if label == 'descriptor-extra': group['Extra'] = False
                elif label == 'receipt-owner': artifacts['results.json'] = '0' * 64
                elif label == 'tool-owner': del artifacts['toolchain/bin/arm-none-eabi-objdump.exe']
                elif label == 'tool-input-hash': report['InputHashes'][m.original_tools[side]['objdump']['Path']] = '0' * 64
                elif label == 'startup-owner': report['Sources'][8 if side == 'Native' else 3]['ObjectSha256'] = '0' * 64
                elif label == 'link-order': report['Links'].reverse()
                elif label == 'link-digest': link['MachineSha256'] = '0' * 64
                elif label == 'directory-owner': link['EntireDirectoryArtifacts']['image.elf.dis'] = '0' * 64
                else: link['Machine'] = m.plan['Roles']['Native']['Machine']['Path']
                self.reject(lambda: subject.original_image_inputs(m.captures,
                    {name: m.artifacts[name] for name in ('Native', 'Reference')}, m.ledgers,
                    lambda p, h: dict(Path=p, Sha256=h)), 'original planner/' + side + '/' + label)
        for producer in baseline.original_plan['Producers']:
            for key, value in (('Argv', ['MOCK foreign command']), ('Cwd', 'foreign'), ('Exit', False),
                    ('State', 'RUNNING'), ('Status', 'FAIL'), ('TimedOut', 0), ('StdoutCaptured', 1),
                    ('StderrCaptured', False), ('Error', ''), ('ClosingErrors', ()), ('JournalErrors', False),
                    ('FailurePhase', ''), ('Seconds', True), ('Seconds', -1), ('Seconds', float('inf'))):
                m = copy.deepcopy(baseline)
                m.captures[producer['Side']]['Result']['Commands'][producer['CommandIndex']][key] = value
                self.reject(lambda: subject.original_image_inputs(m.captures,
                    {side: m.artifacts[side] for side in ('Native', 'Reference')}, m.ledgers,
                    lambda p, h: dict(Path=p, Sha256=h)),
                    'original producer/%s/%d/%s/%r' % (producer['Side'], producer['CommandIndex'], key, value))

    def test_original_images_closed_schemas_and_authenticated_raw_metadata_rederivation(self):
        baseline = original_image_fixture()
        for label in ('extra', 'missing-file', 'file-order', 'native-role', 'reference-role', 'tool-role',
                      'receipt-pair', 'producer-count', 'producer-tuple', 'producer-schema', 'stream', 'case-alias', 'hash-conflict'):
            plan = copy.deepcopy(baseline.original_plan)
            if label == 'extra': plan['Extra'] = False
            elif label == 'missing-file': plan['Files'].pop()
            elif label == 'file-order': plan['Files'].reverse()
            elif label == 'native-role': del plan['Native']['ordinary']['MachineAttributes']
            elif label == 'reference-role': del plan['Reference']['MachineDisassembly']
            elif label == 'tool-role': del plan['Tools']['Reference']['objdump']
            elif label == 'receipt-pair': plan['Receipts']['Native']['Extra'] = False
            elif label == 'producer-count': plan['Producers'].pop()
            elif label == 'producer-tuple': plan['Producers'] = tuple(plan['Producers'])
            elif label == 'producer-schema': plan['Producers'][0]['Extra'] = False
            elif label == 'stream': del plan['Producers'][0]['Files']['Stderr']
            elif label == 'case-alias':
                plan['Native']['ordinary']['Startup']['Path'] = plan['Native']['emit-relocs']['Startup']['Path'].upper()
            else: plan['Native']['ordinary']['Startup']['Sha256'] = '0' * 64
            self.reject(lambda: subject.original_image_records(plan), 'original schema/' + label)
        for side in ('Native', 'Reference'):
            for role in ('Receipt', 'Manifest'):
                metadata = copy.deepcopy(baseline.original_metadata); metadata[side][role] += ' \n'
                self.reject(lambda: subject.original_image_metadata(baseline.original_plan, metadata, LEAVES),
                    'original raw metadata hash/' + side + '/' + role)
        metadata = copy.deepcopy(baseline.original_metadata); metadata['Native']['Receipt'] += '\n'
        with patch.object(LEAVES['census'], 'parsed', side_effect=AssertionError('digest precedes parse')) as parsed:
            self.reject(lambda: subject.original_image_metadata(baseline.original_plan, metadata, LEAVES), 'original hash before strict parse')
            parsed.assert_not_called()
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}', '{"x":1e999}'):
            metadata = copy.deepcopy(baseline.original_metadata); plan = copy.deepcopy(baseline.original_plan)
            metadata['Native']['Receipt'] = raw
            plan['Receipts']['Native']['Receipt']['Sha256'] = sha(raw.encode('ascii'))
            self.reject(lambda: subject.original_image_metadata(plan, metadata, LEAVES), 'original authenticated malformed JSON/' + raw)
        for label in ('command', 'producer-order', 'output', 'native-startup', 'reference-machine'):
            plan = copy.deepcopy(baseline.original_plan)
            if label == 'command': plan['Producers'][0]['Command']['Argv'].append('-foreign')
            elif label == 'producer-order': plan['Producers'].reverse()
            elif label == 'output': plan['Producers'][0]['Output'] = copy.deepcopy(plan['Native']['emit-relocs']['MachineAttributes'])
            elif label == 'native-startup': plan['Native']['ordinary']['Startup']['Sha256'] = '0' * 64
            else: plan['Reference']['Machine']['Sha256'] = '0' * 64
            self.reject(lambda: subject.original_image_metadata(plan, baseline.original_metadata, LEAVES),
                'original authenticated metadata rederives plan/' + label)

    def test_original_images_actual_inspector_routes_own_twins_factories_and_single_preflight(self):
        m = original_binding_fixture(original_image_fixture()); core, helpers = original_inspection_mocks(m)
        reads, before = [], encoded([m.original_plan, m.original_metadata, m.original_facts])
        def read(path, digest): reads.append((str(path), digest)); return m.raw[path]
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no original inspector filesystem reads')):
            facts = subject.inspect_original_images(m.original_plan, read, core, LEAVES, helpers)
        self.assertEqual(facts, m.original_facts)
        self.assertEqual(reads, [(row['Path'], row['Sha256']) for row in m.original_plan['Files']])
        self.assertEqual(core.FinalImage.call_count, 2)
        runtime = helpers['image_binding_archive_bindings'].inspect
        for index, kind in enumerate(('ordinary', 'emit-relocs')):
            roles = m.original_plan['Native'][kind]; call = core.FinalImage.call_args_list[index]
            self.assertEqual(call.args, tuple(Path(roles[role]['Path']) for role in ('Machine', 'Final', 'Disassembly')))
            self.assertEqual(call.kwargs, dict(provider_objects={roles[role]['Path']: Path(roles[role]['Path'])
                for role in ('Machine', 'Startup')}, link_map=Path(roles['LinkMap']['Path']), float_abi='soft'))
            binding_call = runtime.call_args_list[index]
            self.assertIs(binding_call.args[1], core)
            self.assertIs(binding_call.args[2], helpers['image_binding_link_audit'])
            self.assertIs(binding_call.args[3], helpers['image_binding_original_bindings'])
            self.assertEqual(binding_call.args[4], m.raw[Path(roles['Attributes']['Path'])].decode('ascii'))
            self.assertIs(binding_call.kwargs['emit_relocs'], index == 1)
            self.assertEqual(binding_call.kwargs['machine_attributes_text'], m.raw[Path(roles['MachineAttributes']['Path'])].decode('ascii'))
        self.assertEqual(runtime.call_count, 2)
        for index, side in enumerate(('Native', 'Reference')):
            roles = m.original_plan['Native']['emit-relocs'] if side == 'Native' else m.original_plan['Reference']
            factory = getattr(helpers['final_' + side.lower() + '_roots'], side + 'CM3LTOImage')
            factory.assert_called_once_with(core, *(Path(roles[role]['Path']) for role in ('Machine', 'Final', 'Disassembly')),
                provider_objects={roles[role]['Path']: Path(roles[role]['Path']) for role in ('Machine', 'Startup')},
                link_map=Path(roles['LinkMap']['Path']))
            self.assertEqual(helpers['final_decoder'].Object.call_args_list[index].args,
                (Path(roles['Machine']['Path']), Path(roles['MachineDisassembly']['Path'])))
            getattr(helpers['final_' + side.lower() + '_protocol'], side + 'ProtocolView').assert_called_once()
        join_call = helpers['final_archive_join'].check_archive_pair.call_args
        self.assertIs(join_call.args[2], helpers['final_checker'])
        self.assertEqual(join_call.args[3:5], tuple(m.raw[Path(m.original_plan['Ledgers'][name]['Path'])].decode('ascii') for name in ('Master', 'Policy')))
        self.assertIs(join_call.args[5], helpers['final_join'])
        self.assertEqual(before, encoded([m.original_plan, m.original_metadata, m.original_facts]))

    def test_original_images_preflight_and_actual_journal_bytes_reject_drift_before_inspection(self):
        m = original_binding_fixture(original_image_fixture())
        for item in m.original_plan['Files']:
            def read(path, digest):
                return m.raw[path] + b'!' if str(path) == item['Path'] else m.raw[path]
            self.reject(lambda: subject.inspect_original_images(m.original_plan, read, NS(), LEAVES, {}),
                'original immutable preflight/' + item['Path'])
        for producer in m.original_plan['Producers']:
            plan = copy.deepcopy(m.original_plan); changed = copy.deepcopy(m.raw)
            selected = next(row for row in plan['Producers'] if row['Side'] == producer['Side'] and row['CommandIndex'] == producer['CommandIndex'])
            path = Path(selected['Files']['Journal']['Path'])
            changed[path] = b'{}'; digest = sha(changed[path])
            selected['Files']['Journal']['Sha256'] = digest; plan['Files'] = original_image_files(plan)
            metadata = copy.deepcopy(m.original_metadata)
            manifest = LEAVES['census'].parsed(metadata[producer['Side']]['Manifest'].encode('ascii'))
            manifest['Artifacts'][path.relative_to(m.roots[producer['Side']]).as_posix()] = digest
            raw = encoded(manifest); manifest_path = Path(plan['Receipts'][producer['Side']]['Manifest']['Path'])
            changed[manifest_path] = raw; plan['Receipts'][producer['Side']]['Manifest']['Sha256'] = sha(raw)
            plan['Authority']['Captures'][producer['Side']]['ManifestSha256'] = sha(raw)
            plan['Files'] = original_image_files(plan)
            self.reject(lambda: subject.inspect_original_images(plan, lambda p, h: changed[p], NS(), LEAVES, {}),
                'original authenticated wrong journal/%s/%d' % (producer['Side'], producer['CommandIndex']))

    def test_original_images_join_independent_authorities_and_no_selected_substitution(self):
        baseline = terminal(fixture()); before = encoded([baseline.oi, baseline.oifacts, baseline.p, baseline.sf, baseline.originalfacts, baseline.fw])
        self.assertEqual(original_image_join(baseline), dict(OriginalImageFactsJoined=True, RuntimeBindingTwins=2,
            CanonicalBodies=6, InspectionProducers=9, ReadFiles=56, SharedRootBindingOrigins=5,
            TransportControlsExecuted=0, CanonicalControlsExecuted=0, RequiredCellsSatisfied=0))
        self.assertEqual(before, encoded([baseline.oi, baseline.oifacts, baseline.p, baseline.sf, baseline.originalfacts, baseline.fw]))
        hashes = {row['Path']: row['Sha256'] for row in union(baseline)}
        for row in baseline.oi['Files']: self.assertEqual(hashes[row['Path']], row['Sha256'])
        for label in ('native-authority', 'reference-authority', 'master-ledger', 'policy-ledger', 'native-report',
                      'native-shared', 'reference-shared', 'reference-role', 'census-final', 'census-machine', 'selected-native'):
            m = copy.deepcopy(baseline)
            if label.endswith('-authority'): m.sf['Authority']['Captures'][label.split('-')[0].title()]['ReceiptSha256'] = '0' * 64
            elif label.endswith('-ledger'): m.sf['Ledgers'][label.split('-')[0].title()]['Sha256'] = '0' * 64
            elif label == 'native-report': m.fw['Authority']['Native']['Commands'][53]['Argv'].append('-foreign')
            elif label.endswith('-shared'): m.p['Authority']['Shared']['CaptureGroups'][label.split('-')[0].title()]['ReceiptSha256'] = '0' * 64
            elif label == 'reference-role': m.sf['Roles']['Reference']['Machine']['Sha256'] = '0' * 64
            elif label == 'census-final': m.originalfacts['OriginalEmittedFinal'] = copy.deepcopy(m.sf['Roles']['Native']['Final'])
            elif label == 'census-machine': m.originalfacts['OriginalMachine']['ObjectSha256'] = '0' * 64
            else:
                m.oifacts['RuntimeBindings'][1]['Proof']['MachineSha256'] = m.sf['Roles']['Native']['Machine']['Sha256']
            self.reject(lambda: original_image_join(m), 'original independent join/' + label)
        for label, path, value in original_fact_mutants(baseline.oifacts):
            m = copy.deepcopy(baseline); replace_fact(m.oifacts, path, value)
            self.reject(lambda: original_image_join(m), 'original join fact/' + label, exception=ValueError)
        no_ci = copy.deepcopy(baseline); self.assertNotIn('HostedCIQualified', no_ci.oifacts['CanonicalJoin'])
        self.assertEqual(original_image_join(no_ci), baseline.oij)
        no_ci.oifacts['CanonicalJoin']['HostedCIQualified'] = False
        self.assertEqual(original_image_join(no_ci), baseline.oij)

    def test_original_images_terminal_refreshed_mutants_counters_and_all_phase_revocation(self):
        baseline = terminal(fixture()); require(baseline)
        for field, value in dict(RetainedJournalsInspected=151, OriginalImageReadFiles=56,
            OriginalRuntimeBindingTwinsInspected=2, OriginalCanonicalBodies=6, OriginalInspectionProducersAuthenticated=9).items():
            self.assertIs(type(baseline.report[field]), int); self.assertEqual(baseline.report[field], value)
            m = copy.deepcopy(baseline); m.report[field] = True
            self.reject(lambda: require(m), 'original literal terminal counter/' + field)
        for label, path, value in original_fact_mutants(baseline.oifacts):
            m = copy.deepcopy(baseline); replace_fact(m.report['OriginalImageFacts'], path, value)
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'original terminal refreshed fact/' + label, exception=ValueError)
        for phase in ('OriginalRuntimeBindingsRecomputed', 'OriginalCanonicalRootsRecomputed',
                      'OriginalInspectionProducersRecomputed', 'OriginalImageFactsJoined'):
            self.assertIn(phase, subject.PHASES)
            m = copy.deepcopy(baseline); m.report[phase] = 1
            self.reject(lambda: require(m), 'original terminal literal phase/' + phase)
        for label in ('metadata-hash', 'producer-command', 'canonical-root-provider', 'join', 'missing-copy', 'closure'):
            m = copy.deepcopy(baseline)
            if label == 'metadata-hash': m.report['OriginalImageFacts']['Metadata']['Native']['Receipt'] += '\n'
            elif label == 'producer-command': m.report['OriginalImageInputs']['Producers'][0]['Command']['Argv'].append('-foreign')
            elif label == 'canonical-root-provider': m.report['OriginalImageFacts']['TransportRoots']['Native'][0]['RootOrigin']['Provider'] += '-foreign'
            elif label == 'join': m.report['OriginalImageJoin']['SharedRootBindingOrigins'] = 4
            elif label == 'missing-copy':
                path = m.report['OriginalImageInputs']['Producers'][0]['Files']['Journal']['Path']
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != path]
            else:
                path = m.report['OriginalImageInputs']['Native']['ordinary']['Machine']['Path']
                del m.report['ExperimentAdmission']['InputHashes'][path]
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'original terminal refreshed/' + label, exception=ValueError)
        output = PROVIDERS.OwnedOutput.__new__(PROVIDERS.OwnedOutput)
        output.phases, output.expected = subject.PHASES, {}
        output._root = Mock(side_effect=ValueError('MOCK original late output root refusal'))
        output._write = Mock(side_effect=AssertionError('no writes after lost root'))
        report = copy.deepcopy(baseline.report)
        self.reject(lambda: output.revoke(report, ValueError('MOCK original late join failure')), 'original late failure revocation')
        self.assertEqual(report['Status'], 'FAIL')
        for phase in subject.PHASES: self.assertIs(report[phase], False)
        output._write.assert_not_called()
        output._root, output._write = Mock(), Mock()
        report = copy.deepcopy(baseline.report)
        output.revoke(report, ValueError('MOCK original late join failure'))
        self.assertEqual(output._write.call_count, 2)
        persisted = json.loads(output._write.call_args_list[0].args[1])
        self.assertEqual(persisted['Status'], 'FAIL')
        for phase in subject.PHASES: self.assertIs(persisted[phase], False)

    def test_selected_common_real_frozen_leaf_with_mocked_policy_census(self):
        self.assertEqual(sha(LEAVES['final_common_effects'].__executed_source_bytes__), COMMON_LEAF_PIN)
        self.assertEqual(sha(COMMON_MODEL.__executed_source_bytes__), COMMON_MODEL_PIN)
        for references in (False, True):
            item = COMMON_MODEL.fixture(references=references)
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('pure leaf, no filesystem')), \
                    patch.object(builtins, 'open', side_effect=AssertionError('pure leaf, no opens')):
                proof = COMMON_MODEL.inspect(item)
            self.assertEqual([row['Name'] for row in proof['Bodies']], list(LEAVES['final_common_effects'].PROTECTED))
            self.assertEqual(proof['AppliedCommonReferences'], 56 if references else 0)
            self.assertEqual(proof['MachineSha256'], sha(item.image.prelink.data))
            self.assertEqual(proof['FinalSha256'], sha(item.image.final.data))
            item.policy.inspect_lowered.assert_called_once_with(item.image.prelink, item.core,
                item.machine_dump, item.ir_definitions, whole_image=True)
            item.policy.inspect_final.assert_called_once_with(item.image.final, item.core, item.final_dump, item.ir_definitions)
            self.assertIs(item.helpers['attributes'], COMMON_MODEL.attributes)
            self.assertIs(item.helpers['slot_core'], COMMON_MODEL.slot)
            for field in LEAVES['final_common_effects'].NONCLAIMS: self.assertIs(proof[field], False)

    def test_selected_common_real_frozen_leaf_rejects_bytes_symbols_and_relocations(self):
        for label in ('nonrelocated-byte', 'missing-relocation', 'instruction-bytes', 'clone', 'compiler-hook', 'missing-common'):
            item = COMMON_MODEL.fixture()
            if label == 'nonrelocated-byte': COMMON_MODEL.write(item.image.final, 1, 0, b'\x01\xbf')
            elif label == 'missing-relocation': item.image.final.relocations.pop((1, 4))
            elif label == 'instruction-bytes': item.image.instructions[(1, COMMON_MODEL.TEXT)] = ('nop', '', b'\0\0')
            elif label in ('clone', 'compiler-hook'):
                name = COMMON_MODEL.PROTECTED[0] + '.isra.0' if label == 'clone' else '__stack_chk_fail'
                item.image.prelink.symbols.append(COMMON_MODEL.symbol(name, 0, 0, 'STT_NOTYPE', 'SHN_UNDEF', 18))
            else: item.image.prelink.symbols[1]['name'] = 'missing-common'
            self.reject(lambda: COMMON_MODEL.inspect(item), 'actual frozen leaf, mocked policy census/' + label)

    def test_selected_dump_producers_real_parser_safe_planner_and_raw_evidence(self):
        leaf = LEAVES['effect_replay']
        with patch.object(leaf, 'prepare', side_effect=AssertionError('no sibling effect admission')), \
                patch.object(leaf, 'run', side_effect=AssertionError('no sibling effect run')), \
                patch.object(Path, 'read_bytes', side_effect=AssertionError('planner uses enrolled buffers')):
            m = image_fixture(); before = copy.deepcopy([m.policy, m.captures, m.image_plan])
            image_replan(m)
            self.assertEqual(before, [m.policy, m.captures, m.image_plan])
            for proof in m.image_plan['DumpProducers']:
                self.assertEqual(set(proof), {'Role', 'CommandIndex', 'Command', 'Files', 'Disassembly',
                    'JournalEqualsCommand', 'StdoutEqualsDisassembly', 'EmptyStderr'})
                self.assertEqual(m.raw[Path(proof['Files']['Journal']['Path'])], encoded(proof['Command']))
                self.assertEqual(m.raw[Path(proof['Files']['Stdout']['Path'])], m.raw[Path(proof['Disassembly']['Path'])])
            for index in (35, 36):
                for label in ('journal', 'duplicate-json', 'stdout', 'stderr', 'owner', 'exit-bool', 'expected-bool',
                              'recipe', 'cwd', 'duration-bool', 'duration-negative', 'journal-errors'):
                    m = image_fixture(); command = m.reports['Policy']['Commands'][index]
                    prefix = 'commands/%03d.' % index
                    if label == 'journal': m.own('Policy', prefix + 'json', b'{}')
                    elif label == 'duplicate-json': m.own('Policy', prefix + 'json', b'{"Exit":0,"Exit":0}')
                    elif label == 'stdout': m.own('Policy', prefix + 'stdout', b'foreign dump')
                    elif label == 'stderr': m.own('Policy', prefix + 'stderr', b'warning')
                    elif label == 'owner': del m.artifacts['Policy'][prefix + 'json']
                    else:
                        if label == 'exit-bool': command['Exit'] = False
                        elif label == 'expected-bool': command['ExpectedExit'] = False
                        elif label == 'recipe': command['Argv'].remove('-z')
                        elif label == 'cwd': command['Cwd'] += '-foreign'
                        elif label == 'duration-bool': command['Seconds'] = True
                        elif label == 'duration-negative': command['Seconds'] = -1
                        else: command['JournalErrors'] = False
                        m.own('Policy', prefix + 'json', encoded(command))
                    self.reject(lambda: image_replan(m), 'raw selected dump producer/%d/' % index + label)

    def test_selected_common_exact_schema_censuses_bodies_and_fresh_surface(self):
        baseline = image_fixture()
        for label, path, value in common_mutants(baseline.image_facts):
            facts = copy.deepcopy(baseline.image_facts); replace_fact(facts, path, value)
            self.reject(lambda: subject.join_selected_common_effects(baseline.image_plan, facts, baseline.provider_facts, LEAVES),
                'selected common exact schema and census/' + label)
        for group in ('Bodies', 'Origins', 'MachineCensus', 'FinalCensus'):
            facts = copy.deepcopy(baseline.image_facts); del facts['CommonEffects'][group]
            self.reject(lambda: subject.join_selected_common_effects(baseline.image_plan, facts, baseline.provider_facts, LEAVES),
                'selected common missing field/' + group)
        facts = copy.deepcopy(baseline.image_facts); facts['CommonEffects']['FullABIProof'] = False
        facts['CommonEffects']['Extra'] = False
        self.reject(lambda: subject.join_selected_common_effects(baseline.image_plan, facts, baseline.provider_facts, LEAVES),
            'selected common extra field')

    def test_selected_dump_terminal_proofs_bind_independent_commands_tools_and_journals(self):
        baseline = terminal(fixture())
        for ordinal in range(2):
            for label in ('extra', 'role', 'index-bool', 'flag-int', 'disassembly', 'journal-path', 'journal-hash',
                          'stdout-hash', 'stderr-hash', 'independent-command', 'independent-tool-hash'):
                m = copy.deepcopy(baseline); row = m.si['DumpProducers'][ordinal]
                if label == 'extra': row['Extra'] = False
                elif label == 'role': row['Role'] = 'foreign'
                elif label == 'index-bool': row['CommandIndex'] = True
                elif label == 'flag-int': row['JournalEqualsCommand'] = 1
                elif label == 'disassembly': row['Disassembly']['Sha256'] = '0' * 64
                elif label == 'journal-path': row['Files']['Journal']['Path'] += '.foreign'
                elif label == 'journal-hash': row['Files']['Journal']['Sha256'] = '0' * 64
                elif label == 'stdout-hash': row['Files']['Stdout']['Sha256'] = '0' * 64
                elif label == 'stderr-hash': row['Files']['Stderr']['Sha256'] = '0' * 64
                elif label == 'independent-command': m.fw['Authority']['Report']['Commands'][35 + ordinal]['Argv'][0] += '.foreign'
                else:
                    tool = subject.composition_tools(m.s, m.p)['objdump']
                    m.fw['Authority']['Report']['InputHashes'][tool['Path']] = '0' * 64
                m.si['Files'] = image_files(m.si)
                with self.subTest(producer=ordinal, case=label):
                    self.reject(lambda: selected_image_join(m), 'independent selected dump/' + str(ordinal) + '/' + label)

    def test_selected_common_frozen_three_origin_overlaps_reject_independent_drift(self):
        m = image_fixture(); facts = m.image_facts; helper = LEAVES['effect_replay']
        joined = helper.join_origins(facts['CommonEffects'], facts['Bindings']['BindingProof'],
            facts['Isolation']['SlotProof'], facts['ThreadPlacement'])
        self.assertEqual(joined, facts['CommonOriginJoin'])
        for row, expected in zip(joined['Catalogs'], (helper.BOUND_COMMON, helper.SLOT_COMMON, helper.THREAD_COMMON)):
            self.assertEqual(set(row['Names']), set(expected))
            for name in expected:
                bad = copy.deepcopy(facts)
                next(origin for origin in bad['CommonEffects']['Origins'] if origin['Name'] == name)['Entry'] += 2
                self.reject(lambda: helper.join_origins(bad['CommonEffects'], bad['Bindings']['BindingProof'],
                    bad['Isolation']['SlotProof'], bad['ThreadPlacement']), 'real frozen common overlap/' + row['Catalog'] + '/' + name)
        for group in ('CommonEffects', 'CommonOriginJoin', 'IRDefinitionSurface'):
            m = with_selected_image(with_selected_final(original_census_facts(with_auxiliary(with_compile(fixture(), provenance=True)))))
            del m.sifacts[group]
            self.reject(lambda: selected_image_join(m), 'exact seven selected image groups/' + group)

    def test_selected_common_terminal_refreshed_expected_and_all_phase_revocation(self):
        baseline = terminal(fixture()); require(baseline)
        for label, path, value in common_mutants(baseline.sifacts):
            m = copy.deepcopy(baseline); replace_fact(m.report['SelectedImageFacts'], path, value)
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal refreshed selected common/' + label)
        phases = ('SelectedWholeImageCensusesRecomputed', 'SelectedCommonBodyEffectsRecomputed', 'SelectedCommonOriginsJoined')
        for field in (*phases, 'SelectedDisassemblyJournalsAuthenticated', 'SelectedWholeImageCensusesInspected',
                      'SelectedProtectedCommonBodiesInspected'):
            self.assertIn(field, baseline.report)
            m = copy.deepcopy(baseline); m.report[field] = False
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'terminal common phase/count/' + field)
        output = object.__new__(PROVIDERS.OwnedOutput)
        output.phases, output.expected = subject.PHASES, {}
        output._root, output._write = Mock(), Mock()
        report = copy.deepcopy(baseline.report)
        PROVIDERS.OwnedOutput.revoke(output, report, ValueError('synthetic late failure'))
        self.assertEqual(report['Status'], 'FAIL')
        for phase in subject.PHASES: self.assertIs(report[phase], False)
        self.assertEqual(output._write.call_count, 2)
        for row in baseline.si['DumpProducers']:
            for kind in ('Journal', 'Stdout', 'Stderr'):
                m = copy.deepcopy(baseline); path = row['Files'][kind]['Path']
                m.report['InputCopies'] = [entry for entry in m.report['InputCopies'] if entry['Original'] != path]
                m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
                self.reject(lambda: require(m), 'terminal selected dump copy/' + row['Role'] + '/' + kind)

    def test_owned_output_real_hardlink_guards_and_foreign_manifest_revokes_receipt(self):
        for name in ('results.json', 'artifacts.json'):
            scratch = OUTPUT_DIR / 'filesystem' / name
            scratch.mkdir(parents=True, exist_ok=False)
            output = PROVIDERS.OwnedOutput(scratch / 'output', NS(checked_path=lambda path, **kwargs: Path(path)), phases=subject.PHASES)
            report = dict(Status=subject.PASS, **dict.fromkeys(subject.PHASES, True))
            output.put('nested/file.bin', b'owned')
            output.seal(report)
            victim = scratch / 'watched-victim.bin'; raw = b'watched input must not be truncated'
            victim.write_bytes(raw)
            target = output.path / name
            target.rename(scratch / ('original-' + name))
            os.link(victim, target)
            self.reject(lambda: output.revoke(report, ValueError('synthetic late failure')), 'hardlinked ' + name)
            self.assertEqual(victim.read_bytes(), raw); self.assertEqual(target.read_bytes(), raw)
            self.assertEqual(report['Status'], 'FAIL')
            self.assertTrue(all(report[phase] is False for phase in subject.PHASES))
            if name == 'artifacts.json':
                persisted = json.loads((output.path / 'results.json').read_bytes())
                self.assertEqual(persisted['Status'], 'FAIL')

    def test_owned_output_lost_root_refuses_recovery_and_never_recreates(self):
        scratch = OUTPUT_DIR / 'filesystem/lost-root'; scratch.mkdir(parents=True, exist_ok=False)
        output = PROVIDERS.OwnedOutput(scratch / 'output', NS(checked_path=lambda path, **kwargs: Path(path)), phases=subject.PHASES)
        report = dict(Status=subject.PASS, **dict.fromkeys(subject.PHASES, True))
        output.seal(report)
        output.path.rename(scratch / 'original-output')
        self.reject(lambda: output.revoke(report, ValueError('synthetic lost root')), 'lost root', exception=(ValueError, FileNotFoundError))
        self.assertFalse(output.path.exists())
        self.assertEqual(report['Status'], 'FAIL')

    def test_selected_controls_real_constructor_records_union_and_native_raw_metadata(self):
        m = terminal(fixture()); leaf = LEAVES['control_facts']
        before = encoded([m.controls, m.controlfacts, m.aux, m.p, m.s, m.oi, m.oifacts])
        native = json.loads(m.oifacts['Metadata']['Native']['Receipt'])
        tools = subject.composition_tools(m.s, m.p)
        self.assertEqual(native['Sources'], m.p['Provider']['NativeSources'])
        self.assertEqual(len(native['Sources']), 9)
        self.assertEqual(native['CapturedCompiler'], tools['gcc']['Path'])
        self.assertEqual(set(native['ResolvedWorkers']), {'lto1', 'as', 'ld'})
        self.assertEqual(set(tools), {'gcc', 'readelf', 'nm', 'objdump', 'lto1', 'as', 'plugin', 'ar'})
        for tool in tools.values(): self.assertEqual(native['InputHashes'][tool['Path']], tool['Sha256'])
        for name in ('lto1', 'as'): self.assertEqual(native['ResolvedWorkers'][name], tools[name])
        linker = native['ResolvedWorkers']['ld']
        self.assertEqual(native['InputHashes'][linker['Path']], linker['Sha256'])
        bind = Mock(side_effect=lambda p, h: dict(Path=p, Sha256=h))
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no filesystem reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no dependency reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no input opens')):
            plan = subject.selected_control_inputs(m.aux, m.p, m.s, native, bind, LEAVES)
            records = leaf.records(plan)
            joined = leaf.require_facts(plan, m.controlfacts)
            self.assertEqual(selected_control_join(m), joined)
            paths = {row['Path']: row['Sha256'] for row in union(m)}
        self.assertEqual(plan, m.controls)
        self.assertEqual(bind.call_args_list, [unittest.mock.call(row['Path'], row['Sha256']) for row in records])
        self.assertEqual(len(records), len({row['Path'].casefold() for row in records}))
        for row in records:
            self.assertEqual(paths[row['Path']], row['Sha256'])
            self.assertEqual(sha(m.raw[Path(row['Path'])]), row['Sha256'])
        self.assertIn(linker['Path'], paths)
        self.assertEqual(joined, m.controljoin)
        self.assertEqual(before, encoded([m.controls, m.controlfacts, m.aux, m.p, m.s, m.oi, m.oifacts]))
        self.assertEqual([row['Name'] for row in plan['Report']['Compilations']], [row[0] for row in leaf.CASES])
        self.assertEqual(len(plan['Report']['Controls']), 5)
        self.assertEqual(len(plan['Report']['Commands']), 30)
        self.assertEqual(sum(len(row['DependencyFiles']) for row in plan['Report']['Compilations']), 10)
        root = Path(plan['Descriptor']['Build'])
        self.assertEqual(json.loads(m.raw[root / 'results.json']), plan['Report'])
        self.assertEqual(json.loads(m.raw[root / 'artifacts.json']), dict(Artifacts=plan['Artifacts']))
        for field, value in dict(RetainedJournalsInspected=151, CompilationsInspected=16,
            DependencyFilesInspected=32, SelectedLinkControlCompiles=5, SelectedLinkControlDependencyFiles=10,
            SelectedLinkControlUndefinedCauses=3, SelectedLinkControlDuplicateCauses=2).items():
            self.assertIs(type(m.report[field]), int); self.assertEqual(m.report[field], value)

    def test_selected_controls_independent_native_linker_and_all_eight_tool_hashes(self):
        m = with_auxiliary(with_compile(fixture(), provenance=True))
        baseline = m.original_capture_model.reports['Native']
        tools = subject.composition_tools(m.s, m.p)
        labels = ('sources', 'compiler', 'linker-path', 'linker-hash', 'missing-linker',
            'lto1-path', 'lto1-hash', 'as-path', 'as-hash')
        labels += tuple('hash-' + name for name in tools) + tuple('missing-hash-' + name for name in tools)
        for label in labels:
            native = copy.deepcopy(baseline)
            if label == 'sources': native['Sources'][0]['CompileFlags'].append('-foreign')
            elif label == 'compiler': native['CapturedCompiler'] += '-foreign'
            elif label == 'linker-path':
                row = native['ResolvedWorkers']['ld']; row['Path'] += '-foreign'
                native['InputHashes'][row['Path']] = row['Sha256']
            elif label == 'linker-hash': native['InputHashes'][native['ResolvedWorkers']['ld']['Path']] = '0' * 64
            elif label == 'missing-linker': del native['ResolvedWorkers']['ld']
            elif label.startswith('missing-hash-'): del native['InputHashes'][tools[label.removeprefix('missing-hash-')]['Path']]
            elif label.startswith('hash-'): native['InputHashes'][tools[label.removeprefix('hash-')]['Path']] = '0' * 64
            else:
                name, field = label.split('-')
                native['ResolvedWorkers'][name]['Path' if field == 'path' else 'Sha256'] = (
                    native['ResolvedWorkers'][name]['Path'] + '-foreign' if field == 'path' else '0' * 64)
            self.reject(lambda: subject.selected_control_inputs(m.aux, m.p, m.s, native,
                lambda p, h: dict(Path=p, Sha256=h), LEAVES), 'independent Native control/' + label)

    def test_selected_controls_route_and_closed_input_records_reject_independent_drift(self):
        baseline = terminal(fixture())
        for label in ('argv', 'diagnostic', 'delta', 'inputs', 'final', 'map', 'ordinary'):
            m = copy.deepcopy(baseline)
            route = m.aux['Authority']['LinkControls']['Report']['Route']
            if label == 'argv': route['OriginalArgv'].append('-foreign')
            elif label == 'diagnostic': route['DiagnosticArgv'].append('-v')
            elif label == 'delta': route['DiagnosticDelta'][0]['Count'] = 2
            elif label == 'inputs': route['Inputs'].reverse()
            elif label in ('final', 'map'): route['Captured' + label.title()]['Sha256'] = '0' * 64
            else: route['NativeOrdinaryArgv'].append('-foreign')
            m.controls['Report']['Route'] = copy.deepcopy(route)
            self.reject(lambda: selected_control_join(m), 'independent selected-control route/' + label, exception=ValueError)
        for label in ('extra', 'missing-file', 'file-hash', 'native-nine', 'members-six', 'commands-thirty',
                      'compiles-five', 'controls-five', 'external-dependency', 'tool', 'linker', 'substituted-binding'):
            plan = copy.deepcopy(baseline.controls)
            if label == 'extra': plan['Foreign'] = True
            elif label == 'missing-file': plan['Files'].pop()
            elif label == 'file-hash': plan['Files'][0]['Sha256'] = '0' * 64
            elif label == 'native-nine': plan['NativeSources'].pop()
            elif label == 'members-six': plan['Members'].pop()
            elif label == 'commands-thirty': plan['Report']['Commands'].pop()
            elif label == 'compiles-five': plan['Report']['Compilations'].pop()
            elif label == 'controls-five': plan['Report']['Controls'].pop()
            elif label == 'external-dependency': plan['Report']['Compilations'][0]['Dependencies'][-1]['Sha256'] = '0' * 64
            elif label == 'tool': del plan['Tools']['ar']
            elif label == 'linker': plan['Linker']['Path'] += '-foreign'
            else:
                self.reject(lambda: subject.selected_control_inputs(baseline.aux, baseline.p, baseline.s,
                    baseline.original_capture_model.reports['Native'], lambda p, h: dict(Path=p, Sha256='0' * 64), LEAVES),
                    'control binding substitution', exception=ValueError)
                continue
            self.reject(lambda: LEAVES['control_facts'].records(plan), 'closed control records/' + label)

    def test_selected_controls_real_require_facts_rejects_closed_fact_mutations(self):
        m = terminal(fixture()); leaf = LEAVES['control_facts']
        self.assertEqual(leaf.require_facts(m.controls, m.controlfacts), m.controljoin)
        mutations = [('scope', ('Scope',), 'foreign'), ('count-type', ('ControlCompiles',), True),
            ('dependency-count', ('DependencyFiles',), 9), ('undefined-count', ('IntendedUndefinedCauses',), 2),
            ('duplicate-count', ('IntendedDuplicateCauses',), 3), ('archive', ('ArchiveSha256',), '0' * 64),
            ('source', ('Results', 0, 'Source', 'Sha256'), '0' * 64),
            ('dependency', ('Results', 0, 'Dependencies'), []), ('slim', ('Results', 0, 'SlimIR'), {}),
            ('undefined-cause', ('Results', 0, 'Cause'), {}), ('reverse-cause', ('Results', 2, 'Cause'), {}),
            ('duplicate-cause', ('Results', 3, 'Cause'), {}), ('diagnostic', ('Results', 0, 'Classification'), {}),
            ('route', ('Results', 0, 'ConsumedInputs'), []), ('link-index', ('Results', 0, 'LinkCommandIndex'), 8),
            ('positive', ('Positive', 'Comparison', 'Identical'), False)]
        mutations += [(name, (name,), 1) for name in leaf.PHASES]
        mutations += [(name, (name,), True) for name in leaf.NONCLAIMS]
        for label, path, value in mutations:
            facts = copy.deepcopy(m.controlfacts); replace_fact(facts, path, value)
            self.reject(lambda: leaf.require_facts(m.controls, facts), 'closed control facts/' + label, exception=ValueError)
        for label in ('extra', 'missing'):
            facts = copy.deepcopy(m.controlfacts)
            if label == 'extra': facts['Foreign'] = True
            else: del facts['Scope']
            self.reject(lambda: leaf.require_facts(m.controls, facts), 'closed control facts/' + label, exception=ValueError)

    def test_selected_controls_join_uses_authenticated_raw_native_not_cached_native(self):
        m = terminal(fixture()); expected = copy.deepcopy(m.controljoin)
        m.original_capture_model.reports['Native']['CapturedCompiler'] += '-cached-only'
        self.assertEqual(selected_control_join(m), expected)
        m.oifacts['Metadata']['Native']['Receipt'] += '\n'
        self.reject(lambda: selected_control_join(m), 'control raw Native receipt authentication', exception=ValueError)

    def test_selected_controls_terminal_rejoins_refreshed_expected_and_revokes_six_phases(self):
        baseline = terminal(fixture()); require(baseline)
        for field in ('SelectedControlInputs', 'SelectedControlFacts', 'SelectedControlJoin'):
            self.assertIn(field, subject.EVIDENCE)
        for label in ('input-linker', 'input-native', 'input-tool', 'input-route', 'fact-cause', 'fact-phase',
                      'join', 'missing-copy', 'closure', 'mirrored-report-and-fact'):
            m = copy.deepcopy(baseline); plan, facts = m.report['SelectedControlInputs'], m.report['SelectedControlFacts']
            if label == 'input-linker': plan['Linker']['Sha256'] = '0' * 64
            elif label == 'input-native': plan['NativeSources'][0]['CompileFlags'].append('-foreign')
            elif label == 'input-tool': plan['Tools']['gcc']['Sha256'] = '0' * 64
            elif label == 'input-route': plan['Report']['Route']['Inputs'].reverse()
            elif label == 'fact-cause': facts['Results'][0]['Cause'] = {}
            elif label == 'fact-phase': facts['ControlDiagnosticCausesRecomputed'] = 1
            elif label == 'join': m.report['SelectedControlJoin']['SelectedLinkControlCausesJoined'] = 1
            elif label == 'missing-copy':
                m.report['InputCopies'] = [row for row in m.report['InputCopies'] if row['Original'] != plan['Linker']['Path']]
            elif label == 'closure': del m.report['ExperimentAdmission']['InputHashes'][plan['Linker']['Path']]
            else:
                plan['Report']['Compilations'][0]['SourceDeltas'] = []
                facts['Results'][0]['SourceDeltas'] = []
            m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
            self.reject(lambda: require(m), 'refreshed control terminal/' + label, exception=ValueError)
        for field in ('SelectedLinkControlCompiles', 'SelectedLinkControlDependencyFiles',
                      'SelectedLinkControlUndefinedCauses', 'SelectedLinkControlDuplicateCauses'):
            m = copy.deepcopy(baseline); m.report[field] = True
            self.reject(lambda: require(m), 'literal control counter/' + field, exception=ValueError)
        for phase in CONTROL_PHASES:
            self.assertIn(phase, subject.PHASES)
            m = copy.deepcopy(baseline); m.report[phase] = 1
            self.reject(lambda: require(m), 'literal control phase/' + phase, exception=ValueError)
        output = PROVIDERS.OwnedOutput.__new__(PROVIDERS.OwnedOutput)
        output.phases, output.expected, output._root, output._write = subject.PHASES, {}, Mock(), Mock()
        report = copy.deepcopy(baseline.report)
        output.revoke(report, ValueError('MOCK selected-control terminal join failure'))
        self.assertEqual(report['Status'], 'FAIL')
        self.assertEqual(output._write.call_count, 2)
        persisted = json.loads(output._write.call_args_list[0].args[1])
        self.assertEqual(persisted['Status'], 'FAIL')
        for phase in subject.PHASES:
            self.assertIs(report[phase], False); self.assertIs(persisted[phase], False)

    def test_pure_boundaries_do_not_open_files_or_start_admission(self):
        m = fixture()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no input filesystem reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no dependency parser')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no input opens')), \
                patch.object(subject, 'prepare', side_effect=AssertionError('no actual admission')):
            self.assertTrue(join(m)['RetainedCompilerExperimentFactsJoined'])
            self.assertTrue(union(m))


class PrivateControlTests(unittest.TestCase):
    """Real joins/bind_edits, synthetic private admission and image verdicts only."""
    reject = Tests.reject

    def joined(self, m):
        return subject.join_private_controls(m.report['SelectedFinalInputs'], m.report['SelectedFinalFacts'],
            m.report['PrivateControls'], m.report['PrivateControlFiles'], m.private_state, LEAVES, m.output.path)

    def refreshed_rejection(self, m, label):
        m.expected = {name: copy.deepcopy(m.report[name]) for name in subject.EVIDENCE}
        self.reject(lambda: require(m), label, exception=ValueError)

    def test_private_source_pins_four_direct_helpers_and_six_enrolled_sources(self):
        leaf = LEAVES['final_controls']
        self.assertEqual(set(subject.LEAVES) & {'private_writes', 'final_controls'}, {'private_writes', 'final_controls'})
        for name in ('private_writes', 'final_controls'):
            filename, pin = subject.LEAVES[name]
            self.assertEqual(sha(INPUTS[HERE / filename]), pin)
            self.assertEqual(LEAVES[name].__executed_source_bytes__, INPUTS[HERE / filename])
        filename, pin = subject.PRIVATE_WRITES_CONTRACT
        self.assertEqual(sha(INPUTS[HERE / filename]), pin)
        direct = subject.private_control_helper_catalog(LEAVES)
        self.assertEqual(set(direct), {'private_control_native_mutations', 'private_control_reference_mutations',
                                      'private_control_native_control', 'private_control_reference_control'})
        self.assertEqual(len(leaf.SOURCES), 6)
        self.assertEqual(direct, {'private_control_' + name: value for name, value in leaf.SOURCES.items()
                                  if not name.endswith('_envelope')})
        for relative, pin in leaf.SOURCES.values():
            self.assertEqual(sha(INPUTS[subject.ROOT / relative]), pin)

    def test_actual_prepare_source_prefix_enrolls_private_leaves_contract_and_all_six_helpers(self):
        # Execute only the unchanged admission/enrollment prefix, not full prepare.
        tree = ast.parse(INPUTS[CALLER])
        function = copy.deepcopy(next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'prepare'))
        stop = next(index for index, node in enumerate(function.body) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'w' for target in node.targets))
        function.name = 'enroll_prefix'
        function.body = function.body[:stop] + [ast.Return(value=ast.Tuple(elts=[ast.Name(id=name, ctx=ast.Load())
            for name in ('sources', 'extra_sources', 'leaves')], ctx=ast.Load()))]
        read_calls, admitted = [], {}

        def read(path, digest):
            raw = INPUTS[Path(path)]
            self.assertEqual(sha(raw), digest)
            read_calls.append(Path(path))
            return raw

        suite = NS(watch=NS(read=read), admitted=NS(buffers=admitted))
        prepared = (None, LEAVES['final_replay'], (suite, None, None, None, None, {}, None),
                    None, None, None, None, {})
        constructor = NS(prepare=Mock(return_value=(NS(), prepared, LEAVES['compile'], LEAVES['slim'], [])))
        original_load = subject.load

        def load(name, path, raw):
            if Path(path) == HERE / 'compiles_replay.py':
                return constructor
            return original_load(name, path, raw)

        namespace = dict(subject.__dict__, load=load)
        exec(compile(ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[])), str(CALLER), 'exec'), namespace)
        with patch.object(Path, 'read_bytes', lambda path: INPUTS[Path(path)]):
            sources, extra, leaves = namespace['enroll_prefix'](NS())
        for name in ('private_writes', 'final_controls'):
            path = HERE / subject.LEAVES[name][0]
            self.assertEqual(admitted[path], INPUTS[path])
            self.assertIs(leaves[name].__executed_source_bytes__, sources[path])
            self.assertIn(path, read_calls)
        contract = HERE / subject.PRIVATE_WRITES_CONTRACT[0]
        self.assertEqual(admitted[contract], INPUTS[contract])
        for relative, _ in LEAVES['final_controls'].SOURCES.values():
            path = subject.ROOT / relative
            self.assertEqual(extra[path], INPUTS[path])
            self.assertEqual(admitted[path], INPUTS[path])

    def inspection_fixture(self):
        m = terminal(fixture())
        leaf, helpers = LEAVES['final_controls'], {}
        for name in leaf.SOURCES:
            if name.endswith('_envelope'):
                continue
            helpers['private_control_' + name] = (NS(CASES=tuple(PRIVATE_CATALOGS['Native' if name.startswith('native') else 'Reference']))
                if name.endswith('_mutations') else NS(load=Mock()))
        helpers.update({'final_' + name: NS(MockImagePredicate=name) for name in LEAVES['final_replay'].HELPERS})
        core, graph = NS(MockSameCore=True), NS(executed=[])

        def load(name, path):
            graph.executed.append(dict(Name=name, Path=str(path), Sha256=sha(INPUTS[Path(path)])))
            return NS(MockNestedEnvelope=True, Path=path)

        graph.load = Mock(side_effect=load)
        suite = NS(watch=NS(read=m.private_state.read))
        return m, helpers, core, graph, suite

    def test_inspect_private_controls_same_core_nested_graph_and_captured_outer_reader(self):
        m, helpers, core, graph, suite = self.inspection_fixture()
        leaf = LEAVES['final_controls']
        witnesses = [helpers['private_control_' + side + '_control'] for side in ('native', 'reference')]
        original_loads = [witness.load for witness in witnesses]
        outer_calls, replaced_calls = [], []

        def outer_reader(path):
            path = Path(path)
            outer_calls.append(path)
            return m.raw[path] if path in m.raw else INPUTS[path]

        def execute(output, supplied_core, roles, positive, image_helpers, controls, supplied_leaf, read):
            self.assertIs(output, m.output)
            self.assertIs(supplied_core, core)
            self.assertIs(roles, m.sf['Roles'])
            self.assertIs(positive, m.sffacts)
            self.assertIs(supplied_leaf, leaf)
            self.assertEqual(set(controls), {'native_mutations', 'reference_mutations', 'native_control', 'reference_control'})
            self.assertEqual(image_helpers, {name: helpers['final_' + name] for name in LEAVES['final_replay'].HELPERS})
            for side in ('native', 'reference'):
                relative, _ = leaf.SOURCES[side + '_envelope']
                path = subject.ROOT / relative
                envelope = controls[side + '_control'].load('nested-' + side, path, INPUTS[path])
                self.assertEqual(envelope.Path, path)

            def changed_reader(path):
                replaced_calls.append(path)
                return read(path)

            original = Path(roles['Native']['Machine']['Path'])
            with patch.object(Path, 'read_bytes', changed_reader):
                # Regression: dynamic Path.read_bytes here would recursively call itself.
                self.assertEqual(read(str(original)), m.raw[original])
            return m.private_controls, m.private_state.writer

        with patch.object(Path, 'read_bytes', outer_reader), \
                patch.object(LEAVES['private_writes'], 'execute_controls', side_effect=execute) as run:
            results, files, joined, state = subject.inspect_private_controls(
                suite, core, graph, helpers, LEAVES, m.sf, m.sffacts, m.output)
        run.assert_called_once()
        self.assertEqual(results, m.private_controls)
        self.assertEqual(files, m.private_files)
        self.assertEqual(joined, m.private_join)
        self.assertIs(state.writer, m.private_state.writer)
        self.assertIs(state.read, suite.watch.read)
        self.assertEqual(state.positive, m.sffacts)
        self.assertIsNot(state.positive, m.sffacts)
        self.assertEqual(len(graph.executed), 2)
        self.assertFalse(replaced_calls)
        self.assertIn(Path(m.sf['Roles']['Native']['Machine']['Path']), outer_calls)
        for witness, original in zip(witnesses, original_loads):
            self.assertIs(witness.load, original)

    def test_nested_private_envelope_rejects_unlisted_wrong_and_substituted_source_bytes(self):
        for change in ('path', 'bytes', 'live-buffer'):
            with self.subTest(change=change):
                m, helpers, core, graph, suite = self.inspection_fixture()
                witness = helpers['private_control_native_control']
                original = witness.load
                path = subject.ROOT / LEAVES['final_controls'].SOURCES['native_envelope'][0]
                raw = INPUTS[path]

                def execute(*args):
                    actual_path = path.with_name('unlisted.py') if change == 'path' else path
                    return witness.load('forbidden-envelope', actual_path, b'wrong bytes' if change == 'bytes' else raw)

                def snapshot(actual):
                    return b'substituted source' if change == 'live-buffer' and Path(actual) == path else INPUTS[Path(actual)]

                with patch.object(Path, 'read_bytes', snapshot), \
                        patch.object(LEAVES['private_writes'], 'execute_controls', side_effect=execute):
                    self.reject(lambda: subject.inspect_private_controls(suite, core, graph, helpers,
                        LEAVES, m.sf, m.sffacts, m.output), 'nested envelope/' + change, exception=ValueError)
                self.assertIs(witness.load, original)
                graph.load.assert_not_called()

    def test_private_terminal_172_ledger_real_binds_and_12_live_original_reads(self):
        m = terminal(fixture())
        state = m.private_state
        self.assertEqual(len(state.writer.paths), 172)
        self.assertEqual(len({path.parent for path in state.writer.paths.values()}), 34)
        self.assertEqual(len(m.report['PrivateControlFiles']), 172)
        private_paths = set(state.writer.paths.values())
        self.assertTrue(private_paths.isdisjoint(m.raw))
        self.assertTrue({str(path) for path in private_paths}.isdisjoint(m.report['ExperimentAdmission']['InputHashes']))
        self.assertTrue({str(path) for path in private_paths}.isdisjoint(row['Path'] for row in union(m)))
        self.assertEqual([row['Path'] for row in m.private_files], sorted(state.writer.paths))
        self.assertTrue(all(set(row) == {'Path', 'Sha256', 'PhysicalIdentity'} and len(row['PhysicalIdentity']) == 4
                            for row in m.private_files))
        state.read.calls.clear()
        with patch.object(LEAVES['final_controls'], 'bind_controls', wraps=LEAVES['final_controls'].bind_controls) as bind:
            self.assertEqual(self.joined(m), m.private_join)
        self.assertEqual(bind.call_count, 4)
        self.assertEqual(len(state.read.calls), 12)
        self.assertEqual(m.private_join, dict(PrivateControlFactsJoined=True, OwnFinalInputsBound=True,
            ImmutablePrivateFilesClosed=True, TransportControls=32, CanonicalControls=2, PrivateFiles=172,
            OriginalReadFiles=12, RequiredCellsSatisfied=0))
        require(m)

    def test_private_ledger_drift_rejected_even_after_expected_refresh(self):
        baseline = terminal(fixture())
        for label in ('count', 'duplicate', 'order', 'path', 'sha', 'identity', 'identity-length', 'identity-bool', 'extra'):
            m = copy.deepcopy(baseline)
            rows = m.report['PrivateControlFiles']
            if label == 'count': rows.pop()
            elif label == 'duplicate': rows[-1] = copy.deepcopy(rows[0])
            elif label == 'order': rows[0], rows[1] = rows[1], rows[0]
            elif label == 'path': rows[0]['Path'] += '-foreign'
            elif label == 'sha': rows[0]['Sha256'] = '0' * 64
            elif label == 'identity': rows[0]['PhysicalIdentity'][1] += 1
            elif label == 'identity-length': rows[0]['PhysicalIdentity'].pop()
            elif label == 'identity-bool': rows[0]['PhysicalIdentity'][2] = True
            else: rows[0]['Extra'] = True
            self.refreshed_rejection(m, 'private ledger/' + label)

    def test_private_records_case_reason_body_origin_and_identity_drift_rejected(self):
        baseline = terminal(fixture())
        labels = ('side', 'group', 'count', 'case', 'reason', 'rejection', 'prefix-junk', 'leading-newline',
                  'status', 'error', 'buffers', 'closing-count', 'role-order', 'file-path', 'file-hash',
                  'physical', 'edit-before', 'edit-after', 'edit-role', 'no-edits',
                  'canonical-authority', 'canonical-origin', 'canonical-transport', 'canonical-twins', 'coherence')
        for label in labels:
            m = copy.deepcopy(baseline)
            controls = m.report['PrivateControls']
            row = controls['Reference']['Transport'][0]
            if label == 'side': controls['Foreign'] = controls.pop('Native')
            elif label == 'group': controls['Native']['Foreign'] = []
            elif label == 'count': controls['Native']['Transport'].pop()
            elif label == 'case': row['Name'] += '-foreign'
            elif label == 'reason': row['Expected'] = 'WRONG-REASON'
            elif label == 'rejection': row['Rejection'] = 'REJECT:WRONG-REASON:synthetic'
            elif label == 'prefix-junk': row['Rejection'] = 'prefix:' + row['Rejection']
            elif label == 'leading-newline': row['Rejection'] = '\n' + row['Rejection']
            elif label == 'status': row['Status'] = 'FAIL'
            elif label == 'error': row['Error'] = 'synthetic failure'
            elif label == 'buffers': row['ImmutableInputBuffersConsumed'] = False
            elif label == 'closing-count': row['ClosingFilesVerified'] = True
            elif label == 'role-order': row['Files'].reverse()
            elif label == 'file-path': row['Files'][0]['Path'] = controls['Reference']['Transport'][1]['Files'][0]['Path']
            elif label == 'file-hash': row['Files'][0]['Sha256'] = '0' * 64
            elif label == 'physical': row['Files'][0]['PhysicalIdentity']['FileId'] += 1
            elif label == 'edit-before': row['Edits'][0]['Before'] = '00'
            elif label == 'edit-after': row['Edits'][0]['After'] = '59'
            elif label == 'edit-role': row['Edits'][0]['Role'] = 'Startup'
            elif label == 'no-edits': row['Edits'] = []
            elif label == 'coherence':
                row = next(item for item in controls['Native']['Transport'] if item['Name'] == 'coherent-slot-in-bss')
                row['ImmutableOriginControlCoherenceChecked'] = False
            else:
                row = controls['Reference']['Canonical'][0]
                if label == 'canonical-authority': row['SourceAuthorityPreserved'] = True
                elif label == 'canonical-origin': row['Rejection'] = row['Rejection'].replace('Reference/prvPortStartFirstTask/', 'Native/fiber_port_start_first_context/')
                elif label == 'canonical-transport': row['TransportPreservationAccepted'] = False
                elif label == 'canonical-twins': row['TwinComparisonExecuted'] = True
            self.refreshed_rejection(m, 'private control record/' + label)

    def test_private_state_catalog_order_positive_live_original_and_refreshed_owner_hash_drift(self):
        baseline = terminal(fixture())
        for label in ('catalog-order', 'catalog-reason', 'declared-order', 'positive-body', 'positive-origin',
                      'original-bytes', 'admitted-bytes', 'admitted-identity', 'refreshed-owner-hash', 'writer-failed', 'output-root'):
            m = copy.deepcopy(baseline)
            state = m.private_state
            path = next(iter(state.writer.paths.values()))
            if label == 'catalog-order': state.catalogs['Native'].CASES = tuple(reversed(state.catalogs['Native'].CASES))
            elif label == 'catalog-reason':
                cases = list(state.catalogs['Native'].CASES); cases[0] = cases[0][0], 'WRONG-REASON'; state.catalogs['Native'].CASES = tuple(cases)
            elif label == 'declared-order': state.writer.paths = dict(reversed(tuple(state.writer.paths.items())))
            elif label == 'positive-body': state.positive['TransportRoots']['Native'][0]['BodySha256'] = '0' * 64
            elif label == 'positive-origin': state.positive['TransportRoots']['Native'][0]['RootOrigin']['Provider'] += '-foreign'
            elif label == 'original-bytes':
                original = Path(m.sf['Roles']['Native']['Machine']['Path'])
                self.assertIs(state.read.raw, m.raw)
                m.raw[original] += b'late drift'
            elif label in ('admitted-bytes', 'refreshed-owner-hash'):
                state.writer.private.raw[path] += b'late drift'
                if label == 'refreshed-owner-hash':
                    digest = sha(state.writer.private.raw[path])
                    state.writer.frozen[path] = digest
                    state.writer.output.expected[path.relative_to(m.output.path).as_posix()] = digest
                    m.report['PrivateControlFiles'] = subject.private_control_files(state)
            elif label == 'admitted-identity':
                identity = state.writer.private.identities[path]
                state.writer.private.identities[path] = identity[0], identity[1] + 1, identity[2], identity[3]
            elif label == 'writer-failed': state.writer.failure = ValueError('synthetic sticky private failure')
            elif label == 'output-root': state.writer.output.path = SYNTHETIC / 'foreign-output'
            self.refreshed_rejection(m, 'independent private state/' + label)

    def test_private_five_phases_and_three_counters_are_literal_terminal_evidence(self):
        baseline = terminal(fixture())
        self.assertNotIn('FreshNegativeControlsExecuted', subject.NOCLAIMS)
        for phase in PRIVATE_PHASES:
            self.assertIn(phase, subject.PHASES)
            self.assertIs(baseline.report[phase], True)
            for wrong in (False, 1):
                m = copy.deepcopy(baseline); m.report[phase] = wrong
                self.refreshed_rejection(m, 'private literal phase/' + phase + '/' + str(wrong))
        for counter, expected in zip(PRIVATE_COUNTERS, (32, 2, 172)):
            self.assertEqual(baseline.report[counter], expected)
            for wrong in (0, True):
                m = copy.deepcopy(baseline); m.report[counter] = wrong
                self.refreshed_rejection(m, 'private literal counter/' + counter + '/' + str(wrong))
        m = copy.deepcopy(baseline); m.report['PrivateControlJoin']['PrivateFiles'] = 171
        self.refreshed_rejection(m, 'private recomputed join after expected refresh')

    def run_model(self, *, fault=None):
        """Actual run body + reviewed revoke, mocked admission/images/output I/O."""
        m = terminal(fixture())
        events, stored = [], {}
        output = PROVIDERS.OwnedOutput.__new__(PROVIDERS.OwnedOutput)
        output.path, output.phases, output.expected = m.output.path, subject.PHASES, {}
        output._root = Mock()

        def write(name, raw, *, replace=False):
            stored[name] = raw
            output.expected[name] = sha(raw)
            if name == 'results.json': events.append(('receipt', json.loads(raw)['Status']))

        output._write = Mock(side_effect=write)
        output.put = lambda name, raw: write(name, raw)
        def corrupt_private_bytes():
            private = m.private_state.writer.private
            path = next(iter(private.raw))
            private.raw[path] = b'?' + private.raw[path][1:]
            events.append(('private-byte-drift', fault))

        def output_verify():
            events.append(('output-verify',))
            if fault == 'seal-byte-drift' and 'results.json' in stored:
                corrupt_private_bytes()

        output.verify = Mock(side_effect=output_verify)
        m.private_state.writer.output = output
        m.private_state.writer.private.output = output
        output.expected.update(m.output.expected)
        m.private_state.writer.events, m.private_state.writer.checks = events, 0
        error = (KeyboardInterrupt('synthetic completed cancellation') if fault == 'callback-cancel'
                 else SystemExit(17) if fault == 'callback-exit'
                 else ValueError('synthetic run fault/' + str(fault)))
        if fault in ('preseal', 'postseal', 'postcallback'):
            m.private_state.writer.failure = error
            m.private_state.writer.fail_at = {'preseal': 1, 'postseal': 2, 'postcallback': 3}[fault]
        hashes = {}
        suite = NS(output=str(output.path), api=NS(), watch=NS(read=SyntheticOriginalRead(m.raw), hashes=hashes),
                   admitted=NS(buffers={}, close=Mock(), outer_watch=NS(identities={})))
        replay = NS(require_physical_closure=Mock())
        policy = dict(Descriptor=m.p['Authority']['PolicyAuthority'], Result={})
        captures = dict(Native=copy.deepcopy(m.p['Authority']['NativeAuthority']))
        source_api, source_leaf = NS(HELPERS={}), NS(inspect=Mock(return_value=m.facts))
        prepared = (source_api, replay, (suite, {}, None, None, policy, captures, None), source_leaf, {}, {}, {}, {})
        decl_root = SYNTHETIC / 'run-declarations'
        artifacts = {}
        for name in ('results.json', 'artifacts.json', 'commands.json'):
            item = m.put(decl_root / name, encoded(dict(SyntheticRunInput=name)))
            artifacts[name] = item['Sha256']
        provenance = dict(Inputs=m.p, Bundle=dict(Root=decl_root,
            Descriptor=dict(ArtifactsSha256=artifacts['artifacts.json']), Artifacts=artifacts))
        prep = (inherited, NS(VALIDATORS={}, NOCLAIMS=(), PHASES=(), PASS='MOCK-ADMISSION', SCOPE='MOCK-ADMISSION'),
                prepared, LEAVES, LEAVES['slim'], m.c, m.w, m.e, m.s, m.sc, m.tools, [],
                NS(OwnedOutput=Mock(return_value=output)), provenance, m.fw, dict(Inputs=m.aux), m.sf, m.si, m.oi, m.controls)
        inspected = (m.compiled, m.chains, m.effects, m.sp, m.scp, m.report['CompositionJoin'], m.report['SelectedJoin'], m.scj,
            m.df, m.pf, m.pj, m.fwfacts, m.fwj, m.auxfacts, m.auxj, m.originalfacts, m.originaljoin, m.sffacts, m.sfj,
            m.sifacts, m.sij, m.oifacts, m.oij, m.controlfacts, m.controljoin,
            m.private_controls, m.private_files, m.private_join, m.private_state, [])

        def inspect(*args):
            self.assertIs(args[-1], output)
            if fault == 'inspection': raise error
            return inspected

        def validate(*args):
            self.assertIs(args[-1], m.private_state)
            events.append(('terminal-validation',))
            if fault == 'validation': raise error

        def completed(report):
            events.append(('callback',))
            self.assertTrue(all(report[phase] is True for phase in PRIVATE_PHASES))
            if fault in ('callback', 'callback-cancel', 'callback-exit'): raise error
            if fault == 'callback-byte-drift': corrupt_private_bytes()

        args = NS(output_dir=str(output.path))
        caught, report = None, None
        with patch.object(subject, 'run', RUN_BODY), \
                patch.object(subject, 'prepare', return_value=prep), \
                patch.object(subject, 'copy_inputs', return_value=[]), \
                patch.object(subject, 'inspect_corpus', side_effect=inspect), \
                patch.object(subject, 'require_report', side_effect=validate), \
                patch.object(subject, 'close_provenance', side_effect=lambda *args: events.append(('provenance-close',))), \
                patch.object(subject, 'close_auxiliary', side_effect=lambda *args: events.append(('auxiliary-close',))):
            self.assertIs(subject.run, RUN_BODY)
            self.assertIs(subject.run.__globals__, subject.__dict__)
            try:
                report = subject.run(args, completed=completed)
            except BaseException as actual:
                caught = actual
        return NS(m=m, output=output, stored=stored, events=events, caught=caught, error=error, report=report)

    def test_actual_run_model_closes_private_state_preseal_postseal_and_postcallback(self):
        result = self.run_model()
        self.assertIsNone(result.caught)
        self.assertEqual(len(result.report['PrivateControlFiles']), 172)
        checkpoints = [event for event in result.events if event[0] in ('private-close', 'receipt', 'callback')]
        self.assertEqual(checkpoints, [('private-close', 1), ('receipt', subject.PASS),
                                      ('private-close', 2), ('callback',), ('private-close', 3)])
        self.assertEqual(sum(event[0] == 'terminal-validation' for event in result.events), 2)

    def test_actual_run_model_late_failures_revoke_all_phases_and_zero_private_counters(self):
        for fault in ('inspection', 'preseal', 'validation', 'postseal', 'callback', 'postcallback', 'callback-cancel', 'callback-exit'):
            with self.subTest(fault=fault):
                result = self.run_model(fault=fault)
                self.assertIs(result.caught, result.error)
                self.assertIsNone(result.report)
                persisted = json.loads(result.stored['results.json'])
                self.assertEqual(persisted['Status'], 'FAIL')
                self.assertTrue(all(persisted[phase] is False for phase in subject.PHASES))
                self.assertTrue(all(type(persisted[name]) is int and persisted[name] == 0 for name in PRIVATE_COUNTERS))
                manifest = json.loads(result.stored['artifacts.json'])
                self.assertEqual(manifest['Artifacts']['results.json'], sha(result.stored['results.json']))

    def test_actual_run_model_seal_and_completed_byte_corruption_revoke_persisted_success(self):
        for fault, last_close, callbacks in (('seal-byte-drift', 2, 0), ('callback-byte-drift', 3, 1)):
            with self.subTest(fault=fault):
                result = self.run_model(fault=fault)
                self.assertIsInstance(result.caught, ValueError)
                self.assertIn('admitted byte/hash/identity drift', str(result.caught))
                self.assertIsNone(result.report)
                self.assertEqual(result.m.private_state.writer.checks, last_close)
                self.assertEqual(sum(event[0] == 'callback' for event in result.events), callbacks)
                self.assertEqual([event for event in result.events if event[0] == 'receipt'],
                                 [('receipt', subject.PASS), ('receipt', 'FAIL')])
                self.assertEqual(sum(event[0] == 'terminal-validation' for event in result.events), 1)
                persisted = json.loads(result.stored['results.json'])
                self.assertEqual(persisted['Status'], 'FAIL')
                self.assertEqual(persisted['PrimaryError'], 'ValueError: ' + str(result.caught))
                self.assertTrue(all(persisted[phase] is False for phase in subject.PHASES))
                self.assertTrue(all(type(persisted[name]) is int and persisted[name] == 0 for name in PRIVATE_COUNTERS))
                manifest = json.loads(result.stored['artifacts.json'])
                self.assertEqual(manifest['Artifacts']['results.json'], sha(result.stored['results.json']))


def read_host_source(path):
    path = Path(path)
    if {'cm33f_secure_transfer_reference', 'm55_secure_closed_parity'} & set(path.parts):
        raise AssertionError('protected source tree excluded from host suite')
    return path.read_bytes()


def initialize_host_sources(own):
    """Read only the fixed source/pin catalogs; never create an output directory."""
    global subject, inherited, INPUTS, LEAVES, PROVIDERS, DECLARATIONS, SELECTED_MODEL, COMPILE_MODEL, THREAD_MODEL, COMMON_MODEL, PRIVATE_CATALOGS, RUN_BODY
    LEAVES = {}
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('compiler_experiments_replay.py', 'COMPILER_EXPERIMENTS_REPLAY_CONTRACT.md',
                 'compiles_replay.py', 'compile_facts.py', 'slim_ir.py', 'worker_chains.py', 'lowering_effects.py',
                 'selected_experiments.py', 'SELECTED_EXPERIMENTS_CONTRACT.md', 'providers_replay.py',
                 'test_selected_experiments.py', 'selected_compile_facts.py', 'SELECTED_COMPILE_FACTS_CONTRACT.md',
                 'test_selected_compile_facts.py', 'declarations_replay.py', 'DECLARATIONS_REPLAY_CONTRACT.md',
                 'PROVIDERS_REPLAY_CONTRACT.md', 'final_worker_facts.py', 'FINAL_WORKER_FACTS_CONTRACT.md', 'original_census.py',
                 'final.py', 'final_replay.py', 'FINAL_REPLAY_CONTRACT.md', 'bindings_replay.py', 'isolation_replay.py',
                 'final_bindings.py', 'final_isolation.py', 'final_thread_placement.py', 'test_final_thread_placement.py',
                 'final_common_effects.py', 'effects_replay.py', 'test_final_common_effects.py',
                 'FINAL_BINDINGS_CONTRACT.md', 'FINAL_ISOLATION_CONTRACT.md', 'FINAL_THREAD_PLACEMENT_CONTRACT.md',
                 'FINAL_COMMON_EFFECTS_CONTRACT.md', 'EFFECTS_REPLAY_CONTRACT.md',
                 'selected_control_facts.py', 'SELECTED_CONTROL_FACTS_CONTRACT.md',
                 'private_writes.py', 'final_controls.py', 'PRIVATE_WRITES_CONTRACT.md',
                 'WORKER_CHAINS_CONTRACT.md', 'LOWERING_EFFECTS_CONTRACT.md'):
        INPUTS[HERE / name] = read_host_source(HERE / name)
    subject = inject('composition_host_caller', CALLER, INPUTS[CALLER])
    RUN_BODY = subject.run
    inherited = inject('composition_host_compile_constructor', HERE / 'compiles_replay.py', INPUTS[HERE / 'compiles_replay.py'])
    DECLARATIONS = inject('composition_host_declarations', HERE / 'declarations_replay.py', INPUTS[HERE / 'declarations_replay.py'])
    PROVIDERS = inject('composition_host_reviewed_output', HERE / subject.OUTPUT[0], INPUTS[HERE / subject.OUTPUT[0]])
    census_inventory = inject('composition_host_census_pin_inventory', HERE / 'original_census.py', INPUTS[HERE / 'original_census.py'])
    final_inventory = inject('composition_host_final_pin_inventory', HERE / 'final_replay.py', INPUTS[HERE / 'final_replay.py'])
    control_inventory = inject('composition_host_control_pin_inventory', HERE / 'selected_control_facts.py', INPUTS[HERE / 'selected_control_facts.py'])
    private_inventory = inject('composition_host_private_pin_inventory', HERE / 'final_controls.py', INPUTS[HERE / 'final_controls.py'])
    image_inventories = {name: inject('composition_host_' + name + '_inventory', HERE / filename, INPUTS[HERE / filename])
                         for name, (filename, _) in IMAGE_REPLAY_PINS.items()}
    pins = {HERE / 'compiles_replay.py': subject.BASE_SHA}
    pins.update({HERE / name: pin for name, pin in (*subject.LEAVES.values(), *inherited.LEAF_PINS.items())})
    pins.update({HERE / name: pin for name, pin in (subject.SELECTED_CONTRACT, subject.SELECTED_COMPILE_CONTRACT, subject.FINAL_WORKER_CONTRACT, subject.FINAL_CONTRACT,
        subject.OUTPUT, *subject.PROVENANCE_CONTRACTS, *subject.AUXILIARY_CONTRACTS, *subject.IMAGE_CONTRACTS,
        subject.CONTROL_FACTS_CONTRACT, subject.PRIVATE_WRITES_CONTRACT)})
    pins[HERE / 'final_replay.py'] = FINAL_REPLAY_PIN
    pins[HERE / 'test_final_thread_placement.py'] = THREAD_MODEL_PIN
    pins[HERE / 'test_final_common_effects.py'] = COMMON_MODEL_PIN
    pins[HERE / 'final_common_effects.py'] = COMMON_LEAF_PIN
    pins.update({HERE / filename: digest for filename, digest in IMAGE_REPLAY_PINS.values()})
    pins[HERE / 'test_selected_experiments.py'] = HOST_MODEL_PIN
    pins[HERE / 'test_selected_compile_facts.py'] = COMPILE_MODEL_PIN
    for relative, pin in (*inherited.HELPERS.values(), subject.RUNNER, *subject.SELECTED_HELPERS.values(), *subject.AUXILIARY_HELPERS.values(),
                          *DECLARATIONS.HELPERS.values(), DECLARATIONS.VALIDATOR, DECLARATIONS.SLIM_CONTRACT,
                          *PROVIDERS.HELPERS.values(), *census_inventory.HELPERS.values(), *final_inventory.HELPERS.values(), subject.POLICY_LEDGER,
                          *control_inventory.HELPERS.values(), *private_inventory.SOURCES.values(),
                          *(entry for module in image_inventories.values() for entry in getattr(module, 'HELPERS', {}).values())):
        path = subject.ROOT / relative
        if path in pins and pins[path] != pin: raise ValueError('inconsistent frozen helper pin: ' + str(path))
        INPUTS[path] = read_host_source(path); pins[path] = pin
    for path in pins:
        if path not in INPUTS: INPUTS[path] = read_host_source(path)
    for path, pin in pins.items():
        if sha(INPUTS[path]) != pin: raise ValueError('real frozen source pin: ' + str(path))
    for name, filename in (('compile', 'compile_facts.py'), ('workers', 'worker_chains.py'), ('effects', 'lowering_effects.py'),
                           ('selected', 'selected_experiments.py'), ('selected_compile', 'selected_compile_facts.py'), ('slim', 'slim_ir.py'),
                           ('final_worker', 'final_worker_facts.py'), ('auxiliary', 'auxiliary_inputs.py'),
                           ('census', 'original_census.py'), ('collector', 'census_dumps.py'),
                           ('selected_controls', 'selected_link_controls.py'), ('control_facts', 'selected_control_facts.py'), ('final', 'final.py'),
                           ('final_bindings', 'final_bindings.py'), ('final_isolation', 'final_isolation.py'),
                           ('final_thread', 'final_thread_placement.py'), ('final_common_effects', 'final_common_effects.py'),
                           ('private_writes', 'private_writes.py'), ('final_controls', 'final_controls.py')):
        LEAVES[name] = inject('composition_host_' + name, HERE / filename, INPUTS[HERE / filename])
    LEAVES.update(declarations=DECLARATIONS, providers=PROVIDERS)
    LEAVES['final_replay'] = final_inventory
    LEAVES.update(image_inventories)
    relative, digest = final_inventory.HELPERS['join']
    if sha(INPUTS[subject.ROOT / relative]) != digest: raise ValueError('real canonical validator pin')
    LEAVES['canonical_validator'] = inject('composition_host_canonical_validator', subject.ROOT / relative, INPUTS[subject.ROOT / relative])
    for name, metadata, helper in (('image_binding_validator', 'binding_replay', 'binding_validator'),
                                  ('image_slot_validator', 'isolation_replay', 'slot_validator')):
        relative, _ = LEAVES[metadata].HELPERS[helper]
        LEAVES[name] = inject('composition_host_' + name, subject.ROOT / relative, INPUTS[subject.ROOT / relative])
    THREAD_MODEL = inject('composition_host_thread_model', HERE / 'test_final_thread_placement.py', INPUTS[HERE / 'test_final_thread_placement.py'])
    THREAD_MODEL.subject = LEAVES['final_thread']
    COMMON_MODEL = inject('composition_host_common_model', HERE / 'test_final_common_effects.py', INPUTS[HERE / 'test_final_common_effects.py'])
    COMMON_MODEL.subject = LEAVES['final_common_effects']
    for name, path in (('attributes', COMMON_MODEL.ATTRIBUTES), ('slot', COMMON_MODEL.SLOT_CORE)):
        if path not in INPUTS or sha(INPUTS[path]) != COMMON_MODEL.PINS[path]: raise ValueError('real common-effects fixture helper pin')
        setattr(COMMON_MODEL, name, inject('composition_host_common_model_' + name, path, INPUTS[path]))
    SELECTED_MODEL = inject('composition_host_selected_model', HERE / 'test_selected_experiments.py', INPUTS[HERE / 'test_selected_experiments.py'])
    SELECTED_MODEL.subject, SELECTED_MODEL.SYNTHETIC_ROOT = LEAVES['selected'], SYNTHETIC / 'selected'
    for name, (relative, _) in SELECTED_MODEL.PINNED.items():
        setattr(SELECTED_MODEL, name, inject('composition_selected_model_' + name, subject.ROOT / relative, INPUTS[subject.ROOT / relative]))
    COMPILE_MODEL = inject('composition_compile_model', HERE / 'test_selected_compile_facts.py', INPUTS[HERE / 'test_selected_compile_facts.py'])
    COMPILE_MODEL.subject, COMPILE_MODEL.layout = LEAVES['selected_compile'], SELECTED_MODEL
    COMPILE_MODEL.SYNTHETIC_ROOT = SYNTHETIC / 'selected'
    for name, (relative, _) in COMPILE_MODEL.PINS.items():
        module = LEAVES['selected'] if name == 'selected' else LEAVES['slim'] if name == 'slim_ir' else inject(
            'composition_compile_model_' + name, subject.ROOT / relative, INPUTS[subject.ROOT / relative])
        setattr(COMPILE_MODEL, name, module)
    PRIVATE_CATALOGS = {}
    for side in ('Native', 'Reference'):
        relative, _ = private_inventory.SOURCES[side.lower() + '_mutations']
        tree = ast.parse(INPUTS[subject.ROOT / relative])
        values = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == 'CASES' for target in node.targets)]
        if len(values) != 1 or type(values[0]) is not tuple or len(values[0]) != 16:
            raise ValueError('one exact literal sixteen-case private catalog')
        PRIVATE_CATALOGS[side] = values[0]
    return pins


def pure_host(*, failfast=False):
    """Stdout-only route: 81 legacy pure tests + private tests, three FS tests omitted.

    No production admission, ELF predicate, physical identity, race, native tool,
    filesystem output, artifact seal or hardware qualification is established.
    """
    global SYNTHETIC, OUTPUT_DIR
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or read_host_source(__file__) != own:
        raise ValueError('exact stdout host bootstrap required')
    SYNTHETIC, OUTPUT_DIR = HERE / '__pure_host_virtual_inputs__', None
    EVENTS.clear()
    initialize_host_sources(own)
    names = unittest.defaultTestLoader.getTestCaseNames(Tests)
    if not REAL_FILESYSTEM_TESTS <= set(names):
        raise ValueError('preserve all three existing filesystem tests')
    legacy = [name for name in names if name not in REAL_FILESYSTEM_TESTS]
    if len(legacy) != 81:
        raise ValueError('preserve all 81 existing non-filesystem tests')
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(PrivateControlTests))
    suite.addTests(Tests(name) for name in legacy)

    def source_bytes(path):
        return INPUTS[Path(path)]

    def source_text(path, encoding=None, errors=None, newline=None):
        if newline is not None:
            raise AssertionError('no host text newline translation')
        return source_bytes(path).decode(encoding or 'utf-8', errors or 'strict')

    forbidden = AssertionError('no filesystem or native processes in stdout host tests')
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(Path, 'read_bytes', source_bytes))
        stack.enter_context(patch.object(Path, 'read_text', source_text))
        for name in ('mkdir', 'open', 'write_bytes', 'write_text', 'touch', 'unlink', 'rmdir',
                     'rename', 'replace', 'hardlink_to', 'iterdir', 'rglob', 'stat'):
            stack.enter_context(patch.object(Path, name, side_effect=forbidden))
        for name in ('exists', 'is_file', 'is_dir', 'is_symlink', 'is_junction'):
            stack.enter_context(patch.object(Path, name, return_value=False, create=True))
        for target, name in ((builtins, 'open'), (io, 'open'), (os, 'open'), (os, 'mkdir'),
                             (os, 'unlink'), (os, 'remove'), (os, 'rmdir'), (os, 'rename'),
                             (os, 'replace'), (os, 'scandir'), (os, 'system')):
            stack.enter_context(patch.object(target, name, side_effect=forbidden))
        stack.enter_context(patch('subprocess.Popen', side_effect=forbidden))
        stack.enter_context(patch.object(subject, 'run', side_effect=AssertionError('no unmocked full orchestration')))
        for module in (inherited, DECLARATIONS, PROVIDERS, LEAVES['effect_replay']):
            stack.enter_context(patch.object(module, 'prepare', side_effect=AssertionError('no real admission')))
            if module is not inherited:
                stack.enter_context(patch.object(module, 'run', side_effect=AssertionError('no sibling replay')))
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, failfast=failfast).run(suite)
    closing = [str(path) for path, raw in INPUTS.items() if read_host_source(path) != raw]
    print(json.dumps(dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        TestsRun=result.testsRun, LegacyPureTests=len(legacy), PrivateIntegrationTests=len(
            unittest.defaultTestLoader.getTestCaseNames(PrivateControlTests)),
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        CallerSha256=sha(INPUTS[CALLER]), TestSha256=sha(own),
        OmittedRealFilesystemTests=sorted(REAL_FILESYSTEM_TESTS), SourceDrift=closing,
        Sources=len(INPUTS), NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        PhysicalFilesystemProof=False, RaceProof=False, FullAdmissionOrImagePredicatesExecuted=False), sort_keys=True))
    return 0 if result.wasSuccessful() and not closing else 1


def main(argv=None):
    global SYNTHETIC, OUTPUT_DIR
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True); args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B required')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parser')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh output required; preserve earlier attempts')
    output.mkdir(parents=True, exist_ok=False); SYNTHETIC = output / 'nonexistent-synthetic-inputs'; OUTPUT_DIR = output
    pins = initialize_host_sources(own)
    intended, copies = {}, []

    def put(name, raw):
        path = output / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw); intended[name] = sha(raw)

    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        copies.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO(); original_import = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return original_import(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native commands')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), \
            patch.object(builtins, '__import__', host_import), \
            patch.object(subject, 'run', side_effect=AssertionError('no actual orchestration')), \
            patch.object(inherited, 'prepare', side_effect=AssertionError('no actual admission')), \
            patch.object(DECLARATIONS, 'prepare', side_effect=AssertionError('no sibling declaration admission')), \
            patch.object(DECLARATIONS, 'run', side_effect=AssertionError('no sibling declaration replay')), \
            patch.object(PROVIDERS, 'prepare', side_effect=AssertionError('no sibling provider admission')), \
            patch.object(PROVIDERS, 'run', side_effect=AssertionError('no sibling provider replay')), \
            patch.object(LEAVES['effect_replay'], 'prepare', side_effect=AssertionError('no sibling effect admission')), \
            patch.object(LEAVES['effect_replay'], 'run', side_effect=AssertionError('no sibling effect replay')):
        cases = unittest.TestSuite((unittest.defaultTestLoader.loadTestsFromTestCase(Tests),
                                  unittest.defaultTestLoader.loadTestsFromTestCase(PrivateControlTests)))
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(cases)
    put('unittest.log', stream.getvalue().encode('utf-8')); put('diagnostics.json', encoded(dict(Events=EVENTS)))
    for path in (output / 'filesystem').rglob('*'):
        if path.is_file(): intended[path.relative_to(output).as_posix()] = sha(path.read_bytes())
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    if SYNTHETIC.exists(): closing.append('synthetic input paths unexpectedly materialized')
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='SYNTHETIC_COMPILER_PROVENANCE_FINAL_AUXILIARY_CENSUS_JOINS_SHARED_READER_ABSENCE_AND_REAL_OUTPUT_GUARDS_ONLY',
        TestsRun=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=copies, CapturedSourcePins={str(path): sha(raw) for path, raw in INPUTS.items()},
        FrozenSourcePins={str(path): pin for path, pin in pins.items()},
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=dict(Interpreter=sys.executable,
            Argv=list(sys.argv), OriginalArgv=list(sys.orig_argv)),
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, ActualCaptureInspected=False, FullOrchestrationTested=False,
        RealELFParsed=False, OriginalDependencyGrammarExecuted=True, FreshLeafInspectorsExecuted=False,
        SelectedLeafInspectorsExecuted=True, SelectedCompileLeafInspectorsExecuted=True,
        SyntheticSlimELFStructureParsed=True, OriginalUndefinedParserExecuted=True, OutputGuardRealFilesystemTested=True,
        DeclarationProviderByteInspectorsExecuted=False, FrozenProvenancePlannersExecuted=True,
        FinalWorkerLeafInspectorsExecuted=False, FinalWorkerJoinPredicatesExecuted=True,
        AuxiliaryByteInspectorsExecuted=False, AuxiliaryJoinPredicatesExecuted=True,
        OriginalCensusByteInspectorExecuted=False, OriginalCensusJoinPredicatesExecuted=True,
        SelectedFinalPlannerExecuted=True, SelectedFinalOwnershipValidatorExecuted=True,
        SelectedFinalByteInspectorExecuted=False, SelectedFinalJoinPredicatesExecuted=True,
        SelectedImagePlannerExecuted=True, OriginalAttributeProducerParsersExecuted=True,
        SelectedBindingSlotByteInspectorsExecuted=False, SelectedImageOriginJoinsExecuted=True,
        SelectedImageNestedValidatorsExecuted=True, SelectedThreadPlacementParserExecuted=True,
        OriginalImageFixtureFiles=56, OriginalImageFixtureProducers=9,
        OriginalImageFixtureProducerJournalsNew=7, OriginalRuntimeBindingNestedValidatorsExecuted=True,
        OriginalCanonicalOriginJoinExecuted=True, OriginalImageByteInspectorsExecuted=False,
        OriginalImagePlannerExecuted=True, OriginalImageMetadataRederivationExecuted=True,
        OriginalCanonicalProtocolValidatorExecuted=True, OriginalImageTerminalJoinPredicatesExecuted=True,
        SelectedCommonEffectsPureLeafExecuted=True, SelectedCommonEffectsCompositionByteInspectorMocked=True,
        SelectedControlConstructorExecuted=True, SelectedControlRecordsExecuted=True,
        SelectedControlClosedFactValidatorExecuted=True, SelectedControlRawMetadataRederivationExecuted=True,
        SelectedControlByteInspectorExecuted=False, SelectedControlSourcesOrDiagnosticCausesParsed=False,
        SelectedWholeImagePolicyScannerExecuted=False, FrozenDumpProducerParserExecuted=True,
        FrozenCommonOriginJoinExecuted=True,
        ProvenanceJoinPredicatesExecuted=True, NegativeProbeAbsenceRealFilesystemTested=True,
        MockBoundaries=dict(Inputs='SYNTHETIC_IN_MEMORY_BYTES',
            LeafProofs='COMMON_DECLARATION_PROVIDER_FINAL_AUXILIARY_ORIGINAL_CENSUS_SELECTED_FINAL_PROOFS_MOCKED_SELECTED_MACHINE_STUBS_REAL_SELECTED_COMPILE_AND_WORKER_PARSERS',
            Admission='MOCK_TERMINAL_VALIDATOR_NO_REAL_ADMISSION',
            PhysicalIdentities='MOCK_MACHINE_PROVIDER_STAT_REAL_NEGATIVE_ABSENCE_AND_OUTPUT_HARDLINK_ROOT_CHECKS',
            OutputCopies='MOCK_MEMORY_SINK_PLUS_REAL_OWNED_OUTPUT_GUARD_FILES',
            SharedReader='ONE_MOCK_CONTEXT_FIFTEEN_INSPECTORS_18_SYNTHETIC_IMAGES_NOT_ACTUAL_ELF_READER',
            PrivateControls='REAL_JOIN_BIND_EDITS_AND_RUN_CONTROL_FLOW_SYNTHETIC_172_ADMITTED_OUTPUTS_MOCKED_IMAGE_PREDICATES_ADMISSION_AND_OUTPUT_IO',
            FinalInputPlan='DETACHED_COMPOSITION_PLAN_REAL_RECORDS_PLUS_SEPARATE_REAL_PLANNER_RAW_RECEIPT_OWNERSHIP_TESTS',
            SelectedImage='MOCKED_BINDING_SLOT_COMMON_EFFECT_BYTE_INSPECTORS_REAL_PRODUCER_ORIGIN_VALIDATORS_AND_THREAD_PARSER',
            OriginalImageFixture='REAL_CALLER_PLANNER_METADATA_REDERIVATION_AND_JOINS_MOCK_BINDING_TRANSPORT_CANONICAL_BYTE_INSPECTORS_REAL_FROZEN_BINDING_PROTOCOL_ORIGIN_VALIDATORS',
            SelectedCommonPureLeaf='PINNED_TEST_FIXTURE_SYNTHETIC_ELF_STORAGE_REAL_ATTRIBUTE_SLOT_HELPERS_MOCK_POLICY_CENSUS',
            SelectedControls='REAL_CONSTRUCTOR_RECORDS_RAW_NATIVE_METADATA_REDERIVATION_AND_REQUIRE_FACTS_MOCK_RAW_INSPECT_OUTPUT_NOT_CONTROL_CAUSE_PROOF',
            SourceAnnotations='INVENTED_THREAD_MODEL_ANCHORS_REBOUND_TO_MOCK_SOURCE_HASHES_NOT_FRESH_SOURCE_PREDICATES',
            Predicates='REAL_JOINS_FROZEN_PROVENANCE_PLANNERS_AND_SELECTED_COMPILE_PARSERS_SYNTHETIC_BYTES_OTHER_INSPECTORS_MOCKED'),
        **dict.fromkeys(subject.NOCLAIMS, False))
    put('results.json', encoded(report)); manifest = encoded(dict(Artifacts=intended))
    (output / 'artifacts.json').write_bytes(manifest)
    files = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(files) != set(intended) | {'artifacts.json'} or any(sha(files[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host membership/hashes')
    if (output / 'results.json').read_bytes() != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest:
        raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=result.testsRun, Failures=report['Failures'], Errors=report['Errors'],
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, CallerSha256=sha(INPUTS[CALLER]),
        TestSha256=sha(own), ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('composition_host_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
