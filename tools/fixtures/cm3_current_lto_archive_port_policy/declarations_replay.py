"""Reinspect retained declaration probes and provider metadata without compiling."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace as NS
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE_SHA = '5089AF8DDF15CCDBA69BE12EF327F05BBBFAD3C2BACC83C3D0326B6FDFE17F53'
VALIDATOR = ('tools/fixtures/cm3_current_lto_archive_abi/controls.py',
             '818D758CDD7DABC35BFA62E42EACC24929C8F3E7FC2870238D66B8FD059C2F5D')
HELPERS = {
    'abi': ('tools/fixtures/cm3_current_lto_archive_abi/abi.py', '5951DBD38D7BCB711963ADDAE35744605FB6D0B1360C6E24035FC72FED2943EF'),
    'ordinary': ('tools/fixtures/ordinary_final_cell/abi.py', '43F2E49D638D0E586A24AD2B32D0B8D86C58CC9A63E134EF6AF064437278CAE5'),
    'cm0': ('tools/fixtures/cm0_final_cell/abi.py', 'F5AA5CE6BD21130249D571D0AA03BD72C735DA04832C2B6DBF13EFD548CB4F4B'),
    'components': ('tools/fixtures/cm0_final_cell/components.py', '16490A20B1A75C5DBD2D21A5FED988C5BD82F4DE919350985B33491CE473A5F7'),
    'native': ('tools/fixtures/classic_final_image/run.py', 'FBCBA0C4FF480E139ADE401ECFA90822E9EA01A6AB554CEF157036EC9DE7F014'),
    'transport': ('tools/fixtures/cm3_lto_transport/probe.py', 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'),
    'slim': ('tools/fixtures/cm3_current_lto_archive_port_policy/declaration_slim_ir.py', '8B3DE284644511A79DC9DB12222E8067B3BB90C73D1B2D891C25D85CCFB36259'),
}
SLIM_CONTRACT = ('tools/fixtures/cm3_current_lto_archive_port_policy/DECLARATION_SLIM_IR_CONTRACT.md',
                 'FF8CAEA3386B863E78F7860B9BB20B69678D30D992E411C51F628DDED351C68B')
PROBES = ('types.c', 'attributes.c', 'slot_read.c', 'slot_write.c', 'slot_address.c')
STARTS = (0, 3, 6, 8, 10)
SOURCES8 = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
SHARED = ('CaptureGroups', 'CurrentInventory', 'CurrentCaptureProducer', 'SourceInventorySha256')
PASS = 'CURRENT-CM3-RETAINED-DECLARATION-FACTS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_RETAINED_DECLARATION_FACTS_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'FreshCompilerExecuted', 'FreshNegativeControlsExecuted', 'SourceIRProof', 'SourceToMachineSemanticProof',
    'SelectedFinalImageInspected', 'SelectedPolicyProviderABIProven', 'SelectedPolicyProviderTypesProven',
    'SelectedPolicyProviderOwnershipProven', 'OriginalTranslationUnitOwnership', 'AttributeEffectsProven',
    'CPUFreeCommonProven', 'ArchiveExtractionQualified', 'FinalReferenceParity', 'CompilerExperimentsComposed',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('DeclarationInputsAuthenticated', 'ProbeSourcesFlagsRecomputed', 'ProbeDependencyInventoriesRecomputed',
    'RetainedProbeClassificationsRecomputed', 'SlimContainersRecomputed', 'CPPDeclarationsRecomputed',
    'ProviderDeclarationsRecomputed', 'FreshSourceJoinValidated', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Authority', 'DeclarationInputs', 'DeclarationFacts', 'SourceFacts', 'SourceInputs',
            'InputCopies', 'CapturedSourceBuffers', 'ExecutedReaderBuffers', 'NegativeObjectAbsence',
            'InputHashes', 'InputPhysicalIdentities', 'Invocation')


def need(value, message):
    if not value: raise ValueError('cm3-retained-declarations: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, message): need(encoded(actual) == encoded(expected), message)


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate JSON key'); result[key] = value
    return result


def parsed(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                      parse_constant=lambda value: need(False, 'nonfinite JSON/' + value))


def input_binding(path, digest):
    need(type(path) is str and Path(path).is_absolute() and str(Path(path)) == path
         and '..' not in Path(path).parts, 'canonical absolute evidence path')
    need(type(digest) is str and re.fullmatch('[A-F0-9]{64}', digest) is not None, 'uppercase input hash')
    return dict(Path=path, Sha256=digest)


def command_inputs(bundle, read):
    root, report, artifacts = (bundle[key] for key in ('Root', 'Result', 'Artifacts'))
    commands = report['Commands']; need(type(commands) is list and len(commands) == 12, 'twelve declaration commands')
    aggregate = read(root / 'commands.json', artifacts['commands.json'])
    need(sha(aggregate) == report['CommandsSha256'], 'command aggregate hash')
    same(parsed(aggregate), commands, 'aggregate equals complete command records')
    labels = []
    for name in PROBES:
        stem = Path(name).stem.replace('_', '-'); labels += ['discover probe ' + stem, 'compile probe ' + stem]
        if name in PROBES[:2]: labels.append('inspect slim ' + stem)
    need([row['Label'] for row in commands] == labels, 'fixed ordered declaration command roles')
    result = []
    for index, command in enumerate(commands):
        rejected = index in (7, 9, 11); exit_code = 1 if rejected else 0
        need(command['State'] == 'TERMINAL' and command['Status'] == ('EXPECTED-NONZERO' if rejected else 'PASS')
             and type(command['Exit']) is int and type(command['ExpectedExit']) is int
             and command['Exit'] == command['ExpectedExit'] == exit_code and command['TimedOut'] is False
             and not command.get('JournalErrors') and command['Cwd'] == str(root), 'exact terminal command/' + str(index))
        need(type(command['Argv']) is list and command['Argv']
             and all(type(arg) is str and arg for arg in command['Argv']), 'literal complete command argv')
        journal = 'commands/%03d.json' % index
        files = dict(Journal=input_binding(str(root / journal), artifacts[journal]))
        same(parsed(read(root / journal, artifacts[journal])), command, 'individual terminal journal/' + str(index))
        for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            name = 'commands/%03d.%s' % (index, suffix)
            need(command[role] == name and artifacts[name] == command[role + 'Sha256'], 'owned command stream')
            files[role] = input_binding(str(root / name), artifacts[name])
        result.append(dict(Index=index, Command=copy.deepcopy(command), Files=files))
    return result


def probe_inputs(bundle, commands):
    root, report, artifacts = (bundle[key] for key in ('Root', 'Result', 'Artifacts'))
    need(type(report['ABIProbes']) is dict and set(report['ABIProbes']) == set(PROBES), 'five exact probe keys')
    plans, expected_names = [], set()
    for ordinal, (name, start) in enumerate(zip(PROBES, STARTS)):
        row = report['ABIProbes'][name]; accepted = ordinal < 2; stem = Path(name).stem.replace('_', '-')
        source, obj = root / 'abi' / name, root / 'abi' / (stem + '.o')
        paths = [source, obj.with_suffix('.discovery.d'), obj.with_suffix('.compile.d')]
        if accepted: paths += [obj, obj.with_suffix('.i'), obj.with_suffix('.s')]
        owned = {}
        for path in paths:
            relative = path.relative_to(root).as_posix(); expected_names.add(relative)
            need(relative in artifacts, 'manifest owns complete probe file/' + relative)
            owned[path.name] = input_binding(str(path), artifacts[relative])
        need(row['Source'] == str(source) and row['SourceSha256'] == artifacts['abi/' + name], 'probe source binding')
        need(row['Object'] == (str(obj) if accepted else None)
             and row['Preprocessed'] == (str(obj.with_suffix('.i')) if accepted else None), 'fixed accepted/absent output roles')
        need(row['DiscoveryDependencyFile'] == str(paths[1]) and row['CompileDependencyFile'] == str(paths[2]), 'own two dependency files')
        need(row['CommandIndices'] == [start, start + 1]
             and all(type(index) is int for index in row['CommandIndices']), 'probe indices exclude separate readelf')
        dependencies = row['Dependencies']
        need(type(dependencies) is list and dependencies and len({item['Path'] for item in dependencies}) == len(dependencies), 'unique complete retained dependencies')
        for item in dependencies:
            input_binding(item['Path'], item['Sha256'])
            need(report['InputHashes'].get(item['Path']) == item['Sha256'], 'dependency belongs to admitted capture')
        if accepted:
            same(dict(Path=row['SlimIR']['Object'], Sha256=row['SlimIR']['Sha256']), owned[obj.name], 'raw object/recorded hash binding')
        plans.append(dict(Name=name, Accepted=accepted, Source=owned[name], ExpectedObject=str(obj),
            Dependencies=copy.deepcopy(dependencies), DependencyFiles=[owned[path.name] for path in paths[1:3]],
            Object=owned[obj.name] if accepted else None,
            Preprocessed=owned[obj.with_suffix('.i').name] if accepted else None,
            Assembly=owned[obj.with_suffix('.s').name] if accepted else None,
            Recorded=copy.deepcopy(row), Commands=copy.deepcopy(commands[start:start + (3 if accepted else 2)])))
    need({name for name in artifacts if name.startswith('abi/')} == expected_names, 'exact probe artifact subtree, no stale outputs')
    return plans


def join_sources(authority, roles, facts, project):
    need(type(roles) is dict and set(roles) == set(SOURCES8), 'exact eight fresh source roles')
    same(facts['SourcePaths'], SOURCES8, 'fixed fresh source catalog')
    seed = Path(authority['SourceRoot']); native = authority['NativeSources']
    need(len(native) == 9, 'nine independently admitted native providers')
    for name in SOURCES8:
        same(project[name], roles[name], 'complete project/fresh source byte join/' + name)
        need(roles[name]['Path'] == str(seed / name) and roles[name]['Sha256'] == facts['SourceHashes'][name], 'fresh canonical source path/hash')
    for index, name in enumerate(SOURCES8[:3]):
        same(roles[name], dict(Path=native[index]['Source'], Sha256=native[index]['SourceSha256']), 'same Native common provider/' + name)
    return dict(SourceInputsJoined=True, CommonNativeProvidersJoined=3, SourceFilesJoined=8, RequiredCellsSatisfied=0)


def records(plan):
    result = [*plan['ProjectSources'].values(), *plan['NativeDependencies'], *plan['Tools'].values(),
              plan['NativeReceipt'], *plan['BundleFiles']]
    for row in plan['Probes']:
        result += [row['Source'], *row['DependencyFiles'], *row['Dependencies']]
        if row['Accepted']: result += [row['Object'], row['Preprocessed'], row['Assembly']]
        for command in row['Commands']: result += list(command['Files'].values())
    unique, folded = {}, {}
    for item in result:
        input_binding(item['Path'], item['Sha256']); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'single shared input hash')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no case-aliased inputs')
        unique[path] = item['Sha256']; folded[path.casefold()] = path
    return [dict(Path=path, Sha256=digest) for path, digest in sorted(unique.items())]


def require_absence(bundle, api):
    root, artifacts = bundle['Root'], bundle['Artifacts']
    actual = api.files_under(root)
    need(set(actual) == set(artifacts) | {'artifacts.json'}, 'exact admitted declaration tree')
    result = []
    for name in PROBES[2:]:
        path = root / 'abi' / (Path(name).stem.replace('_', '-') + '.o')
        need(path.relative_to(root).as_posix() not in actual and not path.exists() and not path.is_symlink(), 'actual negative object absent')
        result.append(dict(Name=name, Object=str(path), Absent=True))
    return result


def inspect(plan, read, helpers, source_facts, roles, authority, absence):
    raw = {}
    for item in records(plan):
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'all declaration bytes preflight before predicates')
        raw[item['Path']] = data
    abi, components, native, slim = (helpers[name] for name in ('abi', 'components', 'native', 'slim'))
    same(plan['Tools'], authority['ToolAuthority'], 'independent prepared probe tool authority')
    same(plan['NativeReceipt'], dict(Path=str(Path(authority['NativeAuthority']['Root']) / 'results.json'),
         Sha256=authority['NativeAuthority']['ReceiptSha256']), 'independent raw Native receipt binding')
    project = {name: raw[item['Path']] for name, item in plan['ProjectSources'].items()}
    source_join = join_sources(authority, roles, source_facts, plan['ProjectSources'])
    provider = abi.inspect_provider_dependencies(project, raw[plan['NativeReceipt']['Path']],
        source_root=authority['SourceRoot'], capture_root=authority['NativeAuthority']['Root'])
    need(provider.get('SeedDiscoveryDependencySetCompared') is False
         and provider.get('DeclaredProviderDependenciesBound') is True and len(provider['Providers']) == 9
         and len(provider['SourceInspection']['Sources']) == 18, 'bounded fresh provider declarations only')
    same(provider, plan['RecordedProviders'], 'fresh provider facts equal retained declarations, not a verdict')
    generated = abi.emit_probes(); same(list(generated), PROBES, 'fixed ordered emitted probes')
    need([row['Name'] for row in plan['Probes']] == list(PROBES), 'fixed ordered actual probes')
    same(absence, [dict(Name=row['Name'], Object=row['ExpectedObject'], Absent=True)
                   for row in plan['Probes'][2:]], 'independent actual negative-object absence')
    allowed = {item['Path']: item['Sha256'] for item in (*plan['ProjectSources'].values(), *plan['NativeDependencies'])}
    results, cpp = [], None
    for ordinal, row in enumerate(plan['Probes']):
        name, accepted, recorded = row['Name'], ordinal < 2, row['Recorded']
        need(row['Accepted'] is accepted, 'literal fixed probe disposition')
        probe = generated[name]; source = raw[row['Source']['Path']]
        need(probe['ExpectedCompile'] is accepted and source == probe['Source'].encode('ascii')
             and sha(source) == probe['SourceSha256'] == row['Source']['Sha256'], 'exact fresh emitted probe bytes')
        discovery_flags, compile_flags = components.probe_flags(authority['NativeSources'][0]['CompileFlags'], probe['RequiredCFlags'], accepted)
        same(recorded['DiscoveryFlags'], discovery_flags, 'fresh discovery flags'); same(recorded['CompileFlags'], compile_flags, 'fresh compile flags')
        discovery, actual = (item['Path'] for item in row['DependencyFiles'])
        expected_argv = [
            [plan['Tools']['gcc']['Path'], *discovery_flags, '-M', '-MF', discovery, '-MT', 'pilot-source-0', row['Source']['Path']],
            [plan['Tools']['gcc']['Path'], *compile_flags, '-MD', '-MF', actual, '-MT', 'pilot-source-0', '-c', row['Source']['Path'], '-o', row['ExpectedObject']]]
        if accepted: expected_argv.append([plan['Tools']['readelf']['Path'], '-hSW', row['Object']['Path']])
        need(len(row['Commands']) == len(expected_argv), 'complete probe command set')
        for position, (command, argv) in enumerate(zip(row['Commands'], expected_argv)):
            same(command['Command']['Argv'], argv, 'fresh complete probe argv')
            if position != 1 or accepted:
                need(raw[command['Files']['Stderr']['Path']] == b'', 'empty successful probe stderr')
            if position < 2: need(raw[command['Files']['Stdout']['Path']] == b'', 'empty discovery/compile stdout')
        admitted = dict(allowed, **{row['Source']['Path']: row['Source']['Sha256']})
        inventories = []
        required = {row['Source']['Path'], *(str(Path(authority['SourceRoot']) / name) for name in
                    ('context/context_port_abi.h', 'context/context_runtime_port_abi.h'))}
        for item in row['DependencyFiles']:
            need(raw[item['Path']].startswith(b'pilot-source-0: '), 'literal own -MT zero dependency target')
            paths = native.read_dependencies(Path(item['Path']))
            need(paths and len(paths) == len(set(paths)) and all(path.is_absolute() for path in paths), 'complete unique parsed probe inventory')
            inventory = []
            for path in paths:
                need(str(path) in admitted, 'dependency belongs to same Native/project/probe inputs')
                inventory.append(dict(Path=str(path), Sha256=sha(raw[str(path)])))
                need(inventory[-1]['Sha256'] == admitted[str(path)], 'fresh consumed dependency byte hash')
            need(required <= {item['Path'] for item in inventory}, 'source and both canonical ABI headers consumed')
            same(inventory, row['Dependencies'], 'complete parsed dependencies equal retained inventory')
            inventories.append(inventory)
        native.require_compile_dependencies(*inventories)
        compile_command = row['Commands'][1]
        if accepted: classification = dict(AcceptedCompile=True)
        else:
            command = compile_command['Command']
            classification = components.classify_undeclared(NS(returncode=command['Exit'], timed_out=command['TimedOut'],
                stdout=raw[compile_command['Files']['Stdout']['Path']], stderr=raw[compile_command['Files']['Stderr']['Path']]),
                probe['DiagnosticIdentifier'], object_exists=False, source_path=row['Source']['Path'], source_bytes=source)
        same(classification, recorded['Classification'], 'fresh retained compile classification')
        slim_proof = None
        if accepted:
            stdout = raw[row['Commands'][2]['Files']['Stdout']['Path']]
            slim_proof = slim.inspect(raw[row['Object']['Path']], stdout, helpers['transport'])
            need(type(slim_proof) is dict and slim_proof.get('SlimIR') is True
                 and slim_proof.get('Scope') == 'CURRENT_CM3_DECLARATION_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY'
                 and slim_proof.get('FreshSlimIRValidated') is True and slim_proof.get('MachineFallbackAbsent') is True
                 and slim_proof.get('ObjectSha256') == row['Object']['Sha256']
                 and slim_proof.get('ReadelfSha256') == sha(stdout)
                 and type(slim_proof.get('Sections')) is list and slim_proof['Sections']
                 and type(slim_proof.get('NonemptyExecutableSections')) is int and slim_proof['NonemptyExecutableSections'] == 0
                 and type(slim_proof.get('NonemptyLTOSections')) is int and slim_proof['NonemptyLTOSections'] > 0
                 and type(slim_proof.get('RequiredCellsSatisfied')) is int and slim_proof['RequiredCellsSatisfied'] == 0
                 and all(slim_proof.get(key) is False for key in slim.NONCLAIMS), 'fresh literal raw slim-container proof')
            lto, empty = slim_proof.get('LTOSectionIndices'), slim_proof.get('EmptyLTOSymbolTableIndices')
            need(type(lto) is list and type(empty) is list and all(type(index) is int for index in (*lto, *empty))
                 and len(lto) == len(set(lto)) and len(empty) == len(set(empty)) and set(empty) <= set(lto)
                 and slim_proof['NonemptyLTOSections'] == len(lto) - len(empty), 'accurate declaration LTO nonempty/empty accounting')
        if name == 'attributes.c':
            cpp = abi.inspect_preprocessed_attributes(raw[row['Preprocessed']['Path']])
            need(cpp['PreprocessedSha256'] == row['Preprocessed']['Sha256'] and cpp['ForwardDeclarations'] == 8
                 and cpp['ReverseDeclarations'] == 4 and len(cpp['Declarations']) == 12, 'fresh twelve CPP declarations')
            same({key: str(Path(path)) for key, path in cpp['CanonicalHeaders'].items()},
                 {key: str(Path(authority['SourceRoot']) / path) for key, path in (
                     ('forward', 'context/context_port_abi.h'), ('reverse', 'context/context_runtime_port_abi.h'))}, 'same-attempt canonical CPP header origins')
            same(cpp, plan['RecordedCPP'], 'fresh CPP scan equals retained facts')
        results.append(dict(Name=name, Source=copy.deepcopy(row['Source']), DiscoveryFlags=discovery_flags,
            CompileFlags=compile_flags, DiscoveryDependencies=inventories[0], CompileDependencies=inventories[1],
            Classification=classification, Object=copy.deepcopy(row['Object']), SlimIR=slim_proof))
    return dict(Scope=SCOPE, ProbesInspected=5, DependencyFilesInspected=10, CommandsAuthenticated=12,
        SlimContainersInspected=2, CPPDeclarationsInspected=12, ProviderDeclarationsInspected=9,
        FixedSourcePinsChecked=18, RetainedProbeAccepts=2, RetainedProbeRejects=3,
        SeedDiscoveryDependencySetCompared=False, SourceJoin=source_join, Providers=provider, CPP=cpp,
        Results=results, RequiredCellsSatisfied=0, **dict.fromkeys(NOCLAIMS, False))


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and Path(__file__).read_bytes() == own, 'exact executed declaration caller')
    path = HERE / 'sources_replay.py'; raw = path.read_bytes(); need(sha(raw) == BASE_SHA, 'pinned single common source admission')
    base = load('declarations_source_admission', path, raw); base.__dict__['__executed_source_bytes__'] = raw
    _, replay, state, source_leaf, source_helpers, roles = base.prepare(args)
    suite, _, _, positive, policy, captures, _ = state
    sources = {Path(__file__).resolve(): own, HERE / 'DECLARATIONS_REPLAY_CONTRACT.md': (HERE / 'DECLARATIONS_REPLAY_CONTRACT.md').read_bytes()}
    for relative, pin in (*HELPERS.values(), VALIDATOR, SLIM_CONTRACT): sources[ROOT / relative] = suite.watch.read(ROOT / relative, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled declaration sources')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no admitted source substitution')
        suite.admitted.buffers[path] = raw
    validator = load('declarations_historical_validator', ROOT / VALIDATOR[0], sources[ROOT / VALIDATOR[0]])
    api = suite.admitted.replay_api
    descriptor = dict(Build=str(api.checked_path(args.declarations_build, directory=True)),
        ReceiptSha256=api.digest(args.declarations_receipt_sha256), ArtifactsSha256=api.digest(args.declarations_artifacts_sha256))
    bundle = api.Admission(suite.admitted.outer_watch).bundle(descriptor)
    validator.require_report(bundle['Result']); replay.require_physical_closure(bundle['Result'], suite.watch)
    root = bundle['Root']; need(not root.is_relative_to(suite.output) and not suite.output.is_relative_to(root), 'disjoint declaration/output roots')
    need(not root.is_relative_to(policy['Root']) and not policy['Root'].is_relative_to(root), 'distinct declaration/policy roots')
    for path, digest in tuple(suite.admitted.outer_watch.hashes.items()): suite.watch.read(path, digest)
    native = captures['Native']['Result']; retained = bundle['Result']
    shared = {key: copy.deepcopy(policy['Result'][key]) for key in SHARED}
    for key in SHARED: same(retained[key], shared[key], 'same admitted declaration authority/' + key)
    same(retained['PositiveSources'], native['Sources'], 'same original nine Native source providers')
    tools = {name: input_binding(str(suite.tools[name]), suite.watch.hashes[suite.tools[name]]) for name in ('gcc', 'readelf')}
    need(tools['gcc']['Path'] == native['CapturedCompiler'], 'same independently admitted native gcc')
    for item in tools.values():
        need(native['InputHashes'].get(item['Path']) == retained['InputHashes'].get(item['Path']) == item['Sha256'], 'independent compiler/readelf hashes')
    project = {name[len('source/'):]: positive.binding(str(suite.base / name), digest)
               for name, digest in suite.bundle['Artifacts'].items() if name.startswith('source/')}
    dependencies = [copy.deepcopy(item) for row in native['Sources'] for item in row['ActualCompileDependencies']]
    for item in dependencies:
        need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent Native dependency hash')
        same(positive.binding(item['Path'], item['Sha256']), item, 'unchanged Native dependency binding')
    commands = command_inputs(bundle, suite.watch.read); probes = probe_inputs(bundle, commands)
    native_receipt = input_binding(str(Path(captures['Native']['Root']) / 'results.json'), captures['Native']['ReceiptSha256'])
    bundle_files = [input_binding(str(root / name), descriptor['ArtifactsSha256'] if name == 'artifacts.json' else bundle['Artifacts'][name])
                    for name in ('results.json', 'artifacts.json', 'commands.json')]
    plan = dict(ProjectSources=project, NativeDependencies=dependencies, Tools=tools, NativeReceipt=native_receipt,
        BundleFiles=bundle_files, Probes=probes, RecordedProviders=copy.deepcopy(retained['DeclaredProviders']), RecordedCPP=copy.deepcopy(retained['PreprocessedAttributes']))
    authority = dict(Declaration=copy.deepcopy(bundle['Descriptor']), NativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items() if key != 'Result'},
        Shared=shared, NativeSources=copy.deepcopy(native['Sources']), SourceRoot=str(suite.base / 'source'), ToolAuthority=copy.deepcopy(tools), PolicyAuthority=copy.deepcopy(policy['Descriptor']))
    records(plan); require_absence(bundle, suite.api); suite.admitted.close()
    return base, replay, state, source_leaf, source_helpers, roles, bundle, plan, authority


def literals():
    return dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        SeedDiscoveryDependencySetCompared=False, ProbesInspected=5, DependencyFilesInspected=10, CommandsAuthenticated=12,
        SlimContainersInspected=2, CPPDeclarationsInspected=12, ProviderDeclarationsInspected=9, RetainedProbeAccepts=2, RetainedProbeRejects=3,
        **dict.fromkeys(NOCLAIMS, False), **dict.fromkeys(PHASES, True))


def require_report(report, expected, authority):
    fixed = literals(); need(type(report) is dict and set(report) == set(fixed) | set(EVIDENCE), 'exact terminal declaration schema')
    for name, value in fixed.items(): need(type(report[name]) is type(value) and report[name] == value, 'literal terminal/' + name)
    for name in EVIDENCE: same(report[name], expected[name], 'independent actual terminal evidence/' + name)
    same(report['Authority'], authority, 'independent prepared authority')
    facts, plan = report['DeclarationFacts'], report['DeclarationInputs']
    for name in ('Scope', 'ProbesInspected', 'DependencyFilesInspected', 'CommandsAuthenticated', 'SlimContainersInspected',
                 'CPPDeclarationsInspected', 'ProviderDeclarationsInspected', 'RetainedProbeAccepts', 'RetainedProbeRejects', 'SeedDiscoveryDependencySetCompared', 'RequiredCellsSatisfied', *NOCLAIMS):
        need(type(facts[name]) is type(fixed[name]) and facts[name] == fixed[name], 'bounded fresh declaration fact/' + name)
    need(type(facts['FixedSourcePinsChecked']) is int and facts['FixedSourcePinsChecked'] == 18, 'eighteen fixed source pins')
    same(facts['SourceJoin'], join_sources(authority, report['SourceInputs'], report['SourceFacts'], plan['ProjectSources']), 'fresh terminal source join')
    need([row['Name'] for row in facts['Results']] == list(PROBES), 'ordered five terminal probe facts')
    for index, (row, actual) in enumerate(zip(facts['Results'], plan['Probes'])):
        same(row['Source'], actual['Source'], 'fresh terminal probe source'); same(row['Object'], actual['Object'], 'fresh terminal object role')
        need(row['Classification']['AcceptedCompile'] is (index < 2), 'literal terminal accepted disposition')
    inventory = records(plan); excluded = {item['Path'] for item in plan['Tools'].values()}
    copies = report['InputCopies']; expected_copies = [item for item in inventory if item['Path'] not in excluded]
    need(len(copies) == len(expected_copies), 'complete non-executable evidence copies')
    for row, item in zip(copies, expected_copies): same(dict(Path=row['Original'], Sha256=row['Sha256']), item, 'exact ordered evidence copy binding')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(set(hashes) == set(identities), 'exact physical/hash input closure')
    for item in inventory: need(hashes.get(item['Path']) == item['Sha256'], 'used evidence belongs to actual hash closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, replay, state, source_leaf, source_helpers, roles, bundle, plan, authority = prepare(args)
    suite, modules, _, _, policy, _, _ = state
    output = replay.Output(suite.output, suite.api); report = dict(literals(), Status='FAIL')
    report.update(dict.fromkeys(PHASES, False))
    try:
        captured_sources = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name); output.put(name, raw)
            captured_sources.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        source_facts = source_leaf.inspect({name: suite.watch.read(Path(item['Path']), item['Sha256']) for name, item in roles.items()}, source_helpers)
        inventory = records(plan); paths, copies = [], []; excluded = {item['Path'] for item in plan['Tools'].values()}
        for index, item in enumerate(inventory):
            path = Path(item['Path']); raw = suite.watch.read(path, item['Sha256'])
            need(type(raw) is bytes and sha(raw) == item['Sha256'], 'complete actual declaration corpus preflight')
            if path in suite.admitted.buffers: need(raw == suite.admitted.buffers[path], 'identical enrolled source/input bytes')
            else: paths.append(path)
            if str(path) not in excluded:
                name = 'declaration-inputs/%04d-%s' % (index, path.name); output.put(name, raw)
                copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=item['Sha256']))
        absence = require_absence(bundle, suite.api)
        with modules['links'].immutable_reader(suite, paths) as (_, graph), patch.object(Path, 'read_text', replay.immutable_text):
            helpers = {name: graph.load('declarations_frozen_' + name, ROOT / relative)
                       for name, (relative, _) in HELPERS.items() if name not in ('ordinary', 'cm0')}
            facts = inspect(plan, suite.watch.read, helpers, source_facts, roles, authority, absence)
            readers = copy.deepcopy(graph.executed)
        suite.admitted.close()
        for group in (policy, bundle): replay.require_physical_closure(group['Result'], suite.watch)
        same(require_absence(bundle, suite.api), absence, 'declaration absence/tree closes before seal'); output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete actual declaration input closure')
        evidence = dict(Authority=copy.deepcopy(authority), DeclarationInputs=copy.deepcopy(plan), DeclarationFacts=facts,
            SourceFacts=source_facts, SourceInputs=copy.deepcopy(roles), InputCopies=copies, CapturedSourceBuffers=captured_sources,
            ExecutedReaderBuffers=readers, NegativeObjectAbsence=absence, Invocation=copy.deepcopy(invoked),
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        expected = copy.deepcopy(evidence)
        report.update(copy.deepcopy(evidence)); report.update(literals())
        require_report(report, expected, authority); output.seal(report)
        suite.admitted.close(); same(require_absence(bundle, suite.api), absence, 'post-seal absence/tree closure'); output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'callback has no verdict authority')
            suite.admitted.close(); same(require_absence(bundle, suite.api), absence, 'post-callback absence/tree closure'); output.verify()
        require_report(report, expected, authority)
    except BaseException as error:
        report.update(dict.fromkeys(PHASES, False)); output.revoke(report, error); raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
                 'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory', 'inventory-receipt-sha256',
                 'inventory-artifacts-sha256', 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256',
                 'declarations-build', 'declarations-receipt-sha256', 'declarations-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('declaration replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('declaration replay cannot execute shell commands')):
            run(parser.parse_args(argv), completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                ProbesInspected=row['ProbesInspected'], RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr); return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    return load('declarations_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
