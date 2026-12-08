"""Replay retained selected-archive control inputs and diagnostic causes."""
import copy
import hashlib
import json
import math
from pathlib import Path
import re
from types import SimpleNamespace as NS


SCOPE = 'CURRENT_CM3_RETAINED_SELECTED_LINK_CONTROL_CAUSES_ONLY'
CASES = (
    ('stale-nvic-expectation', 6, 3, 7),
    ('stale-storage-application', 7, 8, 12),
    ('stale-reverse-anchor', 1, 13, 19),
    ('duplicate-svc', 3, 20, 24),
    ('duplicate-pendsv', 3, 25, 29),
)
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
V1 = 'fiber_internal_runtime_port_abi_v1_anchor'
V2 = 'fiber_internal_runtime_port_abi_v2_anchor'
NONCLAIMS = ('Qualification', 'WholeCellSatisfied', 'RequiredCellSatisfied', 'FreshCompilerExecuted',
    'FreshLinksExecuted', 'TypedDeclarationProbesValidated', 'FullABIProof', 'SourceIRProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'ArchiveExtractionQualified',
    'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('ControlSourcesReproduced', 'ControlDependenciesRecomputed', 'ControlSlimIRRecomputed',
    'ControlSymbolCausesRecomputed', 'ControlDiagnosticCausesRecomputed', 'ControlLinkRecipesRecomputed')
COMMAND_KEYS = frozenset(('Argv', 'Cwd', 'Exit', 'ExpectedExit', 'Label', 'Seconds',
    'State', 'Status', 'TimedOut', 'Stdout', 'StdoutSha256', 'Stderr', 'StderrSha256'))
HELPERS = {
    'plan': ('tools/fixtures/ordinary_final_cell/controls.py', '10F8203B7AA24502BDCA2274DA8C5B7A8763EF7630E8FE8350C64AC50699F18A'),
    'links': ('tools/fixtures/cm3_current_lto_archive_links/controls.py', '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'diagnostics': ('tools/fixtures/cm3_current_lto_archive_links/diagnostics.py', 'C64511A60E184DC1EFFF7FAA316C3E3FE5C9A2C36A3E45EC8391C0971CA3E9F9'),
    'diagnostic_core': ('tools/fixtures/cm3_lto_abi_controls/diagnostics.py', '0A1CD4EB14172C3E3FF1E5B05A733C7837404E7DD95C8D6953323EB26FEA250C'),
    'archive': ('tools/fixtures/cm3_current_lto_archive_links/archive.py', 'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'archive_parser': ('tools/fixtures/cm3_lto_archive/probe.py', 'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'native': ('tools/fixtures/classic_final_image/run.py', 'FBCBA0C4FF480E139ADE401ECFA90822E9EA01A6AB554CEF157036EC9DE7F014'),
    'transport': ('tools/fixtures/cm3_lto_transport/probe.py', 'F2D4CA9F1FC1F7FAE07F275913F7DFC688BFD8570AEE32DE2144EE1EA187F626'),
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'workers': ('tools/fixtures/cm3_current_lto_archive_port_policy/workers.py', '3B9EBA8C77B0D4E177D3DE5F4CD924177999759027F90A985FBAD47E27342599'),
}


def need(value, message):
    if not value: raise ValueError('cm3-selected-control-facts: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, message): need(encoded(actual) == encoded(expected), message)


def parsed(raw):
    def unique(rows):
        result = {}
        for key, value in rows:
            need(key not in result, 'duplicate JSON key'); result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda value: need(False, 'nonfinite JSON/' + value))


def binding(item):
    need(type(item) is dict and set(item) == {'Path', 'Sha256'}, 'exact file binding')
    need(type(item['Path']) is str and Path(item['Path']).is_absolute()
         and str(Path(item['Path'])) == item['Path'] and '..' not in Path(item['Path']).parts, 'canonical absolute path')
    need(type(item['Sha256']) is str and re.fullmatch('[A-F0-9]{64}', item['Sha256']) is not None, 'uppercase SHA256')
    return item


def inputs(auxiliary, provider, tools, linker, bind):
    group = auxiliary['Authority']['LinkControls']
    argv = provider['FinalArgv']
    need(type(argv) is list and argv and argv[0] == tools['gcc']['Path'] and argv.count('-v') == 1,
         'independent complete selected provider recipe')
    route = dict(OriginalArgv=copy.deepcopy(argv), DiagnosticArgv=[value for value in argv if value != '-v'],
        DiagnosticDelta=[dict(Removed='-v', Count=1, Reason='CLOSED_LINK_DIAGNOSTIC_GRAMMAR_ONLY')],
        Inputs=copy.deepcopy(provider['FinalConsumedInputs']), CapturedFinal=copy.deepcopy(provider['Final']),
        CapturedMap=copy.deepcopy(provider['LinkMap']), NativeOrdinaryArgv=copy.deepcopy(provider['OriginalLinkCommand']['Argv']))
    same(group['Report']['Route'], route, 'entire control route from independent admitted provider recipes')
    plan = dict(Descriptor=copy.deepcopy(group['Descriptor']), Report=copy.deepcopy(group['Report']),
        Artifacts=copy.deepcopy(group['Artifacts']), SourceRoot=provider['SeedRoot'],
        ProjectSources=copy.deepcopy(provider['ProjectSources']), NativeSources=copy.deepcopy(provider['NativeSources']),
        Archive=copy.deepcopy(provider['SelectedArchive']), Members=copy.deepcopy(provider['SelectedMembers']),
        Final=copy.deepcopy(provider['Final']), LinkMap=copy.deepcopy(provider['LinkMap']),
        Tools=copy.deepcopy(tools), Linker=copy.deepcopy(linker))
    rows = _records(plan)
    for item in rows: same(bind(item['Path'], item['Sha256']), item, 'no input binding substitution')
    plan['Files'] = rows
    return plan


def _records(plan):
    expected = {'Descriptor', 'Report', 'Artifacts', 'SourceRoot', 'ProjectSources', 'NativeSources',
        'Archive', 'Members', 'Final', 'LinkMap', 'Tools', 'Linker'}
    need(type(plan) is dict and set(plan) in (expected, expected | {'Files'}), 'exact selected control plan')
    descriptor, report = plan['Descriptor'], plan['Report']
    need(set(descriptor) == {'Build', 'ReceiptSha256', 'ArtifactsSha256'}, 'closed selected control authority')
    root, seed = Path(descriptor['Build']), Path(plan['SourceRoot'])
    need(root.is_absolute() and seed.is_absolute() and root != seed, 'distinct absolute control/source roots')
    need(report['Profile'] == 'CM3' and report['Mode'] == 'O2-lto' and report['Linkage'] == 'archive'
         and report['LTO'] is True and report['TypedDeclarationProbesValidated'] is False, 'fixed selected link-control scope')
    need(type(report['Commands']) is list and len(report['Commands']) == 30
         and type(report['Compilations']) is list and len(report['Compilations']) == 5
         and [row['Name'] for row in report['Compilations']] == [row[0] for row in CASES]
         and type(report['Controls']) is list and [row['Name'] for row in report['Controls']] == [row[0] for row in CASES],
         'fixed five controls/thirty commands')
    need(type(plan['NativeSources']) is list and len(plan['NativeSources']) == 9
         and type(plan['Members']) is list and len(plan['Members']) == 6, 'native9/selected6 input catalogs')
    need(set(plan['Tools']) == {'gcc', 'readelf', 'nm', 'objdump', 'lto1', 'as', 'plugin', 'ar'}, 'same eight composition tools')
    need(plan['Linker']['Path'] == str(Path(plan['Tools']['gcc']['Path']).parents[1] / 'arm-none-eabi/bin/ld.exe'),
         'independently resolved linker spelling')
    need(plan['Artifacts']['results.json'] == descriptor['ReceiptSha256'] and 'artifacts.json' not in plan['Artifacts'],
         'own raw receipt and external manifest')
    rows = [dict(Path=str(root / name), Sha256=digest) for name, digest in sorted(plan['Artifacts'].items())]
    for relative in plan['Artifacts']:
        need(type(relative) is str and relative and '\\' not in relative and ':' not in relative
             and all(part not in ('', '.', '..') for part in relative.split('/')), 'canonical owned artifact name')
    rows += [dict(Path=str(root / 'artifacts.json'), Sha256=descriptor['ArtifactsSha256'])]
    rows += list(plan['ProjectSources'].values()) + list(plan['Tools'].values())
    rows += [plan[name] for name in ('Linker', 'Archive', 'Final', 'LinkMap')] + plan['Members']
    for name, item in plan['ProjectSources'].items():
        need(item['Path'] == str(seed / name), 'same canonical original source catalog')
    external = {row['Path']: row['Sha256'] for source in plan['NativeSources'] for row in source['ActualCompileDependencies']}
    external.update({row['Path']: row['Sha256'] for row in plan['ProjectSources'].values()})
    for source in plan['NativeSources']:
        rows += [dict(Path=source['Object'], Sha256=source['ObjectSha256'])]
        same(dict(Path=source['Source'], Sha256=source['SourceSha256']),
            plan['ProjectSources'][Path(source['Source']).relative_to(seed).as_posix()], 'original source belongs to admitted Seed')
    for row in report['Compilations']:
        for dependency in row['Dependencies']:
            p = Path(dependency['Path'])
            if not p.is_relative_to(root):
                need(external.get(str(p)) == dependency['Sha256'], 'independent native/source external dependency hash')
                rows.append(dependency)
    unique, folded = {}, {}
    for item in rows:
        binding(item); name = item['Path']
        need(name not in unique or unique[name] == item['Sha256'], 'one shared control input digest')
        need(name.casefold() not in folded or folded[name.casefold()] == name, 'no control input case aliases')
        unique[name], folded[name.casefold()] = item['Sha256'], name
    return [dict(Path=p, Sha256=h) for p, h in sorted(unique.items())]


def records(plan):
    result = _records(plan)
    same(plan['Files'], result, 'complete selected control input union')
    return result


def inspect(plan, read, core, *, helpers, slim):
    raw = {}
    for item in records(plan):
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'complete control byte preflight')
        raw[item['Path']] = data
    root, seed = Path(plan['Descriptor']['Build']), Path(plan['SourceRoot'])
    report, tools = plan['Report'], plan['Tools']
    same(parsed(raw[str(root / 'results.json')]), report, 'same actual selected-control receipt')
    same(parsed(raw[str(root / 'artifacts.json')]), dict(Artifacts=plan['Artifacts']), 'same complete selected-control manifest')
    same(parsed(raw[str(root / 'commands.json')]), report['Commands'], 'same selected aggregate commands')

    def owned(path, digest=None):
        path = Path(path); expected = plan['Artifacts'][path.relative_to(root).as_posix()]
        need(digest is None or digest == expected, 'own manifest output digest')
        return raw[str(path)]

    visited = set()
    def command(index, argv=None, label=None, failure=False):
        need(type(index) is int and 0 <= index < 30 and index not in visited, 'each prescribed command inspected once')
        visited.add(index)
        row = report['Commands'][index]; prefix = root / ('commands/%03d' % index)
        need(type(row) is dict and COMMAND_KEYS <= set(row) <= COMMAND_KEYS | {'JournalErrors'},
             'closed individual command schema')
        need(type(row['Argv']) is list and row['Argv'] and all(type(arg) is str and arg and '\0' not in arg
             for arg in row['Argv']), 'literal complete command argv')
        same(parsed(owned(Path(str(prefix) + '.json'))), row, 'same complete individual command')
        need(row['Cwd'] == str(root) and row['State'] == 'TERMINAL'
             and row['Status'] == ('EXPECTED-NONZERO' if failure else 'PASS')
             and type(row['Exit']) is int and type(row['ExpectedExit']) is int
             and row['Exit'] == row['ExpectedExit'] == (1 if failure else 0) and row['TimedOut'] is False
             and ('JournalErrors' not in row or (type(row['JournalErrors']) is list and row['JournalErrors'] == []))
             and type(row['Seconds']) in (int, float) and math.isfinite(row['Seconds']) and row['Seconds'] >= 0,
             'clean finite exact terminal command')
        if argv is not None: same(row['Argv'], argv, 'complete independently reconstructed argv')
        if label is not None: need(row['Label'] == label, 'exact command role label')
        streams = {}
        for name, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            relative = 'commands/%03d.%s' % (index, suffix)
            need(row[name] == relative, 'own complete command stream path')
            streams[name] = owned(root / relative, row[name + 'Sha256'])
        need(failure or streams['Stderr'] == b'', 'successful command stderr is empty')
        return NS(returncode=row['Exit'], stdout=streams['Stdout'], stderr=streams['Stderr'], timed_out=False)

    pending = []
    parser_type = helpers['links'].suite_type(object)
    parser = parser_type.__new__(parser_type)
    parser.tools, parser.plugin = {name: Path(item['Path']) for name, item in tools.items()}, Path(tools['plugin']['Path'])
    def nm_command(argv, label):
        need(len(pending) == 1, 'one prescribed NM command')
        return command(pending.pop(), argv, label)
    parser.command = nm_command
    def definitions(index, obj, name):
        pending.append(index); return parser._definitions(Path(obj), name)
    def imports(index, obj, name, prefix=None):
        pending.append(index)
        return parser._imports(Path(obj), name, prefix) if prefix is not None else parser._undefined(Path(obj), name)

    archive = report['SelectedArchiveAuthority']
    same(archive['Archive'], plan['Archive'], 'same selected archive input')
    need([row['Name'] for row in archive['Members']] == list(MEMBERS), 'six selected archive member names')
    same([{key: row[key] for key in ('Path', 'Sha256')} for row in archive['Members']], plan['Members'], 'same selected member byte bindings')
    parsed_archive, payloads = helpers['archive']._checked_archive(raw[plan['Archive']['Path']], helpers['archive_parser'].archive_records)
    need(payloads == [raw[row['Path']] for row in plan['Members']], 'raw selected archive contains every selected member')
    for row, member in zip(archive['Members'], parsed_archive['Members']):
        need(row['HeaderOffset'] == member['HeaderOffset'] and row['DataOffset'] == member['DataOffset'], 'actual selected archive offsets')
    handler = report['SelectedHandlerAuthority']
    defs = definitions(1, plan['Members'][3]['Path'], 'selected-runtime')
    same(defs, handler['Definitions'], 'fresh selected runtime definitions')
    for name in ('SVC_Handler', 'PendSV_Handler'):
        same([row for row in defs if row['Name'] == name], [dict(Name=name, Kind='T')], 'one selected strong handler')
        same([row for row in parsed_archive['Index'] if row['Name'] == name],
            [dict(Name=name, Member=MEMBERS[3], HeaderOffset=archive['Members'][3]['HeaderOffset'])], 'raw strong-handler archive index')
    private = [row['Name'] for row in defs if row['Name'].startswith('fiber_port_context_cohort_')]
    need(len(private) == 1 and private[0].count('_g4_') == 1 and handler['PrivateIdentity'] == private[0], 'actual selected NVIC4 identity')
    boot_import, boot = imports(2, plan['Members'][4]['Path'], 'selected-boot-v1', 'fiber_internal_runtime_port_abi_')
    need(boot_import == V1, 'actual unchanged selected boot requires reverse-v1')
    same(boot, {key: report['SelectedBootAuthority'][key] for key in boot}, 'same freshly decoded selected boot imports')
    wanted = (private[0].replace('_g4_', '_g5_', 1), 'fiber_port_storage_cohort_arm_cm3_v999_r0', V1, 'SVC_Handler', 'PendSV_Handler')
    specs = helpers['plan'].control_plan(dict(target=dict(nvic_priority_bits=4)), 'ARM_CM3', 'arm_cm3')
    need(tuple(row['Name'] for row in specs) == tuple(row[0] for row in CASES), 'same fixed source control catalog')
    route = report['Route']
    same(route['CapturedFinal'], plan['Final'], 'same independently bound selected baseline')
    same(route['CapturedMap'], plan['LinkMap'], 'same independently bound selected map')
    same(route['Inputs'], [dict(Path=plan['NativeSources'][i]['Object'], Sha256=plan['NativeSources'][i]['ObjectSha256'])
        for i in (8, 7, 6)] + [plan['Archive']], 'same positive explicit8/7/6/archive input cohort')
    positive = report['PositiveAuthority']
    positive_elf, positive_map = root / 'links/positive/image.elf', root / 'links/positive/image.map'
    need(positive['Path'] == str(positive_elf) and sha(owned(positive_elf)) == positive['Sha256'], 'own positive final bytes')
    same(positive['Map'], dict(Path=str(positive_map), Sha256=sha(owned(positive_map))), 'own positive map bytes')
    same(positive['ComparedWith'], plan['Final'], 'positive compares with admitted selected final')
    same(positive['ConsumedInputs'], route['Inputs'], 'positive preserves exact explicit/archive inputs')
    linked = command(0, helpers['selected'].link_arguments(route, [row['Path'] for row in route['Inputs']], positive_elf, positive_map), 'link positive')
    need(linked.stdout == b'', 'clean positive link stdout')
    comparison = core.compare_load_images(Path(plan['Final']['Path']), positive_elf)
    need(comparison['Identical'] is True, 'actual positive load image matches selected baseline')
    same(comparison, positive['LoadImageComparison'], 'fresh positive load comparison')
    extraction = helpers['archive_parser'].extraction_rows(owned(positive_map).decode('utf-8'), Path(plan['Archive']['Path']), list(MEMBERS))
    same(extraction, positive['ExtractionRows'], 'fresh positive six-member extraction rows')
    wpa = helpers['utils'].argument_lines(owned(Path(str(positive_elf) + '.ltrans_args')))
    ltrans = helpers['utils'].argument_lines(owned(Path(str(positive_elf) + '.ltrans0.ltrans_args')))
    response = helpers['utils'].argument_lines(owned(Path(str(positive_elf) + '.wpa.args.0')))
    worker_inputs = helpers['workers'].inspect(wpa, response, plan['Archive']['Path'], raw[plan['Archive']['Path']],
        route['Inputs'][1:3], parse_archive=helpers['archive_parser'].archive_records, checked_archive=helpers['archive']._checked_archive)
    same(worker_inputs, positive['ArchiveWorkerInputs'], 'fresh positive archive/WPA inputs')
    wpa_options = helpers['policy'].require_effective_options(wpa, supported=True)
    ltrans_options = helpers['policy'].require_effective_options(ltrans, supported=True)
    same(wpa_options, positive['WpaOptions'], 'fresh positive WPA policy')
    same(ltrans_options, positive['LtransOptions'], 'fresh positive LTRANS policy')

    results = []
    for ordinal, ((name, index, start, link_index), spec, compiled, control, expected) in enumerate(zip(
            CASES, specs, report['Compilations'], report['Controls'], wanted)):
        template = plan['NativeSources'][index]
        directory = root / 'compilations' / name
        flags, source = list(template['CompileFlags']), Path(template['Source'])
        deltas = []
        if spec['Mutations']:
            copied = directory / 'source'; changes = {key: (before, after) for key, before, after in spec['Mutations']}
            expected_names = {'compilations/' + name + '/source/' + key for key in plan['ProjectSources']}
            need({key for key in plan['Artifacts'] if key.startswith('compilations/' + name + '/source/')} == expected_names,
                 'complete original source-copy membership')
            for key, item in plan['ProjectSources'].items():
                before = raw[item['Path']]; after = before
                if key in changes:
                    old, new = changes[key]; need(before.count(old) == 1, 'one exact original mutation anchor')
                    after = before.replace(old, new, 1)
                    deltas.append(dict(Original=item['Path'], Copy=str(copied / key), BeforeSha256=sha(before),
                        AfterSha256=sha(after), Before=old.hex(), After=new.hex(), Count=1))
                need(owned(copied / key) == after, 'exact original or mutated source-copy bytes')
            source = copied / source.relative_to(seed)
            flags = [value.replace(str(seed), str(copied)) for value in flags]
        else:
            source = directory / (name.replace('-', '_') + '.c')
            need(owned(source) == spec['Added'], 'exact fixed added handler source')
            deltas.append(dict(Kind='ADDED-CONTROL-TU', Source=str(source), Sha256=sha(spec['Added'])))
        obj = directory / ('%02d-' % index + source.stem + '.o')
        discovery, actual = obj.with_suffix('.discovery.d'), obj.with_suffix('.compile.d')
        need(compiled['Name'] == name and type(compiled['TemplateIndex']) is int and compiled['TemplateIndex'] == index
             and compiled['SaveTemps'] is False and compiled['Assembly'] is None
             and compiled['SemanticProof'] is False and compiled['CpuExecution'] is False
             and compiled['CompileDependenciesVerified'] is True, 'fixed compile record scope')
        same({key: compiled[key] for key in ('OriginalSource', 'OriginalObject', 'OriginalObjectSha256')},
            dict(OriginalSource=template['Source'], OriginalObject=template['Object'], OriginalObjectSha256=template['ObjectSha256']),
            'same original native compile template')
        same(compiled['SourceDeltas'], deltas, 'fresh exact source delta records')
        same(compiled['CompileFlags'], flags, 'reproduced full compile flags')
        same(compiled['DiscoveryFlags'], flags, 'reproduced full discovery flags')
        same(compiled['CommandIndices'], [start, start + 1], 'own discover/compile command indices')
        for field, value in dict(Source=str(source), Object=str(obj), DiscoveryDependencyFile=str(discovery), CompileDependencyFile=str(actual)).items():
            need(compiled[field] == value, 'canonical own compile path/' + field)
        need(sha(owned(source)) == compiled['SourceSha256'] and sha(owned(obj)) == compiled['ObjectSha256']
             and compiled['ObjectByteIdenticalToOriginal'] is (compiled['ObjectSha256'] == template['ObjectSha256']), 'same actual compiled byte identities')
        same(parsed(owned(directory / 'receipt.json')), compiled, 'same raw per-compile receipt')
        target = 'pilot-source-' + str(index)
        argv = ([tools['gcc']['Path'], *flags, '-M', '-MF', str(discovery), '-MT', target, str(source)],
            [tools['gcc']['Path'], *flags, '-MD', '-MF', str(actual), '-MT', target, '-c', str(source), '-o', str(obj)],
            [tools['readelf']['Path'], '-hSW', str(obj)])
        outputs = [command(start + j, arguments, label + name) for j, (arguments, label) in enumerate(zip(argv, ('discover ', 'compile ', 'inspect slim ')))]
        need(outputs[0].stdout == outputs[1].stdout == b'', 'clean dependency/compile stdout')
        inventories = []
        for dep in (discovery, actual):
            need(owned(dep).startswith((target + ': ').encode('ascii')), 'same dependency -MT target')
            paths = helpers['native'].read_dependencies(dep)
            need(source in paths, 'complete dependency file includes actual source')
            inventory = [dict(Path=str(path), Sha256=sha(raw[str(path)])) for path in paths]
            same(inventory, compiled['Dependencies'], 'actual complete dependency inventory')
            inventories.append(inventory)
        helpers['native'].require_compile_dependencies(*inventories)
        slim_proof = slim.inspect(owned(obj), outputs[2].stdout, helpers['transport'])
        same(control['SlimIR'], dict(Object=str(obj), **slim_proof), 'fresh slim-IR parser result')
        same(control['Compilation'], compiled, 'same own control compilation')
        same(parsed(owned(root / 'controls' / (name + '.json'))), control, 'same raw individual control record')
        inputs = list(route['Inputs']); link_archive = plan['Archive']; cause = {}
        if ordinal < 2:
            imported, evidence = imports(start + 3, obj, name, 'fiber_port_context_cohort_' if ordinal == 0 else 'fiber_port_storage_cohort_')
            need(imported == expected, 'actual intended mutant import')
            same(evidence, control['ImportEvidence'], 'fresh mutant import evidence')
            inputs[2 if ordinal == 0 else 1] = dict(Path=str(obj), Sha256=compiled['ObjectSha256'])
            cause['Imports'] = evidence
        else:
            changed_defs = definitions(start + 3, obj, name)
            same(changed_defs, control['ChangedDefinitions'], 'fresh mutant definitions')
            symbol = V2 if ordinal == 2 else expected
            same([row for row in changed_defs if row['Name'] == symbol], [dict(Name=symbol, Kind='D' if ordinal == 2 else 'T')], 'actual changed provider')
            cause['Definitions'] = changed_defs
            if ordinal == 2:
                need(V1 not in {row['Name'] for row in changed_defs}, 'changed state cannot define v1')
                names, evidence = imports(start + 4, obj, name)
                need(V1 not in names, 'changed state cannot rescue its v1 consumer')
                same(evidence, control['ChangedImports'], 'fresh changed-state undefined names')
                replacement = root / 'selected-reverse-archive/libcm3_context.a'
                copies = [root / 'selected-reverse-archive/members' / member for member in MEMBERS]
                original_payloads = [raw[row['Path']] for row in plan['Members']]
                for i, path in enumerate(copies):
                    need(owned(path) == (owned(obj) if i == 1 else original_payloads[i]), 'six exact reverse archive inputs')
                result = command(18, [tools['ar']['Path'], '--plugin', tools['plugin']['Path'], 'rcsD', str(replacement), *map(str, copies)],
                    'create selected reverse-v2 archive')
                need(result.stdout == b'', 'clean archive creation stdout')
                replacement_proof = helpers['archive'].inspect_replacement(raw[plan['Archive']['Path']], owned(replacement),
                    original_payloads, owned(obj), parse_archive=helpers['archive_parser'].archive_records)
                same(replacement_proof, control['ReplacementArchive']['Evidence'], 'fresh raw reverse-v2 archive replacement')
                link_archive = dict(Path=str(replacement), Sha256=sha(owned(replacement)))
                same({key: control['ReplacementArchive'][key] for key in ('Path', 'Sha256')}, link_archive, 'own reverse archive binding')
                inputs[3] = link_archive; cause.update(ChangedImports=evidence, ReplacementArchive=replacement_proof)
            else:
                inputs.append(dict(Path=str(obj), Sha256=compiled['ObjectSha256']))
                same(control['ArchiveProviderAuthority'], handler, 'same selected strong-handler provider')
        elf, link_map = root / 'links' / name / 'image.elf', root / 'links' / name / 'image.map'
        expected_argv = helpers['selected'].link_arguments(route, [row['Path'] for row in inputs], elf, link_map)
        failed = command(link_index, expected_argv, 'link ' + name, failure=True)
        need(control['Expected'] == expected and control['LinkCommandIndex'] == link_index
             and control['FinalPath'] == str(elf) and control['MapPath'] == str(link_map)
             and control['FinalImageAbsent'] is True and str(elf) not in raw
             and control['PartialMap'] == str(link_map) and control['Status'] == 'INTENDED-LINK-REJECTION-PASS', 'own intended failed output roles')
        owned(link_map); same(control['ConsumedInputs'], inputs, 'exact consumed control input order and bytes')
        if ordinal < 3:
            machine = Path(str(elf) + '.ltrans0.ltrans.o'); data = owned(machine)
            helpers['transport'].require_elf32le(data)
            core._ELF(machine, 'ET_REL')
            same(control['DiagnosticMachine'], dict(Path=str(machine), Sha256=sha(data), Kind='ACTUAL_SAVED_ARM_ELF32_REL'), 'actual saved diagnostic machine')
            classification = helpers['diagnostics'].classify_undefined(failed, expected, plan['Linker']['Path'], machine=machine)
        else:
            classification = helpers['diagnostics'].classify_duplicate(failed, expected, plan['Linker']['Path'], obj, link_archive['Path'], MEMBERS[3], source)
        same(classification, control['Classification'], 'fresh complete intended diagnostic classification')
        results.append(dict(Name=name, Expected=expected, Source=dict(Path=str(source), Sha256=compiled['SourceSha256']),
            Object=dict(Path=str(obj), Sha256=compiled['ObjectSha256']), SourceDeltas=deltas, Dependencies=inventories[0],
            SlimIR=slim_proof, Cause=cause, Classification=classification, ConsumedInputs=inputs,
            LinkCommandIndex=link_index, FinalPath=str(elf), Map=dict(Path=str(link_map), Sha256=sha(owned(link_map)))))
    need(not pending and visited == set(range(30)), 'all thirty prescribed commands consumed')
    facts = dict(Scope=SCOPE, Results=results, RuntimeDefinitions=defs, BootImports=boot,
        Positive=dict(Final=dict(Path=str(positive_elf), Sha256=positive['Sha256']), Map=positive['Map'],
            Comparison=comparison, ExtractionRows=extraction, ArchiveWorkerInputs=worker_inputs,
            WpaOptions=wpa_options, LtransOptions=ltrans_options),
        ArchiveSha256=plan['Archive']['Sha256'], NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        ControlCompiles=5, DependencyFiles=10, SlimIRContainers=5, IntendedUndefinedCauses=3, IntendedDuplicateCauses=2,
        **dict.fromkeys(PHASES, True), **dict.fromkeys(NONCLAIMS, False))
    require_facts(plan, facts)
    return facts


def require_facts(plan, facts):
    """Rejoin raw-derived facts to the independently admitted control authority."""
    records(plan)
    report = plan['Report']; results = []
    for (name, _, _, link_index), compiled, control in zip(CASES, report['Compilations'], report['Controls']):
        slim = copy.deepcopy(control['SlimIR'])
        need(slim.pop('Object') == compiled['Object'], 'same control slim object')
        cause = {}
        if name in ('stale-nvic-expectation', 'stale-storage-application'):
            cause['Imports'] = control['ImportEvidence']
        else:
            cause['Definitions'] = control['ChangedDefinitions']
            if name == 'stale-reverse-anchor':
                cause.update(ChangedImports=control['ChangedImports'], ReplacementArchive=control['ReplacementArchive']['Evidence'])
        results.append(dict(Name=name, Expected=control['Expected'], Source=dict(Path=compiled['Source'], Sha256=compiled['SourceSha256']),
            Object=dict(Path=compiled['Object'], Sha256=compiled['ObjectSha256']), SourceDeltas=compiled['SourceDeltas'],
            Dependencies=compiled['Dependencies'], SlimIR=slim, Cause=cause, Classification=control['Classification'],
            ConsumedInputs=control['ConsumedInputs'], LinkCommandIndex=link_index, FinalPath=control['FinalPath'],
            Map=dict(Path=control['MapPath'], Sha256=plan['Artifacts'][Path(control['MapPath']).relative_to(plan['Descriptor']['Build']).as_posix()])))
    positive = report['PositiveAuthority']
    boot = report['SelectedBootAuthority']
    expected = dict(Scope=SCOPE, Results=results, RuntimeDefinitions=report['SelectedHandlerAuthority']['Definitions'],
        BootImports={key: boot[key] for key in ('Object', 'Plugin', 'RawNmSha256', 'Imports', 'ExpectedImport')},
        Positive=dict(Final=dict(Path=positive['Path'], Sha256=positive['Sha256']), Map=positive['Map'],
            Comparison=positive['LoadImageComparison'], ExtractionRows=positive['ExtractionRows'],
            ArchiveWorkerInputs=positive['ArchiveWorkerInputs'], WpaOptions=positive['WpaOptions'], LtransOptions=positive['LtransOptions']),
        ArchiveSha256=plan['Archive']['Sha256'], NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        ControlCompiles=5, DependencyFiles=10, SlimIRContainers=5, IntendedUndefinedCauses=3, IntendedDuplicateCauses=2,
        **dict.fromkeys(PHASES, True), **dict.fromkeys(NONCLAIMS, False))
    same(facts, expected, 'exact raw-derived control facts and bounded claims')
    return dict(SelectedLinkControlCausesJoined=True, ControlCompiles=5, DependencyFiles=10,
        IntendedUndefinedCauses=3, IntendedDuplicateCauses=2, RequiredCellsSatisfied=0)


def join(plan, facts, auxiliary, provider, tools, linker):
    expected = inputs(auxiliary, provider, tools, linker, lambda p, h: dict(Path=p, Sha256=h))
    same(plan, expected, 'same independent auxiliary/provider/native/tool control inputs')
    return require_facts(plan, facts)
