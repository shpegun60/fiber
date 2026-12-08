"""Pure selected-policy experiment plans and fresh same-reader inspection.

The caller admits metadata, authenticates helper buffers and owns reader/closure.
No file is opened, process started, module loaded or output published here.
"""
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import re
from types import SimpleNamespace as NS


GROUPS = ('selected', 'stress-supported', 'stress-raw')
STARTS = (16, 23, 30)
COMPILES = (('selected', 3, 1, 5), ('selected', 4, 6, 5),
    ('selected', 5, 11, 5), ('stress-supported', 3, 19, 4), ('stress-raw', 3, 26, 4))
STEMS = ('fiber_port', 'fiber_port_boot', 'fiber_port_exception')
SUFFIXES = ('', '.ltrans_args', '.ltrans0.ltrans_args', '.wpa.args.0',
    '.ltrans0.ltrans.args.0', '.ltrans.out', '.ltrans0.o', '.ltrans0.ltrans.o',
    '.ltrans0.ltrans.s', '.res')
COMMAND_KEYS = {'Argv', 'Cwd', 'Exit', 'ExpectedExit', 'Label', 'Seconds', 'State',
    'Status', 'Stderr', 'StderrSha256', 'Stdout', 'StdoutSha256', 'TimedOut'}
SCOPE = 'CURRENT_CM3_SELECTED_POLICY_THREE_RELOCATABLE_COMPILER_EXPERIMENTS_ONLY'
RAW_CLEAN_REASON = 'REJECT:CM3-LTO-ATTRIBUTES:protected stress has no compiler dependencies/constructors'
NONCLAIMS = ('InputAuthenticationProof', 'Qualification', 'RequiredCellSatisfied',
    'WholeCellSatisfied', 'CompilerExperimentsComposed', 'FullCompilerComposition',
    'CompileDependenciesRecomputed', 'SlimIRRecomputed', 'ResolutionFileSemantics',
    'WrapperExecutionProved', 'OsProcessTraceVerified', 'FullABIProof',
    'FullProviderCTypeProof', 'FullIRSemantics', 'FullInstructionSemantics',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'AttributeOnlyProtection', 'GeneralRegistersOnlyEffectProved',
    'SelectedFinalImageInspected', 'FinalReferenceParity', 'CanonicalProtocolValidated',
    'ArchiveExtractionQualified', 'CompilerExecution', 'CpuExecution', 'BoardExecution',
    'HostedCIQualified', 'GlobalFreezeQualified')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-experiments: ' + message)


def sha(raw):
    need(type(raw) is bytes, 'immutable byte input')
    return hashlib.sha256(raw).hexdigest().upper()


def same(actual, expected, message):
    need(json.dumps(actual, sort_keys=True, allow_nan=False)
         == json.dumps(expected, sort_keys=True, allow_nan=False), message)


def path(value):
    need(type(value) is str and re.match(r'^[A-Za-z]:\\', value) is not None
         and str(Path(value)) == value and '/' not in value, 'canonical absolute Windows path')
    need(all(part and part not in ('.', '..') and not part.endswith(('.', ' '))
             and not any(ord(char) < 32 or char in '<>:"|?*' for char in part)
             and not re.fullmatch(r'(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])', part.split('.')[0], re.I)
             for part in value[3:].split('\\')), 'unaliasable lexical path components')
    return Path(value)


def binding(value, digest):
    path(value)
    need(type(digest) is str and re.fullmatch('[A-F0-9]{64}', digest), 'uppercase SHA256')
    return dict(Path=value, Sha256=digest)


def _derive(authority, bind):
    root, report, native, artifacts = (authority[key] for key in ('Root', 'Report', 'Native', 'Artifacts'))
    root = path(root)
    for record in (report, native):
        need(record['Profile'] == 'CM3' and record['Mode'] == 'O2-lto'
             and record['Linkage'] == 'archive' and record['LTO'] is True, 'fixed CM3 O2-LTO archive authority')
    files = {}

    def enroll(value, digest):
        expected = binding(str(value), digest)
        same(bind(expected['Path'], digest), expected, 'binding callback cannot substitute role/hash')
        key = expected['Path']
        need(key not in files or files[key] == expected, 'one path has one digest')
        files[key] = expected
        return deepcopy(expected)

    def own(relative, digest=None):
        need(relative in artifacts and (digest is None or artifacts[relative] == digest),
             'owned manifest/record hash/' + relative)
        return enroll(root / relative, artifacts[relative])

    def external(value, digest):
        need(native['InputHashes'].get(value) == digest and report['InputHashes'].get(value) == digest,
             'independently admitted native/policy identity/' + value)
        return enroll(value, digest)

    compiler_path = native['CapturedCompiler']
    compiler = external(compiler_path, native['InputHashes'][compiler_path])
    tools = {}
    for name in ('objdump', 'readelf', 'nm'):
        value = str(path(compiler_path).with_name('arm-none-eabi-' + name + '.exe'))
        tools[name] = external(value, native['InputHashes'][value])
    workers = {name: external(native['ResolvedWorkers'][name]['Path'], native['ResolvedWorkers'][name]['Sha256'])
               for name in ('lto1', 'as')}
    plugin = external(native['LTOPlugin']['Path'], native['LTOPlugin']['Sha256'])
    need(len(native['Sources']) == 9, 'nine independently admitted native source records')
    same(report['PositiveSources'], native['Sources'], 'same complete original source/recipe authority')
    sources = native['Sources']
    source_root = path(sources[3]['Source']).parents[3]
    for index, stem in enumerate(STEMS, 3):
        need(sources[index]['Source'] == str(source_root / 'fiber/port/ARM_CM3' / (stem + '.c')),
             'exact original selected source role')
        external(sources[index]['Source'], sources[index]['SourceSha256'])

    commands = report['Commands']
    need(type(commands) is list and len(commands) == 37, 'original 37-command archive record plan')
    aggregate = own('commands.json', report['CommandsSha256'])
    journals = []
    # Final/archive commands stay in the aggregate, but are not inspected here.
    for index, command in enumerate(commands[:33]):
        need(type(command) is dict and COMMAND_KEYS <= set(command) <= COMMAND_KEYS | {'JournalErrors'}
             and type(command['Argv']) is list and command['Argv']
             and all(type(value) is str and value and '\x00' not in value for value in command['Argv'])
             and type(command['Label']) is str and command['Label']
             and type(command['Seconds']) in (int, float) and math.isfinite(command['Seconds'])
             and command['Seconds'] >= 0, 'closed terminal command schema/%d' % index)
        need(command['State'] == 'TERMINAL' and command['Status'] == 'PASS'
             and type(command['Exit']) is int and command['Exit'] == 0
             and type(command['ExpectedExit']) is int and command['ExpectedExit'] == 0
             and command['TimedOut'] is False
             and ('JournalErrors' not in command
                  or (type(command['JournalErrors']) is list and command['JournalErrors'] == []))
             and command['Cwd'] == str(root), 'literal successful own command/%d' % index)
        journal = dict(Index=index, Command=deepcopy(command), Journal=own('commands/%03d.json' % index))
        for role, extension in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            relative = 'commands/%03d.%s' % (index, extension)
            need(command[role] == relative, 'exact command stream role')
            journal[role] = own(relative, command[role + 'Sha256'])
        journals.append(journal)
    same(commands[0]['Argv'], [compiler_path, '-dumpspecs'], 'original specs producer argv')
    need(commands[0]['Label'] == 'dump compiler specs', 'original specs producer role')
    specs, original = own('driver/no-auto-gcov.specs'), own('driver/original.specs')
    compiled = report['Compilations']
    need(type(compiled) is list and len(compiled) == 5, 'five exact compilation records')
    compilations = []
    for row, (group, index, start, count) in zip(compiled, COMPILES):
        need(row['Group'] == group and type(row['TemplateIndex']) is int and row['TemplateIndex'] == index
             and row['SupportedPolicy'] is (group != 'stress-raw')
             and row['OriginalSelectedSourceUnchanged'] is (group == 'selected'), 'exact compile role')
        same(row['CommandIndices'], list(range(start, start + count)), 'exact compile command indices')
        same(row['OriginalCompileFlags'], sources[index]['CompileFlags'], 'native compile template flags')
        stem = STEMS[index - 3] if group == 'selected' else 'stress'
        source = (external(row['Source'], row['SourceSha256']) if group == 'selected'
                  else own('private/' + group + '/stress.c', row['SourceSha256']))
        need(row['Source'] == (sources[index]['Source'] if group == 'selected' else source['Path']),
             'exact actual compiled source')
        obj = own('ir/' + group + '/' + stem + '.o', row['ObjectSha256'])
        need(row['Object'] == obj['Path'], 'exact compiled IR object role')
        deps = [own('ir/' + group + '/' + stem + suffix) for suffix in ('.discovery.d', '.compile.d')]
        same([row['DiscoveryDependencyFile'], row['CompileDependencyFile']], [item['Path'] for item in deps],
             'own dependency-file roles')
        compilations.append(dict(Record=deepcopy(row), Source=source, Object=obj, DependencyFiles=deps))
    rows = report['Lowerings']
    need(type(rows) is list and len(rows) == 3, 'three exact lowering records')
    plans = []
    for group, start, row in zip(GROUPS, STARTS, rows):
        need(row['Group'] == group and row['SupportedPolicy'] is (group != 'stress-raw'), 'fixed lowering role')
        same(row['CommandIndices'], [start, start + 1, start + 2], 'exact lower command indices')
        objects = [item['Object'] for item in (compilations[:3] if group == 'selected'
                   else [compilations[3 if group == 'stress-supported' else 4]])]
        same(row['Inputs'], objects, 'ordered own lowering IR inputs')
        prefix = 'lowered/' + group + '/aggregate.o'
        saved = {suffix: own(prefix + suffix) for suffix in SUFFIXES}
        same(dict(Path=row['Object'], Sha256=row['ObjectSha256']), saved[''], 'own aggregate role/hash')
        same(binding(row['ActualWorker']['Machine'], row['ActualWorker']['MachineSha256']),
             saved['.ltrans0.ltrans.o'], 'own LTRANS role/hash')
        dumps = [own(prefix + suffix, row[key]['Sha256']) for suffix, key in
                 (('.dis', 'Disassembly'), ('.ltrans0.ltrans.o.dis', 'WorkerDisassembly'))]
        same([row['Disassembly'], row['WorkerDisassembly']], dumps, 'two exact dump roles')
        local = root / (prefix + '.lto_wrapper_args')
        external_wrapper = root / (''.join(path(row['Object']).parts[1:]) + '.lto_wrapper_args')
        candidates = [value for value in (local, external_wrapper) if value.relative_to(root).as_posix() in artifacts]
        need(len(candidates) == 1 and row['WrapperArgs'] == str(candidates[0]), 'one owned saved wrapper role')
        wrapper = own(candidates[0].relative_to(root).as_posix())
        optional = [own(prefix + suffix) for suffix in ('.wpa.gcno', '.ltrans0.ltrans.gcno')
                    if prefix + suffix in artifacts]
        expected_names = {item['Path'] for item in saved.values()} | {item['Path'] for item in optional + dumps}
        if candidates[0] == local: expected_names.add(str(local))
        actual_names = {str(root / name) for name in artifacts if name.startswith('lowered/' + group + '/')}
        need(actual_names == expected_names, 'complete bounded saved lowering membership')
        plans.append(dict(Group=group, Start=start, Inputs=deepcopy(objects), Saved=saved, Dumps=dumps,
            Wrapper=wrapper, Optional=optional, Target=deepcopy(row)))
    folded = [value.casefold() for value in files]
    need(len(folded) == len(set(folded)), 'no case-aliased input roles')
    return dict(Compiler=compiler, Tools=tools, Workers=workers, Plugin=plugin, Specs=specs, OriginalSpecs=original,
        Aggregate=aggregate, Journals=journals, Compilations=compilations, Plans=plans,
        Files=list(files.values()))


def inputs(bundle, native, bind):
    """Project independently admitted bundle/native records into a detached plan."""
    fields = ('Profile', 'Mode', 'Linkage', 'LTO', 'InputHashes', 'PositiveSources', 'Commands',
        'CommandsSha256', 'Compilations', 'Lowerings', 'DriverAdapter', 'IRDefinitionSurface')
    native_fields = ('Profile', 'Mode', 'Linkage', 'LTO', 'InputHashes', 'CapturedCompiler', 'ResolvedWorkers', 'LTOPlugin', 'Sources')
    authority = dict(Root=str(bundle['Root']), Artifacts=deepcopy(bundle['Artifacts']),
        Report=deepcopy({key: bundle['Result'][key] for key in fields}),
        Native=deepcopy({key: native[key] for key in native_fields}))
    return dict(Authority=authority, **_derive(authority, bind))


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, 'duplicate command JSON key')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: need(False, 'nonfinite command JSON'))


def inspect(plan, read, images, core, utils, policy, attributes, attribute_runner, *,
            checked_path, stable_path, require_elf32le):
    """Recompute using the original runner API; compare receipt targets only last."""
    plan = deepcopy(plan)
    same({key: value for key, value in plan.items() if key != 'Authority'},
         _derive(plan['Authority'], binding), 'canonical unmodified plan/role joins')
    raw = {}
    for item in plan['Files']:
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'complete input read/hash preflight')
        raw[item['Path']] = data
    machine_paths = {row['Saved'][suffix]['Path'] for row in plan['Plans'] for suffix in ('', '.ltrans0.ltrans.o')}
    need(type(images) is dict and set(images) == machine_paths, 'exact six reader image roles')
    for value in machine_paths:
        image = images[value]
        need(type(image) is core._ELF and image.final is False and type(image.data) is bytes
             and image.data == raw[value] and image.data, 'own immutable ET_REL reader snapshot')
    report = plan['Authority']['Report']
    same(_json(raw[plan['Aggregate']['Path']]), report['Commands'], 'full command aggregate equality')
    for journal in plan['Journals']:
        same(_json(raw[journal['Journal']['Path']]), journal['Command'], 'own terminal journal equality')
    original = raw[plan['OriginalSpecs']['Path']]
    need(original == raw[plan['Journals'][0]['Stdout']['Path']]
         and raw[plan['Journals'][0]['Stderr']['Path']] == b'', 'original equals clean compiler dumpspecs stdout')
    adapter = attributes.adapt_specs(original)
    need(adapter['Specs'] == raw[plan['Specs']['Path']], 'fresh byte-exact specs adaptation')
    driver = {key: value for key, value in adapter.items() if key != 'Specs'}
    driver.update(OriginalPath=plan['OriginalSpecs']['Path'], AdaptedPath=plan['Specs']['Path'])

    def snapshot(value, digest=None):
        data = raw[str(value)]
        need(digest is None or sha(data) == digest, 'snapshot digest')
        return data

    sources = plan['Authority']['Native']['Sources']
    facade = NS(watch=NS(read=snapshot), modules=dict(policy=policy, attributes=attributes),
        objects=[Path(item['Object']) for item in sources], source=lambda index: sources[index],
        result=dict(ResolvedWorkers=deepcopy(plan['Workers'])),
        api=NS(checked_path=checked_path), admitted=NS(base=NS(stable_path=stable_path)),
        transport=NS(require_elf32le=require_elf32le))
    definitions = {}
    for position, item in enumerate(plan['Compilations']):
        row = item['Record']; group, index, start, _ = COMPILES[position]
        flags = utils.flags_for(facade, index, supported=group != 'stress-raw')
        same(row['CompileFlags'], flags, 'fresh exact ordered compile policy flags')
        source, obj = item['Source']['Path'], item['Object']['Path']
        target = 'pilot-source-' + str(index)
        discover = [plan['Compiler']['Path'], *flags, '-M', '-MF', item['DependencyFiles'][0]['Path'], '-MT', target, source]
        compile_argv = [plan['Compiler']['Path'], *flags, '-MD', '-MF', item['DependencyFiles'][1]['Path'],
                        '-MT', target, '-c', source, '-o', obj]
        for offset, expected in enumerate((discover, compile_argv)):
            same(report['Commands'][start + offset]['Argv'], expected, 'own exact discovery/compile argv')
            need(report['Commands'][start + offset]['Label'] == ('discover ' if offset == 0 else 'compile ')
                 + group + ' ' + Path(source).stem, 'own discovery/compile command label')
            need(all(raw[plan['Journals'][start + offset][role]['Path']] == b'' for role in ('Stdout', 'Stderr')),
                 'clean discovery/compile streams')
        same(report['Commands'][start + 2]['Argv'], [plan['Tools']['readelf']['Path'], '-hSW', obj], 'own slim query argv')
        same(report['Commands'][start + 3]['Argv'], [plan['Tools']['nm']['Path'], '--plugin', plan['Plugin']['Path'], '-u', obj],
             'own plugin import query argv')
        if position < 3:
            query = plan['Journals'][start + 4]
            same(query['Command']['Argv'], [plan['Tools']['nm']['Path'], '--plugin',
                 plan['Plugin']['Path'], '-P', '-S', '--defined-only', obj], 'own IR definition query')
            need(raw[query['Stderr']['Path']] == b'', 'clean IR definition query')
            records = utils.parse_ir_definitions(raw[query['Stdout']['Path']])
            same(records, row['IRDefinitions'], 'actual definition stdout/record join')
            definitions[('runtime', 'boot', 'exception')[position]] = records
    surface = policy.inspect_ir_definitions(definitions)
    stress = policy.stress_source(attributes)
    for item in plan['Compilations'][3:]:
        need(raw[item['Source']['Path']] == stress['Source'], 'same original ordinary stress source bytes')
    results = []
    for row in plan['Plans']:
        group, start = row['Group'], row['Start']
        supported = group != 'stress-raw'
        output = Path(row['Saved']['']['Path'])
        specs = None if supported else Path(plan['Specs']['Path'])
        expected = [plan['Compiler']['Path'], *utils.flags_for(facade, 3, supported=supported)]
        if specs is not None: expected.append('-specs=' + str(specs))
        expected += ['-v', '-flto-partition=one', '-save-temps=obj', '-Wl,-plugin-opt=-save-temps',
            '-nostdlib', '-r', '-flinker-output=nolto-rel', *(item['Path'] for item in row['Inputs']), '-o', str(output)]
        command = plan['Journals'][start]
        same(command['Command']['Argv'], expected, 'exact original lower driver argv')
        need(command['Command']['Label'] == 'lower ' + group and raw[command['Stdout']['Path']] == b'',
             'own verbose lowering role/empty stdout')
        worker = utils.worker_chain(facade, output, [Path(item['Path']) for item in row['Inputs']],
            raw[command['Stderr']['Path']], supported=supported, specs=specs)
        same(binding(worker['Machine'], worker['MachineSha256']), row['Saved']['.ltrans0.ltrans.o'], 'fresh own worker machine')
        same(worker['WpaInputs'], row['Inputs'], 'fresh ordered worker input hashes')
        need(utils.worker_pass(worker, supported=supported) is True, 'unchanged complete worker predicate')
        effects, clean_rejections = [], []
        for offset, suffix in enumerate(('', '.ltrans0.ltrans.o'), 1):
            obj, dump = row['Saved'][suffix], row['Dumps'][offset - 1]
            journal = plan['Journals'][start + offset]
            same(journal['Command']['Argv'], [plan['Tools']['objdump']['Path'], '-drwC', '-z', obj['Path']], 'exact own -z dump command')
            need(journal['Command']['Label'] == 'disassemble ' + ('worker ' if offset == 2 else '') + group
                 and raw[journal['Stdout']['Path']] == raw[dump['Path']] and raw[dump['Path']]
                 and raw[journal['Stderr']['Path']] == b'', 'own full clean dump stdout/hash join')
            image, text = images[obj['Path']], raw[dump['Path']]
            if group == 'selected':
                proof = policy.inspect_lowered(image, core, text, surface)
                valid = utils.machine_pass(proof, obj['Sha256'], dump['Sha256'])
            else:
                proof = policy.inspect_stress(image, core, text, attributes, supported=supported)
                valid = utils.stress_pass(attribute_runner, proof, obj['Sha256'], dump['Sha256'], raw=not supported)
                need(proof['Effects']['ObjectSha256'] == obj['Sha256'], 'fresh stress own-object hash')
            need(valid is True, 'unchanged complete machine/stress predicate')
            rejection = None
            if not supported:
                utils.require_raw_stress_rejected(facade, image, core, text)
                try:
                    attributes.inspect_lowered(image, core, stress=True)
                except attributes.Rejected as error:
                    need(type(error) is attributes.Rejected and str(error) == RAW_CLEAN_REASON,
                         'exact raw clean-predicate rejection class/reason')
                    rejection = dict(Class='attributes.Rejected', Reason=str(error))
                need(rejection is not None, 'direct clean predicate must reject actual raw stress')
            clean_rejections.append(rejection)
            effects.append(deepcopy(proof))
        # Retained proofs are targets, never arguments to a success predicate.
        same(worker, row['Target']['ActualWorker'], 'fresh worker equals retained target')
        same(effects, [row['Target']['Effects'], row['Target']['WorkerEffects']], 'fresh effects equal retained targets')
        need(row['Target']['OriginalCleanPredicateRejected'] is (not supported), 'retained clean disposition matches fresh inspection')
        results.append(dict(Group=group, CommandIndices=[start, start + 1, start + 2],
            Object=deepcopy(row['Saved']['']), WorkerObject=deepcopy(row['Saved']['.ltrans0.ltrans.o']),
            Disassembly=deepcopy(row['Dumps'][0]), WorkerDisassembly=deepcopy(row['Dumps'][1]),
            ActualWorker=worker, Effects=effects[0], WorkerEffects=effects[1],
            OriginalCleanPredicateRejected=not supported, WorkerCleanPredicateRejected=not supported,
            RawCleanRejection=clean_rejections[0], WorkerRawCleanRejection=clean_rejections[1]))
    same(surface, report['IRDefinitionSurface'], 'fresh IR definition surface equals retained target')
    same(driver, report['DriverAdapter'], 'fresh specs adapter equals retained target')
    return dict(Scope=SCOPE, FreshWorkerOptionsRecomputed=True, CompilerReportedExecutionRecomputed=True,
        FreshGeneratedEffectsRecomputed=True, SpecsAdaptationRecomputed=True, PairedStressRecomputed=True,
        MachineCount=6, WorkerChains=3, CleanPredicateRejects=2, RetainedCommandsBound=33,
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, UnresolvedAttribution=[],
        DriverAdapter=driver, IRDefinitionSurface=surface, Results=results, **dict.fromkeys(NONCLAIMS, False))
