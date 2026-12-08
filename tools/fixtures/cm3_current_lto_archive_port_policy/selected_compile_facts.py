"""Pure dependency/slim/import facts for five selected-policy compilations."""
from copy import deepcopy
import ntpath
from pathlib import Path
from types import FunctionType, SimpleNamespace as NS


GROUPS = ('selected', 'selected', 'selected', 'stress-supported', 'stress-raw')
ROLES = ('runtime', 'boot', 'exception', 'stress-supported', 'stress-raw')
STARTS = (1, 6, 11, 19, 26)
INDICES = (3, 4, 5, 3, 3)
COUNTS = (38, 39, 36, 11, 11)
IMPORTS = (4, 9, 14, 22, 29)
HEADERS = ('context/context_port_abi.h', 'context/context_api_attributes.h', 'context/context_api_types.h',
    'fiber/fiber_api_attributes.h', 'fiber/fiber_api_types.h', 'fiber/port/fiber_port_runtime_abi.h')
REVERSE_HEADERS = ('context/context_runtime_port_abi.h', 'fiber/fiber_runtime_port_abi.h')
SCOPE = 'CURRENT_CM3_FIVE_SELECTED_POLICY_COMPILE_DEPENDENCY_SLIM_IMPORT_FACTS_ONLY'
NONCLAIMS = ('InputAuthenticationProof', 'Qualification', 'RequiredCellSatisfied',
    'WholeCellSatisfied', 'CompilerExperimentsComposed', 'FullCompilerComposition',
    'CoverageNoteSemantics', 'FullProviderCTypeProof', 'FullABIProof', 'FullIRSemantics',
    'FullInstructionSemantics', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'WorkerChainsRecomputed', 'MachineEffectsRecomputed', 'SelectedFinalImageInspected',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'CompilerExecution',
    'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified')


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-compile-facts: ' + message)


def _derive(authority, bind, selected):
    original = selected._derive(authority, selected.binding)
    root, native, report, artifacts = (authority[key] for key in ('Root', 'Native', 'Report', 'Artifacts'))
    root = selected.path(root)
    files = {}

    def enroll(item):
        expected = selected.binding(item['Path'], item['Sha256'])
        selected.same(item, expected, 'exact input binding fields')
        selected.same(bind(expected['Path'], expected['Sha256']), expected,
                      'binding callback cannot substitute role/hash')
        need(expected['Path'] not in files or files[expected['Path']] == expected, 'one path/digest authority')
        files[expected['Path']] = expected
        return deepcopy(expected)

    def own(relative, digest=None):
        need(relative in artifacts and (digest is None or artifacts[relative] == digest), 'owned manifest/record hash')
        return enroll(dict(Path=str(root / relative), Sha256=artifacts[relative]))

    tools = {name: enroll(item) for name, item in dict(gcc=original['Compiler'],
        readelf=original['Tools']['readelf'], nm=original['Tools']['nm']).items()}
    plugin = enroll(original['Plugin'])
    aggregate = enroll(original['Aggregate'])
    command_indices = [index for start in STARTS for index in range(start, start + 4)]
    commands = {}
    for index in command_indices:
        journal = original['Journals'][index]
        commands[str(index)] = dict(Index=index, Command=deepcopy(journal['Command']),
            **{key: enroll(journal[key]) for key in ('Journal', 'Stdout', 'Stderr')})
    source_root = Path(native['Sources'][3]['Source']).parents[3]
    selected_tree = {'ir/selected/' + Path(native['Sources'][index]['Source']).stem + suffix
                     for index in (3, 4, 5) for suffix in ('.o', '.discovery.d', '.compile.d')}
    need({key for key in artifacts if key.startswith('ir/selected/')} == selected_tree,
         'exact nine-file selected IR/dependency membership')
    compilations = []
    for ordinal, item in enumerate(original['Compilations']):
        row = item['Record']
        source, obj = enroll(item['Source']), enroll(item['Object'])
        need(type(row['IRImports']) is dict and set(row['IRImports']) == {'Object', 'Plugin', 'RawNmSha256', 'Imports'},
             'exact retained import fields')
        names = row['IRImports']['Imports']
        need(type(names) is list and all(type(name) is str and name for name in names)
             and len(names) == len(set(names)), 'literal unique retained import list')
        need(row['CompileDependenciesVerified'] is True and row['CpuFreeIncludes'] is False,
             'literal compile disposition, not CPU-free')
        dependencies = row['Dependencies']
        count = COUNTS[ordinal]
        need(type(dependencies) is list and len(dependencies) == count, 'fixed complete dependency count')
        for entry in dependencies:
            need(type(entry) is dict and set(entry) == {'Path', 'Sha256'}, 'exact recorded dependency binding')
            selected.binding(entry['Path'], entry['Sha256'])
        need(len({entry['Path'].casefold() for entry in dependencies}) == count, 'distinct canonical dependencies')
        selected.same(row['DiscoveryDependencies'], dependencies, 'recorded discovery/compile inventory equality')
        bound = []
        for entry in dependencies:
            need(report['InputHashes'].get(entry['Path']) == entry['Sha256'], 'policy dependency input hash')
            if entry['Path'] == source['Path']:
                selected.same(entry, source, 'own actual source dependency')
            if ordinal < 3 or entry['Path'] != source['Path']:
                need(native['InputHashes'].get(entry['Path']) == entry['Sha256'], 'independent native source/header hash')
            bound.append(enroll(entry))
        need(source in bound, 'actual source is in dependency inventory')
        required = {source['Path']}
        if ordinal < 3:
            required.update(str(source_root / name) for name in HEADERS)
            reverse = {str(source_root / name) for name in REVERSE_HEADERS}
            if ordinal < 2:
                required.update(reverse)
            else:
                need(not reverse & {entry['Path'] for entry in bound}, 'exception consumes forward ABI only')
        need(required <= {entry['Path'] for entry in bound}, 'mandatory consumed source/type/attribute/wrapper headers')
        depfiles = [enroll(entry) for entry in item['DependencyFiles']]
        note = None
        prefix = 'ir/' + row['Group'] + '/' + Path(source['Path']).stem
        expected_tree = {prefix + suffix for suffix in ('.o', '.discovery.d', '.compile.d')}
        if ordinal == 4:
            note = own(prefix + '.gcno')
            selected.same(row['CoverageNotes'], note, 'own raw gcno record/hash')
            expected_tree.add(prefix + '.gcno')
        else:
            need(row['CoverageNotes'] is None, 'supported compile has no coverage note')
        if ordinal >= 3:
            need({key for key in artifacts if key.startswith('ir/' + row['Group'] + '/')} == expected_tree,
                 'exact stress IR/dependency/gcno membership')
            need({key for key in artifacts if key.startswith('private/' + row['Group'] + '/')}
                 == {'private/' + row['Group'] + '/stress.c'}, 'one owned ordinary stress source')
        slim = row['SlimIR']
        need(type(slim) is dict and set(slim) == {'Object', 'Sha256', 'SlimIR', 'Sections'}, 'original slim receipt shape')
        compilations.append(dict(Group=row['Group'], Role=ROLES[ordinal], TemplateIndex=INDICES[ordinal],
            Start=STARTS[ordinal], DependencyCount=count, RequiredPaths=sorted(required),
            Source=source, Object=obj, DependencyFiles=depfiles, Dependencies=bound, CoverageNotes=note,
            CompileFlags=deepcopy(row['CompileFlags']), SlimTarget=deepcopy(slim),
            ImportCommandIndex=IMPORTS[ordinal], ImportTarget=deepcopy(row['IRImports'])))
    need(len(files) == len({value.casefold() for value in files}), 'distinct case-unaliased catalog')
    return dict(Tools=tools, Plugin=plugin, Aggregate=aggregate, Commands=commands,
        Compilations=compilations, Files=list(files.values()))


def inputs(selected_plan, bind, *, selected):
    """Use the pinned selected planner, without executing its machine inspector."""
    authority = deepcopy(selected_plan['Authority'])
    selected.same({key: value for key, value in selected_plan.items() if key != 'Authority'},
                  selected._derive(authority, selected.binding), 'canonical supplied selected plan')
    return dict(Authority=authority, **_derive(authority, bind, selected))


def _dependencies(raw, row, native, selected):
    results, normalizations = [], []
    for entry in row['DependencyFiles']:
        filename = entry['Path']
        target = 'pilot-source-' + str(row['TemplateIndex'])
        need(raw[filename].startswith((target + ': ').encode('ascii')), 'exact indexed dependency target')
        allowed = {ntpath.normcase(item['Path']): item['Path'] for item in row['Dependencies']}
        visited = []
        opening = True

        def regular(value):
            nonlocal opening
            spelling = str(value)
            normalized = ntpath.normpath(spelling)
            selected.path(normalized)
            if opening:
                opening = False
                need(ntpath.normcase(normalized) == ntpath.normcase(filename), 'own dependency parser input')
                def read_text(*, encoding):
                    need(encoding == 'utf-8', 'unchanged dependency text encoding')
                    return raw[filename].decode(encoding)
                return NS(read_text=read_text)
            canonical = allowed.get(ntpath.normcase(normalized))
            need(canonical is not None and canonical in raw, 'parsed foreign/unenrolled dependency')
            visited.append(dict(Spelling=spelling, Canonical=canonical))
            return Path(canonical)

        # Preserve the authenticated parser code; replace only its I/O boundary.
        function = native.read_dependencies
        need(type(function) is FunctionType, 'original dependency parser function')
        parser = FunctionType(function.__code__, dict(function.__globals__, regular=regular),
                              function.__name__, function.__defaults__, function.__closure__)
        paths = parser(Path(filename))
        need(type(paths) is tuple and len(paths) == row['DependencyCount'] and Path(row['Source']['Path']) in paths,
             'complete unique parsed dependency inventory')
        need(set(row['RequiredPaths']) <= {str(value) for value in paths}, 'parsed mandatory consumed source/headers')
        inventory = [dict(Path=str(value), Sha256=selected.sha(raw[str(value)])) for value in paths]
        selected.same(inventory, row['Dependencies'], 'full fresh dependency inventory equals recorded target')
        results.append(inventory)
        normalizations.append(dict(DependencyFile=deepcopy(entry), RawPrerequisiteVisits=len(visited),
            UniqueDependencies=len(paths), NormalizedRepeatedVisits=len(visited) - len(paths), Spellings=visited))
    native.require_compile_dependencies(*results)
    return results, normalizations


def inspect(plan, read, *, selected, utils, native, slim_ir, transport, undefined):
    """Recompute only supplied snapshots; helpers are authenticated by the caller."""
    plan = deepcopy(plan)
    selected.same({key: value for key, value in plan.items() if key != 'Authority'},
                  _derive(plan['Authority'], selected.binding, selected), 'canonical unmodified compile-facts plan')
    raw = {}
    for entry in plan['Files']:
        data = read(Path(entry['Path']), entry['Sha256'])
        need(type(data) is bytes and selected.sha(data) == entry['Sha256'], 'all catalog hash preflight')
        raw[entry['Path']] = data
    report = plan['Authority']['Report']
    selected.same(selected._json(raw[plan['Aggregate']['Path']]), report['Commands'], 'full command aggregate join')
    for journal in plan['Commands'].values():
        selected.same(selected._json(raw[journal['Journal']['Path']]), journal['Command'], 'complete own terminal journal join')
        need(raw[journal['Stderr']['Path']] == b'', 'clean compile/slim/import stderr')
    sources = plan['Authority']['Native']['Sources']
    seed = NS(sources=sources, source=lambda index: sources[index])
    admitted = utils.admitted_dependencies(seed)
    results = []
    for row in plan['Compilations']:
        group, start, index = row['Group'], row['Start'], row['TemplateIndex']
        supported = group != 'stress-raw'
        flags = utils.flags_for(seed, index, supported=supported)
        selected.same(row['CompileFlags'], flags, 'fresh ordered indexed compile flags')
        source, obj = row['Source']['Path'], row['Object']['Path']
        allowed = dict(admitted)
        if group != 'selected':
            allowed[Path(source)] = row['Source']['Sha256']
        for entry in row['Dependencies']:
            need(allowed.get(Path(entry['Path'])) == entry['Sha256'], 'original admitted dependency closure plus own source')
        discovery, actual = [entry['Path'] for entry in row['DependencyFiles']]
        target = 'pilot-source-' + str(index)
        argvs = ([plan['Tools']['gcc']['Path'], *flags, '-M', '-MF', discovery, '-MT', target, source],
            [plan['Tools']['gcc']['Path'], *flags, '-MD', '-MF', actual, '-MT', target, '-c', source, '-o', obj],
            [plan['Tools']['readelf']['Path'], '-hSW', obj])
        for offset, argv in enumerate(argvs):
            journal = plan['Commands'][str(start + offset)]
            selected.same(journal['Command']['Argv'], argv, 'exact indexed producer argv')
            stem = Path(source).stem
            expected_label = (('discover ' if offset == 0 else 'compile ') + group + ' ' + stem
                              if offset < 2 else 'inspect slim ' + stem)
            need(journal['Command']['Label'] == expected_label, 'exact indexed producer label')
            if offset < 2:
                need(raw[journal['Stdout']['Path']] == b'', 'empty successful discovery/compile stdout')
        inventories, normalizations = _dependencies(raw, row, native, selected)
        stdout = raw[plan['Commands'][str(start + 2)]['Stdout']['Path']]
        proof = slim_ir.inspect(raw[obj], stdout, transport)
        need(type(proof) is dict and proof.get('Scope') == 'CURRENT_CM3_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY'
             and proof.get('SlimIR') is True and proof.get('FreshSlimIRValidated') is True
             and proof.get('MachineFallbackAbsent') is True and proof.get('ObjectSha256') == row['Object']['Sha256']
             and proof.get('ReadelfSha256') == selected.sha(stdout)
             and type(proof.get('NonemptyExecutableSections')) is int and proof['NonemptyExecutableSections'] == 0
             and type(proof.get('NonemptyLTOSections')) is int and proof['NonemptyLTOSections'] > 0
             and type(proof.get('RequiredCellsSatisfied')) is int and proof['RequiredCellsSatisfied'] == 0
             and all(proof.get(key) is False for key in slim_ir.NONCLAIMS), 'complete literal strict slim proof')
        selected.same(row['SlimTarget'], dict(Object=obj, Sha256=proof['ObjectSha256'],
            SlimIR=True, Sections=proof['Sections']), 'fresh structure equals original slim target fields')
        results.append(dict(Group=group, Role=row['Role'], TemplateIndex=index, CommandIndices=list(range(start, start + 4)),
            Source=deepcopy(row['Source']), Object=deepcopy(row['Object']),
            CompileFlags=flags, DiscoveryDependencies=inventories[0], CompileDependencies=inventories[1],
            DependencyNormalization=normalizations, SlimIR=deepcopy(proof), CoverageNotes=deepcopy(row['CoverageNotes'])))
    first, second = plan['Compilations'][3:]
    need(raw[first['Source']['Path']] == raw[second['Source']['Path']], 'identical paired ordinary stress source bytes')
    selected.same([entry for entry in first['Dependencies'] if entry != first['Source']],
                  [entry for entry in second['Dependencies'] if entry != second['Source']], 'same paired consumed header closure')
    for row, result in zip(plan['Compilations'], results):
        journal = plan['Commands'][str(row['ImportCommandIndex'])]
        obj = row['Object']['Path']
        argv = [plan['Tools']['nm']['Path'], '--plugin', plan['Plugin']['Path'], '-u', obj]
        label = 'imports ' + row['Group'] + ' ' + Path(row['Source']['Path']).stem
        selected.same(journal['Command']['Argv'], argv, 'exact own plugin import argv')
        need(journal['Command']['Label'] == label, 'exact own plugin import label')
        calls = []

        def command(actual_argv, actual_label):
            need(not calls, 'one transcript-only undefined parser request')
            selected.same(actual_argv, argv, 'closed undefined facade argv')
            need(actual_label == label, 'closed undefined facade label')
            calls.append(actual_label)
            return NS(stdout=raw[journal['Stdout']['Path']], stderr=raw[journal['Stderr']['Path']])

        facade = NS(command=command, tools=dict(nm=Path(plan['Tools']['nm']['Path'])), plugin=Path(plan['Plugin']['Path']))
        names, proof = undefined(facade, Path(obj), label[len('imports '):])
        need(len(calls) == 1 and type(names) is list and all(type(name) is str and name for name in names)
             and len(names) == len(set(names)), 'original exact unique parsed undefined list')
        expected = dict(Object=obj, Imports=names, Plugin=plan['Plugin']['Path'], RawNmSha256=selected.sha(raw[journal['Stdout']['Path']]))
        selected.same(proof, expected, 'original undefined parser proof shape/hash')
        selected.same(proof, row['ImportTarget'], 'fresh complete import list equals retained target')
        result['IRImports'] = deepcopy(proof)
    return dict(Scope=SCOPE, FreshCompileDependenciesRecomputed=True, FreshSlimContainersRecomputed=True,
        FreshFiveIRImportListsRecomputed=True, SelectedConsumedHeadersJoined=True, PairedConsumedHeadersJoined=True,
        Compilations=5, DependencyFiles=10, DependencyMemberships=135, ReadelfInspections=5,
        ImportLists=5, RetainedCommandsBound=20, BoundCoverageNotes=1,
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, UnresolvedAttribution=[],
        Results=results, **dict.fromkeys(NONCLAIMS, False))
