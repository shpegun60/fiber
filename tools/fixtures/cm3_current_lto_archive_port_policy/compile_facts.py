"""Reconstruct retained CPU-free compile plans and dependency memberships."""
import copy
import hashlib
from pathlib import Path


COMMON = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c')
ROLES = ('engine', 'state', 'panic')
GROUPS = ('positive', 'positive', 'positive', 'mutant-engine', 'mutant-state',
          'mutant-panic', 'stress-protected', 'stress-unprotected')
STARTS = dict(Isolation=(0, 3, 6), Attributes=(1, 5, 9, 15, 21, 27, 33, 39))
NONCLAIMS = ('Qualification', 'WholeCellSatisfied', 'FreshCompilerExecuted',
    'WorkerChainsRecomputed', 'MachineEffectsRecomputed', 'IRSemanticsProved',
    'SourceToMachineSemanticProof', 'FullAttributeEquivalence', 'TransitiveProtection',
    'FullABIProof', 'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified',
    'CpuExecution', 'BoardExecution')


def need(value, message):
    if not value:
        raise ValueError('cm3-retained-compile-facts: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def inputs(bundles, native, source_roles, binding):
    need(type(bundles) is dict and set(bundles) == set(STARTS), 'two exact admitted experiments')
    seed = Path(source_roles[COMMON[0]]['Path']).parents[1]
    cmsis = seed.parent / 'cmsis'
    originals = native['Sources'][:3]
    need(len(originals) == 3 and [row['Source'] for row in originals] == [str(seed / name) for name in COMMON],
         'three independent original common compile templates')
    compiler = native['CapturedCompiler']
    need(Path(compiler).name == 'arm-none-eabi-gcc.exe', 'fixed admitted compiler spelling')
    readelf = str(Path(compiler).with_name('arm-none-eabi-readelf.exe'))
    tools = {name: dict(Path=path, Sha256=native['InputHashes'][path])
             for name, path in (('gcc', compiler), ('readelf', readelf))}
    baseline, external = {}, {}
    for original in originals:
        for item in original['ActualCompileDependencies']:
            path = Path(item['Path'])
            if path.is_relative_to(seed):
                if not path.is_relative_to(seed / 'tools/fixtures/classic_final_image'):
                    name = path.relative_to(seed).as_posix()
                    need(name not in baseline or baseline[name] == item, 'single baseline dependency binding')
                    baseline[name] = copy.deepcopy(item)
            else:
                need(item['Path'] not in external or external[item['Path']] == item, 'single external header binding')
                external[item['Path']] = copy.deepcopy(item)
    for name, item in source_roles.items():
        need(name not in baseline or baseline[name] == item, 'fresh source-role/baseline hash join')
        baseline[name] = copy.deepcopy(item)
    for item in (*baseline.values(), *external.values(), *tools.values()):
        need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent native input authority')
        need(binding(item['Path'], item['Sha256']) == item, 'input binding cannot substitute bytes')
    plans = []
    for name in STARTS:
        bundle = bundles[name]; root, report, artifacts = (bundle[key] for key in ('Root', 'Result', 'Artifacts'))

        def owned(path, digest=None):
            path = Path(path)
            need(path.is_absolute() and path.is_relative_to(root), 'compile output belongs to experiment')
            relative = path.relative_to(root).as_posix()
            need(relative in artifacts and (digest is None or artifacts[relative] == digest), 'compile manifest binding')
            item = dict(Path=str(path), Sha256=artifacts[relative])
            need(binding(item['Path'], item['Sha256']) == item, 'owned binding cannot substitute bytes')
            return item

        rows = report['IsolatedCommon' if name == 'Isolation' else 'Compilations']
        need(type(rows) is list and len(rows) == len(STARTS[name]), 'all eleven retained compile records')
        for ordinal, (row, start) in enumerate(zip(rows, STARTS[name])):
            group = 'isolated' if name == 'Isolation' else GROUPS[ordinal]
            index = ordinal if name == 'Isolation' or ordinal < 3 else ordinal - 3 if ordinal < 6 else 0
            need(type(row['TemplateIndex']) is int and row['TemplateIndex'] == index, 'exact compile template index')
            if name == 'Attributes':
                need(row['Group'] == group and row['Role'] == ROLES[index], 'exact group/role catalog')
            source_root = seed if group in ('isolated', 'positive') else root / 'private' / group
            source_name = 'stress.c' if group.startswith('stress-') else COMMON[index]
            source = source_root / source_name
            need(row['Source'] == str(source), 'fixed actual compiled source path')
            if name == 'Isolation':
                obj = root / 'isolated-common' / (Path(source_name).stem + '.o')
            else:
                obj = root / 'ir' / group / (Path(source_name).stem + '.o')
            need(row['Object'] == str(obj), 'fixed actual compile output path')
            indices = list(range(start, start + (3 if name == 'Isolation' else 4)))
            need(row['CommandIndices'] == indices and all(type(value) is int for value in row['CommandIndices']),
                 'exact own compile command indices')
            need(row['OriginalCompileFlags'] == originals[index]['CompileFlags'], 'independent original flag template')
            private = {}
            if source_root != seed:
                prefix = 'private/' + group + '/'
                expected = set(baseline) | ({'stress.c'} if group.startswith('stress-') else set())
                actual = {key[len(prefix):] for key in artifacts if key.startswith(prefix)}
                need(actual == expected, 'complete exact private source-copy membership')
                private = {key: owned(source_root / key) for key in sorted(expected)}
            source_binding = baseline[source_name] if source_root == seed else private[source_name]
            need(source_binding == dict(Path=str(source), Sha256=row['SourceSha256']), 'compiled source byte authority')
            object_binding = owned(obj, row['ObjectSha256'])
            dependencies = [owned(obj.with_suffix(suffix)) for suffix in ('.discovery.d', '.compile.d')]
            need(row['DiscoveryDependencies'] == row['Dependencies'], 'recorded complete discovery/compile identity')
            expected_dependencies = row['Dependencies']
            need(type(expected_dependencies) is list and expected_dependencies
                 and len({item['Path'] for item in expected_dependencies}) == len(expected_dependencies),
                 'unique nonempty recorded dependency inventory')
            for item in expected_dependencies:
                need(report['InputHashes'].get(item['Path']) == item['Sha256'], 'recorded dependency input hash')
            commands = []
            for offset in range(3):
                command = report['Commands'][start + offset]
                streams = {}
                for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
                    relative = 'commands/%03d.%s' % (start + offset, suffix)
                    need(command[role] == relative, 'fixed complete compile command stream')
                    streams[role] = owned(root / relative, command[role + 'Sha256'])
                commands.append(dict(Command=copy.deepcopy(command), Streams=streams))
            plans.append(dict(Experiment=name, Group=group, TemplateIndex=index, SourceName=source_name,
                SourceRoot=str(source_root), Source=source_binding, Object=object_binding,
                DependencyFiles=dependencies, Dependencies=copy.deepcopy(expected_dependencies),
                PrivateSources=private, CompileFlags=copy.deepcopy(row['CompileFlags']),
                OriginalCompileFlags=copy.deepcopy(originals[index]['CompileFlags']),
                Commands=commands, CommandIndices=indices))
    return dict(SeedRoot=str(seed), CmsisRoot=str(cmsis), BaselineSources=baseline,
        ExternalHeaders=external, Tools=tools, Plans=plans)


def records(plan):
    result = list(plan['BaselineSources'].values()) + list(plan['ExternalHeaders'].values()) + list(plan['Tools'].values())
    for row in plan['Plans']:
        result += [row['Source'], row['Object'], *row['DependencyFiles'], *row['Dependencies']]
        result += list(row['PrivateSources'].values())
        result += [binding for command in row['Commands'] for binding in command['Streams'].values()]
    return result


def inspect(plan, read, *, components, attributes, native, slim_ir, transport):
    raw = {}
    for item in records(plan):
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'complete compile input preflight')
        need(item['Path'] not in raw or raw[item['Path']] == data, 'single compile byte authority')
        raw[item['Path']] = data
    baseline = {name: raw[item['Path']] for name, item in plan['BaselineSources'].items()}
    seed, cmsis = Path(plan['SeedRoot']), Path(plan['CmsisRoot'])
    results = []
    for row in plan['Plans']:
        group, index, root = row['Group'], row['TemplateIndex'], Path(row['SourceRoot'])
        flags = components.isolated_flags(row['OriginalCompileFlags'], seed)
        if root != seed:
            replacements = {'-I' + str(seed / name): '-I' + str(root / name) for name in ('context', 'fiber')}
            replacements['-I' + str(seed)] = '-I' + str(root)
            need(all(flags.count(key) == 1 for key in replacements), 'three exact isolated include replacements')
            flags = [replacements.get(value, value) for value in flags]
        if row['Experiment'] == 'Attributes':
            need(not any(flag in flags for flag in attributes.HOSTILE_FLAGS), 'hostile flags added only once')
            flags += list(attributes.HOSTILE_FLAGS)
        need(flags == row['CompileFlags'], 'fresh exact isolated/hostile compile flag reconstruction')
        if row['PrivateSources']:
            if group.startswith('mutant-'):
                expected_sources = attributes.annotation_mutant(ROLES[index], baseline)['Sources']
            else:
                stress = attributes.stress_sources()
                expected_sources = dict(baseline, **{'stress.c': stress['Protected' if group == 'stress-protected' else 'Unprotected']})
            need(set(expected_sources) == set(row['PrivateSources']), 'fresh exact private source catalog')
            for name, item in row['PrivateSources'].items():
                need(raw[item['Path']] == expected_sources[name], 'fresh exact annotation/stress source bytes')
        source, obj = row['Source']['Path'], row['Object']['Path']
        target = 'pilot-source-' + str(index)
        discovery, actual = [item['Path'] for item in row['DependencyFiles']]
        expected_argv = ([plan['Tools']['gcc']['Path'], *flags, '-M', '-MF', discovery, '-MT', target, source],
            [plan['Tools']['gcc']['Path'], *flags, '-MD', '-MF', actual, '-MT', target, '-c', source, '-o', obj],
            [plan['Tools']['readelf']['Path'], '-hSW', obj])
        for ordinal, (command, argv) in enumerate(zip(row['Commands'], expected_argv)):
            need(command['Command']['Argv'] == argv, 'fresh complete compile/inspection argv')
            need(raw[command['Streams']['Stderr']['Path']] == b'', 'empty successful compile/inspection stderr')
            if ordinal < 2:
                need(raw[command['Streams']['Stdout']['Path']] == b'', 'empty successful compile stdout')
        admitted = {Path(item['Path']): item['Sha256'] for item in plan['ExternalHeaders'].values()}
        admitted.update({Path(item['Path']): item['Sha256'] for item in
                         (row['PrivateSources'] or plan['BaselineSources']).values()})
        inventories = []
        for path in (discovery, actual):
            need(raw[path].startswith((target + ': ').encode('ascii')), 'dependency target matches actual -MT')
            paths = native.read_dependencies(Path(path))
            inventory = components.isolated_dependencies(paths, admitted, root=root, cmsis=cmsis)
            need(Path(source) in paths, 'parsed dependency file includes its compiled source')
            need(inventory == row['Dependencies'], 'complete parsed dependency set equals admitted inventory')
            inventories.append(inventory)
        native.require_compile_dependencies(*inventories)
        stdout = raw[row['Commands'][2]['Streams']['Stdout']['Path']]
        slim = slim_ir.inspect(raw[obj], stdout, transport)
        need(type(slim) is dict and slim.get('SlimIR') is True
             and slim.get('ObjectSha256') == row['Object']['Sha256']
             and type(slim.get('Sections')) is list and slim['Sections'], 'fresh actual slim-IR structure result')
        need(slim.get('FreshSlimIRValidated') is True and slim.get('MachineFallbackAbsent') is True
             and type(slim.get('NonemptyExecutableSections')) is int and slim['NonemptyExecutableSections'] == 0
             and type(slim.get('NonemptyLTOSections')) is int and slim['NonemptyLTOSections'] > 0
             and type(slim.get('RequiredCellsSatisfied')) is int and slim['RequiredCellsSatisfied'] == 0
             and all(slim.get(name) is False for name in slim_ir.NONCLAIMS), 'bounded literal slim-IR proof')
        results.append(dict(Experiment=row['Experiment'], Group=group, TemplateIndex=index,
            Source=copy.deepcopy(row['Source']), Object=copy.deepcopy(row['Object']), CompileFlags=flags,
            DiscoveryDependencies=inventories[0], CompileDependencies=inventories[1], SlimIR=slim,
            PrivateSourcesReproduced=bool(row['PrivateSources'])))
    need(len(results) == 11, 'all eleven compile plans freshly inspected')
    return dict(Scope='CURRENT_CM3_O2_LTO_RETAINED_ELEVEN_COMPILE_FACTS_ONLY',
        FreshDependencyMembershipRecomputed=True, CompileFlagsRecomputed=True,
        PrivateSourceCopiesReproduced=True, SlimIRStructureRecomputed=True,
        Compilations=11, DependencyFiles=22, ReadelfInspections=11, PrivateSourceGroups=5,
        RequiredCellsSatisfied=0, UnresolvedAttribution=[], Results=results,
        **dict.fromkeys(NONCLAIMS, False))
