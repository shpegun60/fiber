"""Reinspect selected provider provenance, never compile or infer C/LTO semantics."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import SimpleNamespace as NS
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE_SHA = '4D9A9DC63F49516E48F7FE2FD277058D55DE6BD023776FC1A8D7160759952D78'
HELPERS = {
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'controls': ('tools/fixtures/cm3_current_lto_archive_port_policy/controls.py', '33C28C5FD30F3AA383C22987F58D26E8559370A278C080ACD60FEAE3FBF98CAD'),
    'strict_slim': ('tools/fixtures/cm3_current_lto_archive_port_policy/slim_ir.py', '35AA3164B17FB1B7993C34F9AE66FEA4E580565C9984F3851C5D15E50D4F55D3'),
    'archive_parser': ('tools/fixtures/cm3_lto_archive/probe.py', 'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'archive_base': ('tools/fixtures/cm3_current_lto_archive_links/archive.py', 'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'payloads': ('tools/fixtures/cm3_current_lto_archive_port_policy/archive.py', 'DFB492388ADA588A5A9A1279B5EEFF0395468E38C1817EB5E360FCA47AFA6216'),
    'workers': ('tools/fixtures/cm3_current_lto_archive_port_policy/workers.py', '3B9EBA8C77B0D4E177D3DE5F4CD924177999759027F90A985FBAD47E27342599'),
}
ROLES = ('runtime', 'boot', 'exception')
SELECTED = tuple('fiber/port/ARM_CM3/' + name for name in ('fiber_port.c', 'fiber_port_boot.c', 'fiber_port_exception.c'))
COUNTS = (38, 39, 36)
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
           '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
HEADERS = ('context/context_port_abi.h', 'context/context_api_attributes.h', 'context/context_api_types.h',
           'fiber/fiber_api_attributes.h', 'fiber/fiber_api_types.h', 'fiber/port/fiber_port_runtime_abi.h')
REVERSE_HEADERS = ('context/context_runtime_port_abi.h', 'fiber/fiber_runtime_port_abi.h')
PASS = 'CURRENT-CM3-SELECTED-PROVIDER-PROVENANCE-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_SELECTED_PROVIDER_RETAINED_PROVENANCE_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'SelectedPolicyProviderABIProven', 'SelectedPolicyProviderTypesProven', 'SelectedPolicyProviderOwnershipProven',
    'ImplementationSignaturesProven', 'TypedDeclarationProbesValidated', 'ProviderCPPReflectionRecomputed',
    'OriginalTranslationUnitOwnership', 'SourceIRProof', 'SourceToMachineSemanticProof', 'LTOCompositionProven',
    'IRContentSemanticsProven', 'AttributeEffectsProven', 'SelectedFinalImageInspected', 'WorkerExecutionRecomputed',
    'FreshCompilerExecuted', 'FreshNegativeControlsExecuted', 'CPUFreeCommonProven', 'ArchiveExtractionQualified',
    'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('DeclarationFactsRecomputed', 'SourceFactsRecomputed', 'SelectedProviderProvenanceRecomputed',
    'SelectedDependencyInventoriesRecomputed', 'SelectedSlimContainersRecomputed', 'IRDefinitionsRecomputed',
    'ArchivePayloadsRecomputed', 'SelectedFinalInputsJoined', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Authority', 'DeclarationReplay', 'ProviderInputs', 'ProviderFacts', 'ToolAuthority', 'InputCopies', 'Invocation')


def need(value, message):
    if not value: raise ValueError('cm3-selected-provider-provenance: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, message): need(encoded(actual) == encoded(expected), message)


class OwnedOutput:
    """Caller-owned files; never delegate recovery to the frozen writer."""
    def __init__(self, path, api, *, phases=PHASES):
        need(type(phases) is tuple and all(type(name) is str and name for name in phases)
             and len(set(phases)) == len(phases), 'literal caller phase names')
        self.phases = phases
        self.path = Path(api.checked_path(path, fresh=True))
        need(self.path.is_absolute() and '..' not in self.path.parts, 'canonical output root')
        self._checked(self.path.parent, directory=True)
        need(not self.path.exists() and not self.path.is_symlink() and not self.path.is_junction(), 'fresh output root')
        self.path.mkdir()
        self.root_identity = self._stamp(self._checked(self.path, directory=True))
        self.parent_identity = self._stamp(self.path.parent)[:2]
        self.expected, self.identities, self.directories = {}, {}, {}

    @staticmethod
    def _stamp(path):
        info = path.stat()
        return info.st_dev, info.st_ino, info.st_nlink

    @staticmethod
    def _checked(path, *, directory=False):
        for item in (path, *path.parents):
            need(not item.is_symlink() and not item.is_junction(), 'no output symlink/junction')
        need(path.resolve(strict=True) == path, 'canonical output identity')
        info = path.stat()
        need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), 'owned output kind')
        return path

    def _root(self):
        self._checked(self.path, directory=True)
        need(self._stamp(self.path) == self.root_identity
             and self._stamp(self._checked(self.path.parent, directory=True))[:2] == self.parent_identity,
             'original output root/parent identity')

    def _directory(self, name):
        path = self._checked(self.path / name, directory=True)
        need(name in self.directories and self._stamp(path) == self.directories[name], 'owned output directory identity')

    def _parents(self, name):
        parent_name = ''
        for part in Path(name).parts[:-1]:
            self._root()
            if parent_name: self._directory(parent_name)
            directory_name = (parent_name + '/' if parent_name else '') + part
            if directory_name in self.directories:
                self._directory(directory_name)
            else:
                path = self.path / directory_name
                need(not path.exists() and not path.is_symlink() and not path.is_junction(), 'fresh owned output directory')
                path.mkdir()
                self._checked(self.path, directory=True)
                need(self._stamp(self.path)[:2] == self.root_identity[:2], 'root identity while creating directory')
                if parent_name:
                    parent = self._checked(self.path / parent_name, directory=True)
                    need(self._stamp(parent)[:2] == self.directories[parent_name][:2], 'parent identity while creating directory')
                    self.directories[parent_name] = self._stamp(parent)
                self.root_identity = self._stamp(self.path)
                self.directories[directory_name] = self._stamp(self._checked(path, directory=True))
            parent_name = directory_name

    def _owned(self, name):
        self._root()
        path = self._checked(self.path / name)
        need(name in self.identities and self._stamp(path) == self.identities[name]
             and self.identities[name][2] == 1, 'original single-link output file/' + name)
        return path

    def _handle(self, name, stream):
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and (info.st_dev, info.st_ino, info.st_nlink) == self.identities[name],
             'original single-link output handle/' + name)
        self._owned(name)

    def _write(self, name, raw, *, replace=False):
        need(type(raw) is bytes, 'literal output bytes')
        self._root()
        path = self.path / name
        if replace and name in self.identities:
            self._owned(name)
            mode = 'r+b'
        else:
            need(name not in self.identities and not path.exists()
                 and not path.is_symlink() and not path.is_junction(), 'fresh owned output file/' + name)
            mode = 'xb'
        with path.open(mode) as stream:
            if mode == 'xb':
                info = os.fstat(stream.fileno())
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'new single-link output handle')
                self.identities[name] = info.st_dev, info.st_ino, info.st_nlink
            # Opening r+b is non-truncating: check the actual handle before any write.
            self._handle(name, stream)
            stream.seek(0)
            need(stream.write(raw) == len(raw), 'complete owned output write')
            stream.truncate()
            stream.flush()
            self._handle(name, stream)
        self.expected[name] = sha(raw)

    def put(self, name, raw):
        need(type(name) is str and name and '\\' not in name and ':' not in name
             and all(part and part not in ('.', '..') for part in name.split('/')),
             'canonical relative output name')
        need(name not in self.expected and name not in self.identities, 'unique owned output name')
        self._parents(name)
        self._write(name, raw)

    def verify(self):
        self._root()
        files, directories = set(), set()
        for path in self.path.rglob('*'):
            need(not path.is_symlink() and not path.is_junction(), 'no output aliases')
            name = path.relative_to(self.path).as_posix()
            if path.is_dir():
                self._directory(name); directories.add(name)
            else:
                self._owned(name); files.add(name)
        need(files == set(self.expected) and directories == set(self.directories), 'exact owned output membership')
        for name, digest in self.expected.items():
            with self._owned(name).open('rb') as stream:
                self._handle(name, stream)
                need(sha(stream.read()) == digest, 'owned output hash/' + name)
                self._handle(name, stream)

    def seal(self, report):
        self.put('results.json', encoded(report))
        self.put('artifacts.json', encoded(dict(Artifacts=dict(self.expected))))
        self.verify()

    def revoke(self, report, error):
        report.update(Status='FAIL', Error=type(error).__name__ + ': ' + str(error),
            PrimaryError=report.get('PrimaryError') or type(error).__name__ + ': ' + str(error),
            **dict.fromkeys(self.phases, False))
        self._root()
        self._write('results.json', encoded(report), replace=True)
        # An owned receipt is revoked even when the manifest is no longer ours.
        members = {name: digest for name, digest in self.expected.items() if name != 'artifacts.json'}
        self._write('artifacts.json', encoded(dict(Artifacts=members)), replace=True)


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def binding(path, digest):
    need(type(path) is str and Path(path).is_absolute() and str(Path(path)) == path
         and '..' not in Path(path).parts, 'canonical absolute evidence path')
    need(type(digest) is str and re.fullmatch('[A-F0-9]{64}', digest) is not None, 'uppercase evidence SHA256')
    return dict(Path=path, Sha256=digest)


def command_inputs(bundle, read, declarations):
    root, report, artifacts = (bundle[key] for key in ('Root', 'Result', 'Artifacts'))
    commands = report['Commands']; need(type(commands) is list and len(commands) == 37, 'fixed 37-command policy capture')
    raw = read(root / 'commands.json', artifacts['commands.json'])
    need(sha(raw) == artifacts['commands.json'] == report['CommandsSha256'], 'owned policy command aggregate hash')
    same(declarations.parsed(raw), commands, 'complete policy command aggregate')
    indices = (*range(1, 16), 33, 34); result = {}
    labels = []
    for relative in SELECTED:
        stem = Path(relative).stem
        labels += [prefix + stem for prefix in ('discover selected ', 'compile selected ', 'inspect slim ', 'imports selected ', 'definitions selected ')]
    labels += ['create selected-policy archive', 'link final-supported']
    for index, label in zip(indices, labels):
        row = commands[index]
        need(row['Label'] == label and row['Cwd'] == str(root) and row['State'] == 'TERMINAL'
             and row['Status'] == 'PASS' and type(row['Exit']) is int and row['Exit'] == 0
             and type(row['ExpectedExit']) is int and row['ExpectedExit'] == 0
             and row['TimedOut'] is False
             and ('JournalErrors' not in row or (type(row['JournalErrors']) is list and row['JournalErrors'] == [])),
             'owned terminal command/' + str(index))
        need(type(row['Argv']) is list and row['Argv'] and all(type(arg) is str and arg and '\0' not in arg for arg in row['Argv']), 'literal complete argv')
        name = 'commands/%03d.json' % index
        journal = read(root / name, artifacts[name]); need(sha(journal) == artifacts[name], 'owned command journal hash')
        same(declarations.parsed(journal), row, 'exact individual policy journal')
        files = dict(Journal=binding(str(root / name), artifacts[name]))
        for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            name = 'commands/%03d.%s' % (index, suffix)
            need(row[role] == name and artifacts[name] == row[role + 'Sha256'], 'owned policy command stream')
            files[role] = binding(str(root / name), artifacts[name])
        result[str(index)] = dict(Index=index, Command=copy.deepcopy(row), Files=files)
    return result


def inputs(bundle, native, declaration_plan, tools, plugin, admitted_binding, read, declarations):
    root, report, artifacts = (bundle[key] for key in ('Root', 'Result', 'Artifacts'))
    def owned(path, digest=None):
        path = Path(path); name = path.relative_to(root).as_posix()
        need(name in artifacts and (digest is None or artifacts[name] == digest), 'owned policy artifact/' + name)
        return binding(str(path), artifacts[name])
    source_root = Path(declaration_plan['ProjectSources'][SELECTED[0]]['Path']).parents[3]
    commands = command_inputs(bundle, read, declarations)
    native_rows = native['Sources']; need(type(native_rows) is list and len(native_rows) == 9, 'nine independent Native sources')
    plans = []
    for ordinal, (role, relative, count) in enumerate(zip(ROLES, SELECTED, COUNTS)):
        index, start = ordinal + 3, 1 + ordinal * 5; row = report['Compilations'][ordinal]
        source = declaration_plan['ProjectSources'][relative]; stem = Path(relative).stem
        same(source, binding(native_rows[index]['Source'], native_rows[index]['SourceSha256']), 'unchanged independent selected source')
        need(source['Path'] == str(source_root / relative) and row['Group'] == 'selected'
             and type(row['TemplateIndex']) is int and row['TemplateIndex'] == index
             and row['CommandIndices'] == list(range(start, start + 5))
             and all(type(value) is int for value in row['CommandIndices']), 'fixed selected role/index/span')
        same(binding(row['Source'], row['SourceSha256']), source, 'selected captured source identity')
        obj = owned(root / 'ir/selected' / (stem + '.o'), row['ObjectSha256'])
        need(row['Object'] == obj['Path'], 'owned selected raw object path')
        deps = copy.deepcopy(row['Dependencies'])
        need(type(deps) is list and len(deps) == count and len({item['Path'] for item in deps}) == count, 'complete fixed selected inventory')
        same(row['DiscoveryDependencies'], deps, 'recorded discovery/compile inventories equal')
        for item in deps:
            binding(item['Path'], item['Sha256'])
            need(native['InputHashes'].get(item['Path']) == report['InputHashes'].get(item['Path']) == item['Sha256'], 'independent Native/policy dependency hash')
            same(admitted_binding(item['Path'], item['Sha256']), item, 'independently admitted selected dependency')
        dfiles = [owned(root / 'ir/selected' / (stem + suffix)) for suffix in ('.discovery.d', '.compile.d')]
        need([row['DiscoveryDependencyFile'], row['CompileDependencyFile']] == [item['Path'] for item in dfiles], 'own two selected dependency files')
        plans.append(dict(Role=role, TemplateIndex=index, Source=copy.deepcopy(source), Object=obj, Dependencies=deps,
            DependencyFiles=dfiles, OriginalCompileFlags=copy.deepcopy(row['OriginalCompileFlags']), CompileFlags=copy.deepcopy(row['CompileFlags']),
            IRDefinitions=copy.deepcopy(row['IRDefinitions']), IRImports=copy.deepcopy(row['IRImports']),
            Commands=[copy.deepcopy(commands[str(i)]) for i in range(start, start + 5)]))
    expected_tree = {Path(item['Path']).relative_to(root).as_posix() for row in plans for item in (row['Object'], *row['DependencyFiles'])}
    need({name for name in artifacts if name.startswith('ir/selected/')} == expected_tree, 'exact selected subtree without fabricated provider CPP')
    selected, final = report['SelectedArchive'], report['FinalLink']
    selected_archive = owned(root / 'selected-archive/libcm3_context.a', selected['Sha256'])
    need(selected['Path'] == selected_archive['Path'] and selected['Original'] == native['Archive']['Path'], 'same original/selected archive paths')
    members = []
    need(len(selected['Members']) == 6, 'six owned member copies')
    for name, row in zip(MEMBERS, selected['Members']):
        item = owned(root / 'selected-archive/members' / name, row['Sha256'])
        same(row, dict(Name=name, **item), 'fixed selected member copy')
        members.append(item)
    final_file = owned(root / 'final-supported/image.elf', final['Sha256'])
    map_file = owned(root / 'final-supported/image.map', final['MapSha256'])
    need(final['Path'] == final_file['Path'] and final['Map'] == map_file['Path'], 'own final/map output paths')
    wpa, response = [owned(final_file['Path'] + suffix) for suffix in ('.ltrans_args', '.wpa.args.0')]
    need(final['ActualWorker']['WpaArguments'] == wpa['Path'] and final['ActualWorker']['WpaResponse'] == response['Path']
         and final['ActualWorker']['WpaResponseSha256'] == response['Sha256'], 'owned saved WPA input roles')
    native_objects = [admitted_binding(row['Object'], row['ObjectSha256']) for row in native_rows]
    original = admitted_binding(native['Archive']['Path'], native['Archive']['Sha256'])
    return dict(SeedRoot=str(source_root), PolicyRoot=str(root), ProjectSources=copy.deepcopy(declaration_plan['ProjectSources']),
        Tools=copy.deepcopy(tools), Plugin=copy.deepcopy(plugin), Plans=plans, Commands=commands,
        NativeSources=copy.deepcopy(native_rows), NativeObjects=native_objects, OriginalArchive=original,
        SelectedArchive=selected_archive, SelectedMembers=members, Final=final_file, LinkMap=map_file,
        WpaArguments=wpa, WpaResponse=response, OriginalFinal=native['Links'][0]['Path'],
        OriginalLinkCommand=copy.deepcopy(next(row for row in native['Commands'] if row['Label'] == 'link ordinary')),
        FinalArgv=copy.deepcopy(final['Argv']), FinalConsumedInputs=copy.deepcopy(final['ConsumedInputs']),
        RecordedArchive=copy.deepcopy(selected['Evidence']), RecordedWpa=copy.deepcopy(final['ActualWorker']['ArchiveInputs']),
        RecordedExtraction=copy.deepcopy(final['ExtractionRows']), RecordedSurface=copy.deepcopy(report['IRDefinitionSurface']),
        BundleFiles=[owned(root / name) for name in ('results.json', 'commands.json')]
            + [binding(str(root / 'artifacts.json'), bundle['Descriptor']['ArtifactsSha256'])])


def provider_records(plan):
    records = [*plan['ProjectSources'].values(), *plan['Tools'].values(), plan['Plugin'], *plan['NativeObjects'],
        plan['OriginalArchive'], plan['SelectedArchive'], *plan['SelectedMembers'], plan['Final'], plan['LinkMap'],
        plan['WpaArguments'], plan['WpaResponse'], *plan['BundleFiles']]
    for row in plan['Plans']: records += [row['Source'], row['Object'], *row['DependencyFiles'], *row['Dependencies']]
    for row in plan['Commands'].values(): records += list(row['Files'].values())
    return records


def input_union(declaration_plan, plan, declarations):
    unique, folded = {}, {}
    for item in [*declarations.records(declaration_plan), *provider_records(plan)]:
        need(type(item) is dict and set(item) == {'Path', 'Sha256'}, 'exact input binding schema')
        binding(item['Path'], item['Sha256']); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'one hash per shared input')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no case-aliased input roles')
        unique[path] = item['Sha256']; folded[path.casefold()] = path
    return [dict(Path=path, Sha256=digest) for path, digest in sorted(unique.items())]


def require_distinct_outputs(plan, checked_path):
    items = [*plan['NativeObjects'], plan['OriginalArchive'], plan['SelectedArchive'], *plan['SelectedMembers'],
             plan['Final'], plan['LinkMap'], plan['WpaArguments'], plan['WpaResponse']]
    for row in plan['Plans']: items += [row['Object'], *row['DependencyFiles']]
    names, identities = set(), set()
    for item in items:
        path = checked_path(item['Path']); need(str(path) == item['Path'], 'unaliased actual output path')
        info = path.stat(); names.add(str(path).casefold()); identities.add((info.st_dev, info.st_ino))
    need(len(names) == len(identities) == len(items), 'distinct physical retained output roles')


def source_join(plan, facts, roles, declarations, authority):
    joined = declarations.join_sources(authority, roles, facts, plan['ProjectSources'])
    same(plan['NativeSources'], authority['NativeSources'], 'independent nine original provider authority')
    need(plan['SeedRoot'] == authority['SourceRoot'], 'independent canonical source root')
    for ordinal, relative in enumerate(SELECTED):
        row = plan['Plans'][ordinal]; original = authority['NativeSources'][ordinal + 3]
        need(row['Role'] == ROLES[ordinal] and type(row['TemplateIndex']) is int and row['TemplateIndex'] == ordinal + 3, 'ordered selected roles')
        same(row['Source'], plan['ProjectSources'][relative], 'complete Seed selected source join')
        same(row['Source'], binding(original['Source'], original['SourceSha256']), 'selected source equals original Native provider')
        same(row['OriginalCompileFlags'], original['CompileFlags'], 'independent original compile flag template')
    return joined


def inspect(plan, read, helpers, declarations, source_facts, roles, authority):
    raw = {}
    for item in provider_records(plan):
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'all provider bytes preflight before predicates')
        raw[item['Path']] = data
    join = source_join(plan, source_facts, roles, declarations, authority)
    same(plan['Tools'], authority['ProviderTools'], 'independently admitted provider tools')
    same(plan['Plugin'], authority['ProviderPlugin'], 'independently admitted LTO plugin')
    need(plan['PolicyRoot'] == authority['PolicyAuthority']['Build'], 'independent selected capture root')
    project = {name: raw[item['Path']] for name, item in plan['ProjectSources'].items()}
    pins = helpers['abi'].inspect_sources(project)
    need(pins['RawSourceIdentitiesChecked'] is True and len(pins['Sources']) == 18, 'eighteen unchanged canonical source pins')
    utils, policy, native, slim = (helpers[key] for key in ('utils', 'policy', 'native', 'strict_slim'))
    need(len(plan['Plans']) == 3, 'three selected providers')
    facade = NS(source=lambda index: plan['NativeSources'][index]); results, definitions = [], {}
    for ordinal, row in enumerate(plan['Plans']):
        index, count, role = ordinal + 3, COUNTS[ordinal], ROLES[ordinal]
        flags = utils.flags_for(facade, index, supported=True)
        same(flags, policy.supported_flags(row['OriginalCompileFlags']), 'unchanged supported policy flag constructors')
        same(row['CompileFlags'], flags, 'exact selected effective flag recipe')
        source, obj = row['Source']['Path'], row['Object']['Path']; dpaths = [item['Path'] for item in row['DependencyFiles']]
        target = 'pilot-source-' + str(index); tools = plan['Tools']; plugin = plan['Plugin']['Path']
        argvs = [[tools['gcc']['Path'], *flags, '-M', '-MF', dpaths[0], '-MT', target, source],
            [tools['gcc']['Path'], *flags, '-MD', '-MF', dpaths[1], '-MT', target, '-c', source, '-o', obj],
            [tools['readelf']['Path'], '-hSW', obj], [tools['nm']['Path'], '--plugin', plugin, '-u', obj],
            [tools['nm']['Path'], '--plugin', plugin, '-P', '-S', '--defined-only', obj]]
        need(len(row['Commands']) == 5, 'five complete producer commands')
        for offset, (command, argv) in enumerate(zip(row['Commands'], argvs)):
            same(command, plan['Commands'][str(1 + ordinal * 5 + offset)], 'single producer command authority')
            same(command['Command']['Argv'], argv, 'exact selected producer argv')
            need(raw[command['Files']['Stderr']['Path']] == b'', 'clean selected producer stderr')
            if offset < 2: need(raw[command['Files']['Stdout']['Path']] == b'', 'clean discovery/compile stdout')
        allowed = {item['Path']: item['Sha256'] for item in row['Dependencies']}
        required = {source, *(str(Path(plan['SeedRoot']) / name) for name in HEADERS)}
        reverse = {str(Path(plan['SeedRoot']) / name) for name in REVERSE_HEADERS}
        if ordinal < 2: required |= reverse
        else: need(not reverse & set(allowed), 'exception consumes forward ABI only')
        need(len(allowed) == count, 'literal complete selected dependency count')
        inventories = []
        for item in row['DependencyFiles']:
            need(raw[item['Path']].startswith((target + ': ').encode('ascii')), 'literal own selected dependency target')
            paths = native.read_dependencies(Path(item['Path']))
            need(len(paths) == count and len(set(paths)) == count and all(path.is_absolute() for path in paths), 'complete unique selected dependency inventory')
            inventory = []
            for path in paths:
                need(str(path) in allowed, 'no foreign selected dependency')
                digest = sha(raw[str(path)]); need(digest == allowed[str(path)], 'actual consumed dependency hash')
                inventory.append(dict(Path=str(path), Sha256=digest))
            need(required <= {item['Path'] for item in inventory}, 'source canonical types attributes aliases and wrappers consumed')
            same(inventory, row['Dependencies'], 'full fresh inventory equals admitted selected record')
            inventories.append(inventory)
        native.require_compile_dependencies(*inventories)
        stdout = raw[row['Commands'][2]['Files']['Stdout']['Path']]
        proof = slim.inspect(raw[obj], stdout, helpers['transport'])
        need(type(proof) is dict and proof.get('Scope') == 'CURRENT_CM3_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY'
             and proof.get('SlimIR') is True and proof.get('FreshSlimIRValidated') is True and proof.get('MachineFallbackAbsent') is True
             and proof.get('ObjectSha256') == row['Object']['Sha256'] and proof.get('ReadelfSha256') == sha(stdout)
             and type(proof.get('NonemptyExecutableSections')) is int and proof['NonemptyExecutableSections'] == 0
             and type(proof.get('NonemptyLTOSections')) is int and proof['NonemptyLTOSections'] > 0
             and type(proof.get('RequiredCellsSatisfied')) is int and proof['RequiredCellsSatisfied'] == 0
             and all(proof.get(key) is False for key in slim.NONCLAIMS), 'strict provider slim proof, no declaration exception')
        rows = utils.parse_ir_definitions(raw[row['Commands'][4]['Files']['Stdout']['Path']])
        same(rows, row['IRDefinitions'], 'fresh complete plugin definition rows')
        definitions[role] = rows
        imports = row['IRImports']; nm = raw[row['Commands'][3]['Files']['Stdout']['Path']]
        need(imports['Object'] == obj and imports['Plugin'] == plugin and imports['RawNmSha256'] == sha(nm), 'owned complete retained import text')
        results.append(dict(Role=role, TemplateIndex=index, Source=copy.deepcopy(row['Source']), Object=copy.deepcopy(row['Object']),
            CompileFlags=flags, DiscoveryDependencies=inventories[0], CompileDependencies=inventories[1], SlimIR=proof, IRDefinitions=rows))
    surface = policy.inspect_ir_definitions(definitions)
    same(surface, plan['RecordedSurface'], 'fresh fixed 29-function two-cohort definition surface')
    original = [raw[item['Path']] for item in plan['NativeObjects'][:6]]
    selected = [raw[row['Object']['Path']] for row in plan['Plans']]
    archive = helpers['payloads'].inspect_replacement(raw[plan['OriginalArchive']['Path']], raw[plan['SelectedArchive']['Path']],
        original, selected, parse_archive=helpers['archive_parser'].archive_records, checked_archive=helpers['archive_base']._checked_archive)
    same(archive, plan['RecordedArchive'], 'fresh full raw archive payload/header/index facts')
    for index, item in enumerate(plan['SelectedMembers']):
        need(raw[item['Path']] == (original[index] if index < 3 else selected[index - 3]), 'own retained member copy equals raw object slice')
    explicit = [plan['NativeObjects'][index] for index in (7, 6)]
    wpa = helpers['workers'].inspect(utils.argument_lines(raw[plan['WpaArguments']['Path']]), utils.argument_lines(raw[plan['WpaResponse']['Path']]),
        plan['SelectedArchive']['Path'], raw[plan['SelectedArchive']['Path']], explicit,
        parse_archive=helpers['archive_parser'].archive_records, checked_archive=helpers['archive_base']._checked_archive)
    same(wpa, plan['RecordedWpa'], 'fresh exact final WPA inputs including own archive offsets')
    final_facade = NS(selected_archive=Path(plan['SelectedArchive']['Path']), result=dict(Commands=[plan['OriginalLinkCommand']], Links=[dict(Path=plan['OriginalFinal'])]),
        objects=[Path(item['Path']) for item in plan['NativeObjects']], archive=Path(plan['OriginalArchive']['Path']), output=Path(plan['PolicyRoot']))
    argv, final, link_map, consumed, _ = helpers['controls'].final_arguments(final_facade)
    same(argv, plan['FinalArgv'], 'unchanged final recipe reconstruction')
    same(plan['Commands']['34']['Command']['Argv'], argv, 'actual journal owns exact selected final input recipe')
    need(str(final) == plan['Final']['Path'] and str(link_map) == plan['LinkMap']['Path'], 'same final and map output roles')
    expected_inputs = [plan['NativeObjects'][index] for index in (8, 7, 6)] + [plan['SelectedArchive']]
    same(consumed, [item['Path'] for item in expected_inputs], 'archive-only final route no direct rescue')
    same(plan['FinalConsumedInputs'], expected_inputs, 'own raw final input hashes')
    archive_argv = [plan['Tools']['ar']['Path'], '--plugin', plan['Plugin']['Path'], 'rcsD', plan['SelectedArchive']['Path'], *(item['Path'] for item in plan['SelectedMembers'])]
    same(plan['Commands']['33']['Command']['Argv'], archive_argv, 'exact selected archive producer argv')
    need(all(raw[plan['Commands']['33']['Files'][key]['Path']] == b'' for key in ('Stdout', 'Stderr')), 'clean archive producer streams')
    need(raw[plan['Commands']['34']['Files']['Stdout']['Path']] == b'' and raw[plan['Commands']['34']['Files']['Stderr']['Path']], 'owned retained verbose final streams')
    extraction = helpers['archive_parser'].extraction_rows(raw[plan['LinkMap']['Path']].decode('utf-8'), Path(plan['SelectedArchive']['Path']), list(MEMBERS))
    need(len(extraction) == 6, 'all six retained map extraction rows')
    same(extraction, plan['RecordedExtraction'], 'fresh exact map extraction records')
    return dict(Scope=SCOPE, ProvidersInspected=3, ProviderDependencyFilesInspected=6, ProviderCommandsAuthenticated=15,
        ArchiveFinalCommandsAuthenticated=2, ProviderSlimContainersInspected=3, PublicFunctions=29, CohortObjects=2,
        DependencyCounts=list(COUNTS), FixedSourcePinsChecked=18, SourceJoin=join, SourceInspection=pins, Results=results,
        IRDefinitionSurface=surface, ArchivePayloads=archive, FinalWpaInputs=wpa, FinalConsumedInputs=copy.deepcopy(expected_inputs),
        ExtractionRows=extraction, Final=copy.deepcopy(plan['Final']), LinkMap=copy.deepcopy(plan['LinkMap']),
        RequiredCellsSatisfied=0, **dict.fromkeys(NOCLAIMS, False))


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and Path(__file__).read_bytes() == own, 'exact executed provider caller bytes')
    path = HERE / 'declarations_replay.py'; raw = path.read_bytes(); need(sha(raw) == BASE_SHA, 'single pinned declaration constructor')
    declarations = load('providers_declaration_admission', path, raw); prepared = declarations.prepare(args)
    _, _, state, _, _, _, _, dplan, dauthority = prepared
    suite, _, _, positive, policy, captures, _ = state
    sources = {Path(__file__).resolve(): own, HERE / 'PROVIDERS_REPLAY_CONTRACT.md': (HERE / 'PROVIDERS_REPLAY_CONTRACT.md').read_bytes()}
    for relative, pin in HELPERS.values(): sources[ROOT / relative] = suite.watch.read(ROOT / relative, pin)
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled provider source bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no existing source replacement')
        suite.admitted.buffers[path] = raw
    native = captures['Native']['Result']
    tools = {name: binding(str(suite.tools[name]), suite.watch.hashes[suite.tools[name]]) for name in ('gcc', 'readelf', 'nm', 'ar')}
    plugin = positive.binding(str(suite.plugin), native['InputHashes'][str(suite.plugin)])
    for item in tools.values():
        need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent Native executable hash')
        same(positive.binding(item['Path'], item['Sha256']), item, 'admitted tool bytes')
    need(tools['gcc']['Path'] == native['CapturedCompiler'], 'same captured gcc')
    plan = inputs(policy, native, dplan, tools, plugin, positive.binding, suite.watch.read, declarations)
    authority = dict(copy.deepcopy(dauthority), ProviderTools=copy.deepcopy(tools), ProviderPlugin=copy.deepcopy(plugin))
    input_union(dplan, plan, declarations); require_distinct_outputs(plan, suite.api.checked_path); suite.admitted.close()
    return declarations, prepared, plan, authority


def literals():
    return dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        ProvidersInspected=3, ProviderDependencyFilesInspected=6, ProviderCommandsAuthenticated=15, ArchiveFinalCommandsAuthenticated=2,
        ProviderSlimContainersInspected=3, PublicFunctions=29, CohortObjects=2,
        **dict.fromkeys(NOCLAIMS, False), **dict.fromkeys(PHASES, True))


def require_report(report, expected, declarations, declaration_expected, authority):
    fixed = literals(); need(type(report) is dict and set(report) == set(fixed) | set(EVIDENCE), 'exact provider terminal schema')
    for name, value in fixed.items(): need(type(report[name]) is type(value) and report[name] == value, 'literal provider terminal/' + name)
    for name in EVIDENCE: same(report[name], expected[name], 'independent detached provider evidence/' + name)
    same(report['Authority'], authority, 'independent actual provider authority')
    embedded = report['DeclarationReplay']; declarations.require_report(embedded, declaration_expected, {key: value for key, value in authority.items() if key not in ('ProviderTools', 'ProviderPlugin')})
    plan, facts = report['ProviderInputs'], report['ProviderFacts']
    for name in ('Scope', 'ProvidersInspected', 'ProviderDependencyFilesInspected', 'ProviderCommandsAuthenticated',
                 'ArchiveFinalCommandsAuthenticated', 'ProviderSlimContainersInspected', 'PublicFunctions', 'CohortObjects', 'RequiredCellsSatisfied', *NOCLAIMS):
        need(type(facts[name]) is type(fixed[name]) and facts[name] == fixed[name], 'bounded fresh provider fact/' + name)
    same(facts['DependencyCounts'], COUNTS, 'fixed complete dependency counts')
    same(facts['SourceJoin'], source_join(plan, embedded['SourceFacts'], embedded['SourceInputs'], declarations, authority), 'terminal source provenance join')
    same(report['ToolAuthority'], authority['ProviderTools'], 'independent terminal executable authority')
    same(plan['Tools'], authority['ProviderTools'], 'terminal plan executable authority')
    same(plan['Plugin'], authority['ProviderPlugin'], 'terminal plugin authority')
    need([row['Role'] for row in facts['Results']] == list(ROLES), 'exact ordered provider facts')
    for proof, row in zip(facts['Results'], plan['Plans']):
        for key in ('Source', 'Object', 'CompileFlags', 'IRDefinitions'): same(proof[key], row[key], 'terminal provider role/' + key)
        for key in ('DiscoveryDependencies', 'CompileDependencies'): same(proof[key], row['Dependencies'], 'terminal complete inventory')
        need(proof['SlimIR']['ObjectSha256'] == row['Object']['Sha256'], 'terminal strict raw object binding')
    inventory = input_union(embedded['DeclarationInputs'], plan, declarations)
    excluded = {item['Path'] for item in report['ToolAuthority'].values()}
    wanted = [item for item in inventory if item['Path'] not in excluded]; copies = report['InputCopies']
    need(len(copies) == len(wanted), 'complete non-executable union copies')
    for row, item in zip(copies, wanted):
        need(set(row) == {'Original', 'Captured', 'Sha256'}, 'exact copied union fields')
        same(binding(row['Original'], row['Sha256']), item, 'ordered actual union copy')
    for item in inventory: need(embedded['InputHashes'].get(item['Path']) == item['Sha256'], 'all provider union bytes belong to final input closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    declarations, prepared, plan, authority = prepare(args)
    source_api, replay, state, _, _, roles, bundle, dplan, dauthority = prepared
    suite, modules, _, _, policy, _, _ = state
    output = OwnedOutput(suite.output, suite.api); report = dict(literals(), Status='FAIL'); report.update(dict.fromkeys(PHASES, False))
    try:
        captured_sources = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name); output.put(name, raw)
            captured_sources.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        inventory = input_union(dplan, plan, declarations); paths, copies = [], []
        excluded = {item['Path'] for item in plan['Tools'].values()}
        for index, item in enumerate(inventory):
            path = Path(item['Path']); raw = suite.watch.read(path, item['Sha256'])
            need(type(raw) is bytes and sha(raw) == item['Sha256'], 'complete declaration/provider union preflight')
            if path in suite.admitted.buffers: need(raw == suite.admitted.buffers[path], 'identical already-enrolled input bytes')
            else: paths.append(path)
            if str(path) not in excluded:
                name = 'provider-inputs/%04d-%s' % (index, path.name); output.put(name, raw)
                copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=item['Sha256']))
        absence = declarations.require_absence(bundle, suite.api)
        with modules['links'].immutable_reader(suite, paths) as (_, graph), patch.object(Path, 'read_text', replay.immutable_text):
            helpers = {name: graph.load('providers_declarations_' + name, ROOT / relative)
                       for name, (relative, _) in declarations.HELPERS.items() if name not in ('ordinary', 'cm0')}
            helpers.update({name: graph.load('providers_frozen_' + name, ROOT / relative) for name, (relative, _) in HELPERS.items()})
            leaf = graph.load('providers_source_leaf', HERE / 'final_sources.py')
            source_helpers = {name: graph.load('providers_source_' + name, ROOT / relative) for name, (relative, _) in source_api.HELPERS.items()}
            source_facts = leaf.inspect({name: suite.watch.read(Path(item['Path']), item['Sha256']) for name, item in roles.items()}, source_helpers)
            dfacts = declarations.inspect(dplan, suite.watch.read, helpers, source_facts, roles, dauthority, absence)
            facts = inspect(plan, suite.watch.read, helpers, declarations, source_facts, roles, authority)
            readers = copy.deepcopy(graph.executed)
        suite.admitted.close()
        for group in (policy, bundle): replay.require_physical_closure(group['Result'], suite.watch)
        require_distinct_outputs(plan, suite.api.checked_path)
        same(declarations.require_absence(bundle, suite.api), absence, 'negative absence/tree before seal'); output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete actual provider hash/physical closure')
        dpaths = {item['Path'] for item in declarations.records(dplan)} - {item['Path'] for item in dplan['Tools'].values()}
        devidence = dict(Authority=copy.deepcopy(dauthority), DeclarationInputs=copy.deepcopy(dplan), DeclarationFacts=dfacts,
            SourceFacts=source_facts, SourceInputs=copy.deepcopy(roles), InputCopies=[copy.deepcopy(row) for row in copies if row['Original'] in dpaths],
            CapturedSourceBuffers=captured_sources, ExecutedReaderBuffers=readers, NegativeObjectAbsence=absence, Invocation=copy.deepcopy(invoked),
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        declaration_expected = copy.deepcopy(devidence)
        embedded = dict(copy.deepcopy(devidence), **declarations.literals())
        evidence = dict(Authority=copy.deepcopy(authority), DeclarationReplay=embedded, ProviderInputs=copy.deepcopy(plan), ProviderFacts=facts,
            ToolAuthority=copy.deepcopy(plan['Tools']), InputCopies=copies, Invocation=copy.deepcopy(invoked))
        expected = copy.deepcopy(evidence); report.update(copy.deepcopy(evidence)); report.update(literals())
        require_report(report, expected, declarations, declaration_expected, authority); output.seal(report)
        suite.admitted.close(); same(declarations.require_absence(bundle, suite.api), absence, 'post-seal negative absence/tree'); output.verify()
        require_distinct_outputs(plan, suite.api.checked_path)
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'callback has no verdict authority')
            suite.admitted.close(); same(declarations.require_absence(bundle, suite.api), absence, 'post-callback negative absence/tree'); output.verify()
            require_distinct_outputs(plan, suite.api.checked_path)
        require_report(report, expected, declarations, declaration_expected, authority)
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
        with patch('subprocess.Popen', side_effect=AssertionError('providers replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('providers replay cannot execute shell commands')):
            row = run(parser.parse_args(argv))
            print(json.dumps(dict(Status=row['Status'], ProvidersInspected=row['ProvidersInspected'],
                RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True)
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr); return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve(); return load('providers_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
