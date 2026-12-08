"""Pure authentication of retained collector/link-control corpora, not control replay."""
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import re


SCOPE = 'CURRENT_CM3_RETAINED_AUXILIARY_CORPUS_AUTHENTICATION_ONLY'
ROLES = ('Collector', 'LinkControls')
COMMAND_KEYS = frozenset(('Argv', 'Cwd', 'Exit', 'ExpectedExit', 'Label', 'Seconds',
    'State', 'Status', 'TimedOut', 'Stdout', 'StdoutSha256', 'Stderr', 'StderrSha256'))
COUNTS = dict(CollectorJournalsAuthenticated=2, SelectedControlJournalsAuthenticated=30,
    AuxiliaryJournalsAuthenticated=32, NativeCommandsExecuted=0, RequiredCellsSatisfied=0)
PHASES = ('CompleteAuxiliaryBytesAuthenticated', 'CollectorJournalsRecomputed', 'SelectedControlShapeAuthenticated')
NONCLAIMS = ('Qualification', 'WholeCellSatisfied', 'RequiredCellSatisfied', 'FreshLinkControlsReplayed',
    'DiagnosticCausesRecomputed', 'ControlCompileFactsRecomputed', 'CensusMachineEffectsRecomputed',
    'OriginalOrSelectedFinalImagesInspected', 'FreshCompilerExecuted', 'OsProcessTraceVerified',
    'FullABIProof', 'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')


def need(value, reason):
    if not value: raise ValueError('cm3-auxiliary-inputs: ' + reason)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, reason): need(encoded(actual) == encoded(expected), reason)


def path(value):
    need(type(value) is str and re.match(r'^[A-Za-z]:\\', value) is not None
         and str(Path(value)) == value and all(part not in ('.', '..') for part in Path(value).parts)
         and all(part and not part.endswith((' ', '.')) and not any(char in part for char in '<>"|?*@:')
             and not any(ord(char) < 32 or ord(char) == 127 for char in part) for part in Path(value).parts[1:]),
         'canonical drive-absolute Windows path')
    need(not any(re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.].*)?', part)
                 for part in Path(value).parts[1:]), 'no device-name path alias')
    return Path(value)


def binding(item):
    need(type(item) is dict and set(item) == {'Path', 'Sha256'}, 'exact input binding fields')
    path(item['Path'])
    need(type(item['Sha256']) is str and re.fullmatch('[A-F0-9]{64}', item['Sha256']) is not None, 'uppercase SHA256')
    return item


def parsed(raw):
    def pairs(values):
        result = {}
        for name, value in values:
            need(name not in result, 'duplicate JSON key'); result[name] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda value: need(False, 'nonfinite JSON/' + value))


def _derive(authority, bind, census):
    need(type(authority) is dict and set(authority) == {*ROLES, 'CensusInputs', 'CensusAuthority'}, 'exact authority roles')
    files, folded, bundles, journals = {}, {}, {}, []
    def enroll(item):
        binding(item); same(bind(item['Path'], item['Sha256']), item, 'no binding substitution')
        name = item['Path']; key = name.casefold()
        need(name not in files or files[name] == item, 'one shared input hash')
        need(key not in folded or folded[key] == name, 'no case-aliased input roles')
        files[name], folded[key] = deepcopy(item), name
        return deepcopy(item)
    for role in ROLES:
        group = authority[role]
        need(type(group) is dict and set(group) == {'Descriptor', 'Report', 'Artifacts'}, 'exact bundle projection')
        descriptor, report, artifacts = group['Descriptor'], group['Report'], group['Artifacts']
        need(type(descriptor) is dict and set(descriptor) == {'Build', 'ReceiptSha256', 'ArtifactsSha256'}, 'exact bundle descriptor')
        root = path(descriptor['Build'])
        need(report['Profile'] == 'CM3' and report['Mode'] == 'O2-lto' and report['Linkage'] == 'archive'
             and report['LTO'] is True and type(artifacts) is dict and artifacts, 'bounded CM3 retained bundle')
        owned = {}
        for relative, digest in sorted(artifacts.items()):
            need(type(relative) is str and relative and '\\' not in relative and ':' not in relative
                 and all(part not in ('', '.', '..') for part in relative.split('/')), 'canonical artifact member')
            item = enroll(dict(Path=str(root / relative), Sha256=digest)); owned[relative] = item
        need(artifacts.get('results.json') == descriptor['ReceiptSha256'] and 'artifacts.json' not in artifacts,
             'receipt membership and external manifest')
        manifest = enroll(dict(Path=str(root / 'artifacts.json'), Sha256=descriptor['ArtifactsSha256']))
        rows = report['Commands']
        need(type(rows) is list and len(rows) == (2 if role == 'Collector' else 30), 'exact retained command count')
        for index, command in enumerate(rows):
            need(command['Cwd'] == str(root), 'own command cwd')
            entry = dict(Role=role, Index=index, Command=deepcopy(command), Journal=owned['commands/%03d.json' % index])
            for name, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
                relative = 'commands/%03d.%s' % (index, suffix)
                need(command[name] == relative and command[name + 'Sha256'] == owned[relative]['Sha256'], 'own complete stream role')
                entry[name] = owned[relative]
            journals.append(entry)
        if role == 'LinkControls':
            need(report['CommandsSha256'] == owned['commands.json']['Sha256'], 'own selected aggregate')
        bundles[role] = dict(Root=str(root), Receipt=owned['results.json'], Manifest=manifest, Files=list(owned.values()))
    roots = [path(bundles[role]['Root']) for role in ROLES]
    need(all(not roots[i].is_relative_to(roots[1-i]) for i in (0, 1)), 'disjoint auxiliary roots')
    cp = authority['CensusInputs']
    need(cp['CollectorRoot'] == bundles['Collector']['Root'], 'same independently prepared collector root')
    same(cp['CollectorFiles'], [bundles['Collector']['Manifest'], *bundles['Collector']['Files']], 'same complete collector file catalog')
    for item in census.records(cp): enroll(item)
    negatives = [str(roots[1] / 'links' / name / 'image.elf') for name in
        ('stale-nvic-expectation', 'stale-storage-application', 'stale-reverse-anchor', 'duplicate-svc', 'duplicate-pendsv')]
    need(not {name.casefold() for name in negatives} & set(folded), 'failed final outputs absent from artifact catalog')
    return dict(Bundles=bundles, Journals=journals, NegativeFinals=negatives,
        Files=[files[name] for name in sorted(files)])


def inputs(collector, selected_link, census_plan, census_authority, bind, *, census):
    authority = {role: dict(Descriptor=deepcopy(bundle['Descriptor']), Report=deepcopy(bundle['Result']),
        Artifacts=deepcopy(bundle['Artifacts'])) for role, bundle in zip(ROLES, (collector, selected_link))}
    authority.update(CensusInputs=deepcopy(census_plan), CensusAuthority=deepcopy(census_authority))
    return dict(Authority=authority, **_derive(authority, bind, census))


def records(plan, *, census):
    need(type(plan) is dict and 'Authority' in plan, 'detached auxiliary plan')
    same({name: value for name, value in plan.items() if name != 'Authority'},
         _derive(plan['Authority'], lambda p, h: dict(Path=p, Sha256=h), census), 'canonical auxiliary plan')
    return deepcopy(plan['Files'])


def selected_command(command):
    need(type(command) is dict and COMMAND_KEYS <= set(command) <= COMMAND_KEYS | {'JournalErrors'}, 'closed selected command schema')
    need('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []), 'literal empty journal errors')
    need(type(command['Seconds']) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0, 'finite nonnegative duration')
    need(type(command['Argv']) is list and command['Argv'] and all(type(arg) is str and arg and '\0' not in arg
        for arg in command['Argv']), 'literal complete argv')


def join(plan, facts, *, census):
    records(plan, census=census)
    need(type(facts) is dict and set(facts) == {'Scope', 'Collector', 'NegativeFinals', *COUNTS, *PHASES, *NONCLAIMS}, 'exact auxiliary facts')
    need(facts['Scope'] == SCOPE and all(facts[name] is True for name in PHASES)
         and all(facts[name] is False for name in NONCLAIMS), 'bounded phases and nonclaims')
    for name, value in COUNTS.items(): need(type(facts[name]) is int and facts[name] == value, 'literal count/' + name)
    same(facts['NegativeFinals'], plan['NegativeFinals'], 'own failed output paths')
    collector = facts['Collector']
    for name, value in dict(InputFiles=7, CopiedInputs=6, InspectionCommandsExecuted=2).items():
        need(type(collector[name]) is int and collector[name] == value, 'original collector bounded count/' + name)
    need(collector['CollectorLaunchCwdBound'] is False and collector['CollectorInterpreterBytesAuthenticated'] is False,
         'original collector interpreter/launch nonclaims')
    same(collector['Commands'], plan['Authority']['Collector']['Report']['Commands'], 'same fresh collector journals')
    return dict(AuxiliaryCorpusAuthenticated=True, Descriptors={role: deepcopy(plan['Authority'][role]['Descriptor']) for role in ROLES},
        NegativeFinals=deepcopy(plan['NegativeFinals']), JournalsAuthenticated=32, RequiredCellsSatisfied=0)


def inspect(plan, read, *, census, collector, selected):
    plan = deepcopy(plan); raw = {}
    for item in records(plan, census=census):
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'complete immutable byte preflight')
        raw[item['Path']] = data
    for role, bundle in plan['Bundles'].items():
        expected = plan['Authority'][role]
        same(parsed(raw[bundle['Receipt']['Path']]), expected['Report'], 'own full raw receipt/' + role)
        same(parsed(raw[bundle['Manifest']['Path']]), dict(Artifacts=expected['Artifacts']), 'own complete raw manifest/' + role)
    link_report = plan['Authority']['LinkControls']['Report']
    selected.require_report(link_report, {name: deepcopy(link_report[name]) for name in selected.META})
    same(parsed(raw[str(path(plan['Bundles']['LinkControls']['Root']) / 'commands.json')]), link_report['Commands'], 'complete selected aggregate')
    for row in plan['Journals']:
        command = row['Command']
        if row['Role'] == 'LinkControls': selected_command(command)
        same(parsed(raw[row['Journal']['Path']]), command, 'complete own individual journal')
    cp, ca = plan['Authority']['CensusInputs'], plan['Authority']['CensusAuthority']
    native = parsed(raw[cp['Sides']['Native']['Receipt']['Path']])
    manifest = parsed(raw[cp['Sides']['Native']['Manifest']['Path']])
    proof, _ = census.collector_facts(cp, raw, native, manifest, ca, collector)
    facts = dict(Scope=SCOPE, Collector=proof, NegativeFinals=deepcopy(plan['NegativeFinals']),
        **COUNTS, **dict.fromkeys(PHASES, True), **dict.fromkeys(NONCLAIMS, False))
    join(plan, facts, census=census)
    return facts
