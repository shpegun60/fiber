"""Original O2/archive census and exact selected emitted-final byte binding."""
import argparse
import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import struct
import sys
from types import SimpleNamespace as NS
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE_SHA = 'C05F608E4A7EC9537AE0EDFD6F69C8A3BE572633E60C4AB0C00A2E34ACC057A3'
# Reuse only the independently reviewed output guard, never provider admission.
OUTPUT_SOURCE = ('providers_replay.py', 'EF56A5C6DE912158220018F4D4C685FF35711D191AB74C3964858E15ACC23A7A')
OUTPUT_CONTRACT = ('PROVIDERS_REPLAY_CONTRACT.md', 'FC769DED1B41D441A4C77D22838C65DC148AC4587BA37CD363C3E0B64C099748')
HELPERS = {
    'abi': ('tools/fixtures/cm3_current_lto_archive_abi/abi.py', '5951DBD38D7BCB711963ADDAE35744605FB6D0B1360C6E24035FC72FED2943EF'),
    'ordinary': ('tools/fixtures/ordinary_final_cell/abi.py', '43F2E49D638D0E586A24AD2B32D0B8D86C58CC9A63E134EF6AF064437278CAE5'),
    'cm0': ('tools/fixtures/cm0_final_cell/abi.py', 'F5AA5CE6BD21130249D571D0AA03BD72C735DA04832C2B6DBF13EFD548CB4F4B'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'archive': ('tools/fixtures/cm3_lto_archive/probe.py', 'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'checked': ('tools/fixtures/cm3_current_lto_archive_links/archive.py', 'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'collector': ('tools/fixtures/cm3_current_lto_archive_port_policy/census_dumps.py', '930FC0C5809D3FD566407097F5AED26D0474CFBAE3FBED8AB3E45DC71E48B663'),
}
COLLECTOR_CONTRACT = ('tools/fixtures/cm3_current_lto_archive_port_policy/CENSUS_DUMPS_CONTRACT.md',
                      '42B9110731DF0874C5531D02BEF6B0FD245288CB61B75340D51E6EC0C8CFBA23')
ROLES = ('runtime', 'boot', 'exception')
SELECTED_SOURCES = tuple('fiber/port/ARM_CM3/' + stem + '.c' for stem in ('fiber_port', 'fiber_port_boot', 'fiber_port_exception'))
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
           '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
COLLECTOR_SCRIPT = 'h7s_fiber_test/Boot/app_core/fiber/tools/fixtures/cm3_current_lto_archive_port_policy/census_dumps.py'
PASS = 'CURRENT-CM3-ORIGINAL-CENSUS-SAME-SELECTED-FINAL-PASS-NOT-QUALIFIED'
SCOPE = 'CM3_O2_LTO_ARCHIVE_ORIGINAL_NATIVE_CENSUS_SAME_SELECTED_EMITTED_BYTES_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'FullABIProof', 'FullSemanticABIProof',
    'SourceIRProof', 'SourceToIRSemanticProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'RELAddendSemanticsValidated', 'RELAppliedDestinationValidated', 'FullInstructionSemantics',
    'AttributeEffectsProven', 'GeneralRegistersOnlyEffectProved', 'SupportedCounterPolicyProven',
    'SelectedOrdinaryTwinProven', 'ReferenceCensusRecomputed', 'FinalReferenceParity',
    'CanonicalRootProtocolsValidated', 'WorkerExecutionRecomputed', 'FreshCompilerExecuted',
    'FreshNegativeControlsExecuted', 'ArchiveExtractionQualified', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('CollectorAuthenticated', 'SourcePinsRecomputed', 'OriginalIRSurfaceRecomputed', 'OriginalArchivePayloadsJoined',
    'OriginalMachineCensusRecomputed', 'OriginalFinalCensusRecomputed', 'VectorLoadBindingsValidated',
    'OwnSideTwinsRecomputed', 'SameEmittedFinalBytes', 'SelectedFinalLoadImagesIdentical', 'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('Authority', 'CensusInputs', 'CensusFacts', 'InputCopies', 'CapturedSourceBuffers',
            'ExecutedReaderBuffers', 'InputHashes', 'InputPhysicalIdentities', 'Invocation', 'ClosingFilesVerified')


def need(value, message):
    if not value: raise ValueError('cm3-original-census: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, message): need(encoded(actual) == encoded(expected), message)


def parsed(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, 'duplicate JSON key'); result[key] = value
        return result
    def floating(value):
        result = float(value); need(math.isfinite(result), 'finite JSON number'); return result
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_float=floating,
        parse_constant=lambda value: need(False, 'nonfinite JSON/' + value))


def binding(path, digest):
    need(type(path) is str and Path(path).is_absolute() and str(Path(path)) == path
         and '..' not in Path(path).parts, 'canonical absolute input path')
    need(type(digest) is str and re.fullmatch('[A-F0-9]{64}', digest) is not None, 'uppercase input SHA256')
    return dict(Path=path, Sha256=digest)


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def inputs(captures, policy, selected_role, project, source_root, collector):
    def owned(group, path, digest=None):
        path = Path(path); name = path.relative_to(group['Root']).as_posix()
        value = group['Artifacts'][name]
        need(digest is None or value == digest, 'independently owned artifact hash/' + name)
        return binding(str(path), value)
    sides = {}
    for side in ('Native', 'Reference'):
        group = captures[side]; root, report = group['Root'], group['Result']
        links = report['Links']
        need(len(links) == 2 and [row['Kind'] for row in links] == ['ordinary', 'emit-relocs'], 'fixed original twin roles')
        rows = {}
        for role, index, kind in (('Ordinary', 0, 'ordinary'), ('Emitted', 1, 'emit-relocs')):
            path = root / kind / 'image.elf'; need(links[index]['Path'] == str(path), 'own original final path')
            rows[role] = owned(group, path, links[index]['Sha256'])
        path = root / 'load-image.json'
        need(report['TwinLoadImagesPath'] == str(path), 'own original load comparison path')
        rows['LoadImages'] = owned(group, path, report['TwinLoadImagesSha256'])
        rows['Receipt'] = owned(group, root / 'results.json', group['ReceiptSha256'])
        rows['Manifest'] = binding(str(root / 'artifacts.json'), group['ManifestSha256'])
        sides[side] = rows
    group = captures['Native']; root, native = group['Root'], group['Result']
    need(len(native['Sources']) == 9, 'nine original Native sources')
    machine = root / 'emit-relocs/image.elf.ltrans0.ltrans.o'
    need(native['Links'][1]['Machine'] == str(machine), 'own original emitted machine')
    machine = owned(group, machine, native['Links'][1]['MachineSha256'])
    archive = owned(group, native['Archive']['Path'], native['Archive']['Sha256'])
    objects = [owned(group, row['Object'], row['ObjectSha256']) for row in native['Sources'][:6]]
    nm_plans = []
    for ordinal, (role, relative, index) in enumerate(zip(ROLES, SELECTED_SOURCES, (22, 26, 30))):
        row = native['Sources'][ordinal + 3]; source = project[relative]
        same(source, binding(row['Source'], row['SourceSha256']), 'exact original source/project cohort')
        need(source['Path'] == str(Path(source_root) / relative), 'canonical original source root')
        obj = objects[ordinal + 3]; nm = owned(group, obj['Path'] + '.nm')
        files = {key: owned(group, root / ('command-%04d.%s' % (index, suffix)))
                 for key, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr'))}
        nm_plans.append(dict(Role=role, TemplateIndex=ordinal + 3, CommandIndex=index, Source=copy.deepcopy(source),
            Object=obj, Nm=nm, Files=files))
    selected = owned(policy, policy['Root'] / 'final-supported/image.elf', policy['Result']['FinalLink']['Sha256'])
    same(selected_role, selected, 'independent prepared selected final role')
    files = [binding(str(collector['Root'] / 'artifacts.json'), collector['Descriptor']['ArtifactsSha256'])]
    files += [binding(str(collector['Root'] / name), digest) for name, digest in sorted(collector['Artifacts'].items())]
    tools = {}
    for name, suffix in (('nm', 'nm.exe'), ('objdump', 'objdump.exe')):
        path = root / 'toolchain/bin' / ('arm-none-eabi-' + suffix)
        tools[name] = owned(group, path, native['InputHashes'][str(path)])
    plugin = owned(group, native['LTOPlugin']['Path'], native['LTOPlugin']['Sha256'])
    return dict(SourceRoot=source_root, ProjectSources=copy.deepcopy(project), Sides=sides, Machine=machine,
        OriginalArchive=archive, OriginalObjects=objects, Definitions=nm_plans, SelectedFinal=selected,
        SelectedReceipt=owned(policy, policy['Root'] / 'results.json', policy['Descriptor']['ReceiptSha256']),
        SelectedManifest=binding(str(policy['Root'] / 'artifacts.json'), policy['Descriptor']['ArtifactsSha256']),
        CollectorRoot=str(collector['Root']), CollectorFiles=files, Tools=tools, Plugin=plugin)


def records(plan):
    rows = [*plan['ProjectSources'].values(), plan['Machine'], plan['OriginalArchive'], *plan['OriginalObjects'],
        plan['SelectedFinal'], plan['SelectedReceipt'], plan['SelectedManifest'], *plan['CollectorFiles'],
        *plan['Tools'].values(), plan['Plugin']]
    for side in plan['Sides'].values(): rows += list(side.values())
    for row in plan['Definitions']: rows += [row['Source'], row['Object'], row['Nm'], *row['Files'].values()]
    unique, folded = {}, {}
    for item in rows:
        need(type(item) is dict and set(item) == {'Path', 'Sha256'}, 'exact input record schema')
        binding(item['Path'], item['Sha256']); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'one shared input hash')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no case-aliased input roles')
        unique[path], folded[path.casefold()] = item['Sha256'], path
    return [dict(Path=path, Sha256=digest) for path, digest in sorted(unique.items())]


def collector_facts(plan, raw, native, manifest, authority, helper):
    root = Path(plan['CollectorRoot']); result = parsed(raw[str(root / 'results.json')])
    fields = set(helper.NONCLAIMS) | {'Status', 'Scope', 'RequiredCellsSatisfied', 'InspectionCommandsExecuted', 'Error',
        'InputClosureVerified', 'OutputSealVerified', 'Commands', 'InputCopies', 'Tool', 'Profile', 'Mode', 'Linkage', 'LTO',
        'Invocation', 'InputHashes', 'InputPhysicalIdentities'}
    need(type(result) is dict and set(result) == fields, 'exact collector result schema')
    for key, value in dict(Status=helper.STATUS, Scope=helper.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        RequiredCellsSatisfied=0, InspectionCommandsExecuted=2, Error=None, InputClosureVerified=True, OutputSealVerified=True,
        **dict.fromkeys(helper.NONCLAIMS, False)).items():
        need(type(result[key]) is type(value) and result[key] == value, 'literal collector fact/' + key)
    native_root = Path(authority['Captures']['Native']['Root'])
    recipe = helper.plan(native_root, native, manifest)
    same(recipe['Tool'], plan['Tools']['objdump'], 'independent Native objdump authority')
    same(result['Tool'], recipe['Tool'], 'collector tool identity')
    expected_inputs = {
        plan['Sides']['Native']['Receipt']['Path']: plan['Sides']['Native']['Receipt']['Sha256'],
        plan['Sides']['Native']['Manifest']['Path']: plan['Sides']['Native']['Manifest']['Sha256'],
        plan['Tools']['objdump']['Path']: plan['Tools']['objdump']['Sha256'],
        plan['Machine']['Path']: plan['Machine']['Sha256'],
        plan['Sides']['Native']['Emitted']['Path']: plan['Sides']['Native']['Emitted']['Sha256'],
        str(ROOT / HELPERS['collector'][0]): HELPERS['collector'][1],
        str(ROOT / COLLECTOR_CONTRACT[0]): COLLECTOR_CONTRACT[1],
    }
    same(result['InputHashes'], expected_inputs, 'exact independently known seven collector inputs')
    same(result['InputPhysicalIdentities'], {path: authority['CollectorInputIdentities'][path] for path in expected_inputs}, 'actual collector input physical four-tuples')
    for identity in result['InputPhysicalIdentities'].values():
        need(type(identity) is list and len(identity) == 4 and all(type(value) is int for value in identity), 'literal collector physical tuple')
    expected_copies = []
    for index, (path, digest) in enumerate(sorted(expected_inputs.items(), key=lambda item: Path(item[0]))):
        if path == recipe['Tool']['Path']: continue
        target = root / ('inputs/%02d-%s' % (index, Path(path).name))
        need(sha(raw[str(target)]) == digest, 'collector retained input copy bytes')
        expected_copies.append(dict(Original=path, Captured=str(target), Sha256=digest))
    same(result['InputCopies'], expected_copies, 'six exact collector source/receipt/ELF copies')
    invocation = result['Invocation']; need(type(invocation) is dict and set(invocation) == {'Interpreter', 'Argv', 'Arguments'}, 'collector invocation schema')
    args = invocation['Arguments']
    need(type(args) is dict and set(args) == {'native_build', 'native_receipt_sha256', 'native_artifacts_sha256', 'output_dir'}, 'collector CLI fields')
    need(type(invocation['Interpreter']) is str and Path(invocation['Interpreter']).is_absolute(), 'recorded collector interpreter path only')
    need(type(args['native_build']) is str and Path(args['native_build']) == native_root
         and type(args['output_dir']) is str and Path(args['output_dir']) == root, 'collector CLI roots')
    need(args['native_receipt_sha256'] == authority['Captures']['Native']['ReceiptSha256']
         and args['native_artifacts_sha256'] == authority['Captures']['Native']['ManifestSha256'], 'collector CLI independently admitted Native descriptors')
    same(invocation['Argv'], [COLLECTOR_SCRIPT, '--native-build', args['native_build'], '--native-receipt-sha256', args['native_receipt_sha256'],
        '--native-artifacts-sha256', args['native_artifacts_sha256'], '--output-dir', args['output_dir']], 'literal retained E2 CLI argv')
    need(type(result['Commands']) is list and len(result['Commands']) == 2, 'two owned collector journals')
    dumps, journal_names = {}, set()
    for index, (expected, command) in enumerate(zip(recipe['Commands'], result['Commands'])):
        row = dict(expected, Cwd=str(root), Exit=0, TimedOut=False)
        for key, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            name = 'commands/%03d.%s' % (index, suffix); journal_names.add(name)
            row[key] = name; row[key + 'Sha256'] = sha(raw[str(root / name)])
        same(command, row, 'exact collector command/input/argv/streams')
        journal = 'commands/%03d.json' % index; journal_names.add(journal)
        same(parsed(raw[str(root / journal)]), command, 'owned individual collector journal')
        stdout, stderr = raw[str(root / row['Stdout'])], raw[str(root / row['Stderr'])]
        helper.require_dump(NS(returncode=command['Exit'], timed_out=command['TimedOut'], stdout=stdout, stderr=stderr), expected['Argv'])
        dumps[expected['Role']] = stdout
    manifest = parsed(raw[str(root / 'artifacts.json')]); need(set(manifest) == {'Artifacts'}, 'collector manifest schema')
    expected_names = {'results.json', *journal_names, *(Path(row['Captured']).relative_to(root).as_posix() for row in expected_copies)}
    need(set(manifest['Artifacts']) == expected_names, 'exact collector artifact/copy membership')
    for name, digest in manifest['Artifacts'].items(): need(sha(raw[str(root / name)]) == digest, 'all collector artifact bytes')
    return dict(Commands=copy.deepcopy(result['Commands']), InputCopies=expected_copies, Tool=copy.deepcopy(recipe['Tool']),
        Invocation=copy.deepcopy(invocation), InputFiles=7, CopiedInputs=6, InspectionCommandsExecuted=2,
        CollectorLaunchCwdBound=False, CollectorInterpreterBytesAuthenticated=False), dumps


def vector_load_binding(image, policy):
    definitions, functions, _ = policy._symbols(image)
    need('pilot_vectors' in definitions, 'defined vector object')
    vector = definitions['pilot_vectors']
    need(type(vector['section']) is int and 0 < vector['section'] < len(image.sections), 'concrete vector section')
    h = image.sections[vector['section']].header
    need(vector['kind'] == 'STT_OBJECT' and vector['binding'] == 'STB_GLOBAL' and vector['size'] == 1024
         and image.names[vector['section']] == '.isr_vector' and h.sh_type == 'SHT_PROGBITS'
         and h.sh_flags & 2 and not h.sh_flags & 4, 'allocated file-backed strong 256-word vector')
    need(type(image.loads) is list and image.loads, 'actual final load inventory')
    for load in image.loads:
        need(type(load) is dict and all(type(load.get(key)) is int and load[key] >= 0 for key in ('Vaddr', 'FileSize', 'MemorySize', 'Flags', 'Offset')), 'literal vector load fields')
    owners = [load for load in image.loads if load['Vaddr'] <= vector['value'] and vector['value'] + 1024 <= load['Vaddr'] + load['MemorySize']]
    need(len(owners) == 1, 'unique complete vector load owner'); owner = owners[0]
    offset = owner['Offset'] + vector['value'] - owner['Vaddr']
    need(owner['Flags'] & 4 and vector['value'] + 1024 <= owner['Vaddr'] + owner['FileSize']
         and offset == h.sh_offset + vector['value'] - h.sh_addr and offset + 1024 <= len(image.data), 'readable complete vector load/file coverage')
    raw = image.section_read(vector['section'], vector['value'] - h.sh_addr, 1024)
    need(image.data[offset:offset + 1024] == raw, 'vector section/load bytes agree')
    words = struct.unpack('<256I', raw)
    for index, name in ((1, 'Reset_Handler'), (11, 'SVC_Handler'), (14, 'PendSV_Handler')):
        need(words[index] == functions[name]['value'], 'strong vector target/' + name)
    need(image.elf.header.e_entry == words[1], 'same vector/ELF entry')
    return dict(VectorSha256=sha(raw), Words=256, Entry=words[1], SVC=words[11], PendSV=words[14],
        AllocatedFileBackedLoadValidated=True, CanonicalRootProtocolsValidated=False)


def inspect(plan, read, core, helpers, authority):
    raw = {}
    for item in records(plan):
        value = read(Path(item['Path']), item['Sha256'])
        need(type(value) is bytes and sha(value) == item['Sha256'], 'all original census bytes preflight before predicates')
        raw[item['Path']] = value
    native = parsed(raw[plan['Sides']['Native']['Receipt']['Path']])
    manifest = parsed(raw[plan['Sides']['Native']['Manifest']['Path']])
    selected_receipt = parsed(raw[plan['SelectedReceipt']['Path']])
    selected_manifest = parsed(raw[plan['SelectedManifest']['Path']])
    selected_name = Path(plan['SelectedFinal']['Path']).relative_to(Path(authority['Policy']['Build'])).as_posix()
    need(selected_name == 'final-supported/image.elf'
         and selected_manifest['Artifacts'].get(selected_name) == plan['SelectedFinal']['Sha256']
         and selected_receipt['FinalLink']['Path'] == plan['SelectedFinal']['Path']
         and selected_receipt['FinalLink']['Sha256'] == plan['SelectedFinal']['Sha256'], 'independent raw selected receipt/manifest final role')
    collector, dumps = collector_facts(plan, raw, native, manifest, authority, helpers['collector'])
    source = helpers['abi'].inspect_sources({name: raw[item['Path']] for name, item in plan['ProjectSources'].items()})
    need(source['RawSourceIdentitiesChecked'] is True and len(source['Sources']) == 18, 'eighteen fresh fixed source pins')
    policy, utils = helpers['policy'], helpers['utils']; grouped, cohort = {}, []
    need(len(plan['Definitions']) == 3, 'three original provider definition roles')
    for ordinal, row in enumerate(plan['Definitions']):
        role, index = ROLES[ordinal], (22, 26, 30)[ordinal]
        need(row['Role'] == role and type(row['TemplateIndex']) is int and row['TemplateIndex'] == ordinal + 3
             and type(row['CommandIndex']) is int and row['CommandIndex'] == index, 'fixed original NM role/index')
        actual = native['Sources'][ordinal + 3]
        same(row['Source'], binding(actual['Source'], actual['SourceSha256']), 'actual original source authority')
        same(row['Source'], plan['ProjectSources'][SELECTED_SOURCES[ordinal]], 'same fixed Seed original source')
        need(row['Source']['Path'] == str(Path(plan['SourceRoot']) / SELECTED_SOURCES[ordinal]), 'canonical original source root')
        same(row['Object'], binding(actual['Object'], actual['ObjectSha256']), 'actual original object authority')
        need(row['Nm']['Path'] == row['Object']['Path'] + '.nm', 'own original object NM path')
        root = Path(authority['Captures']['Native']['Root'])
        for key, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr')):
            need(row['Files'][key]['Path'] == str(root / ('command-%04d.%s' % (index, suffix))),
                 'actual root Native NM stream/journal path')
        command = parsed(raw[row['Files']['Journal']['Path']]); same(command, native['Commands'][index], 'own root Native NM journal')
        argv = [plan['Tools']['nm']['Path'], '--plugin', plan['Plugin']['Path'], '-P', '-S', '--defined-only', row['Object']['Path']]
        need(command['Argv'] == argv and command['Cwd'] == authority['Captures']['Native']['Root']
             and command['Label'] == 'inspect ' + Path(row['Object']['Path']).name + '.nm'
             and command['State'] == 'TERMINAL' and command['Status'] == 'PASS' and type(command['Exit']) is int and command['Exit'] == 0
             and command['TimedOut'] is False and command.get('Error') is None and command.get('FailurePhase') is None
             and command.get('ClosingErrors') == [] and command['StdoutCaptured'] is True and command['StderrCaptured'] is True
             and ('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []))
             and type(command['Seconds']) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0, 'exact clean original NM producer')
        stdout = raw[row['Files']['Stdout']['Path']]
        need(stdout == raw[row['Nm']['Path']] and raw[row['Files']['Stderr']['Path']] == b'', 'root producer stdout owns original object NM bytes')
        rows = utils.parse_ir_definitions(stdout); grouped[role] = rows
        cohort.append(dict(Role=role, TemplateIndex=ordinal + 3, CommandIndex=index, Source=copy.deepcopy(row['Source']),
            Object=copy.deepcopy(row['Object']), Nm=copy.deepcopy(row['Nm']), Definitions=rows))
    surface = policy.inspect_ir_definitions(grouped)
    archive, payloads = helpers['checked']._checked_archive(raw[plan['OriginalArchive']['Path']], helpers['archive'].archive_records)
    need([row['Name'] for row in archive['Members']] == list(MEMBERS) and len(plan['OriginalObjects']) == 6, 'six actual original archive roles')
    for index, item in enumerate(plan['OriginalObjects']):
        same(item, binding(native['Sources'][index]['Object'], native['Sources'][index]['ObjectSha256']), 'independent original archive object')
        need(payloads[index] == raw[item['Path']], 'raw archive payload equals actual original object')
    for index, row in enumerate(plan['Definitions']): same(row['Object'], plan['OriginalObjects'][index + 3], 'original definition/archive payload join')
    need(plan['SelectedFinal']['Sha256'] == plan['Sides']['Native']['Emitted']['Sha256']
         and raw[plan['SelectedFinal']['Path']] == raw[plan['Sides']['Native']['Emitted']['Path']], 'required own selected/original emitted final byte equality')
    machine = core._ELF(Path(plan['Machine']['Path']), 'ET_REL')
    final = core._ELF(Path(plan['Sides']['Native']['Emitted']['Path']), 'ET_EXEC')
    need(machine.data == raw[plan['Machine']['Path']] and machine.final is False
         and final.data == raw[plan['Sides']['Native']['Emitted']['Path']] and final.final is True, 'reader consumes exact original images')
    lower = policy.inspect_lowered(machine, core, dumps['Machine'], surface, whole_image=True)
    final_proof = policy.inspect_final(final, core, dumps['Final'], surface)
    vector = vector_load_binding(final, policy)
    same({key: final_proof['FinalRootVectorBindings'][key] for key in ('VectorSha256', 'Words', 'Entry', 'SVC', 'PendSV', 'CanonicalRootProtocolsValidated')},
         {key: vector[key] for key in ('VectorSha256', 'Words', 'Entry', 'SVC', 'PendSV', 'CanonicalRootProtocolsValidated')}, 'generic and additional vector bindings agree')
    twins = {}
    for side in ('Native', 'Reference'):
        rows = plan['Sides'][side]
        proof = core.compare_load_images(Path(rows['Ordinary']['Path']), Path(rows['Emitted']['Path']))
        report = parsed(raw[rows['Receipt']['Path']])
        need(proof['Identical'] is True, 'fresh own-side original load twins')
        same(proof, report['TwinLoadImages'], 'own-side admitted twin metadata')
        same(proof, parsed(raw[rows['LoadImages']['Path']]), 'own-side saved load-image record')
        twins[side] = proof
    selected = core.compare_load_images(Path(plan['Sides']['Native']['Emitted']['Path']), Path(plan['SelectedFinal']['Path']))
    need(selected['Identical'] is True, 'fresh selected/original emitted load images')
    same(selected, twins['Native'], 'same emitted selected bytes and original own-side load geometry')
    counts = dict(InputFilesRead=len(records(plan)), MachineFunctions=lower['FunctionsAudited'], FinalFunctions=final_proof['FunctionsAudited'],
        MachineReferenceRows=len(lower['References']), FinalReferenceRows=len(final_proof['References']),
        MachineInstructionBytes=lower['ExecutableInstructionBytes'], FinalInstructionBytes=final_proof['ExecutableInstructionBytes'],
        MachineMappedDataBytes=lower['ExecutableMappedDataBytes'], FinalMappedDataBytes=final_proof['ExecutableMappedDataBytes'])
    return dict(Scope=SCOPE, SourceInspection=source, SourceCohort=cohort, DefinitionSurface=surface, OriginalArchive=archive,
        Collector=collector, OriginalMachine=lower, OriginalFinal=final_proof, VectorLoadBinding=vector, OwnSideTwins=twins,
        SelectedEmittedLoadImages=selected, OriginalEmittedFinal=copy.deepcopy(plan['Sides']['Native']['Emitted']),
        SelectedFinal=copy.deepcopy(plan['SelectedFinal']), SameEmittedFinalBytes=True, ActualCounts=counts,
        RequiredCellsSatisfied=0, **dict.fromkeys(NOCLAIMS, False))


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and Path(__file__).read_bytes() == own, 'exact executed original census source')
    output_path, output_pin = HERE / OUTPUT_SOURCE[0], OUTPUT_SOURCE[1]
    need(re.fullmatch('[A-F0-9]{64}', output_pin) is not None, 'reviewed safe output guard pin required before CLI admission')
    guard_raw = output_path.read_bytes(); need(sha(guard_raw) == output_pin, 'pinned independent safe output guard')
    guard = load('original_census_safe_output', output_path, guard_raw)
    need(callable(getattr(guard, 'OwnedOutput', None)), 'reviewed OwnedOutput interface')
    path = HERE / 'final_replay.py'; raw = path.read_bytes(); need(sha(raw) == BASE_SHA, 'single pinned complete final admission constructor')
    replay = load('original_census_final_admission', path, raw)
    suite, modules, _, _, policy, captures, selected_roles = replay.prepare(args)
    sources = {Path(__file__).resolve(): own, HERE / 'ORIGINAL_CENSUS_CONTRACT.md': (HERE / 'ORIGINAL_CENSUS_CONTRACT.md').read_bytes(), output_path: guard_raw}
    contract_path = HERE / OUTPUT_CONTRACT[0]
    sources[contract_path] = suite.watch.read(contract_path, OUTPUT_CONTRACT[1])
    for relative, pin in (*HELPERS.values(), COLLECTOR_CONTRACT): sources[ROOT / relative] = suite.watch.read(ROOT / relative, pin)
    for path, value in sources.items():
        need(suite.watch.read(path, sha(value)) == value, 'executed/enrolled census source equality')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == value, 'no source buffer substitution')
        suite.admitted.buffers[path] = value
    api = suite.admitted.replay_api
    descriptor = dict(Build=str(api.checked_path(args.dumps_build, directory=True)), ReceiptSha256=api.digest(args.dumps_receipt_sha256),
                      ArtifactsSha256=api.digest(args.dumps_artifacts_sha256))
    # Tree-only admission preserves the collector's actual schema (no invented closing count).
    collector = api.Admission(suite.admitted.outer_watch).bundle(descriptor, inventory=True)
    for root in (suite.output, policy['Root'], *(Path(row['Root']) for row in captures.values())):
        need(not collector['Root'].is_relative_to(root) and not root.is_relative_to(collector['Root']), 'collector disjoint from all authority/output roots')
    for path, digest in collector['Result']['InputHashes'].items(): suite.watch.read(Path(path), digest)
    for path, digest in tuple(suite.admitted.outer_watch.hashes.items()): suite.watch.read(path, digest)
    groups = {side: dict(row, Root=Path(row['Root']), Artifacts=suite.admitted.groups[side]['Artifacts']) for side, row in captures.items()}
    source_root = str(suite.base / 'source')
    project = {name[len('source/'):]: binding(str(suite.base / name), digest)
               for name, digest in suite.bundle['Artifacts'].items() if name.startswith('source/')}
    plan = inputs(groups, policy, selected_roles['Native']['Final'], project, source_root, collector)
    authority = dict(Captures=copy.deepcopy({side: {key: str(value) if key == 'Root' else value
        for key, value in row.items() if key not in ('Result', 'Artifacts')} for side, row in groups.items()}),
        Policy=copy.deepcopy(policy['Descriptor']), Collector=copy.deepcopy(descriptor), SourceRoot=source_root,
        CollectorInputIdentities={path: list(suite.admitted.outer_watch.identities[Path(path)]) for path in collector['Result']['InputHashes']})
    records(plan); suite.admitted.close()
    return replay, suite, modules, policy, groups, collector, plan, authority, guard.OwnedOutput


def literals():
    return dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive',
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        OriginalIRProviders=3, OriginalIRFunctions=29, OriginalIRCohortObjects=2, FixedSourcePins=18, CensusImages=2,
        OwnSideTwinComparisons=2, SelectedEmittedComparisons=1, CollectorCommandsAuthenticated=2,
        **dict.fromkeys(NOCLAIMS, False), **dict.fromkeys(PHASES, True))


def require_report(report, expected, authority):
    fixed = literals(); need(type(report) is dict and set(report) == set(fixed) | set(EVIDENCE), 'exact original census terminal schema')
    for key, value in fixed.items(): need(type(report[key]) is type(value) and report[key] == value, 'literal census terminal/' + key)
    for key in EVIDENCE: same(report[key], expected[key], 'detached independently produced census evidence/' + key)
    same(report['Authority'], authority, 'independent census authority')
    facts, plan = report['CensusFacts'], report['CensusInputs']
    need(facts['Scope'] == SCOPE and facts['SameEmittedFinalBytes'] is True
         and type(facts['RequiredCellsSatisfied']) is int and facts['RequiredCellsSatisfied'] == 0
         and all(facts[key] is False for key in NOCLAIMS), 'bounded outer census interpretation')
    same(facts['OriginalEmittedFinal'], plan['Sides']['Native']['Emitted'], 'actual original emitted role')
    same(facts['SelectedFinal'], plan['SelectedFinal'], 'actual selected emitted role')
    need(facts['OriginalEmittedFinal']['Sha256'] == facts['SelectedFinal']['Sha256'], 'same emitted final hash')
    need([row['Role'] for row in facts['SourceCohort']] == list(ROLES), 'ordered original IR roles')
    for row, inputs_row in zip(facts['SourceCohort'], plan['Definitions']):
        for key in ('Role', 'TemplateIndex', 'CommandIndex', 'Source', 'Object', 'Nm'): same(row[key], inputs_row[key], 'original IR role/input join')
    for proof, image, dump_index in ((facts['OriginalMachine'], plan['Machine'], 0), (facts['OriginalFinal'], plan['Sides']['Native']['Emitted'], 1)):
        need(proof['ObjectSha256'] == image['Sha256'] and proof['CompleteExecutableCensus'] is True
             and proof['ForbiddenDependenciesAbsent'] is True and proof['RecognizedForbiddenFormsAbsent'] is True
             and proof['FullInstructionSemantics'] is False and proof['OriginalTranslationUnitOwnership'] is False, 'unchanged bounded whole-image census')
        need(proof['DisassemblySha256'] == facts['Collector']['Commands'][dump_index]['StdoutSha256'], 'owned census dump hash')
        same(proof['DefinitionSurface'], facts['DefinitionSurface'], 'same fresh original definition surface')
    for name, value in facts['ActualCounts'].items(): need(type(value) is int and value >= 0, 'actual nonnegative census count/' + name)
    need(facts['ActualCounts']['InputFilesRead'] == len(records(plan)), 'actual complete input count')
    hashes, identities = report['InputHashes'], report['InputPhysicalIdentities']
    need(set(hashes) == set(identities) and type(report['ClosingFilesVerified']) is int
         and report['ClosingFilesVerified'] == len(hashes), 'complete physical/hash closure count')
    for path, digest in hashes.items():
        binding(path, digest)
        identity = identities[path]
        need(type(identity) is list and len(identity) == 4
             and all(type(value) is int and value >= 0 for value in identity)
             and identity[2] >= 1, 'literal closed physical input identity')
    inventory = records(plan); excluded = {row['Path'] for row in plan['Tools'].values()}
    wanted = [row for row in inventory if row['Path'] not in excluded]
    need(len(report['InputCopies']) == len(wanted), 'complete non-executable census copies')
    for row, item in zip(report['InputCopies'], wanted): same(binding(row['Original'], row['Sha256']), item, 'ordered census input copies')
    for item in inventory: need(hashes.get(item['Path']) == item['Sha256'], 'census evidence belongs to input closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    replay, suite, modules, policy, captures, collector, plan, authority, safe_output = prepare(args)
    output = safe_output(suite.output, suite.api, phases=PHASES); report = dict(literals(), Status='FAIL'); report.update(dict.fromkeys(PHASES, False))
    try:
        sources = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name); output.put(name, raw)
            sources.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        paths, copies = [], []; excluded = {row['Path'] for row in plan['Tools'].values()}
        for index, item in enumerate(records(plan)):
            path = Path(item['Path']); raw = suite.watch.read(path, item['Sha256'])
            need(type(raw) is bytes and sha(raw) == item['Sha256'], 'all actual census input bytes preflight')
            if path in suite.admitted.buffers: need(raw == suite.admitted.buffers[path], 'same already-enrolled source bytes')
            else: paths.append(path)
            if str(path) not in excluded:
                name = 'census-inputs/%04d-%s' % (index, path.name); output.put(name, raw)
                copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=item['Sha256']))
        with modules['links'].immutable_reader(suite, paths) as (core, graph), patch.object(Path, 'read_text', replay.immutable_text):
            helpers = {name: graph.load('original_census_' + name, ROOT / relative)
                       for name, (relative, _) in HELPERS.items() if name not in ('ordinary', 'cm0')}
            facts = inspect(plan, suite.watch.read, core, helpers, authority)
            readers = copy.deepcopy(graph.executed)
        suite.admitted.close()
        replay.require_physical_closure(policy['Result'], suite.watch)
        for group in captures.values(): replay.require_physical_closure(group['Result'], suite.watch)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'actual census hash/physical closure')
        evidence = dict(Authority=copy.deepcopy(authority), CensusInputs=copy.deepcopy(plan), CensusFacts=facts,
            InputCopies=copies, CapturedSourceBuffers=sources, ExecutedReaderBuffers=readers, Invocation=copy.deepcopy(invoked),
            InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())}, ClosingFilesVerified=len(hashes))
        expected = copy.deepcopy(evidence); report.update(copy.deepcopy(evidence)); report.update(literals())
        require_report(report, expected, authority); output.seal(report); suite.admitted.close(); output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'callback has no verdict authority')
            suite.admitted.close(); output.verify()
        require_report(report, expected, authority)
    except BaseException as error:
        report.update(dict.fromkeys(PHASES, False)); output.revoke(report, error); raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
                 'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory', 'inventory-receipt-sha256',
                 'inventory-artifacts-sha256', 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256',
                 'dumps-build', 'dumps-receipt-sha256', 'dumps-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('original census cannot execute native tools')), \
                patch('os.system', side_effect=AssertionError('original census cannot execute shell commands')):
            run(parser.parse_args(argv), completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                SameEmittedFinalBytes=row['SameEmittedFinalBytes'], RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr); return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve(); return load('original_census_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
