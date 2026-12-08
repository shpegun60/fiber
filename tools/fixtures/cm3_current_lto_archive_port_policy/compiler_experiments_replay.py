"""Join fresh predicates over one admitted retained compiler-experiment corpus."""
import argparse
import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE_SHA = '009A1FE8602BD32AAD81E57F36247251343BF286876D81B4989294AB9CF0DA53'
LEAVES = {
    'workers': ('worker_chains.py', '8676C261DCFFF35BC3E6858899068C4B214716C3DC5FBB04124661F74DBE7C9A'),
    'effects': ('lowering_effects.py', 'C64ACB654E3DDD14B509AE1448B94A8F9CA0D4831D7B2B3C0FCF1B1B50E0094E'),
    'selected': ('selected_experiments.py', '09C84D2AE29420811B63399E0690AB3C86A54FA953672F4BAAA8FB30C8BEA5EB'),
    'selected_compile': ('selected_compile_facts.py', 'DDBCECB9B559F953CB1D19B13F022CEBCE840821EFC9439821DA4C928AEAECE2'),
    'declarations': ('declarations_replay.py', '4D9A9DC63F49516E48F7FE2FD277058D55DE6BD023776FC1A8D7160759952D78'),
    'final_worker': ('final_worker_facts.py', '8616BAE5C48A8F7EF4CA9A1842A3DB8225B8D84AA73079C8903D526458A1661C'),
    'auxiliary': ('auxiliary_inputs.py', '923126FA03CFBB7AD494164495ED41FD930E1F2BF7D5CAE9734FDB4E3ECEB05D'),
    'final': ('final.py', '15AC0BAF7F66954F201CEE9E58F5F2440DC3E094DAA3D4DDE4E49E928825129F'),
    'final_bindings': ('final_bindings.py', 'DB305BB2679A6FCEDF94C94EEAB994DD30F417BA4353DDFCDF388E677DBD67E4'),
    'final_isolation': ('final_isolation.py', 'DF1A20EF8BCD2D205DDC005DE110B020DF68A342E0B8AF89E5FFCC340A05906A'),
    'final_thread': ('final_thread_placement.py', '2B18978385BE841B4ACEB73BF3F8522A718866455B525C005B9A92E87368E277'),
    'final_common_effects': ('final_common_effects.py', 'BACEF2D40D8BBBB43639CE1AAA27A221D2C34CC2E4319EEAE4C8B8D740B91D5E'),
    'control_facts': ('selected_control_facts.py', '487B5D9BF92E5D73CD63200E14F666482572101E592D434C8D158484EB1A289E'),
    'private_writes': ('private_writes.py', '73FFD4989942989F3338C5B3E44D99E61483BB483C7E345840030A4B358631B9'),
    'final_controls': ('final_controls.py', '315B570F2B5F2F211F9D913A53CE5E98DF57FA136187D3A512F5A79448FA3738'),
}
IMAGE_REPLAYS = {
    'binding_replay': ('bindings_replay.py', '98D11A148C252BE53BCD93C09310BC159A8BCB283C1445A5BFB532A47D64B1A5'),
    'isolation_replay': ('isolation_replay.py', '08FAF95AD6F59C49F33295525024D9ACD67F733674198727CBF4AC4564D7A440'),
    'effect_replay': ('effects_replay.py', '9243177E4AE9AD004409F07B0062B3C0BA4E6336462D70D5DB3C601D97AC61C0'),
}
IMAGE_CONTRACTS = (
    ('FINAL_BINDINGS_CONTRACT.md', '27951716901D5D8F38FB611ED4EF4C6E310FBF74FF4ABEAACE804D896410E136'),
    ('FINAL_ISOLATION_CONTRACT.md', 'DF946359645F078C0F88CE2CCF98B05FE970159B86F2908CF01D88789BE8283D'),
    ('FINAL_THREAD_PLACEMENT_CONTRACT.md', 'F35CA3508580B2F431D3467CE757F02678A1771806E033E36889B00477295134'),
    ('FINAL_COMMON_EFFECTS_CONTRACT.md', 'CFCDBE1037B98DBDDCCC3B0A6AA62CF821806DE81E5BC51E4482E85C98B2D689'),
    ('EFFECTS_REPLAY_CONTRACT.md', '607E592500B80D1ACE299D3081A236DA31C85C4CA2AACB8CA12CF83EA5D32B96'),
)
AUXILIARY_HELPERS = {
    'auxiliary_census': ('tools/fixtures/cm3_current_lto_archive_port_policy/original_census.py', '008329C92089B05239E0ADBC8C90B5C87098F6879CE4859D3F1CEBC84F3E1FE8'),
    'auxiliary_collector': ('tools/fixtures/cm3_current_lto_archive_port_policy/census_dumps.py', '930FC0C5809D3FD566407097F5AED26D0474CFBAE3FBED8AB3E45DC71E48B663'),
    'auxiliary_selected': ('tools/fixtures/cm3_current_lto_archive_port_policy/selected_link_controls.py', 'E2C3BCA8A0C1C11B3488D1D9D955AE92A9F48732EC31EE0B4673939F004C8E84'),
}
AUXILIARY_CONTRACTS = (
    ('AUXILIARY_INPUTS_CONTRACT.md', '74CF89194A0C446B6E0174E6058F8A19831BAB7ECC66CD9A819B471680E64987'),
    ('ORIGINAL_CENSUS_CONTRACT.md', 'F2CB7BF27F2768403DB6C57A718B495B4DFBD3081E041B91F8A3CDC2FBCB111F'),
    ('CENSUS_DUMPS_CONTRACT.md', '42B9110731DF0874C5531D02BEF6B0FD245288CB61B75340D51E6EC0C8CFBA23'),
    ('SELECTED_LINK_CONTROLS_CONTRACT.md', '4D387A389B64510995AD982ACF3337F672757C2CB3DF52B7FCDBFF9C60D97F0D'),
)
FINAL_WORKER_CONTRACT = ('FINAL_WORKER_FACTS_CONTRACT.md', 'C48861C14B9891760C7555DDEF24819DF2F9EB5FE8D7A145EC3AE4DC6881BDA1')
FINAL_CONTRACT = ('FINAL_REPLAY_CONTRACT.md', '72D66B543691F146B542312F695B3334D1BD5E84634EB485987B39264169AC20')
CONTROL_FACTS_CONTRACT = ('SELECTED_CONTROL_FACTS_CONTRACT.md', '830861E80FBF9EC8D077731FC0F014CB80F7F709152A60A27EE3FE2FF8D74887')
PRIVATE_WRITES_CONTRACT = ('PRIVATE_WRITES_CONTRACT.md', '40A83DAB9B698C161A9051C71B079D5CB513A8CC70AE1F518A73E917E7F8885A')
POLICY_LEDGER = ('tools/fixtures/cm3_final_join/POLICY_DIFFERENCES.md',
                 '778B098F80EAE5EE641B323B4F8D60441C2F725921B506AEDA90B487D3EB5019')
SELECTED_CONTRACT = ('SELECTED_EXPERIMENTS_CONTRACT.md', 'F6D9BC442706AF2D22F033CB8171E2E88901AAC7BA3BA6EA15D97AD26D26D413')
SELECTED_COMPILE_CONTRACT = ('SELECTED_COMPILE_FACTS_CONTRACT.md', 'DD708D46BE7915A96EA4BEFEA12B9A911CEBF9C4FAF96C1AF649714485536BC9')
OUTPUT = ('providers_replay.py', 'EF56A5C6DE912158220018F4D4C685FF35711D191AB74C3964858E15ACC23A7A')
PROVENANCE_CONTRACTS = (
    ('DECLARATIONS_REPLAY_CONTRACT.md', 'FE6C62F9E261C73E9998A770958F6DA42F7E06ADFBE45803547E6F1E061D8DF8'),
    ('PROVIDERS_REPLAY_CONTRACT.md', 'FC769DED1B41D441A4C77D22838C65DC148AC4587BA37CD363C3E0B64C099748'),
)
SELECTED_HELPERS = {
    'selected_utils': ('tools/fixtures/cm3_lto_port_policy/runner.py', 'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'selected_policy': ('tools/fixtures/cm3_lto_port_policy/policy.py', '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'selected_imports': ('tools/fixtures/cm3_current_lto_archive_links/controls.py', '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
}
RUNNER = ('tools/fixtures/cm3_lto_attributes/runner.py',
          '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A')
GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic', 'stress-protected', 'stress-unprotected')
COMMON = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c')
SOURCE_PATHS = COMMON + ('context/context_api_decl.h', 'context/context_runtime_port_abi.h',
                        'context/context_runtime_state.h', 'context/context_panic.h', 'tools/runtime_sources.json')
ORIGINAL_SCOPE = 'CM3_O2_LTO_ORIGINAL_ARCHIVE_BINDING_TWINS_AND_CANONICAL_PAIR_ONLY'
ORIGINAL_NONCLAIMS = ('Qualification', 'FullABIProof', 'OriginalTranslationUnitOwnership',
    'SourceToMachineSemanticProof', 'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
ORIGINAL_INSPECTIONS = (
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
CATALOG = (tuple(('Isolation', 'isolated', i) for i in range(3))
           + tuple(('Attributes', 'positive', i) for i in range(3))
           + (('Attributes', 'mutant-engine', 0), ('Attributes', 'mutant-state', 1),
              ('Attributes', 'mutant-panic', 2), ('Attributes', 'stress-protected', 0),
              ('Attributes', 'stress-unprotected', 0)))
SUFFIXES = ('', '.ltrans_args', '.ltrans0.ltrans_args', '.wpa.args.0',
            '.ltrans0.ltrans.args.0', '.ltrans.out', '.ltrans0.o', '.ltrans0.ltrans.o', '.ltrans0.ltrans.s')
PASS = 'CURRENT-CM3-RETAINED-COMPILER-EXPERIMENT-FACTS-JOINED-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_RETAINED_COMPILER_EXPERIMENT_FACTS_JOIN_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'CompilerExperimentsComposed',
    'FullCompilerComposition', 'SelectedFinalEffectsProven',
    'FreshCompilerExecuted', 'OsProcessTraceVerified',
    'IRSemanticsProved', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'ResolutionFileSemantics', 'WrapperExecutionProved', 'FullAttributeEquivalence', 'TransitiveProtection',
    'FullABIProof', 'FinalReferenceParity', 'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('RetainedCompilerExperimentFactsJoined', 'CompileFactsRecomputed', 'WorkerChainsRecomputed',
          'RetainedMachineEffectsRecomputed', 'SourceFactsRecomputed', 'SelectedExperimentFactsJoined',
          'SelectedWorkerChainsRecomputed', 'SelectedMachineEffectsRecomputed', 'SelectedCompileFactsJoined',
          'SelectedDependenciesRecomputed', 'SelectedSlimIRRecomputed', 'SelectedIRImportListsRecomputed',
          'DeclarationFactsJoined', 'SelectedProviderProvenanceJoined',
          'SelectedFinalWorkerChainRecomputed', 'SelectedFinalWorkerInputsJoined',
          'AuxiliaryCorpusAuthenticated',
          'OriginalImageCensusRecomputed', 'OriginalImageCensusJoined',
          'SelectedFinalImageInspected', 'SelectedFinalCanonicalRootsRecomputed', 'SelectedFinalCanonicalRootsJoined',
          'SelectedRuntimeBindingsRecomputed', 'SelectedSlotIsolationRecomputed',
          'SelectedThreadPlacementJoined', 'SelectedImageFactsJoined',
          'SelectedWholeImageCensusesRecomputed', 'SelectedCommonBodyEffectsRecomputed', 'SelectedCommonOriginsJoined',
          'OriginalRuntimeBindingsRecomputed', 'OriginalCanonicalRootsRecomputed',
          'OriginalInspectionProducersRecomputed', 'OriginalImageFactsJoined',
          'SelectedLinkControlSourcesRecomputed', 'SelectedLinkControlDependenciesRecomputed',
          'SelectedLinkControlSlimIRRecomputed', 'SelectedLinkControlSymbolsRecomputed',
          'SelectedLinkControlDiagnosticsRecomputed', 'SelectedLinkControlFactsJoined',
          'FreshNegativeControlsExecuted', 'PrivateTransportControlsRecomputed',
          'PrivateCanonicalControlsRecomputed', 'PrivateControlFilesClosed', 'PrivateControlFactsJoined',
          'InputClosureVerified', 'OutputSealVerified')
EVIDENCE = ('ExperimentAdmission', 'CompileInputs', 'WorkerInputs', 'EffectInputs', 'CompileFacts',
            'WorkerChains', 'LoweringEffects', 'CompositionJoin', 'InputCopies', 'ToolAuthority',
            'SelectedInputs', 'SelectedExperiments', 'SelectedJoin', 'SelectedCompileInputs', 'SelectedCompileFacts',
            'SelectedCompileJoin', 'ExecutedReaderBuffers', 'Invocation')
EVIDENCE += ('ProvenanceInputs', 'DeclarationFacts', 'ProviderFacts', 'ProvenanceJoin')
EVIDENCE += ('FinalWorkerInputs', 'FinalWorkerFacts', 'FinalWorkerJoin')
EVIDENCE += ('AuxiliaryInputs', 'AuxiliaryFacts', 'AuxiliaryJoin')
EVIDENCE += ('OriginalCensusFacts', 'OriginalCensusJoin')
EVIDENCE += ('SelectedFinalInputs', 'SelectedFinalFacts', 'SelectedFinalJoin')
EVIDENCE += ('SelectedImageInputs', 'SelectedImageFacts', 'SelectedImageJoin')
EVIDENCE += ('OriginalImageInputs', 'OriginalImageFacts', 'OriginalImageJoin')
EVIDENCE += ('SelectedControlInputs', 'SelectedControlFacts', 'SelectedControlJoin')
EVIDENCE += ('PrivateControls', 'PrivateControlFiles', 'PrivateControlJoin')


def need(value, message):
    if not value: raise ValueError('cm3-compiler-experiment-composition: ' + message)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, message):
    need(encoded(actual) == encoded(expected), message)


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module; module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def binding(item):
    need(type(item) is dict and set(item) == {'Path', 'Sha256'}, 'exact input binding fields')
    need(type(item['Path']) is str and Path(item['Path']).is_absolute()
         and str(Path(item['Path'])) == item['Path']
         and not any(part in ('.', '..') for part in Path(item['Path']).parts), 'canonical absolute input path')
    need(type(item['Sha256']) is str and re.fullmatch('[A-F0-9]{64}', item['Sha256']) is not None,
         'uppercase input SHA256')
    return item


def worker_records(plan):
    rows = [plan[key] for key in ('Specs', 'OriginalSpecs', 'DumpSpecs')]
    rows += list(plan['Workers'].values())
    for row in plan['Plans']: rows += row['Inputs'] + row['Files'] + list(row['Streams'].values())
    return rows


def provenance_records(inputs, leaves):
    return leaves['providers'].input_union(inputs['Declaration'], inputs['Provider'], leaves['declarations'])


def composition_tools(selected, provenance):
    tools = copy.deepcopy(selected_tools(selected))
    provider_tools = provenance['Provider']['Tools']
    need(set(provider_tools) == {'gcc', 'readelf', 'nm', 'ar'}, 'exact provider executable roles')
    for name in ('gcc', 'readelf', 'nm'):
        same(provider_tools[name], tools[name], 'shared independently admitted provider tool/' + name)
    tools['ar'] = copy.deepcopy(binding(provider_tools['ar']))
    need(len({item['Path'].casefold() for item in tools.values()}) == 8, 'eight distinct composition tools')
    return tools


def selected_control_helper_catalog(leaves):
    return {'control_' + name: row for name, row in leaves['control_facts'].HELPERS.items()}


def selected_control_inputs(auxiliary, provenance, selected, native, bind, leaves):
    tools = composition_tools(selected, provenance)
    same(native['Sources'], provenance['Provider']['NativeSources'], 'same independently captured control Native9 templates')
    need(native['CapturedCompiler'] == tools['gcc']['Path'], 'independently captured control compiler')
    for name, item in tools.items():
        need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent Native control tool hash/' + name)
    for name in ('lto1', 'as'):
        same(native['ResolvedWorkers'][name], tools[name], 'same independently captured control worker/' + name)
    linker = binding(native['ResolvedWorkers']['ld'])
    need(native['InputHashes'].get(linker['Path']) == linker['Sha256'], 'independent Native control linker hash')
    return leaves['control_facts'].inputs(auxiliary, provenance['Provider'], tools, linker, bind)


def join_selected_controls(plan, facts, auxiliary, provenance, selected, original_images, original_facts, leaves):
    captures = original_image_metadata(original_images, original_facts['Metadata'], leaves)
    expected = selected_control_inputs(auxiliary, provenance, selected, captures['Native']['Result'],
        lambda p, h: binding(dict(Path=p, Sha256=h)), leaves)
    same(plan, expected, 'same independently rederived terminal selected control plan')
    return leaves['control_facts'].require_facts(plan, facts)


def input_union(compiles, workers, effects, compile_leaf, selected=None, selected_compile=None,
                provenance=None, leaves=None, final_worker=None, auxiliary=None, selected_final=None, selected_image=None,
                original_images=None, selected_controls=None):
    records = list(compile_leaf.records(compiles)) + worker_records(workers)
    records += [row[role] for row in effects for role in ('Object', 'Worker')]
    if selected is not None: records += selected['Files']
    if selected_compile is not None: records += selected_compile['Files']
    if provenance is not None:
        need(leaves is not None, 'authenticated provenance planners')
        records += provenance_records(provenance, leaves)
    if final_worker is not None:
        need(leaves is not None, 'authenticated final worker planner')
        records += leaves['final_worker'].records(final_worker)
    if auxiliary is not None:
        need(leaves is not None, 'authenticated auxiliary planners')
        records += leaves['auxiliary'].records(auxiliary, census=leaves['census'])
    if selected_final is not None: records += selected_final_records(selected_final)
    if selected_image is not None: records += selected_image_records(selected_image)
    if original_images is not None: records += original_image_records(original_images)
    if selected_controls is not None:
        need(leaves is not None, 'authenticated selected control planner')
        records += leaves['control_facts'].records(selected_controls)
    unique, folded = {}, {}
    for item in records:
        binding(item); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'one hash per shared input')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no case-aliased input roles')
        unique[path] = item['Sha256']; folded[path.casefold()] = path
    return [dict(Path=path, Sha256=digest) for path, digest in sorted(unique.items())]


def reader_paths(records, buffers):
    paths = []
    for item in records:
        path = Path(item['Path'])
        if path in buffers:
            need(sha(buffers[path]) == item['Sha256'], 'identical already-enrolled source bytes')
        else: paths.append(path)
    return paths


def selected_machines(plan):
    return [dict(Object=row['Saved'][''], Worker=row['Saved']['.ltrans0.ltrans.o']) for row in plan['Plans']]


def selected_tools(plan):
    return dict(gcc=plan['Compiler'], **plan['Tools'], **plan['Workers'], plugin=plan['Plugin'])


def distinct_effect_files(plans, admitted_hashes, checked_path, read, selected=None):
    identities, names = set(), set()
    rows = list(plans) + ([] if selected is None else selected_machines(selected))
    for row in rows:
        for role in ('Object', 'Worker'):
            item = binding(row[role]); path = checked_path(item['Path'])
            need(str(path) == item['Path'] and admitted_hashes.get(path) == item['Sha256'],
                 'independently admitted actual effect role')
            need(sha(read(path, item['Sha256'])) == item['Sha256'], 'actual effect byte hash')
            info = path.stat(); identities.add((info.st_dev, info.st_ino)); names.add(str(path).casefold())
    need(len(names) == len(identities) == (12 if selected is None else 18), 'distinct physical effect files')


def copy_inputs(records, tools, read, output):
    excluded = {binding(item)['Path'] for item in tools.values()}
    need(len(excluded) == len(tools) and len(excluded) in (4, 7, 8), 'distinct independently bound tool paths')
    copies = []
    for index, item in enumerate(records):
        raw = read(Path(item['Path']), item['Sha256'])
        need(type(raw) is bytes and sha(raw) == item['Sha256'], 'complete union byte preflight')
        if item['Path'] in excluded: continue
        name = 'experiment-inputs/%04d-%s' % (index, Path(item['Path']).name)
        output.put(name, raw)
        copies.append(dict(Original=item['Path'], Captured=str(output.path / name), Sha256=item['Sha256']))
    return copies


def proof_shape(proof, counts, phases, nonclaims):
    need(type(proof) is dict, 'fresh leaf proof mapping')
    for name, value in counts.items():
        need(type(proof.get(name)) is int and proof[name] == value, 'literal fresh count/' + name)
    need(all(proof.get(name) is True for name in phases) and proof.get('UnresolvedAttribution') == []
         and all(proof.get(name) is False for name in nonclaims), 'fresh bounded leaf phases/nonclaims')


def compile_key(row):
    need(type(row['TemplateIndex']) is int, 'literal compile key index')
    return row['Experiment'], row['Group'], row['TemplateIndex']


def join_facts(c, w, e, compiled, chains, effects, tools, roles, facts, leaves):
    """Join fresh input/output facts; this does not prove IR or compiler semantics."""
    proof_shape(compiled, dict(Compilations=11, DependencyFiles=22, ReadelfInspections=11,
        PrivateSourceGroups=5, RequiredCellsSatisfied=0), ('FreshDependencyMembershipRecomputed',
        'CompileFlagsRecomputed', 'PrivateSourceCopiesReproduced', 'SlimIRStructureRecomputed'), leaves['compile'].NONCLAIMS)
    proof_shape(chains, dict(WorkerChains=6, WorkerInvocations=12, AssemblerInvocations=6, RequiredCellsSatisfied=0),
        ('FreshWorkerOptionsRecomputed', 'CompilerReportedExecutionRecomputed', 'SpecsAdaptationRecomputed'), leaves['workers'].NONCLAIMS)
    proof_shape(effects, dict(MachineCount=12, CleanPredicateRejects=8, RequiredCellsSatisfied=0),
        ('FreshEffectsRecomputed',), leaves['effects'].NONCLAIMS)
    same([compile_key(row) for row in c['Plans']], CATALOG, 'fixed eleven input compile keys')
    same([compile_key(row) for row in compiled['Results']], CATALOG, 'fixed eleven fresh compile keys')
    need(set(tools) == {'gcc', 'readelf', 'lto1', 'as'}, 'exact independent tool catalog')
    for item in tools.values(): binding(item)
    same(c['Tools'], {name: tools[name] for name in ('gcc', 'readelf')}, 'compile tool authority join')
    same(w['Workers'], {name: tools[name] for name in ('lto1', 'as')}, 'worker tool authority join')
    need(type(roles) is dict and set(roles) == set(SOURCE_PATHS), 'exact fresh eight source roles')
    same(facts['SourcePaths'], SOURCE_PATHS, 'fresh source predicate catalog')
    seed = Path(c['SeedRoot'])
    need(c['CmsisRoot'] == str(seed.parent / 'cmsis'), 'actual seed-derived CMSIS root')
    for name in SOURCE_PATHS:
        binding(roles[name]); same(c['BaselineSources'][name], roles[name], 'baseline/source role join/' + name)
        need(roles[name]['Path'] == str(seed / name) and roles[name]['Sha256'] == facts['SourceHashes'][name],
             'fresh canonical source path/hash/' + name)
    by_key = {}
    for plan, proof in zip(c['Plans'], compiled['Results']):
        key = compile_key(plan); by_key[key] = proof
        for name in ('Source', 'Object', 'CompileFlags'):
            same(proof[name], plan[name], 'fresh compile plan/result join/' + name)
        binding(proof['Source']); binding(proof['Object'])
        same(proof['DiscoveryDependencies'], plan['Dependencies'], 'fresh discovery inventory join')
        same(proof['CompileDependencies'], plan['Dependencies'], 'fresh compile inventory join')
        need(proof['SlimIR']['ObjectSha256'] == proof['Object']['Sha256']
             and proof['PrivateSourcesReproduced'] is bool(plan['PrivateSources']), 'fresh slim/private compile join')
        if key[1] in ('isolated', 'positive'):
            same(proof['Source'], roles[COMMON[key[2]]], 'positive common source identity')
    for rows in (w['Plans'], e, chains['Results'], effects['Results']):
        same([row['Group'] for row in rows], GROUPS, 'fixed six ordered composition groups')
    positives = [by_key[('Attributes', 'positive', i)]['Object'] for i in range(3)]
    lower_flags = by_key[('Attributes', 'positive', 0)]['CompileFlags']
    joined = []
    for ordinal, (wp, ep, wr, er) in enumerate(zip(w['Plans'], e, chains['Results'], effects['Results'])):
        group = GROUPS[ordinal]; cohort = copy.deepcopy(positives)
        if 1 <= ordinal <= 3: cohort[ordinal - 1] = by_key[('Attributes', group, ordinal - 1)]['Object']
        elif ordinal >= 4: cohort = [by_key[('Attributes', group, 0)]['Object']]
        same(wp['Inputs'], cohort, 'exact fresh compile replacement cohort/' + group)
        worker = wr['Worker']; same(worker['WpaInputs'], cohort, 'fresh actual WPA cohort/' + group)
        files = wp['Files']; need(len(files) == 9, 'nine complete worker file roles')
        same([item['Path'] for item in files], [wp['Lowered'] + suffix for suffix in SUFFIXES], 'fixed worker file paths')
        same(ep['Object'], files[0], 'effect aggregate joins worker aggregate')
        same(ep['Worker'], files[7], 'effect machine joins assembler output')
        same(dict(Path=worker['Machine'], Sha256=worker['MachineSha256']), files[7], 'fresh worker output binding')
        same(dict(Path=worker['Intermediate'], Sha256=worker['IntermediateSha256']), files[6], 'fresh intermediate binding')
        same(dict(Path=worker['DriverSpecs'], Sha256=worker['DriverSpecsSha256']), w['Specs'], 'fresh driver specs binding')
        need(wp['Lowered'] == ep['Object']['Path'], 'one aggregate producer path')
        start = (13, 19, 25, 31, 37, 43)[ordinal]
        need(type(wr['CommandIndex']) is int and type(wp['CommandIndex']) is int
             and wr['CommandIndex'] == wp['CommandIndex'] == start, 'fixed fresh lowering command index')
        command = wp['Command']; root = Path(wp['Lowered']).parents[2]
        expected_argv = [tools['gcc']['Path'], *lower_flags, '-specs=' + w['Specs']['Path'], '-v',
            '-flto-partition=one', '-save-temps=obj', '-Wl,-plugin-opt=-save-temps', '-nostdlib',
            '-r', '-flinker-output=nolto-rel', *(item['Path'] for item in cohort), '-o', wp['Lowered']]
        same(command['Argv'], expected_argv, 'fresh positive-engine flags reproduce lower argv')
        need(command['Cwd'] == str(root) and command['Label'] == 'lower ' + group, 'same owned lower cwd/label')
        execution = worker['Execution']
        need(execution['TranscriptSha256'] == wp['Streams']['Stderr']['Sha256'], 'same actual worker transcript')
        need(len(execution['WorkerInvocations']) == 2, 'two fresh worker invocations')
        for i, invocation in enumerate(execution['WorkerInvocations']):
            same(dict(Path=invocation['Executable'], Sha256=invocation['ExecutableSha256']), tools['lto1'], 'actual lto1 authority')
            same(dict(Path=invocation['Response'], Sha256=invocation['ResponseSha256']), files[3 + i], 'actual response binding')
        assembler = execution['Assembler']
        same(dict(Path=assembler['Executable'], Sha256=assembler['ExecutableSha256']), tools['as'], 'actual assembler authority')
        need(assembler['Argv'][-3:] == ['-o', files[7]['Path'], files[8]['Path']], 'actual assembly to same effect machine')
        for name in ('Mutation', 'Stress', 'Object', 'Worker'): same(er[name], ep[name], 'fresh effect plan/result join/' + name)
        need(er['Effects']['ObjectSha256'] == ep['Object']['Sha256']
             and er['WorkerEffects']['ObjectSha256'] == ep['Worker']['Sha256'], 'both fresh effect image hashes')
        need(er['OriginalCleanPredicateRejected'] is (ep['Mutation'] is not None)
             and er['WorkerCleanPredicateRejected'] is (ep['Mutation'] is not None), 'same eight actual clean rejections')
        joined.append(dict(Group=group, Inputs=copy.deepcopy(cohort), Aggregate=copy.deepcopy(files[0]),
                           Worker=copy.deepcopy(files[7]), CommandIndex=start))
    return dict(RetainedCompilerExperimentFactsJoined=True, SourceInputsJoined=True,
        Cohorts=joined, LowerCompileFlags=copy.deepcopy(lower_flags), Tools=copy.deepcopy(tools), RequiredCellsSatisfied=0)


def join_selected(plan, proof, tools, leaf, *, compile_join=None):
    """Join selected observations, never transfer the policy receipt's verdict."""
    authority = plan['Authority']
    canonical = leaf.inputs(dict(Root=Path(authority['Root']), Result=authority['Report'],
        Artifacts=authority['Artifacts']), authority['Native'], lambda path, digest: dict(Path=path, Sha256=digest))
    same(plan, canonical, 'canonical selected input roles')
    proof_shape(proof, dict(MachineCount=6, WorkerChains=3, CleanPredicateRejects=2,
        RetainedCommandsBound=33, NativeCommandsExecuted=0, RequiredCellsSatisfied=0),
        ('FreshWorkerOptionsRecomputed', 'CompilerReportedExecutionRecomputed', 'FreshGeneratedEffectsRecomputed',
         'SpecsAdaptationRecomputed', 'PairedStressRecomputed'), leaf.NONCLAIMS)
    need(proof['Scope'] == leaf.SCOPE, 'bounded selected leaf scope')
    actual_tools = selected_tools(plan)
    same({name: actual_tools[name] for name in tools}, tools, 'independent selected/common tool authority')
    need(len(actual_tools) == 7 and len({binding(item)['Path'] for item in actual_tools.values()}) == 7,
         'seven distinct selected tool/plugin identities')
    same(proof['DriverAdapter'], authority['Report']['DriverAdapter'], 'fresh selected driver adapter join')
    same(proof['IRDefinitionSurface'], authority['Report']['IRDefinitionSurface'], 'fresh selected definition surface join')
    same([row['Group'] for row in proof['Results']], leaf.GROUPS, 'three ordered fresh selected results')
    need(len(plan['Compilations']) == 5 and len(plan['Journals']) == 33, 'five selected compiles and 33 journals')
    compilations = []
    for item, (group, index, start, count) in zip(plan['Compilations'], leaf.COMPILES):
        row = item['Record']
        need(type(row['TemplateIndex']) is int and row['TemplateIndex'] == index and row['Group'] == group,
             'fixed selected compile role')
        same(row['CommandIndices'], list(range(start, start + count)), 'selected compile journal roles')
        same(dict(Path=row['Source'], Sha256=row['SourceSha256']), item['Source'], 'selected compile source binding')
        same(dict(Path=row['Object'], Sha256=row['ObjectSha256']), item['Object'], 'selected compile IR binding')
        compilations.append(dict(Group=group, TemplateIndex=index, Source=copy.deepcopy(item['Source']),
            Object=copy.deepcopy(item['Object']), DependencyFiles=copy.deepcopy(item['DependencyFiles'])))
    cohorts = []
    for ordinal, (row, result) in enumerate(zip(plan['Plans'], proof['Results'])):
        group, start = leaf.GROUPS[ordinal], leaf.STARTS[ordinal]
        need(type(row['Start']) is int and row['Start'] == start and row['Group'] == group,
             'fixed selected lowering start/group')
        same(result['CommandIndices'], [start, start + 1, start + 2], 'fresh selected command indices')
        for role, expected in (('Object', row['Saved']['']), ('WorkerObject', row['Saved']['.ltrans0.ltrans.o']),
                               ('Disassembly', row['Dumps'][0]), ('WorkerDisassembly', row['Dumps'][1])):
            same(result[role], expected, 'own selected fresh output/' + role)
        worker = result['ActualWorker']
        same(worker['WpaInputs'], row['Inputs'], 'fresh selected WPA/compile cohort')
        same(dict(Path=worker['Machine'], Sha256=worker['MachineSha256']), result['WorkerObject'], 'fresh selected machine role')
        same(dict(Path=worker['Intermediate'], Sha256=worker['IntermediateSha256']), row['Saved']['.ltrans0.o'],
             'fresh selected intermediate role')
        same(worker, row['Target']['ActualWorker'], 'fresh selected worker target comparison')
        same([result['Effects'], result['WorkerEffects']], [row['Target']['Effects'], row['Target']['WorkerEffects']],
             'fresh selected effects target comparison')
        for role, effect in (('Object', 'Effects'), ('WorkerObject', 'WorkerEffects')):
            observed = result[effect] if group == 'selected' else result[effect]['Effects']
            need(observed['ObjectSha256'] == result[role]['Sha256'], 'fresh selected effect byte ownership')
        raw = group == 'stress-raw'
        need(result['OriginalCleanPredicateRejected'] is raw and result['WorkerCleanPredicateRejected'] is raw,
             'selected paired clean dispositions')
        rejection = dict(Class='attributes.Rejected', Reason=leaf.RAW_CLEAN_REASON) if raw else None
        same(result['RawCleanRejection'], rejection, 'exact selected raw clean rejection')
        same(result['WorkerRawCleanRejection'], rejection, 'exact selected worker raw clean rejection')
        cohorts.append(dict(Group=group, Inputs=copy.deepcopy(row['Inputs']), Aggregate=copy.deepcopy(result['Object']),
            Worker=copy.deepcopy(result['WorkerObject']), CommandIndices=[start, start + 1, start + 2]))
    if compile_join is not None:
        need(compile_join['SelectedCompileFactsJoined'] is True, 'fresh selected compile join required')
        same(compile_join['Cohorts'], [dict(Group=row['Group'], Inputs=row['Inputs']) for row in cohorts],
             'fresh compile objects join actual selected WPA cohorts')
    return dict(SelectedExperimentFactsJoined=True, Compilations=compilations, Cohorts=cohorts,
        RetainedCommandsBound=33, Tools=copy.deepcopy(actual_tools), SelectedDependenciesRecomputed=compile_join is not None,
        SelectedSlimIRRecomputed=compile_join is not None, SelectedIRImportListsRecomputed=compile_join is not None,
        RequiredCellsSatisfied=0)


def join_selected_compiles(selected, plan, proof, leaves, tools, slim):
    leaf = leaves['selected_compile']
    canonical = leaf.inputs(selected, lambda path, digest: dict(Path=path, Sha256=digest), selected=leaves['selected'])
    same(plan, canonical, 'canonical same-selected compile plan')
    same(plan['Authority'], selected['Authority'], 'same independent selected compile authority')
    proof_shape(proof, dict(Compilations=5, DependencyFiles=10, DependencyMemberships=135, ReadelfInspections=5,
        ImportLists=5, RetainedCommandsBound=20, BoundCoverageNotes=1, NativeCommandsExecuted=0, RequiredCellsSatisfied=0),
        ('FreshCompileDependenciesRecomputed', 'FreshSlimContainersRecomputed', 'FreshFiveIRImportListsRecomputed',
         'SelectedConsumedHeadersJoined', 'PairedConsumedHeadersJoined'), leaf.NONCLAIMS)
    need(proof['Scope'] == leaf.SCOPE, 'all-five selected compile scope')
    expected_tools = selected_tools(selected)
    same(plan['Tools'], {name: expected_tools[name] for name in ('gcc', 'readelf', 'nm')}, 'same selected compile tools')
    same(plan['Plugin'], expected_tools['plugin'], 'same selected compile plugin')
    same({name: expected_tools[name] for name in tools}, tools, 'independent common/selected compile tools')
    catalog = (('selected', 'runtime', 3), ('selected', 'boot', 4), ('selected', 'exception', 5),
               ('stress-supported', 'stress-supported', 3), ('stress-raw', 'stress-raw', 3))
    for rows in (plan['Compilations'], proof['Results']):
        need(type(rows) is list and len(rows) == 5, 'five ordered complete compile rows')
        need(all(type(row['TemplateIndex']) is int for row in rows), 'literal selected compile indices')
        same([(row['Group'], row['Role'], row['TemplateIndex']) for row in rows], catalog, 'fixed all-five compile keys')
    joined, objects = [], []
    for ordinal, (row, result, item) in enumerate(zip(plan['Compilations'], proof['Results'], selected['Compilations'])):
        start, count = (1, 6, 11, 19, 26)[ordinal], (38, 39, 36, 11, 11)[ordinal]
        need(type(row['Start']) is int and row['Start'] == start and type(row['DependencyCount']) is int
             and row['DependencyCount'] == count, 'fixed selected dependency/command counts')
        same(result['CommandIndices'], list(range(start, start + 4)), 'four exact selected compile producer commands')
        for role in ('Source', 'Object'):
            binding(result[role]); same(result[role], row[role], 'fresh selected compile role/' + role)
            same(result[role], item[role], 'same machine-plan compile role/' + role)
        same(result['CompileFlags'], row['CompileFlags'], 'fresh selected compile flags')
        same(result['CompileFlags'], item['Record']['CompileFlags'], 'same machine-plan compile flags')
        same(row['DependencyFiles'], item['DependencyFiles'], 'same two selected dependency file roles')
        for key in ('DiscoveryDependencies', 'CompileDependencies'):
            same(result[key], row['Dependencies'], 'fresh full selected inventory/' + key)
            need(len(result[key]) == count and len({entry['Path'] for entry in result[key]}) == count,
                 'complete distinct selected dependency inventory')
            for entry in result[key]: binding(entry)
        same(result['CompileDependencies'], item['Record']['Dependencies'], 'same recorded selected consumed bytes')
        need(set(row['RequiredPaths']) <= {entry['Path'] for entry in result['CompileDependencies']}, 'fresh required headers consumed')
        normalizations = result['DependencyNormalization']
        need(type(normalizations) is list and len(normalizations) == 2, 'two dependency parser diagnostics')
        for diagnostic, depfile in zip(normalizations, row['DependencyFiles']):
            same(diagnostic['DependencyFile'], depfile, 'own dependency normalization input')
            for key in ('RawPrerequisiteVisits', 'UniqueDependencies', 'NormalizedRepeatedVisits'):
                need(type(diagnostic[key]) is int and diagnostic[key] >= 0, 'literal dependency normalization count')
            need(diagnostic['UniqueDependencies'] == count
                 and diagnostic['RawPrerequisiteVisits'] == count + diagnostic['NormalizedRepeatedVisits']
                 and len(diagnostic['Spellings']) == diagnostic['RawPrerequisiteVisits'], 'complete parser normalization diagnostics')
            names = {entry['Path'] for entry in row['Dependencies']}
            need(all(type(entry['Spelling']) is str and entry['Spelling'] and entry['Canonical'] in names
                     for entry in diagnostic['Spellings']), 'normalization refers only to consumed snapshots')
        container = result['SlimIR']
        stdout = plan['Commands'][str(start + 2)]['Stdout']
        need(container['Scope'] == 'CURRENT_CM3_ELF32_SLIM_LTO_SECTION_STRUCTURE_ONLY'
             and container['SlimIR'] is True and container['FreshSlimIRValidated'] is True
             and container['MachineFallbackAbsent'] is True and container['ObjectSha256'] == result['Object']['Sha256']
             and container['ReadelfSha256'] == stdout['Sha256']
             and type(container['NonemptyExecutableSections']) is int and container['NonemptyExecutableSections'] == 0
             and type(container['NonemptyLTOSections']) is int and container['NonemptyLTOSections'] > 0
             and type(container['RequiredCellsSatisfied']) is int and container['RequiredCellsSatisfied'] == 0
             and all(container[key] is False for key in slim.NONCLAIMS), 'fresh strict selected slim proof')
        same(dict(Object=result['Object']['Path'], Sha256=container['ObjectSha256'], SlimIR=True, Sections=container['Sections']),
             item['Record']['SlimIR'], 'fresh selected slim joins original receipt shape')
        imported = result['IRImports']
        need(type(imported) is dict and set(imported) == {'Object', 'Plugin', 'RawNmSha256', 'Imports'}, 'exact selected import proof')
        same(imported, row['ImportTarget'], 'fresh selected full import target')
        same(imported, item['Record']['IRImports'], 'same machine-plan imports')
        need(imported['Object'] == result['Object']['Path'] and imported['Plugin'] == plan['Plugin']['Path']
             and imported['RawNmSha256'] == plan['Commands'][str(row['ImportCommandIndex'])]['Stdout']['Sha256']
             and type(imported['Imports']) is list and all(type(name) is str and name for name in imported['Imports'])
             and len(imported['Imports']) == len(set(imported['Imports'])), 'fresh exact own import object/plugin/transcript')
        same(result['CoverageNotes'], row['CoverageNotes'], 'own selected coverage note binding')
        joined.append(dict(Group=result['Group'], Role=result['Role'], TemplateIndex=result['TemplateIndex'],
            Source=copy.deepcopy(result['Source']), Object=copy.deepcopy(result['Object']),
            DependencyFiles=copy.deepcopy(row['DependencyFiles']), Dependencies=copy.deepcopy(result['CompileDependencies']),
            IRImports=copy.deepcopy(imported)))
        objects.append(copy.deepcopy(result['Object']))
    cohorts = [dict(Group=group, Inputs=copy.deepcopy(objects[:3] if index == 0 else [objects[index + 2]]))
               for index, group in enumerate(leaves['selected'].GROUPS)]
    same(cohorts, [dict(Group=row['Group'], Inputs=row['Inputs']) for row in selected['Plans']],
         'all-five freshly inspected IR objects feed selected WPA cohorts')
    return dict(SelectedCompileFactsJoined=True, Compilations=joined, Cohorts=cohorts,
        SelectedDependenciesRecomputed=True, SelectedSlimIRRecomputed=True, SelectedIRImportListsRecomputed=True,
        DependencyFiles=10, ReadelfInspections=5, ImportLists=5, RequiredCellsSatisfied=0)


def census_helper_catalog(leaves):
    return {'census_' + name: item for name, item in leaves['census'].HELPERS.items()
            if name not in ('ordinary', 'cm0')}


def final_helper_catalog(leaves):
    catalog = leaves['final_replay'].HELPERS
    need(set(catalog) == set(leaves['final'].HELPERS), 'exact frozen final helper catalog')
    return {'final_' + name: item for name, item in catalog.items()}


def private_control_helper_catalog(leaves):
    return {'private_control_' + name: item for name, item in leaves['final_controls'].SOURCES.items()
            if not name.endswith('_envelope')}


def image_helper_catalog(leaves):
    catalog = {}
    for prefix, metadata, leaf in (('image_binding_', 'binding_replay', 'final_bindings'),
                                  ('image_slot_', 'isolation_replay', 'final_isolation')):
        need(set(leaves[metadata].HELPERS) == set(leaves[leaf].HELPERS), 'exact frozen selected image helper catalog/' + leaf)
        catalog.update({prefix + name: item for name, item in leaves[metadata].HELPERS.items()})
    return catalog


def provenance_helper_catalog(leaves):
    return {prefix + name: entry for prefix, module in (
        ('declaration_', leaves['declarations']), ('provider_', leaves['providers']))
        for name, entry in module.HELPERS.items()}


def provenance_commands(inputs, selected_leaf):
    probes = [row for probe in inputs['Declaration']['Probes'] for row in probe['Commands']]
    provider_indices = [*range(1, 16), 33, 34]
    need(set(inputs['Provider']['Commands']) == {str(index) for index in provider_indices}, 'exact provider journal keys')
    providers = [inputs['Provider']['Commands'][str(index)] for index in provider_indices]
    same([row['Index'] for row in probes], list(range(12)), 'twelve ordered declaration journals')
    same([row['Index'] for row in providers], [*range(1, 16), 33, 34], 'seventeen ordered provider journals')
    for row in probes + providers:
        command = row['Command']
        need(type(command) is dict and selected_leaf.COMMAND_KEYS <= set(command)
             <= selected_leaf.COMMAND_KEYS | {'JournalErrors'}, 'closed provenance command fields')
        need('JournalErrors' not in command or (type(command['JournalErrors']) is list
             and command['JournalErrors'] == []), 'literal empty provenance journal errors')
        need(type(command['Seconds']) in (int, float) and math.isfinite(command['Seconds'])
             and command['Seconds'] >= 0, 'finite provenance command duration')
        need(type(command['Argv']) is list and command['Argv']
             and all(type(arg) is str and arg and '\0' not in arg for arg in command['Argv']),
             'literal complete provenance command argv')


def join_provenance(inputs, declarations_facts, provider_facts, selected, selected_compiled,
                    selected_proof, roles, facts, tools, leaves):
    declarations, providers = leaves['declarations'], leaves['providers']
    need(type(inputs) is dict and set(inputs) == {'Authority', 'Declaration', 'Provider', 'Absence'},
         'exact provenance input roles')
    authority, dp, pp = (inputs[key] for key in ('Authority', 'Declaration', 'Provider'))
    need(set(authority) == {'Declaration', 'NativeAuthority', 'Shared', 'NativeSources', 'SourceRoot',
                            'ToolAuthority', 'PolicyAuthority', 'ProviderTools', 'ProviderPlugin'},
         'exact independent provenance authority')
    same(authority['NativeSources'], selected['Authority']['Native']['Sources'], 'same original Native provider cohort')
    need(set(authority['Shared']) == set(declarations.SHARED), 'complete prepared shared capture authority')
    native_authority = authority['NativeAuthority']
    same(authority['Shared']['CaptureGroups']['Native'], dict(Build=native_authority['Root'],
        ReceiptSha256=native_authority['ReceiptSha256'], ArtifactsSha256=native_authority['ManifestSha256'],
        CommandsReconstructed=66), 'same independent Native capture descriptor')
    need(pp['PolicyRoot'] == authority['PolicyAuthority']['Build'] == selected['Authority']['Root'],
         'same independently admitted selected policy root')
    same(pp['ProjectSources'], dp['ProjectSources'], 'complete shared Seed source catalog')
    same(dp['Tools'], {name: tools[name] for name in ('gcc', 'readelf')}, 'common/declaration tool authority')
    same(dp['Tools'], authority['ToolAuthority'], 'independent declaration executable authority')
    same(pp['Tools'], authority['ProviderTools'], 'independent provider executable authority')
    same(pp['Plugin'], authority['ProviderPlugin'], 'independent provider plugin authority')
    all_tools = composition_tools(selected, inputs)
    same(pp['Plugin'], all_tools['plugin'], 'same selected/provider LTO plugin')
    same(dp['NativeReceipt'], dict(Path=str(Path(authority['NativeAuthority']['Root']) / 'results.json'),
         Sha256=authority['NativeAuthority']['ReceiptSha256']), 'same original Native receipt')
    descriptor = authority['Declaration']
    for name, field in (('results.json', 'ReceiptSha256'), ('artifacts.json', 'ArtifactsSha256')):
        need(dict(Path=str(Path(descriptor['Build']) / name), Sha256=descriptor[field]) in dp['BundleFiles'],
             'same declaration receipt/manifest authority')
    expected_absence = [dict(Name=row['Name'], Object=row['ExpectedObject'], Absent=True) for row in dp['Probes'][2:]]
    same(inputs['Absence'], expected_absence, 'independent three negative probe absences')
    provenance_commands(inputs, leaves['selected'])
    source_join = declarations.join_sources(authority, roles, facts, dp['ProjectSources'])
    same(source_join, providers.source_join(pp, facts, roles, declarations, authority), 'same fresh eight-source provenance')
    for proof, scope, counts, nonclaims in (
        (declarations_facts, declarations.SCOPE, dict(ProbesInspected=5, DependencyFilesInspected=10,
            CommandsAuthenticated=12, SlimContainersInspected=2, CPPDeclarationsInspected=12,
            ProviderDeclarationsInspected=9, FixedSourcePinsChecked=18, RetainedProbeAccepts=2,
            RetainedProbeRejects=3, RequiredCellsSatisfied=0), declarations.NOCLAIMS),
        (provider_facts, providers.SCOPE, dict(ProvidersInspected=3, ProviderDependencyFilesInspected=6,
            ProviderCommandsAuthenticated=15, ArchiveFinalCommandsAuthenticated=2,
            ProviderSlimContainersInspected=3, PublicFunctions=29, CohortObjects=2,
            FixedSourcePinsChecked=18, RequiredCellsSatisfied=0), providers.NOCLAIMS)):
        need(type(proof) is dict and proof['Scope'] == scope, 'bounded fresh provenance scope')
        for name, value in counts.items():
            need(type(proof[name]) is int and proof[name] == value, 'literal fresh provenance count/' + name)
        need(all(proof[name] is False for name in nonclaims), 'fresh provenance nonclaims')
        same(proof['SourceJoin'], source_join, 'fresh source predicate/provenance join')
    same(declarations_facts['Providers'], dp['RecordedProviders'], 'fresh declared provider metadata')
    same(declarations_facts['CPP'], dp['RecordedCPP'], 'fresh original probe CPP metadata')
    same(provider_facts['SourceInspection'], declarations_facts['Providers']['SourceInspection'], 'same eighteen canonical source pins')
    need(declarations_facts['SeedDiscoveryDependencySetCompared'] is False, 'no discovery-set equivalence claim')
    same(provider_facts['DependencyCounts'], providers.COUNTS, 'three fixed provider dependency counts')
    same([row['Name'] for row in declarations_facts['Results']], list(declarations.PROBES), 'five fixed probe results')
    for row, plan in zip(declarations_facts['Results'], dp['Probes']):
        same(row['Source'], plan['Source'], 'own declaration source')
        same(row['Object'], plan['Object'], 'own declaration object role')
        for key in ('DiscoveryDependencies', 'CompileDependencies'):
            same(row[key], plan['Dependencies'], 'full fresh declaration inventory/' + key)
        same(row['Classification'], plan['Recorded']['Classification'], 'fresh causal probe disposition')
    same(provider_facts['IRDefinitionSurface'], selected_proof['IRDefinitionSurface'], 'same fresh complete provider definition surface')
    need(len(provider_facts['Results']) == len(pp['Plans']) == 3, 'three complete provider results')
    for ordinal, (proof, plan, compiled) in enumerate(zip(provider_facts['Results'], pp['Plans'], selected_compiled['Results'])):
        need(proof['Role'] == plan['Role'] == providers.ROLES[ordinal] and type(proof['TemplateIndex']) is int
             and proof['TemplateIndex'] == plan['TemplateIndex'] == ordinal + 3, 'fixed selected provider identity')
        for key in ('Source', 'Object', 'CompileFlags'):
            same(proof[key], plan[key], 'fresh provider plan/result/' + key)
            same(proof[key], compiled[key], 'same all-five inspected provider role/' + key)
        for key in ('DiscoveryDependencies', 'CompileDependencies'):
            same(proof[key], plan['Dependencies'], 'full fresh provider inventory/' + key)
            same(proof[key], compiled[key], 'same all-five consumed provider bytes/' + key)
        same(proof['SlimIR'], compiled['SlimIR'], 'same strict raw provider slim container')
        same(proof['IRDefinitions'], plan['IRDefinitions'], 'fresh complete provider definitions')
        same(compiled['IRImports'], plan['IRImports'], 'same freshly parsed full provider imports')
    for name, recorded in (('ArchivePayloads', 'RecordedArchive'), ('FinalWpaInputs', 'RecordedWpa'), ('ExtractionRows', 'RecordedExtraction')):
        same(provider_facts[name], pp[recorded], 'fresh archive/final provenance/' + name)
    same(provider_facts['FinalConsumedInputs'], pp['FinalConsumedInputs'], 'fresh exact final input cohort')
    same(provider_facts['Final'], pp['Final'], 'same selected final artifact')
    same(provider_facts['LinkMap'], pp['LinkMap'], 'same selected final map')
    return dict(DeclarationFactsJoined=True, SelectedProviderProvenanceJoined=True,
        SourceJoin=source_join, ProviderObjects=[copy.deepcopy(row['Object']) for row in provider_facts['Results']],
        DeclarationProbes=5, AcceptedProbeContainers=2, NegativeProbeAbsences=3,
        ProviderDefinitions=29, ProviderCohortObjects=2, RequiredCellsSatisfied=0)


def join_final_worker(plan, facts, selected, selected_compile, provenance, provider_facts, tools, leaves):
    leaf = leaves['final_worker']
    joined = leaf.join(plan, facts)
    authority, other = plan['Authority'], selected['Authority']
    need(authority['Root'] == other['Root'] == provenance['Authority']['PolicyAuthority']['Build'],
         'same independently admitted final-worker policy root')
    same(authority['Artifacts'], other['Artifacts'], 'same complete selected artifact catalog')
    for key in set(authority['Report']) & set(other['Report']):
        same(authority['Report'][key], other['Report'][key], 'same selected/final report authority/' + key)
    for key in set(authority['Native']) & set(other['Native']):
        same(authority['Native'][key], other['Native'][key], 'same independently admitted Native authority/' + key)
    pp = provenance['Provider']
    same(authority['Native']['Sources'], pp['NativeSources'], 'same final/provider Native source cohort')
    for role, provider in (('NativeObjects', 'NativeObjects'), ('OriginalArchive', 'OriginalArchive'),
            ('Archive', 'SelectedArchive'), ('Members', 'SelectedMembers'), ('Final', 'Final'), ('LinkMap', 'LinkMap')):
        same(plan[role], pp[provider], 'same final/provider input role/' + role)
    ordinary = [row for row in authority['Native']['Commands'] if row['Label'] == 'link ordinary']
    same(ordinary, [pp['OriginalLinkCommand']], 'single independently admitted ordinary final recipe')
    need(authority['Native']['Links'][0]['Path'] == pp['OriginalFinal'], 'same original final output')
    same(plan['Command'], pp['Commands']['34']['Command'], 'same provider/final command 34')
    same(plan['Streams'], pp['Commands']['34']['Files'], 'same provider/final journal and streams')
    same(plan['Command']['Argv'], pp['FinalArgv'], 'same provider/final archive-only argv')
    same(authority['Report']['FinalLink']['ConsumedInputs'], pp['FinalConsumedInputs'], 'same final consumed byte cohort')
    same(plan['SelectedObjects'], [row['Object'] for row in selected_compile['Compilations'][:3]],
         'same freshly inspected selected compile objects')
    same(plan['Saved']['.ltrans_args'], pp['WpaArguments'], 'same provider/final saved WPA arguments')
    same(plan['Saved']['.wpa.args.0'], pp['WpaResponse'], 'same provider/final saved WPA response')
    same(facts['ActualWorker']['ArchiveInputs'], provider_facts['FinalWpaInputs'], 'same independently parsed final WPA bytes')
    for name, item in dict(gcc=plan['Compiler'], **plan['Workers']).items():
        same(item, tools[name], 'same independently admitted final tool/' + name)
    return joined


def join_auxiliary(plan, facts, provenance, selected, final_worker, final_facts, leaves):
    joined = leaves['auxiliary'].join(plan, facts, census=leaves['census'])
    authority, pp = provenance['Authority'], provenance['Provider']
    cp, ca = plan['Authority']['CensusInputs'], plan['Authority']['CensusAuthority']
    need(cp['SourceRoot'] == ca['SourceRoot'] == authority['SourceRoot'], 'same auxiliary Seed source root')
    same(cp['ProjectSources'], pp['ProjectSources'], 'same complete auxiliary Seed catalog')
    native = authority['NativeAuthority']
    same(ca['Captures']['Native'], native, 'same independent auxiliary Native descriptor')
    same(ca['Policy'], authority['PolicyAuthority'], 'same independent auxiliary policy descriptor')
    same(ca['Collector'], plan['Authority']['Collector']['Descriptor'], 'same independent collector descriptor')
    same(cp['SelectedFinal'], final_worker['Final'], 'same freshly bound selected final')
    same(cp['OriginalObjects'], pp['NativeObjects'][:6], 'same original archive object cohort')
    same(cp['OriginalArchive'], pp['OriginalArchive'], 'same original archive')
    for name in ('nm', 'objdump'): same(cp['Tools'][name], selected['Tools'][name], 'same original census tool/' + name)
    same(cp['Plugin'], selected['Plugin'], 'same original census plugin')
    controls = plan['Authority']['LinkControls']['Report']
    same(controls['NativeAuthority'], dict(Root=native['Root'], ReceiptSha256=native['ReceiptSha256'],
        ArtifactsSha256=native['ManifestSha256']), 'same selected-control Native authority')
    policy = authority['PolicyAuthority']
    same(controls['PolicyAuthority'], dict(Root=policy['Build'], ReceiptSha256=policy['ReceiptSha256'],
        ArtifactsSha256=policy['ArtifactsSha256']), 'same selected-control policy authority')
    route = controls['Route']
    same(route['Inputs'], pp['FinalConsumedInputs'], 'same auxiliary final archive-only inputs')
    same(route['CapturedFinal'], pp['Final'], 'same auxiliary final artifact')
    same(route['CapturedMap'], pp['LinkMap'], 'same auxiliary final map')
    same(route['OriginalArgv'], pp['FinalArgv'], 'same auxiliary final recipe')
    need(route['OriginalArgv'].count('-v') == 1, 'one verbose recipe flag')
    same(route['DiagnosticArgv'], [value for value in pp['FinalArgv'] if value != '-v'], 'only diagnostic verbose delta')
    same(route['DiagnosticDelta'], [dict(Removed='-v', Count=1, Reason='CLOSED_LINK_DIAGNOSTIC_GRAMMAR_ONLY')], 'documented diagnostic delta')
    same(route['NativeOrdinaryArgv'], pp['OriginalLinkCommand']['Argv'], 'same original ordinary recipe')
    archive = controls['SelectedArchiveAuthority']
    same(archive['Archive'], pp['SelectedArchive'], 'same selected-control archive')
    same(archive['Evidence'], pp['RecordedArchive'], 'same selected-control archive provenance')
    rows = final_facts['ActualWorker']['ArchiveInputs']['Inputs'][2:]
    members = [dict(Ordinal=index, Name=row['Name'], **item, HeaderOffset=row['DataOffset'] - 60,
        DataOffset=row['DataOffset']) for index, (row, item) in enumerate(zip(rows, pp['SelectedMembers']))]
    need(len(members) == 6, 'six selected-control members')
    same(archive['Members'], members, 'same fresh selected-control member offsets and bytes')
    handler, boot = controls['SelectedHandlerAuthority'], controls['SelectedBootAuthority']
    same(handler['Archive'], archive['Archive'], 'same selected handler archive')
    same(handler['Member'], members[3], 'same selected runtime handler member')
    same(handler['StrongDefinitions'], [dict(Name=name, Kind='T') for name in ('SVC_Handler', 'PendSV_Handler')], 'same strong handler claims')
    same(boot['Member'], members[4], 'same selected boot member')
    need(boot['ExpectedImport'] == 'fiber_internal_runtime_port_abi_v1_anchor', 'same selected boot reverse version')
    tools = composition_tools(selected, provenance)
    for command in controls['Commands']:
        label = command['Label']
        role = ('gcc' if label.startswith(('link ', 'discover ', 'compile ')) else
                'readelf' if label.startswith('inspect slim ') else 'nm' if label.startswith(('definitions ', 'imports ')) else
                'ar' if label == 'create selected reverse-v2 archive' else None)
        need(role is not None and command['Argv'][0] == tools[role]['Path'], 'independent selected-control command tool')
        item = tools[role]
        need(controls['InputHashes'].get(item['Path']) == item['Sha256'], 'independent selected-control tool hash')
        if role in ('nm', 'ar'):
            need(command['Argv'].count('--plugin') == 1 and command['Argv'][command['Argv'].index('--plugin') + 1] == tools['plugin']['Path'],
                 'same selected-control LTO plugin')
            need(controls['InputHashes'].get(tools['plugin']['Path']) == tools['plugin']['Sha256'], 'same selected-control plugin hash')
    return joined


def join_original_census(auxiliary, facts, provenance, provider_facts, auxiliary_facts, leaves):
    census = leaves['census']
    plan = auxiliary['Authority']['CensusInputs']; authority = auxiliary['Authority']['CensusAuthority']
    fields = {'Scope', 'SourceInspection', 'SourceCohort', 'DefinitionSurface', 'OriginalArchive', 'Collector',
        'OriginalMachine', 'OriginalFinal', 'VectorLoadBinding', 'OwnSideTwins', 'SelectedEmittedLoadImages',
        'OriginalEmittedFinal', 'SelectedFinal', 'SameEmittedFinalBytes', 'ActualCounts', 'RequiredCellsSatisfied', *census.NOCLAIMS}
    need(type(facts) is dict and set(facts) == fields, 'exact original census facts')
    need(facts['Scope'] == census.SCOPE and facts['SameEmittedFinalBytes'] is True
         and type(facts['RequiredCellsSatisfied']) is int and facts['RequiredCellsSatisfied'] == 0
         and all(facts[key] is False for key in census.NOCLAIMS), 'bounded fresh original census')
    same(facts['SourceInspection'], provider_facts['SourceInspection'], 'same fresh original/selected fixed source pins')
    same(facts['DefinitionSurface'], provider_facts['IRDefinitionSurface'], 'same original/selected generic IR surface')
    same(facts['Collector'], auxiliary_facts['Collector'], 'same independently authenticated collector journals')
    same(authority['Captures']['Native'], provenance['Authority']['NativeAuthority'], 'same original census Native authority')
    need(set(authority['Captures']) == set(plan['Sides']) == {'Native', 'Reference'}, 'two exact original census sides')
    for side in ('Native', 'Reference'):
        descriptor, rows = authority['Captures'][side], plan['Sides'][side]
        shared = provenance['Authority']['Shared']['CaptureGroups'][side]
        same(descriptor, dict(Root=shared['Build'], ReceiptSha256=shared['ReceiptSha256'],
            ManifestSha256=shared['ArtifactsSha256']), 'independent original census capture authority/' + side)
        root = Path(descriptor['Root'])
        need(set(rows) == {'Receipt', 'Manifest', 'Ordinary', 'Emitted', 'LoadImages'}, 'exact original side roles')
        same(rows['Receipt'], dict(Path=str(root / 'results.json'), Sha256=descriptor['ReceiptSha256']), 'own original side receipt/' + side)
        same(rows['Manifest'], dict(Path=str(root / 'artifacts.json'), Sha256=descriptor['ManifestSha256']), 'own original side manifest/' + side)
        for name, relative in (('Ordinary', 'ordinary/image.elf'), ('Emitted', 'emit-relocs/image.elf'), ('LoadImages', 'load-image.json')):
            need(rows[name]['Path'] == str(root / relative), 'own original side path/' + side + '/' + name)
    same(plan['Sides']['Native']['Receipt'], provenance['Declaration']['NativeReceipt'], 'same original census/declaration receipt')
    same(facts['OriginalEmittedFinal'], plan['Sides']['Native']['Emitted'], 'same original census emitted binding')
    same(facts['SelectedFinal'], plan['SelectedFinal'], 'same selected census emitted binding')
    need(facts['OriginalEmittedFinal']['Sha256'] == facts['SelectedFinal']['Sha256'], 'same original/selected emitted bytes')
    cohort = facts['SourceCohort']
    need(type(cohort) is list and len(cohort) == len(plan['Definitions']) == 3, 'three complete original provider rows')
    for ordinal, (row, inputs) in enumerate(zip(cohort, plan['Definitions'])):
        need(row['Role'] == census.ROLES[ordinal] and type(row['TemplateIndex']) is int and row['TemplateIndex'] == ordinal + 3
             and type(row['CommandIndex']) is int and row['CommandIndex'] == (22, 26, 30)[ordinal], 'ordered original NM roles')
        for key in ('Role', 'TemplateIndex', 'CommandIndex', 'Source', 'Object', 'Nm'):
            same(row[key], inputs[key], 'same original provider input/' + key)
        same(row['Object'], provenance['Provider']['NativeObjects'][ordinal + 3], 'same independent original provider object')
        same(row['Definitions'], [{key: value for key, value in definition.items() if key != 'Role'}
            for definition in facts['DefinitionSurface']['Definitions'] if definition['Role'] == row['Role']], 'same fresh original definition rows')
    archive = facts['OriginalArchive']
    need(archive['Sha256'] == plan['OriginalArchive']['Sha256'], 'same raw original archive bytes')
    same([dict(Name=row['Name'], Sha256=row['Sha256']) for row in archive['Members']],
         [dict(Name=name, Sha256=item['Sha256']) for name, item in zip(census.MEMBERS, plan['OriginalObjects'])], 'six original archive payload bindings')
    need(len(archive['Members']) == len(plan['OriginalObjects']) == 6, 'six complete original payloads')
    for proof, image, index in ((facts['OriginalMachine'], plan['Machine'], 0), (facts['OriginalFinal'], plan['Sides']['Native']['Emitted'], 1)):
        need(proof['ObjectSha256'] == image['Sha256'] and proof['CompleteExecutableCensus'] is True
             and proof['ForbiddenDependenciesAbsent'] is True and proof['RecognizedForbiddenFormsAbsent'] is True
             and proof['FullInstructionSemantics'] is False and proof['OriginalTranslationUnitOwnership'] is False,
             'bounded original whole-image result')
        need(proof['DisassemblySha256'] == facts['Collector']['Commands'][index]['StdoutSha256'], 'own whole-image disassembly stream')
        same(proof['DefinitionSurface'], facts['DefinitionSurface'], 'same whole-image definition surface')
    vector = facts['VectorLoadBinding']
    need(vector['AllocatedFileBackedLoadValidated'] is True and vector['CanonicalRootProtocolsValidated'] is False, 'bounded allocated vector proof')
    keys = ('VectorSha256', 'Words', 'Entry', 'SVC', 'PendSV', 'CanonicalRootProtocolsValidated')
    same({key: facts['OriginalFinal']['FinalRootVectorBindings'][key] for key in keys}, {key: vector[key] for key in keys}, 'same fresh original vector bindings')
    twins = facts['OwnSideTwins']
    need(type(twins) is dict and set(twins) == {'Native', 'Reference'} and all(row['Identical'] is True for row in twins.values()), 'two fresh own-side load comparisons')
    same(facts['SelectedEmittedLoadImages'], twins['Native'], 'same emitted selected/original load geometry')
    lower, final = facts['OriginalMachine'], facts['OriginalFinal']
    counts = dict(InputFilesRead=len(census.records(plan)), MachineFunctions=lower['FunctionsAudited'], FinalFunctions=final['FunctionsAudited'],
        MachineReferenceRows=len(lower['References']), FinalReferenceRows=len(final['References']),
        MachineInstructionBytes=lower['ExecutableInstructionBytes'], FinalInstructionBytes=final['ExecutableInstructionBytes'],
        MachineMappedDataBytes=lower['ExecutableMappedDataBytes'], FinalMappedDataBytes=final['ExecutableMappedDataBytes'])
    need(all(type(value) is int and value >= 0 for value in counts.values()), 'literal original census counts')
    same(facts['ActualCounts'], counts, 'fresh original census count accounting')
    return dict(OriginalImageCensusJoined=True, OriginalMachine=copy.deepcopy(plan['Machine']),
        OriginalFinal=copy.deepcopy(plan['Sides']['Native']['Emitted']), SelectedFinal=copy.deepcopy(plan['SelectedFinal']),
        OriginalArchive=copy.deepcopy(plan['OriginalArchive']), ActualCounts=counts, CensusImages=2,
        OwnSideTwinComparisons=2, SelectedEmittedComparisons=1, RequiredCellsSatisfied=0)


def selected_final_records(plan):
    need(type(plan) is dict and set(plan) == {'Authority', 'Roles', 'Receipts', 'Ledgers', 'Files'}, 'exact selected final input schema')
    need(set(plan['Roles']) == {'Native', 'Reference'} and set(plan['Receipts']) == {'Policy', 'Native', 'Reference'}
         and set(plan['Ledgers']) == {'Master', 'Policy'}, 'closed selected final groups')
    rows = []
    for side in ('Native', 'Reference'):
        need(set(plan['Roles'][side]) == {'Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'MachineDisassembly'},
             'six canonical selected final roles/' + side)
        rows += list(plan['Roles'][side].values())
    for group in plan['Receipts'].values():
        need(set(group) == {'Receipt', 'Manifest'}, 'closed selected final receipt/manifest pair')
        rows += list(group.values())
    rows += list(plan['Ledgers'].values())
    unique, folded = {}, {}
    for item in rows:
        binding(item); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'one selected final input hash')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no selected final case aliases')
        unique[path] = item['Sha256']; folded[path.casefold()] = path
    records = [dict(Path=path, Sha256=digest) for path, digest in sorted(unique.items())]
    same(plan['Files'], records, 'complete canonical selected final file union')
    return records


def selected_final_inputs(policy, captures, ledgers, bind, *, leaf, require_policy):
    roles = leaf.role_bindings(policy['Result'], captures, require_policy=require_policy)
    authority = dict(Policy=copy.deepcopy(policy['Descriptor']),
        Captures={side: {key: copy.deepcopy(value) for key, value in group.items() if key != 'Result'}
                  for side, group in captures.items()}, Inventory=copy.deepcopy(policy['Result']['CurrentInventory']))
    receipts = {}
    for name, root, receipt, manifest in [('Policy', authority['Policy']['Build'], authority['Policy']['ReceiptSha256'],
            authority['Policy']['ArtifactsSha256'])] + [(side, row['Root'], row['ReceiptSha256'], row['ManifestSha256'])
            for side, row in authority['Captures'].items()]:
        receipts[name] = dict(Receipt=bind(str(Path(root) / 'results.json'), receipt),
            Manifest=bind(str(Path(root) / 'artifacts.json'), manifest))
    rows = [item for group in roles.values() for item in group.values()]
    rows += [item for group in receipts.values() for item in group.values()] + list(ledgers.values())
    unique = {item['Path']: bind(item['Path'], item['Sha256']) for item in rows}
    plan = dict(Authority=authority, Roles=roles, Receipts=receipts, Ledgers=copy.deepcopy(ledgers),
        Files=[unique[path] for path in sorted(unique)])
    selected_final_records(plan)
    return plan


def inspect_selected_final(plan, read, core, leaves, helpers):
    raw = {}
    for item in selected_final_records(plan):
        value = read(Path(item['Path']), item['Sha256'])
        need(type(value) is bytes and sha(value) == item['Sha256'], 'selected final complete immutable byte preflight')
        raw[item['Path']] = value
    parsed = leaves['census'].parsed
    receipts = {name: {role: parsed(raw[item['Path']]) for role, item in rows.items()}
                for name, rows in plan['Receipts'].items()}
    policy = receipts['Policy']['Receipt']
    captures = {side: dict(plan['Authority']['Captures'][side], Result=receipts[side]['Receipt'])
                for side in leaves['final'].SIDES}
    require_policy = helpers['provider_controls'].require_report
    roles = leaves['final'].role_bindings(policy, captures, require_policy=require_policy)
    same(roles, plan['Roles'], 'final roles rederived from immutable raw receipts')
    same(policy['CurrentInventory'], plan['Authority']['Inventory'], 'raw final policy inventory authority')
    # A watched file is not necessarily an output of this build. Retain the original ownership/recipe proof.
    bundle = dict(Root=Path(plan['Authority']['Policy']['Build']), Result=policy,
        Artifacts=receipts['Policy']['Manifest']['Artifacts'])
    leaves['final_replay'].require_native_output_ownership(bundle,
        {role: item for role, item in roles['Native'].items() if role != 'Startup'})
    for side in leaves['final'].SIDES:
        for role, item in roles[side].items():
            owner = 'Policy' if side == 'Native' and role != 'Startup' else side
            descriptor = plan['Authority']['Policy'] if owner == 'Policy' else plan['Authority']['Captures'][owner]
            root = Path(descriptor['Build' if owner == 'Policy' else 'Root'])
            path = Path(item['Path'])
            need(path.is_relative_to(root), 'selected final own-side artifact containment/' + side + '/' + role)
            need(receipts[owner]['Manifest']['Artifacts'].get(path.relative_to(root).as_posix()) == item['Sha256'],
                 'selected final role is owned by its exact manifest/' + side + '/' + role)
    return leaves['final'].inspect(core, lambda name: raw[str(Path(name))], policy, captures,
        {name: helpers['final_' + name] for name in leaves['final'].HELPERS},
        raw[plan['Ledgers']['Master']['Path']], raw[plan['Ledgers']['Policy']['Path']], require_policy=require_policy)


def join_selected_final(plan, facts, provenance, auxiliary, final_worker, leaves):
    leaf = leaves['final']; selected_final_records(plan)
    authority, shared = plan['Authority'], provenance['Authority']['Shared']
    need(set(authority) == {'Policy', 'Captures', 'Inventory'}, 'closed selected final authority')
    same(authority['Policy'], provenance['Authority']['PolicyAuthority'], 'same independent selected final policy')
    same(authority['Captures'], auxiliary['Authority']['CensusAuthority']['Captures'], 'same independently admitted final captures')
    same(authority['Inventory'], shared['CurrentInventory'], 'same independently admitted final inventory')
    same(authority['Captures']['Native'], provenance['Authority']['NativeAuthority'], 'same independent final Native descriptor')
    for side, count in zip(leaf.SIDES, (66, 41)):
        group = authority['Captures'][side]
        same(dict(Build=group['Root'], ReceiptSha256=group['ReceiptSha256'], ArtifactsSha256=group['ManifestSha256'],
            CommandsReconstructed=count), shared['CaptureGroups'][side], 'same independent final capture/' + side)
    for name in ('Policy', *leaf.SIDES):
        descriptor = authority['Policy'] if name == 'Policy' else authority['Captures'][name]
        root = Path(descriptor['Build' if name == 'Policy' else 'Root'])
        same(plan['Receipts'][name], dict(Receipt=dict(Path=str(root / 'results.json'), Sha256=descriptor['ReceiptSha256']),
            Manifest=dict(Path=str(root / 'artifacts.json'), Sha256=descriptor['ArtifactsSha256' if name == 'Policy' else 'ManifestSha256'])),
            'canonical own final receipt/manifest/' + name)
    need(plan['Ledgers']['Master']['Path'] == str(Path(authority['Inventory']['Build']) / 'inputs/FREERTOS_ASM_PARITY.md'),
         'canonical captured final master ledger')
    same(plan['Ledgers']['Policy'], dict(Path=str(ROOT / POLICY_LEDGER[0]), Sha256=POLICY_LEDGER[1]), 'fixed final policy ledger')
    same(plan['Roles']['Native']['Machine'], final_worker['Saved']['.ltrans0.ltrans.o'], 'same fresh selected final worker machine')
    for role, key in (('Final', 'Final'), ('LinkMap', 'LinkMap')):
        same(plan['Roles']['Native'][role], final_worker[key], 'same fresh selected final worker role/' + role)
    same(plan['Roles']['Native']['Startup'], final_worker['NativeObjects'][8], 'same independently bound Native startup8')
    cp = auxiliary['Authority']['CensusInputs']
    same(plan['Roles']['Reference']['Final'], cp['Sides']['Reference']['Emitted'], 'same independently bound emitted Reference')
    schema = {'Scope', 'Inputs', 'TransportRoots', 'CanonicalJoin', 'ReadInputs', 'ReadFiles', 'MasterLedgerSha256',
        'PolicyLedgerSha256', 'OwnFinalInputsBound', 'FreshFinalCanonicalRootsRecomputed', 'CanonicalProtocolValidated',
        'TransportControlsExecuted', 'CanonicalControlsExecuted', 'RequiredCellsSatisfied', *leaf.NONCLAIMS}
    need(type(facts) is dict and set(facts) == schema and facts['Scope'] == leaf.SCOPE, 'exact bounded final proof schema/scope')
    same(facts['Inputs'], plan['Roles'], 'same freshly inspected final roles')
    same(facts['ReadInputs'], [dict(Side=side, Role=role, **plan['Roles'][side][role])
        for side in leaf.SIDES for role in leaf.ROLES], 'all twelve ordered actual final role reads')
    for name, value in dict(ReadFiles=12, TransportControlsExecuted=0, CanonicalControlsExecuted=0, RequiredCellsSatisfied=0).items():
        need(type(facts[name]) is int and facts[name] == value, 'literal selected final count/' + name)
    need(all(facts[name] is True for name in ('OwnFinalInputsBound', 'FreshFinalCanonicalRootsRecomputed', 'CanonicalProtocolValidated'))
         and all(facts[name] is False for name in leaf.NONCLAIMS), 'bounded selected final phases/nonclaims')
    for role in ('Master', 'Policy'):
        need(facts[role + 'LedgerSha256'] == plan['Ledgers'][role]['Sha256'], 'same final canonical ledger/' + role)
    roots = facts['TransportRoots']
    need(type(roots) is dict and set(roots) == set(leaf.SIDES), 'two own-side selected final transports')
    names = dict(Native=('SVC_Handler', 'PendSV_Handler', 'fiber_port_start_first_context'),
        Reference=('prvPortStartFirstTask', 'vPortSVCHandler', 'xPortPendSVHandler'))
    for side in leaf.SIDES:
        need(type(roots[side]) is list and len(roots[side]) == 3
             and tuple(row['Name'] for row in roots[side]) == names[side]
             and all(row['GeneratedMachineBoundRootPreservation'] is True and row['CanonicalProtocolValidated'] is False
                     for row in roots[side]), 'three exact generated final roots/' + side)
    proof = facts['CanonicalJoin']
    need(type(proof) is dict and proof['CanonicalProtocolValidated'] is True
         and type(proof['ClosedBodies']) is int and proof['ClosedBodies'] == 6
         and type(proof['RequiredCellsSatisfied']) is int and proof['RequiredCellsSatisfied'] == 0, 'bounded six canonical final bodies')
    same(proof['MachineSha256'], {side: plan['Roles'][side]['Machine']['Sha256'] for side in leaf.SIDES},
         'same canonical final machine bytes on both sides')
    for role in ('Master', 'Policy'):
        need(proof[role + 'LedgerSha256'] == plan['Ledgers'][role]['Sha256'], 'same nested final canonical ledger/' + role)
    for side in leaf.SIDES:
        def indexed(rows):
            need(type(rows) is list and len(rows) == 3 and {row['Name'] for row in rows} == set(names[side]),
                 'three unique final canonical/transport names/' + side)
            return {row['Name']: row for row in rows}
        transports, canonical = indexed(roots[side]), indexed(proof['Roots'][side])
        same(indexed(proof['RawTransportRoots'][side]), transports, 'same actual final raw transports by name/' + side)
        machine, link_map = (plan['Roles'][side][role] for role in ('Machine', 'LinkMap'))
        for name, row in canonical.items():
            transport = transports[name]; origin = transport['RootOrigin']
            same(row['TransportRecord'], transport, 'same canonical final transport record/' + side + '/' + name)
            need(row['MachineProviderSha256'] == machine['Sha256']
                 and row['MachineBodySha256'] == transport['MachineBodySha256']
                 and row['FinalBodySha256'] == transport['BodySha256'], 'same canonical final root byte domains/' + side + '/' + name)
            need(origin['Name'] == name and origin['Provider'] == machine['Path'].replace('\\', '/').casefold()
                 and origin['ProviderSha256'] == machine['Sha256'] and origin['LinkMapSha256'] == link_map['Sha256']
                 and origin['GeneratedMachineOriginBound'] is True and origin['OriginalTranslationUnitOwnership'] is False,
                 'same actual final root provider/map origin/' + side + '/' + name)
    return dict(SelectedFinalCanonicalRootsJoined=True, Roles=copy.deepcopy(plan['Roles']),
        Ledgers=copy.deepcopy(plan['Ledgers']), ReadFiles=12, ClosedBodies=6,
        TransportControlsExecuted=0, CanonicalControlsExecuted=0, RequiredCellsSatisfied=0)


def selected_image_records(plan):
    need(type(plan) is dict and set(plan) == {'Authority', 'Receipts', 'Final', 'Originals', 'Producers', 'DumpProducers', 'Slot', 'Files'},
         'exact selected image input schema')
    need(set(plan['Authority']) == {'Policy', 'Native'} and set(plan['Receipts']) == {'Policy', 'Native'}
         and set(plan['Final']) == {'Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'MachineDisassembly'}
         and set(plan['Originals']) == {'OriginalMachine', 'OriginalFinal', 'MachineAttributes', 'FinalAttributes'}
         and set(plan['Slot']) == {'PortSource', 'GeneratedAssembly'}, 'closed selected image roles')
    need(type(plan['Producers']) is list and len(plan['Producers']) == 2, 'two selected attribute producers')
    need(type(plan['DumpProducers']) is list and len(plan['DumpProducers']) == 2, 'two selected disassembly producers')
    rows = list(plan['Final'].values()) + list(plan['Originals'].values()) + list(plan['Slot'].values())
    for pair in plan['Receipts'].values():
        need(set(pair) == {'Receipt', 'Manifest'}, 'exact selected image receipt pair')
        rows += list(pair.values())
    for producer in plan['Producers'] + plan['DumpProducers']:
        need(set(producer['Files']) == {'Journal', 'Stdout', 'Stderr'}, 'complete selected attribute producer streams')
        rows += list(producer['Files'].values())
    unique, folded = {}, {}
    for item in rows:
        binding(item); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'one selected image input hash')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no selected image case aliases')
        unique[path] = item['Sha256']; folded[path.casefold()] = path
    records = [dict(Path=path, Sha256=digest) for path, digest in sorted(unique.items())]
    need(len(records) == 28, 'twenty-eight distinct selected image roles/receipts/producer streams')
    same(plan['Files'], records, 'complete selected image file union')
    return records


def selected_image_inputs(policy, captures, native_artifacts, selected_final, bind, read, *, leaves, require_policy):
    native = captures['Native']
    originals = leaves['final_bindings'].original_roles(native, binding=bind)
    group = dict(Root=Path(native['Root']), Result=native['Result'], Artifacts=native_artifacts)
    leaves['binding_replay'].original_ownership(group, originals)
    producers = leaves['binding_replay'].producer_bindings(group, originals, SimpleNamespace(read=read))
    for producer in producers:
        command = producer['Command']
        need('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []),
             'literal clean original readelf journal errors')
        need(type(command.get('Seconds')) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0,
             'finite original readelf duration')
    slot = leaves['final_isolation'].role_bindings(policy, captures, binding=bind, require_policy=require_policy)
    final = copy.deepcopy(selected_final['Roles']['Native'])
    leaves['final_replay'].require_native_output_ownership(policy, {role: item for role, item in final.items() if role != 'Startup'})
    dump_producers = leaves['effect_replay'].dump_producers(SimpleNamespace(watch=SimpleNamespace(read=read)), policy, final)
    for producer in dump_producers:
        command = producer['Command']
        need(('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []))
             and type(command.get('Seconds')) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0,
             'literal clean finite original objdump journal')
    startup = native['Result']['Sources'][8]
    same(final['Startup'], bind(startup['Object'], startup['ObjectSha256']), 'same selected image original startup8')
    plan = dict(Authority=dict(Policy=copy.deepcopy(policy['Descriptor']),
        Native={key: copy.deepcopy(value) for key, value in native.items() if key != 'Result'}),
        Receipts={name: copy.deepcopy(selected_final['Receipts'][name]) for name in ('Policy', 'Native')},
        Final=final, Originals=originals, Producers=producers, DumpProducers=dump_producers, Slot=slot)
    rows = list(final.values()) + list(originals.values()) + list(slot.values())
    rows += [row for pair in plan['Receipts'].values() for row in pair.values()]
    rows += [row for producer in producers + dump_producers for row in producer['Files'].values()]
    unique = {row['Path']: bind(row['Path'], row['Sha256']) for row in rows}
    plan['Files'] = [unique[path] for path in sorted(unique)]
    selected_image_records(plan)
    return plan


def inspect_selected_image(plan, read, core, source_facts, selected_final_facts, leaves, helpers, provider_facts):
    raw = {}
    for item in selected_image_records(plan):
        value = read(Path(item['Path']), item['Sha256'])
        need(type(value) is bytes and sha(value) == item['Sha256'], 'complete selected image immutable preflight')
        raw[item['Path']] = value
    parsed = leaves['census'].parsed
    groups = {name: {role: parsed(raw[row['Path']]) for role, row in pair.items()} for name, pair in plan['Receipts'].items()}
    policy = dict(Root=Path(plan['Authority']['Policy']['Build']), Descriptor=plan['Authority']['Policy'],
        Result=groups['Policy']['Receipt'], Artifacts=groups['Policy']['Manifest']['Artifacts'])
    captures = dict(Native=dict(plan['Authority']['Native'], Result=groups['Native']['Receipt']))
    def snapshot(p, h):
        value = raw[str(Path(p))]
        need(sha(value) == h, 'selected image helper uses only exact preflighted bytes')
        return value
    rederived = selected_image_inputs(policy, captures, groups['Native']['Manifest']['Artifacts'],
        dict(Roles=dict(Native=plan['Final']), Receipts=plan['Receipts']),
        lambda p, h: binding(dict(Path=p, Sha256=h)), snapshot,
        leaves=leaves, require_policy=helpers['provider_controls'].require_report)
    same(plan, rederived, 'selected image roles and producer proofs rederived from raw receipts')
    native = {role: Path(row['Path']) for role, row in plan['Final'].items()}
    image = core.FinalImage(native['Machine'], native['Final'], native['Disassembly'],
        provider_objects={str(native['Machine']): native['Machine'], str(native['Startup']): native['Startup']},
        link_map=native['LinkMap'], float_abi='soft')
    originals = {role: core._ELF(Path(plan['Originals']['Original' + role]['Path']), kind)
                 for role, kind in (('Machine', 'ET_REL'), ('Final', 'ET_EXEC'))}
    texts = {role: raw[plan['Originals'][role + 'Attributes']['Path']] for role in ('Machine', 'Final')}
    bindings = leaves['final_bindings'].inspect(image, core, originals, texts,
        {name: helpers['image_binding_' + name] for name in leaves['final_bindings'].HELPERS})
    root_join = leaves['final_bindings'].join_origins(selected_final_facts['TransportRoots']['Native'], bindings['BindingProof'])
    isolation = leaves['final_isolation'].inspect(raw[plan['Slot']['PortSource']['Path']],
        raw[plan['Slot']['GeneratedAssembly']['Path']], image, core, bindings['BindingProof'],
        {name: helpers['image_slot_' + name] for name in leaves['final_isolation'].HELPERS})
    thread = leaves['final_thread'].inspect(source_facts, bindings['BindingProof'], isolation['SlotProof'])
    surface = copy.deepcopy(provider_facts['IRDefinitionSurface'])
    effects = leaves['final_common_effects'].inspect(image, core,
        dict(attributes=helpers['attributes'], slot_core=helpers['image_slot_slot_core'], policy=helpers['provider_policy']),
        raw[plan['Final']['MachineDisassembly']['Path']], raw[plan['Final']['Disassembly']['Path']], surface)
    effect_join = leaves['effect_replay'].join_origins(effects, bindings['BindingProof'], isolation['SlotProof'], thread)
    return dict(Bindings=bindings, RootBindingJoin=root_join, Isolation=isolation, ThreadPlacement=thread,
        CommonEffects=effects, CommonOriginJoin=effect_join, IRDefinitionSurface=surface)


def join_selected_image(plan, facts, provenance, selected_final, selected_final_facts, source_facts, final_worker, leaves,
                        provider_facts, tools):
    selected_image_records(plan)
    need(type(facts) is dict and set(facts) == {'Bindings', 'RootBindingJoin', 'Isolation', 'ThreadPlacement',
        'CommonEffects', 'CommonOriginJoin', 'IRDefinitionSurface'},
         'exact selected image fact groups')
    authority = plan['Authority']; au, pp = provenance['Authority'], provenance['Provider']
    same(authority['Policy'], au['PolicyAuthority'], 'same independent selected image policy')
    same(authority['Native'], au['NativeAuthority'], 'same independent selected image Native')
    same(plan['Final'], selected_final['Roles']['Native'], 'same freshly inspected selected final roles')
    for name in ('Policy', 'Native'):
        other = selected_final['Authority']['Policy'] if name == 'Policy' else selected_final['Authority']['Captures']['Native']
        same(authority[name], other, 'same selected image/final authority/' + name)
        same(plan['Receipts'][name], selected_final['Receipts'][name], 'same selected image/final raw receipt pair/' + name)
    root = Path(authority['Native']['Root']); directory = root / 'emit-relocs'
    native = final_worker['Authority']['Native']
    rederived_originals = leaves['final_bindings'].original_roles(dict(Root=str(root), Result=native),
        binding=lambda p, h: binding(dict(Path=p, Sha256=h)))
    same(plan['Originals'], rederived_originals, 'same independently bound original attribute providers')
    for role, name in (('OriginalMachine', 'image.elf.ltrans0.ltrans.o'), ('OriginalFinal', 'image.elf'),
            ('MachineAttributes', 'image.elf.ltrans0.ltrans.o.readelf'), ('FinalAttributes', 'image.elf.readelf')):
        need(plan['Originals'][role]['Path'] == str(directory / name), 'own emitted original attribute role/' + role)
    for producer, role, index in zip(plan['Producers'], ('MachineAttributes', 'FinalAttributes'), (60, 63)):
        need(set(producer) == {'Role', 'CommandIndex', 'Command', 'Files', 'Attribute', 'JournalEqualsCommand',
            'StdoutEqualsAttributeBytes', 'EmptyStderr'} and producer['Role'] == role
            and type(producer['CommandIndex']) is int and producer['CommandIndex'] == index
            and all(producer[name] is True for name in ('JournalEqualsCommand', 'StdoutEqualsAttributeBytes', 'EmptyStderr')),
            'exact original attribute producer proof/' + role)
        same(producer['Attribute'], plan['Originals'][role], 'same actual original readelf text/' + role)
        same(producer['Command'], native['Commands'][index], 'same independently bound actual readelf command/' + role)
        command = producer['Command']
        need(('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []))
             and type(command.get('Seconds')) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0,
             'clean finite independently bound readelf journal/' + role)
        need(producer['Files']['Stdout']['Sha256'] == producer['Attribute']['Sha256']
             and producer['Files']['Stderr']['Sha256'] == sha(b''), 'actual readelf stdout/empty stderr identities/' + role)
        for kind, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr')):
            need(producer['Files'][kind]['Path'] == str(root / ('command-%04d.%s' % (index, suffix))),
                 'canonical original attribute producer stream/' + role + '/' + kind)
    policy_root = Path(authority['Policy']['Build'])
    report = final_worker['Authority']['Report']
    for producer, role, output_role, index in zip(plan['DumpProducers'], ('Final', 'Machine'),
            ('Disassembly', 'MachineDisassembly'), (35, 36)):
        need(set(producer) == {'Role', 'CommandIndex', 'Command', 'Files', 'Disassembly', 'JournalEqualsCommand',
            'StdoutEqualsDisassembly', 'EmptyStderr'} and producer['Role'] == role
            and type(producer['CommandIndex']) is int and producer['CommandIndex'] == index
            and all(producer[name] is True for name in ('JournalEqualsCommand', 'StdoutEqualsDisassembly', 'EmptyStderr')),
            'exact selected objdump producer proof/' + role)
        same(producer['Disassembly'], plan['Final'][output_role], 'same actual selected disassembly/' + role)
        command = producer['Command']
        same(command, report['Commands'][index], 'same independently bound selected objdump command/' + role)
        same(command['Argv'], [tools['objdump']['Path'], '-drwC', '-z', plan['Final'][role]['Path']],
             'same independently admitted selected objdump tool/recipe/' + role)
        need(report['InputHashes'].get(tools['objdump']['Path']) == tools['objdump']['Sha256'],
             'same independently admitted selected objdump identity/' + role)
        need(command['State'] == 'TERMINAL' and command['Status'] == 'PASS' and command['TimedOut'] is False
             and type(command['Exit']) is int and command['Exit'] == 0
             and type(command['ExpectedExit']) is int and command['ExpectedExit'] == 0
             and command['Cwd'] == str(policy_root)
             and ('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []))
             and type(command.get('Seconds')) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0,
             'clean finite independently bound selected objdump journal/' + role)
        for kind, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr')):
            relative = 'commands/%03d.%s' % (index, suffix)
            need(producer['Files'][kind]['Path'] == str(policy_root / relative)
                 and producer['Files'][kind]['Sha256'] == final_worker['Authority']['Artifacts'][relative],
                 'canonical selected objdump stream/' + role + '/' + kind)
        need(command['Stdout'] == 'commands/%03d.stdout' % index and command['Stderr'] == 'commands/%03d.stderr' % index
             and command['StdoutSha256'] == producer['Files']['Stdout']['Sha256'] == plan['Final'][output_role]['Sha256']
             and command['StderrSha256'] == producer['Files']['Stderr']['Sha256'] == sha(b''),
             'same actual complete selected disassembly/empty stderr hashes/' + role)
    port = 'fiber/port/ARM_CM3/fiber_port.c'
    same(plan['Slot']['PortSource'], pp['ProjectSources'][port], 'same independently admitted selected CM3 port source')
    source = pp['NativeSources'][3]
    same(plan['Slot']['PortSource'], dict(Path=source['Source'], Sha256=source['SourceSha256']), 'same actual Native source3')
    need(plan['Slot']['GeneratedAssembly']['Path'] == str(Path(authority['Policy']['Build']) / 'final-supported/image.elf.ltrans0.ltrans.s'),
         'canonical actual selected machine-producing assembly')
    same(plan['Slot']['GeneratedAssembly'], final_worker['Saved']['.ltrans0.ltrans.s'], 'same freshly bound actual assembler input')
    for name, leaf_name, scope_flags in (
        ('Bindings', 'final_bindings', ('RuntimeProviderBindingsValidated', 'FinalLinkContractValidated', 'ExactAttributeTransferValidated')),
        ('Isolation', 'final_isolation', ('SlotIsolationValidated', 'SameFinalBindingOriginsValidated')),
        ('ThreadPlacement', 'final_thread', ('ThreadPlacementJoined',))):
        proof, leaf = facts[name], leaves[leaf_name]
        extra = dict(Bindings={'AttributeTransfers', 'BindingProof'}, Isolation={'SlotProof', 'BindingOriginJoin'},
            ThreadPlacement={'Origins', 'SourceAnnotationAnchors', 'MachineSha256', 'FinalSha256', 'LinkMapSha256'})[name]
        need(type(proof) is dict and set(proof) == {'Scope', 'RequiredCellsSatisfied', *scope_flags, *leaf.NONCLAIMS} | extra,
             'exact selected image leaf schema/' + name)
        need(proof['Scope'] == leaf.SCOPE and all(proof[key] is True for key in scope_flags)
             and type(proof['RequiredCellsSatisfied']) is int and proof['RequiredCellsSatisfied'] == 0
             and all(proof[key] is False for key in leaf.NONCLAIMS), 'bounded fresh selected image proof/' + name)
    bindings, isolation = facts['Bindings'], facts['Isolation']
    bp, sp = bindings['BindingProof'], isolation['SlotProof']
    need(leaves['image_binding_validator'].require_proof(bp, emit_relocs=True) is bp, 'unchanged terminal binding validator')
    need(leaves['image_slot_validator'].require_slot_result(sp) is None, 'unchanged terminal slot validator')
    for proof in (bp, sp):
        for name in set(leaves['final_bindings'].NONCLAIMS) | set(leaves['final_isolation'].NONCLAIMS):
            need(name not in proof or proof[name] is False, 'no stronger nested selected image claim/' + name)
    for proof in (bp, sp, facts['ThreadPlacement']):
        for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('LinkMapSha256', 'LinkMap')):
            need(proof[field] == plan['Final'][role]['Sha256'], 'same selected image digest/' + field)
    need(bp['StartupSha256'] == plan['Final']['Startup']['Sha256']
         and bp['MachineProvider'] == plan['Final']['Machine']['Path'].replace('\\', '/').casefold()
         and bp['StartupProvider'] == plan['Final']['Startup']['Path'].replace('\\', '/').casefold(), 'same binding machine/startup provider cohort')
    transfers = bindings['AttributeTransfers']
    need(type(transfers) is dict and set(transfers) == {'Machine', 'Final'}, 'two actual attribute transfers')
    for role, transfer in transfers.items():
        need(transfer['Selected']['ElfSha256'] == plan['Final'][role]['Sha256']
             and transfer['Original']['ElfSha256'] == plan['Originals']['Original' + role]['Sha256']
             and transfer['OriginalReadelfSha256'] == plan['Originals'][role + 'Attributes']['Sha256']
             and transfer['AttributeBytesIdentical'] is True and transfer['OnlyAttributeTextTransferred'] is True
             and transfer['OtherReadelfFieldsTrusted'] is False, 'same raw attribute transfer domains/' + role)
        same(transfer['Selected']['Header'], transfer['Original']['Header'], 'same raw attribute storage header/' + role)
        need(transfer['Selected']['Sha256'] == transfer['Original']['Sha256'], 'same raw attribute bytes/' + role)
    need(sp['SourceSha256'] == plan['Slot']['PortSource']['Sha256']
         and sp['AssemblySha256'] == plan['Slot']['GeneratedAssembly']['Sha256'], 'same actual slot source/assembly inputs')
    root_join = leaves['final_bindings'].join_origins(selected_final_facts['TransportRoots']['Native'], bp)
    same(facts['RootBindingJoin'], root_join, 'recomputed same-final root/binding origin join')
    slot_join = leaves['final_isolation'].join_origins(sp, bp)
    same(isolation['BindingOriginJoin'], slot_join, 'recomputed same-final slot/binding origin join')
    thread = leaves['final_thread'].inspect(source_facts, bp, sp)
    same(facts['ThreadPlacement'], thread, 'recomputed source annotations and Thread placement')
    common = join_selected_common_effects(plan, facts, provider_facts, leaves)
    need(len(bp['MandatoryDefinitions']) == 30 and len(bp['AdditionalConsumerOrigins']) == 3
         and len(sp['CommonBodies']) == 6 and len(thread['Origins']) == 3, 'complete bounded selected image catalogs')
    return dict(SelectedImageFactsJoined=True, Final=copy.deepcopy(plan['Final']), Slot=copy.deepcopy(plan['Slot']),
        AttributeTransfers=2, MandatoryDefinitions=30, AdditionalConsumerOrigins=3, SharedRootOrigins=5,
        SlotCommonBodies=6, SharedSlotOrigins=5, ThreadFunctions=3, CommonEffects=common, RequiredCellsSatisfied=0)


def join_selected_common_effects(plan, facts, provider_facts, leaves):
    leaf = leaves['final_common_effects']; effects = facts['CommonEffects']
    fields = {'Scope', 'CommonBodyEffectsInspected', 'ProtectedFunctions', 'CompleteCommonBodiesPreserved',
        'WholeImageNamedCompilerArtifactsAbsent', 'ProtectedCloneNamesAbsent', 'Origins', 'Bodies',
        'MachineCensus', 'FinalCensus', 'AppliedCommonReferences', 'MachineSha256', 'FinalSha256', 'LinkMapSha256',
        'RequiredCellsSatisfied', *leaf.NONCLAIMS}
    need(type(effects) is dict and set(effects) == fields and effects['Scope'] == leaf.SCOPE,
         'exact selected common-effect schema/scope')
    need(all(effects[name] is True for name in ('CommonBodyEffectsInspected', 'CompleteCommonBodiesPreserved',
        'WholeImageNamedCompilerArtifactsAbsent', 'ProtectedCloneNamesAbsent'))
         and type(effects['ProtectedFunctions']) is int and effects['ProtectedFunctions'] == 14
         and type(effects['RequiredCellsSatisfied']) is int and effects['RequiredCellsSatisfied'] == 0
         and all(effects[name] is False for name in leaf.NONCLAIMS), 'bounded selected common effects')
    same(facts['IRDefinitionSurface'], provider_facts['IRDefinitionSurface'], 'same freshly recomputed selected provider IR surface')
    catalogs = {}
    for name, role, dump, final in (('MachineCensus', 'Machine', 'MachineDisassembly', False),
                                   ('FinalCensus', 'Final', 'Disassembly', True)):
        census = effects[name]
        fields = {'Status', 'Scope', 'ObjectSha256', 'DisassemblySha256', 'FinalELF', 'FunctionsAudited',
            'FunctionEvidence', 'DefinitionsFromIR', 'DefinitionSurface', 'Undefined', 'AllowedMemoryHelpers',
            'References', 'Padding', 'UnownedMappedPools', 'ExecutableInstructionBytes', 'ExecutableMappedDataBytes',
            'CompleteExecutableCensus', 'ForbiddenDependenciesAbsent', 'RecognizedForbiddenFormsAbsent',
            'RecognizedForbiddenForms', 'FullInstructionSemantics', 'SourceIRSemantics', 'OriginalTranslationUnitOwnership',
            'AttributeOnlyProtection', 'GeneralRegistersOnlyEffectProved', 'CPUExecution', 'BoardExecution',
            'GlobalQualification', 'RequiredCellsSatisfied'}
        need(type(census) is dict and set(census) == fields | ({'FinalRootVectorBindings'} if final else set()),
             'exact selected whole-image census schema/' + name)
        need(census['Status'] == 'CM3-LTO-PORT-POLICY-MACHINE-PASS'
             and census['Scope'] == 'CM3_O2_LTO_SUPPORTED_PORT_POLICY_COMPONENT_ONLY'
             and census['FinalELF'] is final
             and census['ObjectSha256'] == plan['Final'][role]['Sha256']
             and census['DisassemblySha256'] == plan['Final'][dump]['Sha256']
             and all(census[key] is True for key in ('CompleteExecutableCensus', 'ForbiddenDependenciesAbsent',
                 'RecognizedForbiddenFormsAbsent'))
             and all(census[key] is False for key in ('FullInstructionSemantics', 'SourceIRSemantics',
                 'OriginalTranslationUnitOwnership', 'AttributeOnlyProtection', 'GeneralRegistersOnlyEffectProved',
                 'CPUExecution', 'BoardExecution', 'GlobalQualification'))
             and type(census['RequiredCellsSatisfied']) is int and census['RequiredCellsSatisfied'] == 0,
             'same bounded selected whole-image census/' + name)
        same(census['DefinitionSurface'], facts['IRDefinitionSurface'], 'same fresh whole-image IR surface/' + name)
        if final:
            vector = census['FinalRootVectorBindings']
            need(type(vector) is dict and set(vector) == {'VectorSha256', 'Words', 'Entry', 'SVC', 'PendSV', 'CanonicalRootProtocolsValidated'}
                 and vector['CanonicalRootProtocolsValidated'] is False
                 and type(vector['Words']) is int and vector['Words'] == 256
                 and type(vector['VectorSha256']) is str and re.fullmatch('[A-F0-9]{64}', vector['VectorSha256']) is not None
                 and all(type(vector[key]) is int and 0 < vector[key] < 1 << 32 and vector[key] & 1 for key in ('Entry', 'SVC', 'PendSV')),
                 'bounded selected whole-image vector evidence, not a canonical protocol proof')
        rows = census['FunctionEvidence']
        need(type(rows) is list and type(census['FunctionsAudited']) is int and census['FunctionsAudited'] >= 14
             and len(rows) == census['FunctionsAudited'] and len({row['Name'] for row in rows}) == len(rows)
             and all(type(row) is dict and set(row) == {'Name', 'Symbol', 'Instructions', 'DataBytes', 'References', 'BodySha256'}
                 and type(row['Instructions']) is int and row['Instructions'] > 0
                 and type(row['DataBytes']) is int and row['DataBytes'] >= 0 for row in rows),
             'complete distinct selected whole-image function catalog/' + name)
        catalogs[name] = {row['Name']: row for row in rows}
    for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('LinkMapSha256', 'LinkMap')):
        need(effects[field] == plan['Final'][role]['Sha256'], 'same selected common-effect image/' + field)
    origins, bodies = effects['Origins'], effects['Bodies']
    need(type(origins) is list and type(bodies) is list and len(origins) == len(bodies) == 14
         and [row['Name'] for row in origins] == [row['Name'] for row in bodies] == list(leaf.PROTECTED),
         'complete ordered fourteen common origins/bodies')
    references = 0
    for origin, body in zip(origins, bodies):
        need(set(body) == {'Name', 'OriginalBodySha256', 'FinalBodySha256', 'Size', 'InstructionCount',
            'MappedData', 'References', 'CompleteBodyPreserved', 'NamedCompilerEffects'}
             and body['CompleteBodyPreserved'] is True and type(body['NamedCompilerEffects']) is int and body['NamedCompilerEffects'] == 0
             and type(body['Size']) is int and body['Size'] > 0 and body['Size'] == origin['Size']
             and type(body['InstructionCount']) is int and body['InstructionCount'] > 0
             and origin['Provider'] == facts['Bindings']['BindingProof']['MachineProvider'],
             'bounded complete selected common body/' + body['Name'])
        for census_name, symbol, digest in (('MachineCensus', 'Original', 'OriginalBodySha256'),
                                           ('FinalCensus', 'Final', 'FinalBodySha256')):
            row = catalogs[census_name].get(body['Name'])
            need(type(row) is dict and row['Name'] == body['Name'] and row['BodySha256'] == body[digest]
                 and type(body[digest]) is str and re.fullmatch('[A-F0-9]{64}', body[digest]) is not None,
                 'same complete selected common body digest/' + census_name + '/' + body['Name'])
            same(row['Symbol'], origin[symbol], 'same complete selected common definition/' + census_name + '/' + body['Name'])
            need(row['Instructions'] == body['InstructionCount'], 'same selected common instruction coverage/' + body['Name'])
        need(type(body['References']) is list, 'literal selected common reference rows')
        references += len(body['References'])
    need(type(effects['AppliedCommonReferences']) is int and effects['AppliedCommonReferences'] == references,
         'exact selected common reference count')
    joined = leaves['effect_replay'].join_origins(effects, facts['Bindings']['BindingProof'],
        facts['Isolation']['SlotProof'], facts['ThreadPlacement'])
    same(facts['CommonOriginJoin'], joined, 'recomputed selected common binding/slot/Thread origin joins')
    return dict(CommonBodyEffectsJoined=True, WholeImageCensuses=2, ProtectedFunctions=14,
        AppliedCommonReferences=references, Catalogs=copy.deepcopy(joined['Catalogs']), RequiredCellsSatisfied=0)


def original_image_inputs(captures, manifests, ledgers, bind):
    need(set(captures) == set(manifests) == {'Native', 'Reference'}, 'two original image capture authorities')
    authority, receipts, tools, native_roles = {}, {}, {}, {}
    for side, count, source_count, startup_index in (('Native', 66, 9, 8), ('Reference', 41, 4, 3)):
        group = captures[side]
        need(type(group) is dict and set(group) == {'Root', 'Result', 'ReceiptSha256', 'ManifestSha256'},
             'closed original capture/' + side)
        root, report, artifacts = Path(group['Root']), group['Result'], manifests[side]
        authority[side] = {key: copy.deepcopy(value) for key, value in group.items() if key != 'Result'}
        need(report['Profile'] == 'CM3' and report['Mode'] == 'O2-lto' and report['Linkage'] == 'archive'
             and report['LTO'] is True and len(report['Commands']) == count and len(report['Sources']) == source_count,
             'fixed original image profile/' + side)
        if side == 'Reference':
            need(report['ReferenceCommit'] == 'a50edad08b29052631aa469d4df6e6ec7ff68878', 'fixed original FreeRTOS reference')
        def owned(path, digest=None):
            path = Path(path); value = artifacts[path.relative_to(root).as_posix()]
            need(digest is None or value == digest, 'original manifest-owned role/' + str(path))
            return bind(str(path), value)
        receipts[side] = dict(Receipt=owned(root / 'results.json', group['ReceiptSha256']),
            Manifest=bind(str(root / 'artifacts.json'), group['ManifestSha256']))
        names = ('readelf', 'objdump') if side == 'Native' else ('objdump',)
        tools[side] = {name: owned(root / ('toolchain/bin/arm-none-eabi-' + name + '.exe'),
            report['InputHashes'][str(root / ('toolchain/bin/arm-none-eabi-' + name + '.exe'))]) for name in names}
        links = report['Links']
        need(type(links) is list and len(links) == 2 and [row['Kind'] for row in links] == ['ordinary', 'emit-relocs'],
             'two ordered original link twins/' + side)
        startup = report['Sources'][startup_index]
        startup = owned(startup['Object'], startup['ObjectSha256'])
        rows = {}
        for link in links:
            kind = link['Kind']
            if side == 'Reference' and kind != 'emit-relocs': continue
            directory = root / kind
            paths = dict(Machine=directory / 'image.elf.ltrans0.ltrans.o', Final=directory / 'image.elf',
                Disassembly=directory / 'image.elf.dis', LinkMap=directory / 'image.map')
            need(link['Path'] == str(paths['Final']) and link['Machine'] == str(paths['Machine'])
                 and link['Map'] == str(paths['LinkMap']), 'canonical own original image paths/' + side + '/' + kind)
            if side == 'Native':
                paths.update(Attributes=directory / 'image.elf.readelf',
                    MachineAttributes=directory / 'image.elf.ltrans0.ltrans.o.readelf')
            if kind == 'emit-relocs': paths['MachineDisassembly'] = directory / 'image.elf.ltrans0.ltrans.o.dis'
            rows[kind] = {name: owned(path) for name, path in paths.items()}
            rows[kind]['Startup'] = copy.deepcopy(startup)
            for role, field in (('Final', 'Sha256'), ('Machine', 'MachineSha256'), ('LinkMap', 'MapSha256')):
                need(rows[kind][role]['Sha256'] == link[field], 'same original link digest/' + side + '/' + role)
            for name, item in rows[kind].items():
                if name != 'Startup':
                    need(item['Sha256'] == link['EntireDirectoryArtifacts'][Path(item['Path']).name],
                         'same captured original link-directory ownership/' + side + '/' + name)
        if side == 'Native': native_roles = rows
        else: reference = rows['emit-relocs']
    producers = []
    for side, kind, role, index, tool, input_role in ORIGINAL_INSPECTIONS:
        root = Path(captures[side]['Root']); report, artifacts = captures[side]['Result'], manifests[side]
        roles = native_roles[kind] if side == 'Native' else reference
        command = report['Commands'][index]
        flags = ['-hSWsrA', '-lW'] if tool == 'readelf' else ['-drwC', '-Mreg-names-std']
        same(command['Argv'], [tools[side][tool]['Path'], *flags, roles[input_role]['Path']], 'exact original inspector recipe')
        need(command['State'] == 'TERMINAL' and command['Status'] == 'PASS' and type(command['Exit']) is int
             and command['Exit'] == 0 and command['TimedOut'] is False and command['Cwd'] == str(root)
             and command['Label'] == 'inspect ' + Path(roles[role]['Path']).name
             and command['StdoutCaptured'] is True and command['StderrCaptured'] is True
             and command['Error'] is None and command['FailurePhase'] is None
             and type(command['ClosingErrors']) is list and command['ClosingErrors'] == []
             and ('JournalErrors' not in command or (type(command['JournalErrors']) is list and command['JournalErrors'] == []))
             and type(command.get('Seconds')) in (int, float) and math.isfinite(command['Seconds']) and command['Seconds'] >= 0,
             'clean finite terminal original inspector/' + side + '/' + str(index))
        files = {name: bind(str(root / ('command-%04d.%s' % (index, suffix))), artifacts['command-%04d.%s' % (index, suffix)])
            for name, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr'))}
        need(files['Stdout']['Sha256'] == roles[role]['Sha256'] and files['Stderr']['Sha256'] == sha(b''),
             'original inspector complete stdout/empty stderr digest')
        producers.append(dict(Side=side, Kind=kind, Role=role, CommandIndex=index, Command=copy.deepcopy(command),
            Files=files, Output=copy.deepcopy(roles[role])))
    plan = dict(Authority=dict(Captures=authority), Receipts=receipts, Native=native_roles,
        Reference=reference, Tools=tools, Ledgers=copy.deepcopy(ledgers), Producers=producers)
    rows = [item for roles in native_roles.values() for item in roles.values()] + list(reference.values())
    rows += [item for pair in receipts.values() for item in pair.values()] + list(ledgers.values())
    rows += [item for group in tools.values() for item in group.values()]
    rows += [item for producer in producers for item in producer['Files'].values()]
    unique = {row['Path']: bind(row['Path'], row['Sha256']) for row in rows}
    plan['Files'] = [unique[path] for path in sorted(unique)]
    original_image_records(plan)
    return plan


def original_image_records(plan):
    need(type(plan) is dict and set(plan) == {'Authority', 'Receipts', 'Native', 'Reference', 'Tools', 'Ledgers', 'Producers', 'Files'},
         'exact original image input schema')
    need(set(plan['Authority']) == {'Captures'} and set(plan['Authority']['Captures']) == set(plan['Receipts']) == {'Native', 'Reference'}
         and set(plan['Native']) == {'ordinary', 'emit-relocs'} and set(plan['Ledgers']) == {'Master', 'Policy'}
         and set(plan['Tools']) == {'Native', 'Reference'}, 'closed original image authorities/roles')
    roles = {'Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'Attributes', 'MachineAttributes'}
    need(set(plan['Native']['ordinary']) == roles and set(plan['Native']['emit-relocs']) == roles | {'MachineDisassembly'}
         and set(plan['Reference']) == {'Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'MachineDisassembly'}
         and set(plan['Tools']['Native']) == {'readelf', 'objdump'} and set(plan['Tools']['Reference']) == {'objdump'},
         'exact original image binary/tool roles')
    rows = [item for group in plan['Native'].values() for item in group.values()] + list(plan['Reference'].values())
    for pair in plan['Receipts'].values():
        need(type(pair) is dict and set(pair) == {'Receipt', 'Manifest'}, 'closed original receipt pair')
        rows += list(pair.values())
    rows += list(plan['Ledgers'].values()) + [item for group in plan['Tools'].values() for item in group.values()]
    need(type(plan['Producers']) is list and len(plan['Producers']) == 9, 'nine original inspection producers')
    for producer in plan['Producers']:
        need(set(producer) == {'Side', 'Kind', 'Role', 'CommandIndex', 'Command', 'Files', 'Output'}
             and type(producer['Files']) is dict and set(producer['Files']) == {'Journal', 'Stdout', 'Stderr'},
             'complete original inspection producer declaration')
        rows += list(producer['Files'].values())
    unique, folded = {}, {}
    for item in rows:
        binding(item); path = item['Path']
        need(path not in unique or unique[path] == item['Sha256'], 'one original image input hash')
        need(path.casefold() not in folded or folded[path.casefold()] == path, 'no original image case aliases')
        unique[path] = item['Sha256']; folded[path.casefold()] = path
    records = [dict(Path=p, Sha256=h) for p, h in sorted(unique.items())]
    need(len(records) == 56, 'fifty-six distinct original image evidence bindings')
    same(plan['Files'], records, 'complete original image input union')
    return records


def original_image_metadata(plan, metadata, leaves):
    need(type(metadata) is dict and set(metadata) == {'Native', 'Reference'}, 'two raw original metadata groups')
    captures, manifests = {}, {}
    for side in ('Native', 'Reference'):
        pair = metadata[side]
        need(type(pair) is dict and set(pair) == {'Receipt', 'Manifest'}, 'raw original receipt/manifest text pair')
        parsed = {}
        for role in ('Receipt', 'Manifest'):
            need(type(pair[role]) is str, 'literal raw original JSON text')
            raw = pair[role].encode('utf-8')
            need(sha(raw) == plan['Receipts'][side][role]['Sha256'], 'same exact raw original metadata digest/' + side + '/' + role)
            parsed[role] = leaves['census'].parsed(raw)
        need(set(parsed['Manifest']) == {'Artifacts'}, 'closed original artifact manifest')
        captures[side] = dict(plan['Authority']['Captures'][side], Result=parsed['Receipt'])
        manifests[side] = parsed['Manifest']['Artifacts']
    rederived = original_image_inputs(captures, manifests, plan['Ledgers'], lambda p, h: binding(dict(Path=p, Sha256=h)))
    same(plan, rederived, 'original roles/producers rederived from exact raw metadata')
    return captures


def inspect_original_images(plan, read, core, leaves, helpers):
    raw = {}
    for item in original_image_records(plan):
        value = read(Path(item['Path']), item['Sha256'])
        need(type(value) is bytes and sha(value) == item['Sha256'], 'all original image bytes preflight')
        raw[item['Path']] = value
    metadata = {side: {role: raw[item['Path']].decode('utf-8') for role, item in pair.items()}
        for side, pair in plan['Receipts'].items()}
    original_image_metadata(plan, metadata, leaves)
    producers = []
    for row in plan['Producers']:
        files = row['Files']
        same(leaves['census'].parsed(raw[files['Journal']['Path']]), row['Command'], 'actual original inspector journal equals capture')
        need(raw[files['Stdout']['Path']] == raw[row['Output']['Path']] and raw[files['Stderr']['Path']] == b'',
             'actual original inspector stdout/output equality and empty stderr')
        producers.append(dict(copy.deepcopy(row), JournalEqualsCommand=True, StdoutEqualsOutput=True, EmptyStderr=True))
    bindings = []
    for kind in ('ordinary', 'emit-relocs'):
        roles = {name: Path(item['Path']) for name, item in plan['Native'][kind].items()}
        image = core.FinalImage(roles['Machine'], roles['Final'], roles['Disassembly'],
            provider_objects={str(roles['Machine']): roles['Machine'], str(roles['Startup']): roles['Startup']},
            link_map=roles['LinkMap'], float_abi='soft')
        proof = helpers['image_binding_archive_bindings'].inspect(image, core, helpers['image_binding_link_audit'],
            helpers['image_binding_original_bindings'], raw[str(roles['Attributes'])].decode('ascii'),
            emit_relocs=kind == 'emit-relocs', machine_attributes_text=raw[str(roles['MachineAttributes'])].decode('ascii'))
        need(leaves['image_binding_validator'].require_proof(proof, emit_relocs=kind == 'emit-relocs') is proof,
             'unchanged original runtime binding validator')
        bindings.append(dict(Kind=kind, Proof=proof))
    roots, views = {}, {}
    for side in ('Native', 'Reference'):
        row = plan['Native']['emit-relocs'] if side == 'Native' else plan['Reference']
        paths = {name: Path(item['Path']) for name, item in row.items()}
        adapter, protocol = helpers['final_' + side.lower() + '_roots'], helpers['final_' + side.lower() + '_protocol']
        factory = adapter.NativeCM3LTOImage if side == 'Native' else adapter.ReferenceCM3LTOImage
        image = factory(core, paths['Machine'], paths['Final'], paths['Disassembly'],
            provider_objects={str(paths['Machine']): paths['Machine'], str(paths['Startup']): paths['Startup']}, link_map=paths['LinkMap'])
        roots[side] = [image.function(name) for name in adapter.ROOTS]
        decoded = helpers['final_decoder'].Object(paths['Machine'], paths['MachineDisassembly'])
        view = protocol.NativeProtocolView if side == 'Native' else protocol.ReferenceProtocolView
        views[side] = view(decoded, image)
    canonical = helpers['final_archive_join'].check_archive_pair(views['Native'], views['Reference'], helpers['final_checker'],
        raw[plan['Ledgers']['Master']['Path']].decode('ascii'), raw[plan['Ledgers']['Policy']['Path']].decode('ascii'), helpers['final_join'])
    root_join = leaves['final_bindings'].join_origins(roots['Native'], bindings[1]['Proof'])
    return dict(Scope=ORIGINAL_SCOPE, Metadata=metadata, RuntimeBindings=bindings, TransportRoots=roots,
        CanonicalJoin=canonical, RootBindingJoin=root_join, Producers=producers, ReadFiles=56,
        OriginalRuntimeBindingsRecomputed=True, OriginalCanonicalRootsRecomputed=True, OriginalInspectionProducersRecomputed=True,
        RequiredCellsSatisfied=0, **dict.fromkeys(ORIGINAL_NONCLAIMS, False))


def join_original_images(plan, facts, provenance, selected_final, census_facts, final_worker, leaves):
    original_image_records(plan)
    schema = {'Scope', 'Metadata', 'RuntimeBindings', 'TransportRoots', 'CanonicalJoin', 'RootBindingJoin',
        'Producers', 'ReadFiles', 'OriginalRuntimeBindingsRecomputed', 'OriginalCanonicalRootsRecomputed',
        'OriginalInspectionProducersRecomputed', 'RequiredCellsSatisfied', *ORIGINAL_NONCLAIMS}
    need(type(facts) is dict and set(facts) == schema and facts['Scope'] == ORIGINAL_SCOPE,
         'exact original image fact schema/scope')
    need(all(facts[name] is True for name in ('OriginalRuntimeBindingsRecomputed', 'OriginalCanonicalRootsRecomputed',
        'OriginalInspectionProducersRecomputed')) and all(facts[name] is False for name in ORIGINAL_NONCLAIMS)
         and type(facts['ReadFiles']) is int and facts['ReadFiles'] == 56
         and type(facts['RequiredCellsSatisfied']) is int and facts['RequiredCellsSatisfied'] == 0, 'bounded original image result')
    same(plan['Authority']['Captures'], selected_final['Authority']['Captures'], 'same independently admitted original/selected captures')
    same(plan['Ledgers'], selected_final['Ledgers'], 'same independently admitted original/selected ledgers')
    for side, count in (('Native', 66), ('Reference', 41)):
        group = plan['Authority']['Captures'][side]
        same(dict(Build=group['Root'], ReceiptSha256=group['ReceiptSha256'], ArtifactsSha256=group['ManifestSha256'],
            CommandsReconstructed=count), provenance['Authority']['Shared']['CaptureGroups'][side], 'same original image capture/' + side)
    captures = original_image_metadata(plan, facts['Metadata'], leaves)
    native = captures['Native']['Result']
    same({name: native[name] for name in final_worker['Authority']['Native']}, final_worker['Authority']['Native'],
         'same independent complete original Native report projection')
    same(plan['Reference'], selected_final['Roles']['Reference'], 'same independently bound original Reference roles')
    emitted = plan['Native']['emit-relocs']
    same(emitted['Final'], census_facts['OriginalEmittedFinal'], 'same independently inspected original emitted final')
    need(emitted['Machine']['Sha256'] == census_facts['OriginalMachine']['ObjectSha256'], 'same independently inspected original machine')
    need(type(facts['Producers']) is list and len(facts['Producers']) == 9, 'nine actual original inspection results')
    for result, declared in zip(facts['Producers'], plan['Producers']):
        flags = {'JournalEqualsCommand', 'StdoutEqualsOutput', 'EmptyStderr'}
        need(type(result) is dict and set(result) == set(declared) | flags and all(result[key] is True for key in flags),
             'exact bounded original inspection producer result')
        same({key: result[key] for key in declared}, declared, 'same independently rederived original producer declaration')
    bindings = facts['RuntimeBindings']
    need(type(bindings) is list and len(bindings) == 2 and [row['Kind'] for row in bindings] == ['ordinary', 'emit-relocs'],
         'two ordered actual original runtime binding inspections')
    for row in bindings:
        need(set(row) == {'Kind', 'Proof'}, 'closed original binding row')
        proof, roles = row['Proof'], plan['Native'][row['Kind']]
        need(leaves['image_binding_validator'].require_proof(proof, emit_relocs=row['Kind'] == 'emit-relocs') is proof,
             'unchanged terminal original binding validator')
        for field, role in (('MachineSha256', 'Machine'), ('FinalSha256', 'Final'), ('StartupSha256', 'Startup'), ('LinkMapSha256', 'LinkMap')):
            need(proof[field] == roles[role]['Sha256'], 'same original binding role/' + row['Kind'] + '/' + role)
        provider = roles['Machine']['Path'].replace('\\', '/').casefold()
        need(proof['MachineProvider'] == provider and proof['StartupProvider'] == roles['Startup']['Path'].replace('\\', '/').casefold(),
             'same original binding provider identities')
        for name, origin in proof['MandatoryDefinitions'].items():
            owner = proof['StartupProvider'] if name in ('Reset_Handler', 'pilot_vectors') else provider
            need(origin['Provider'] == owner, 'same own original binding definition provider/' + name)
        for origin in proof['AdditionalConsumerOrigins']:
            need(origin['Provider'] == provider, 'same own-machine original additional consumer provider')
        need(proof['LinkContract']['LinkMapSha256'] == roles['LinkMap']['Sha256'], 'same nested original binding map')
    roles = dict(Native={name: emitted[name] for name in leaves['final'].ROLES}, Reference=plan['Reference'])
    roots, proof = facts['TransportRoots'], facts['CanonicalJoin']
    names = dict(Native=('SVC_Handler', 'PendSV_Handler', 'fiber_port_start_first_context'),
        Reference=('prvPortStartFirstTask', 'vPortSVCHandler', 'xPortPendSVHandler'))
    need(type(roots) is dict and set(roots) == {'Native', 'Reference'} and type(proof) is dict
         and proof['CanonicalProtocolValidated'] is True and type(proof['ClosedBodies']) is int and proof['ClosedBodies'] == 6
         and type(proof['RequiredCellsSatisfied']) is int and proof['RequiredCellsSatisfied'] == 0
         and all(proof[name] is False for name in (*[name for name in ORIGINAL_NONCLAIMS if name != 'HostedCIQualified'],
             'RequiredCellSatisfied', 'FinalElfProof', 'CompleteObjectProof', 'InstructionEquivalence', 'PolicyEquivalence',
             'SourceIRProof', 'SourceToIRSemanticProof', 'KernelRuntimeProof', 'HandlerRoutingProven'))
         and ('HostedCIQualified' not in proof or proof['HostedCIQualified'] is False), 'bounded original six-body canonical pair')
    try:
        leaves['canonical_validator']._proof(proof['ProtocolProof'])
    except RuntimeError as error:
        raise ValueError('cm3-compiler-experiment-composition: unchanged original canonical protocol schema') from error
    same(proof['MachineSha256'], {side: rows['Machine']['Sha256'] for side, rows in roles.items()}, 'same original canonical machine pair')
    for name in ('Master', 'Policy'):
        need(proof[name + 'LedgerSha256'] == plan['Ledgers'][name]['Sha256'], 'same original canonical ledger/' + name)
    for side in ('Native', 'Reference'):
        def indexed(rows):
            need(type(rows) is list and len(rows) == 3 and {row['Name'] for row in rows} == set(names[side]), 'three unique original root names/' + side)
            return {row['Name']: row for row in rows}
        need(tuple(row['Name'] for row in roots[side]) == names[side] and all(row['GeneratedMachineBoundRootPreservation'] is True
            and row['CanonicalProtocolValidated'] is False for row in roots[side]), 'three complete original own-side transports/' + side)
        transport, canonical = indexed(roots[side]), indexed(proof['Roots'][side])
        same(indexed(proof['RawTransportRoots'][side]), transport, 'same original raw transports by name/' + side)
        for name, row in canonical.items():
            raw, origin = transport[name], transport[name]['RootOrigin']
            same(row['TransportRecord'], raw, 'same original canonical transport copy/' + side + '/' + name)
            need(row['MachineProviderSha256'] == roles[side]['Machine']['Sha256']
                 and row['MachineBodySha256'] == raw['MachineBodySha256'] and row['FinalBodySha256'] == raw['BodySha256']
                 and origin['Name'] == name and origin['Provider'] == roles[side]['Machine']['Path'].replace('\\', '/').casefold()
                 and origin['ProviderSha256'] == roles[side]['Machine']['Sha256']
                 and origin['LinkMapSha256'] == roles[side]['LinkMap']['Sha256']
                 and origin['GeneratedMachineOriginBound'] is True and origin['OriginalTranslationUnitOwnership'] is False,
                 'same original canonical root/provider/map byte domains/' + side + '/' + name)
    root_join = leaves['final_bindings'].join_origins(roots['Native'], bindings[1]['Proof'])
    same(facts['RootBindingJoin'], root_join, 'recomputed five-origin original emitted root/binding join')
    return dict(OriginalImageFactsJoined=True, RuntimeBindingTwins=2, CanonicalBodies=6, InspectionProducers=9,
        ReadFiles=56, SharedRootBindingOrigins=5, TransportControlsExecuted=0, CanonicalControlsExecuted=0,
        RequiredCellsSatisfied=0)


def private_control_files(state):
    writer = state.writer
    return [dict(Path=str(path), Sha256=writer.frozen[path],
                 PhysicalIdentity=list(writer.private.identities[path]))
            for path in sorted(writer.paths.values(), key=str)]


def close_private_controls(state):
    state.writer.verify()


def join_private_controls(plan, positive, controls, files, state, leaves, output_root):
    writer, leaf = state.writer, leaves['final_controls']
    need(str(writer.output.path) == str(Path(output_root)), 'private controls use this exact caller output')
    close_private_controls(state)
    same(state.positive, positive, 'private control basis equals the freshly inspected positive final')
    declared = leaf.private_paths(writer.output.path, plan['Roles'], state.catalogs)
    same([str(path) for path in declared], list(writer.paths), 'private declarations rederived from final roles/catalogs')
    need(type(files) is list and len(files) == 172
         and all(type(row) is dict and set(row) == {'Path', 'Sha256', 'PhysicalIdentity'}
                 and type(row['PhysicalIdentity']) is list and len(row['PhysicalIdentity']) == 4
                 and all(type(value) is int for value in row['PhysicalIdentity']) for row in files),
         'exact private file/physical ledger')
    same(files, private_control_files(state), 'private ledger equals original owned admitted bytes/identities')
    need(type(controls) is dict and set(controls) == {'Native', 'Reference'}, 'two exact private control sides')
    for side in ('Native', 'Reference'):
        group = controls[side]
        need(type(group) is dict and set(group) == {'Transport', 'Canonical'}, 'exact private control groups')
        need(type(group['Transport']) is list and len(group['Transport']) == 16
             and all(type(row) is dict for row in group['Transport']), 'sixteen exact private transport records')
        for row, (_, reason) in zip(group['Transport'], state.catalogs[side].CASES):
            need(type(row.get('Rejection')) is str
                 and re.match('REJECT:' + reason + ':', row['Rejection']) is not None,
                 'private transport rejection starts with its actual expected reason')
        originals = {}
        for role in leaf.CANONICAL:
            item = binding(plan['Roles'][side][role])
            raw = state.read(Path(item['Path']), item['Sha256'])
            need(type(raw) is bytes and sha(raw) == item['Sha256'], 'independent original private-control input/' + side + '/' + role)
            originals[role] = Path(item['Path']), raw
        leaf.bind_controls(side, group['Transport'], state.catalogs[side].CASES,
                           leaf.TRANSPORT, writer.private, originals)
        leaf.bind_controls(side, group['Canonical'], [('coherent-svc-immediate', 'CM3-CLOSED-ROOTS')],
                           leaf.CANONICAL, writer.private, originals, canonical=True)
    return dict(PrivateControlFactsJoined=True, OwnFinalInputsBound=True, ImmutablePrivateFilesClosed=True,
                TransportControls=32, CanonicalControls=2, PrivateFiles=172, OriginalReadFiles=12,
                RequiredCellsSatisfied=0)


def inspect_private_controls(suite, core, graph, helpers, leaves, plan, positive, output):
    leaf = leaves['final_controls']
    snapshot_read = Path.read_bytes
    controls = {name: helpers['private_control_' + name] for name in leaf.SOURCES if not name.endswith('_envelope')}
    envelopes = {str(ROOT / relative): pin for name, (relative, pin) in leaf.SOURCES.items() if name.endswith('_envelope')}

    def load_envelope(name, path, raw):
        path = Path(path)
        need(str(path) in envelopes and type(raw) is bytes and sha(raw) == envelopes[str(path)]
             and path.read_bytes() == raw, 'nested control envelope equals admitted immutable source')
        return graph.load(name, path)

    with patch.object(controls['native_control'], 'load', load_envelope), \
            patch.object(controls['reference_control'], 'load', load_envelope):
        results, writer = leaves['private_writes'].execute_controls(output, core, plan['Roles'], positive,
            {name: helpers['final_' + name] for name in leaves['final_replay'].HELPERS}, controls, leaf,
            lambda path: snapshot_read(Path(path)))
    state = SimpleNamespace(writer=writer, read=suite.watch.read, positive=copy.deepcopy(positive),
        catalogs={side: SimpleNamespace(CASES=tuple(controls[side.lower() + '_mutations'].CASES))
                  for side in ('Native', 'Reference')})
    files = private_control_files(state)
    joined = join_private_controls(plan, positive, results, files, state, leaves, output.path)
    return results, files, joined, state


def inspect_corpus(suite, modules, replay, inherited, leaves, slim, c, w, e, selected, selected_compile, tools, roles, facts, records, provenance, final_worker, auxiliary, selected_final, selected_image, original_images, selected_controls, output):
    paths = reader_paths(records, suite.admitted.buffers)
    with modules['links'].immutable_reader(suite, paths) as (core, graph), \
            patch.object(Path, 'read_text', replay.immutable_text):
        helper_catalog = dict(inherited.HELPERS, utils=RUNNER, **SELECTED_HELPERS, **provenance_helper_catalog(leaves),
            **AUXILIARY_HELPERS, **census_helper_catalog(leaves), **final_helper_catalog(leaves), **image_helper_catalog(leaves),
            **selected_control_helper_catalog(leaves), **private_control_helper_catalog(leaves))
        helpers = {name: graph.load('composition_frozen_' + name, ROOT / relative)
                   for name, (relative, _) in helper_catalog.items()}
        compiled = leaves['compile'].inspect(c, suite.watch.read, slim_ir=slim,
            **{name: helpers[name] for name in ('components', 'attributes', 'native', 'transport')})
        selected_compiled = leaves['selected_compile'].inspect(selected_compile, suite.watch.read,
            selected=leaves['selected'], utils=helpers['selected_utils'], native=helpers['native'], slim_ir=slim,
            transport=helpers['transport'], undefined=helpers['selected_imports'].suite_type(object)._undefined)
        compile_join = join_selected_compiles(selected, selected_compile, selected_compiled, leaves, tools, slim)
        chains = leaves['workers'].inspect(w, suite.watch.read, helpers['utils'], helpers['attributes'],
            checked_path=suite.api.checked_path, stable_path=suite.admitted.base.stable,
            require_elf32le=helpers['transport'].require_elf32le)
        images = {row[role]['Path']: core._ELF(Path(row[role]['Path']), 'ET_REL') for row in e for role in ('Object', 'Worker')}
        effects = leaves['effects'].inspect(e, images, core, helpers['attributes'], helpers['utils'])
        selected_images = {item['Path']: core._ELF(Path(item['Path']), 'ET_REL')
                           for row in selected_machines(selected) for item in row.values()}
        selected_proof = leaves['selected'].inspect(selected, suite.watch.read, selected_images, core,
            helpers['selected_utils'], helpers['selected_policy'], helpers['attributes'], helpers['utils'],
            checked_path=suite.api.checked_path, stable_path=suite.admitted.base.stable,
            require_elf32le=helpers['transport'].require_elf32le)
        joined = join_facts(c, w, e, compiled, chains, effects, tools, roles, facts, leaves)
        selected_join = join_selected(selected, selected_proof, tools, leaves['selected'], compile_join=compile_join)
        df = leaves['declarations'].inspect(provenance['Declaration'], suite.watch.read,
            {name: helpers['declaration_' + name] for name in leaves['declarations'].HELPERS},
            facts, roles, provenance['Authority'], provenance['Absence'])
        pf = leaves['providers'].inspect(provenance['Provider'], suite.watch.read,
            dict({name: helpers['provider_' + name] for name in leaves['providers'].HELPERS},
                 **{name: helpers['declaration_' + name] for name in ('abi', 'native', 'transport')}),
            leaves['declarations'], facts, roles, provenance['Authority'])
        provenance_join = join_provenance(provenance, df, pf, selected, selected_compiled,
            selected_proof, roles, facts, tools, leaves)
        final_facts = leaves['final_worker'].inspect(final_worker, suite.watch.read,
            **{name: helpers['provider_' + name] for name in ('controls', 'utils', 'policy', 'workers', 'archive_parser', 'archive_base')},
            transport=helpers['declaration_transport'])
        final_join = join_final_worker(final_worker, final_facts, selected, selected_compile, provenance, pf, tools, leaves)
        auxiliary_facts = leaves['auxiliary'].inspect(auxiliary, suite.watch.read,
            census=helpers['auxiliary_census'], collector=helpers['auxiliary_collector'], selected=helpers['auxiliary_selected'])
        auxiliary_join = join_auxiliary(auxiliary, auxiliary_facts, provenance, selected, final_worker, final_facts, leaves)
        census_facts = leaves['census'].inspect(auxiliary['Authority']['CensusInputs'], suite.watch.read, core,
            {name: helpers['census_' + name] for name in leaves['census'].HELPERS if name not in ('ordinary', 'cm0')},
            auxiliary['Authority']['CensusAuthority'])
        census_join = join_original_census(auxiliary, census_facts, provenance, pf, auxiliary_facts, leaves)
        selected_final_facts = inspect_selected_final(selected_final, suite.watch.read, core, leaves, helpers)
        selected_final_join = join_selected_final(selected_final, selected_final_facts, provenance, auxiliary, final_worker, leaves)
        image_facts = inspect_selected_image(selected_image, suite.watch.read, core, facts, selected_final_facts, leaves, helpers, pf)
        image_join = join_selected_image(selected_image, image_facts, provenance, selected_final, selected_final_facts,
            facts, final_worker, leaves, pf, composition_tools(selected, provenance))
        original_facts = inspect_original_images(original_images, suite.watch.read, core, leaves, helpers)
        original_join = join_original_images(original_images, original_facts, provenance, selected_final, census_facts, final_worker, leaves)
        control_facts = leaves['control_facts'].inspect(selected_controls, suite.watch.read, core,
            helpers=dict({name: helpers['control_' + name] for name in leaves['control_facts'].HELPERS},
                selected=helpers['auxiliary_selected']), slim=leaves['slim'])
        control_join = join_selected_controls(selected_controls, control_facts, auxiliary, provenance,
            selected, original_images, original_facts, leaves)
        private_controls, private_files, private_join, private_state = inspect_private_controls(
            suite, core, graph, helpers, leaves, selected_final, selected_final_facts, output)
        readers = copy.deepcopy(graph.executed)
    return compiled, chains, effects, selected_proof, selected_compiled, joined, selected_join, compile_join, df, pf, provenance_join, final_facts, final_join, auxiliary_facts, auxiliary_join, census_facts, census_join, selected_final_facts, selected_final_join, image_facts, image_join, original_facts, original_join, control_facts, control_join, private_controls, private_files, private_join, private_state, readers


def prepare_provenance(args, suite, replay, leaves, captures, policy, positive, bundles):
    declarations, providers = leaves['declarations'], leaves['providers']
    api = suite.admitted.replay_api
    validator_path, validator_pin = declarations.VALIDATOR
    raw = suite.watch.read(ROOT / validator_path, validator_pin)
    validator = load('composition_declaration_validator', ROOT / validator_path, raw)
    descriptor = dict(Build=str(api.checked_path(args.declarations_build, directory=True)),
        ReceiptSha256=api.digest(args.declarations_receipt_sha256),
        ArtifactsSha256=api.digest(args.declarations_artifacts_sha256))
    bundle = api.Admission(suite.admitted.outer_watch).bundle(descriptor)
    validator.require_report(bundle['Result'])
    replay.require_physical_closure(bundle['Result'], suite.watch)
    root = bundle['Root']
    other_roots = [suite.output, policy['Root'], *(item['Root'] for item in bundles.values()),
                   *(Path(item['Root']) for item in captures.values())]
    need(all(not root.is_relative_to(other) and not other.is_relative_to(root) for other in other_roots),
         'declaration artifact root disjoint from captures/experiments/output')
    for path, digest in tuple(suite.admitted.outer_watch.hashes.items()):
        suite.watch.read(path, digest)
    retained, native = bundle['Result'], captures['Native']['Result']
    shared = {key: copy.deepcopy(policy['Result'][key]) for key in declarations.SHARED}
    for key, value in shared.items():
        same(retained[key], value, 'same independently admitted declaration authority/' + key)
    same(retained['PositiveSources'], native['Sources'], 'same original nine Native declaration providers')
    tools = {name: binding(dict(Path=str(suite.tools[name]), Sha256=suite.watch.hashes[suite.tools[name]]))
             for name in ('gcc', 'readelf', 'nm', 'ar')}
    for name, item in tools.items():
        need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent native provider tool/' + name)
        if name in ('gcc', 'readelf'):
            need(retained['InputHashes'].get(item['Path']) == item['Sha256'], 'independent declaration tool/' + name)
        suite.watch.read(Path(item['Path']), item['Sha256'])
    need(tools['gcc']['Path'] == native['CapturedCompiler'], 'same actual Native compiler')
    plugin = positive.binding(str(suite.plugin), native['InputHashes'][str(suite.plugin)])
    suite.watch.read(Path(plugin['Path']), plugin['Sha256'])
    project = {name[len('source/'):]: positive.binding(str(suite.base / name), digest)
               for name, digest in suite.bundle['Artifacts'].items() if name.startswith('source/')}
    dependencies = [copy.deepcopy(item) for row in native['Sources'] for item in row['ActualCompileDependencies']]
    for item in dependencies:
        binding(item)
        need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent original Native dependency')
        same(positive.binding(item['Path'], item['Sha256']), item, 'admitted original Native dependency binding')
    commands = declarations.command_inputs(bundle, suite.watch.read)
    probes = declarations.probe_inputs(bundle, commands)
    dp = dict(ProjectSources=project, NativeDependencies=dependencies,
        Tools={name: copy.deepcopy(tools[name]) for name in ('gcc', 'readelf')},
        NativeReceipt=positive.binding(str(Path(captures['Native']['Root']) / 'results.json'), captures['Native']['ReceiptSha256']),
        BundleFiles=[positive.binding(str(root / name), descriptor['ArtifactsSha256'] if name == 'artifacts.json'
                     else bundle['Artifacts'][name]) for name in ('results.json', 'artifacts.json', 'commands.json')],
        Probes=probes, RecordedProviders=copy.deepcopy(retained['DeclaredProviders']),
        RecordedCPP=copy.deepcopy(retained['PreprocessedAttributes']))
    pp = providers.inputs(policy, native, dp, tools, plugin, positive.binding, suite.watch.read, declarations)
    authority = dict(Declaration=copy.deepcopy(bundle['Descriptor']),
        NativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items() if key != 'Result'},
        Shared=shared, NativeSources=copy.deepcopy(native['Sources']), SourceRoot=str(suite.base / 'source'),
        ToolAuthority=copy.deepcopy(dp['Tools']), PolicyAuthority=copy.deepcopy(policy['Descriptor']),
        ProviderTools=copy.deepcopy(tools), ProviderPlugin=copy.deepcopy(plugin))
    inputs = dict(Authority=authority, Declaration=dp, Provider=pp,
        Absence=declarations.require_absence(bundle, suite.api))
    provenance_commands(inputs, leaves['selected'])
    provenance_records(inputs, leaves)
    providers.require_distinct_outputs(pp, suite.api.checked_path)
    return dict(Inputs=inputs, Bundle=bundle)


def close_provenance(provenance, suite, replay, leaves):
    replay.require_physical_closure(provenance['Bundle']['Result'], suite.watch)
    same(leaves['declarations'].require_absence(provenance['Bundle'], suite.api), provenance['Inputs']['Absence'],
         'negative declaration objects remain physically absent')
    leaves['providers'].require_distinct_outputs(provenance['Inputs']['Provider'], suite.api.checked_path)


def close_auxiliary(state, suite, replay):
    for role, bundle in state['Bundles'].items():
        actual = suite.api.files_under(bundle['Root'])
        need(set(actual) == set(bundle['Artifacts']) | {'artifacts.json'}, 'exact auxiliary tree/' + role)
        if role == 'LinkControls': replay.require_physical_closure(bundle['Result'], suite.watch)
        else:
            for name, digest in bundle['Result']['InputHashes'].items():
                path = Path(name); suite.watch.read(path, digest)
                same(list(suite.admitted.outer_watch.identities[path]), bundle['Result']['InputPhysicalIdentities'][name],
                     'collector actual current physical identity')
    root = state['Bundles']['LinkControls']['Root']
    for name in state['Inputs']['NegativeFinals']:
        path = Path(name)
        need(path.is_relative_to(root) and not path.exists() and not path.is_symlink(), 'actual selected failed output absent')


def prepare_auxiliary(args, suite, replay, leaves, captures, policy, provenance, bundles):
    api = suite.admitted.replay_api
    admitted = {}
    other_roots = [suite.output, policy['Root'], provenance['Bundle']['Root'],
        *(item['Root'] for item in bundles.values()), *(Path(item['Root']) for item in captures.values())]
    for role, prefix in (('Collector', 'dumps'), ('LinkControls', 'selected_controls')):
        descriptor = dict(Build=str(api.checked_path(getattr(args, prefix + '_build'), directory=True)),
            ReceiptSha256=api.digest(getattr(args, prefix + '_receipt_sha256')),
            ArtifactsSha256=api.digest(getattr(args, prefix + '_artifacts_sha256')))
        bundle = api.Admission(suite.admitted.outer_watch).bundle(descriptor, inventory=role == 'Collector')
        need(all(not bundle['Root'].is_relative_to(root) and not root.is_relative_to(bundle['Root']) for root in other_roots),
             'auxiliary root disjoint from every input/output root')
        other_roots.append(bundle['Root']); admitted[role] = bundle
        if role == 'LinkControls':
            report = bundle['Result']
            leaves['selected_controls'].require_report(report, {name: copy.deepcopy(report[name]) for name in leaves['selected_controls'].META})
            replay.require_physical_closure(report, suite.watch)
        for name, digest in bundle['Result']['InputHashes'].items(): suite.watch.read(Path(name), digest)
    for path, digest in tuple(suite.admitted.outer_watch.hashes.items()): suite.watch.read(path, digest)
    groups = {side: dict(item, Root=Path(item['Root']), Artifacts=suite.admitted.groups[side]['Artifacts']) for side, item in captures.items()}
    pp, authority = provenance['Inputs']['Provider'], provenance['Inputs']['Authority']
    cp = leaves['census'].inputs(groups, policy, pp['Final'], pp['ProjectSources'], authority['SourceRoot'], admitted['Collector'])
    ca = dict(Captures={side: {key: copy.deepcopy(value) for key, value in item.items() if key != 'Result'} for side, item in captures.items()},
        Policy=copy.deepcopy(policy['Descriptor']), Collector=copy.deepcopy(admitted['Collector']['Descriptor']),
        SourceRoot=authority['SourceRoot'], CollectorInputIdentities={name: list(suite.admitted.outer_watch.identities[Path(name)])
            for name in admitted['Collector']['Result']['InputHashes']})
    def admitted_binding(p, h):
        item = binding(dict(Path=p, Sha256=h))
        need(suite.admitted.outer_watch.hashes.get(Path(p)) == h, 'independently enrolled auxiliary input')
        return item
    inputs = leaves['auxiliary'].inputs(admitted['Collector'], admitted['LinkControls'], cp, ca,
        admitted_binding, census=leaves['census'])
    state = dict(Inputs=inputs, Bundles=admitted)
    close_auxiliary(state, suite, replay)
    return state


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and Path(__file__).read_bytes() == own, 'exact executed composition caller bytes')
    path = HERE / 'compiles_replay.py'; raw = path.read_bytes()
    need(sha(raw) == BASE_SHA, 'pinned single compile admission constructor')
    inherited = load('composition_compile_admission', path, raw)
    base, prepared, compile_leaf, slim, c = inherited.prepare(args)
    _, _, state, _, _, _, _, bundles = prepared
    suite, _, _, positive, _, captures, _ = state
    sources = {Path(__file__).resolve(): own}
    for name in ('COMPILER_EXPERIMENTS_REPLAY_CONTRACT.md', 'WORKER_CHAINS_CONTRACT.md', 'LOWERING_EFFECTS_CONTRACT.md'):
        sources[HERE / name] = (HERE / name).read_bytes()
    for name, pin in (*LEAVES.values(), *IMAGE_REPLAYS.values()):
        path = HERE / name; sources[path] = path.read_bytes()
        need(sha(sources[path]) == pin, 'pinned composition leaf/' + name)
    for name, pin in (SELECTED_CONTRACT, SELECTED_COMPILE_CONTRACT, FINAL_WORKER_CONTRACT, FINAL_CONTRACT, CONTROL_FACTS_CONTRACT, PRIVATE_WRITES_CONTRACT, OUTPUT):
        path = HERE / name; sources[path] = path.read_bytes()
        need(sha(sources[path]) == pin, 'pinned selected contract/output guard/' + name)
    for relative, pin in (*SELECTED_HELPERS.values(), *AUXILIARY_HELPERS.values()):
        path = ROOT / relative; sources[path] = suite.watch.read(path, pin)
    path = ROOT / RUNNER[0]; sources[path] = suite.watch.read(path, RUNNER[1])
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled composition bytes')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no admitted source replacement')
        suite.admitted.buffers[path] = raw
    leaves = dict(compile=compile_leaf, slim=slim, **{name: load('composition_' + name, HERE / filename, sources[HERE / filename])
                  for name, (filename, _) in LEAVES.items()})
    leaves['final_replay'] = prepared[1]
    leaves.update({name: load('composition_' + name, HERE / filename, sources[HERE / filename])
                   for name, (filename, _) in IMAGE_REPLAYS.items()})
    output_module = load('composition_owned_output', HERE / OUTPUT[0], sources[HERE / OUTPUT[0]])
    leaves['providers'] = output_module
    for name, key in (('census', 'auxiliary_census'), ('collector', 'auxiliary_collector'), ('selected_controls', 'auxiliary_selected')):
        relative, _ = AUXILIARY_HELPERS[key]
        leaves[name] = load('composition_' + name, ROOT / relative, sources[ROOT / relative])
    extra_sources = {}
    for relative, pin in (*provenance_helper_catalog(leaves).values(), leaves['declarations'].VALIDATOR,
                          leaves['declarations'].SLIM_CONTRACT, *leaves['census'].HELPERS.values(),
                          *final_helper_catalog(leaves).values(), *image_helper_catalog(leaves).values(),
                          *selected_control_helper_catalog(leaves).values(), *leaves['final_controls'].SOURCES.values()):
        extra_sources[ROOT / relative] = suite.watch.read(ROOT / relative, pin)
    for name, pin in (*PROVENANCE_CONTRACTS, *AUXILIARY_CONTRACTS, *IMAGE_CONTRACTS):
        extra_sources[HERE / name] = suite.watch.read(HERE / name, pin)
    for path, raw in extra_sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same enrolled provenance helper buffer')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no provenance source substitution')
        suite.admitted.buffers[path] = raw
    for name, metadata, key in (('image_binding_validator', 'binding_replay', 'binding_validator'),
                                ('image_slot_validator', 'isolation_replay', 'slot_validator')):
        relative, _ = leaves[metadata].HELPERS[key]
        leaves[name] = load('composition_' + name, ROOT / relative, extra_sources[ROOT / relative])
    relative, _ = leaves['final_replay'].HELPERS['join']
    leaves['canonical_validator'] = load('composition_canonical_validator', ROOT / relative, extra_sources[ROOT / relative])
    w = leaves['workers'].inputs(bundles['Attributes'], captures['Native']['Result'], positive.binding)
    e = leaves['effects'].inputs(bundles['Attributes'], positive.binding)
    selected = leaves['selected'].inputs(state[4], captures['Native']['Result'], positive.binding)
    selected_compile = leaves['selected_compile'].inputs(selected, positive.binding, selected=leaves['selected'])
    tools = {name: dict(Path=str(suite.tools[name]), Sha256=suite.watch.hashes[suite.tools[name]]) for name in ('gcc', 'readelf')}
    native = captures['Native']['Result']
    need(tools['gcc']['Path'] == native['CapturedCompiler'], 'native captured compiler identity')
    tools.update({name: copy.deepcopy(native['ResolvedWorkers'][name]) for name in ('lto1', 'as')})
    for item in tools.values():
        binding(item); need(native['InputHashes'].get(item['Path']) == item['Sha256'], 'independent native tool hash')
        need(suite.watch.read(Path(item['Path']), item['Sha256']) is not None, 'admitted tool bytes')
    provenance = prepare_provenance(args, suite, prepared[1], leaves, captures, state[4], positive, bundles)
    final_worker = leaves['final_worker'].inputs(state[4], native, positive.binding)
    auxiliary = prepare_auxiliary(args, suite, prepared[1], leaves, captures, state[4], provenance, bundles)
    masters = []
    for side in ('Native', 'Reference'):
        seed = suite.admitted.groups[side]['Seed']
        path = seed.inventory / 'inputs/FREERTOS_ASM_PARITY.md'
        need(path in seed.originals, 'own captured master ledger membership/' + side)
        item = positive.binding(str(path), seed.originals[path]['Sha256'])
        need(suite.watch.read(path, item['Sha256']) == suite.admitted.master, 'same admitted master ledger bytes/' + side)
        masters.append(item)
    same(masters[0], masters[1], 'both captured Seeds bind the same master ledger')
    ledger = positive.binding(str(ROOT / POLICY_LEDGER[0]), POLICY_LEDGER[1])
    need(suite.watch.read(Path(ledger['Path']), ledger['Sha256']) == suite.admitted.policy, 'same fixed admitted policy ledger bytes')
    selected_final = selected_final_inputs(state[4], captures, dict(Master=masters[0], Policy=ledger), positive.binding,
        leaf=leaves['final'], require_policy=state[2].require_report)
    prepared[1].require_native_output_ownership(state[4], {role: row for role, row in selected_final['Roles']['Native'].items() if role != 'Startup'})
    selected_image = selected_image_inputs(state[4], captures, suite.admitted.groups['Native']['Artifacts'], selected_final,
        positive.binding, suite.watch.read, leaves=leaves, require_policy=state[2].require_report)
    original_images = original_image_inputs(captures,
        {side: suite.admitted.groups[side]['Artifacts'] for side in ('Native', 'Reference')}, selected_final['Ledgers'], positive.binding)
    selected_controls = selected_control_inputs(auxiliary['Inputs'], provenance['Inputs'], selected,
        native, positive.binding, leaves)
    records = input_union(c, w, e, compile_leaf, selected, selected_compile, provenance['Inputs'], leaves, final_worker,
        auxiliary['Inputs'], selected_final, selected_image, original_images, selected_controls)
    distinct_effect_files(e, suite.admitted.outer_watch.hashes, suite.api.checked_path, suite.watch.read, selected)
    suite.admitted.close()
    return inherited, base, prepared, leaves, slim, c, w, e, selected, selected_compile, tools, records, output_module, provenance, final_worker, auxiliary, selected_final, selected_image, original_images, selected_controls


def literals():
    return dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE, Profile='CM3',
        Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        CompilationsInspected=16, DependencyFilesInspected=32, ReadelfInspections=16, WorkerChainsInspected=9,
        CompilationsWithDependenciesAndSlimRecomputed=16,
        CommonCompilationsWithDependenciesAndSlimRecomputed=11, RetainedJournalsInspected=151,
        CompilerReportedWorkerInvocations=18, AssemblerInvocations=9, MachineImagesInspected=18, CleanPredicateRejects=10,
        SelectedCompilationsInspected=5, SelectedDependencyFilesInspected=10, SelectedReadelfInspections=5,
        SelectedIRImportListsInspected=5, SelectedCompileJournalsInspected=20,
        SelectedJournalsInspected=33, SelectedWorkerChainsInspected=3, SelectedMachineImagesInspected=6,
        DeclarationProbesInspected=5, DeclarationDependencyFilesInspected=10, DeclarationSlimContainersInspected=2,
        ProviderRecordsInspected=3, ProviderDefinitionsInspected=29, ProviderCohortObjectsInspected=2,
        ProvenanceArchiveFinalCommandsAuthenticated=2,
        SelectedFinalWorkerChainsInspected=1, SelectedFinalCompilerReportedWorkerInvocations=2,
        SelectedFinalAssemblerInvocations=1,
        AuxiliaryCollectorJournalsAuthenticated=2, AuxiliarySelectedControlJournalsAuthenticated=30,
        OriginalCensusImagesInspected=2, OriginalLoadTwinComparisons=2, SelectedOriginalEmittedComparisons=1,
        SelectedFinalReadFiles=12, SelectedFinalCanonicalBodies=6,
        SelectedImageReadFiles=28, SelectedOriginalAttributeJournalsAuthenticated=2, SelectedDisassemblyJournalsAuthenticated=2,
        SelectedRuntimeDefinitions=30, SelectedAdditionalConsumers=3, SelectedSlotCommonBodies=6, SelectedThreadFunctions=3,
        SelectedWholeImageCensusesInspected=2, SelectedProtectedCommonBodiesInspected=14,
        OriginalImageReadFiles=56, OriginalRuntimeBindingTwinsInspected=2,
        OriginalCanonicalBodies=6, OriginalInspectionProducersAuthenticated=9,
        SelectedLinkControlCompiles=5, SelectedLinkControlDependencyFiles=10,
        SelectedLinkControlUndefinedCauses=3, SelectedLinkControlDuplicateCauses=2,
        PrivateTransportControlsExecuted=32, PrivateCanonicalControlsExecuted=2, PrivateControlFilesVerified=172,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', **dict.fromkeys(NOCLAIMS, False), **dict.fromkeys(PHASES, True))


def require_report(report, expected, base, admission_expected, leaves, tools, private_state):
    fixed = literals()
    need(type(report) is dict and set(report) == set(fixed) | set(EVIDENCE), 'exact terminal composition schema')
    for name, value in fixed.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal terminal/' + name)
    for name in EVIDENCE: same(report[name], expected[name], 'independent actual composition evidence/' + name)
    base.require_report(report['ExperimentAdmission'], admission_expected)
    same(report['ToolAuthority'], tools, 'independent terminal tool authority')
    admission = report['ExperimentAdmission']
    joined = join_facts(report['CompileInputs'], report['WorkerInputs'], report['EffectInputs'],
        report['CompileFacts'], report['WorkerChains'], report['LoweringEffects'], tools,
        admission['SourceInputs'], admission['SourceFacts'], leaves)
    same(report['CompositionJoin'], joined, 'recomputed terminal composition joins')
    selected = report['SelectedInputs']
    need(selected['Authority']['Root'] == admission['PolicyAuthority']['Build'], 'same independently admitted selected policy root')
    compile_join = join_selected_compiles(selected, report['SelectedCompileInputs'], report['SelectedCompileFacts'], leaves, tools, leaves['slim'])
    same(report['SelectedCompileJoin'], compile_join, 'recomputed terminal all-five compile joins')
    selected_join = join_selected(selected, report['SelectedExperiments'], tools, leaves['selected'], compile_join=compile_join)
    same(report['SelectedJoin'], selected_join, 'recomputed terminal selected joins')
    provenance = report['ProvenanceInputs']
    same(provenance['Authority']['NativeAuthority'], admission['OriginalNativeAuthority'], 'same independently admitted Native descriptor')
    same(provenance['Authority']['PolicyAuthority'], admission['PolicyAuthority'], 'same independently admitted policy descriptor')
    provenance_join = join_provenance(provenance, report['DeclarationFacts'], report['ProviderFacts'],
        selected, report['SelectedCompileFacts'], report['SelectedExperiments'],
        admission['SourceInputs'], admission['SourceFacts'], tools, leaves)
    same(report['ProvenanceJoin'], provenance_join, 'recomputed terminal declaration/provider joins')
    final_join = join_final_worker(report['FinalWorkerInputs'], report['FinalWorkerFacts'], selected,
        report['SelectedCompileInputs'], provenance, report['ProviderFacts'], tools, leaves)
    same(report['FinalWorkerJoin'], final_join, 'recomputed terminal final-worker provenance join')
    auxiliary_join = join_auxiliary(report['AuxiliaryInputs'], report['AuxiliaryFacts'], provenance,
        selected, report['FinalWorkerInputs'], report['FinalWorkerFacts'], leaves)
    same(report['AuxiliaryJoin'], auxiliary_join, 'recomputed terminal auxiliary authority join')
    census_join = join_original_census(report['AuxiliaryInputs'], report['OriginalCensusFacts'], provenance,
        report['ProviderFacts'], report['AuxiliaryFacts'], leaves)
    same(report['OriginalCensusJoin'], census_join, 'recomputed terminal original census join')
    selected_final_join = join_selected_final(report['SelectedFinalInputs'], report['SelectedFinalFacts'], provenance,
        report['AuxiliaryInputs'], report['FinalWorkerInputs'], leaves)
    same(report['SelectedFinalJoin'], selected_final_join, 'recomputed terminal selected final canonical join')
    image_join = join_selected_image(report['SelectedImageInputs'], report['SelectedImageFacts'], provenance,
        report['SelectedFinalInputs'], report['SelectedFinalFacts'], admission['SourceFacts'], report['FinalWorkerInputs'], leaves,
        report['ProviderFacts'], composition_tools(selected, provenance))
    same(report['SelectedImageJoin'], image_join, 'recomputed terminal selected bindings/slot/Thread join')
    original_join = join_original_images(report['OriginalImageInputs'], report['OriginalImageFacts'], provenance,
        report['SelectedFinalInputs'], report['OriginalCensusFacts'], report['FinalWorkerInputs'], leaves)
    same(report['OriginalImageJoin'], original_join, 'recomputed terminal original twins/canonical join')
    control_join = join_selected_controls(report['SelectedControlInputs'], report['SelectedControlFacts'], report['AuxiliaryInputs'],
        provenance, selected, report['OriginalImageInputs'], report['OriginalImageFacts'], leaves)
    same(report['SelectedControlJoin'], control_join, 'recomputed terminal selected link-control cause join')
    private_join = join_private_controls(report['SelectedFinalInputs'], report['SelectedFinalFacts'],
        report['PrivateControls'], report['PrivateControlFiles'], private_state, leaves,
        report['Invocation']['Arguments']['output_dir'])
    same(report['PrivateControlJoin'], private_join, 'recomputed terminal private control/file/basis join')
    same(report['Invocation'], admission['Invocation'], 'same caller/admission invocation')
    records = input_union(report['CompileInputs'], report['WorkerInputs'], report['EffectInputs'], leaves['compile'],
                          selected, report['SelectedCompileInputs'], provenance, leaves, report['FinalWorkerInputs'],
                          report['AuxiliaryInputs'], report['SelectedFinalInputs'], report['SelectedImageInputs'], report['OriginalImageInputs'],
                          report['SelectedControlInputs'])
    excluded = {item['Path'] for item in composition_tools(selected, provenance).values()}
    expected_copies = [item for item in records if item['Path'] not in excluded]
    copies = report['InputCopies']; need(len(copies) == len(expected_copies), 'complete non-tool union copies')
    output = Path(report['Invocation']['Arguments']['output_dir'])
    need(output.is_absolute() and '..' not in output.parts, 'own canonical composition output root')
    own_copies = [dict(Original=item['Path'], Captured=str(output / ('experiment-inputs/%04d-%s' %
        (index, Path(item['Path']).name))), Sha256=item['Sha256']) for index, item in enumerate(records)
        if item['Path'] not in excluded]
    same(copies, own_copies, 'exact own ordered union copy destinations')
    for row, item in zip(copies, expected_copies):
        need(set(row) == {'Original', 'Captured', 'Sha256'}, 'exact copied input fields')
        same(dict(Path=row['Original'], Sha256=row['Sha256']), item, 'ordered actual union copy binding')
    for item in records:
        need(admission['InputHashes'].get(item['Path']) == item['Sha256'], 'union input belongs to final hash closure')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invoked = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    inherited, base, prepared, leaves, slim, c, w, e, selected, selected_compile, tools, records, output_module, provenance, final_worker, auxiliary, selected_final, selected_image, original_images, selected_controls = prepare(args)
    source_api, replay, state, source_leaf, source_helpers, source_roles, validators, bundles = prepared
    suite, modules, _, _, policy, captures, _ = state
    output = output_module.OwnedOutput(suite.output, suite.api, phases=PHASES)
    report = dict(literals(), Status='FAIL', **{})
    report.update(dict.fromkeys(PHASES, False))
    try:
        captured_sources = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name); output.put(name, raw)
            captured_sources.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        buffers, source_copies = {}, []
        for name, item in source_roles.items():
            raw = suite.watch.read(Path(item['Path']), item['Sha256']); buffers[name] = raw
            captured = 'source-inputs/' + name; output.put(captured, raw)
            source_copies.append(dict(Name=name, Original=item['Path'], Captured=str(output.path / captured), Sha256=sha(raw)))
        facts = source_leaf.inspect(buffers, source_helpers)
        experiments = []
        for name, bundle in bundles.items():
            retained = bundle['Result']; validators[name].require_report(retained)
            joined = base.join_sources(retained, policy['Result'], facts, source_roles, name,
                root=bundle['Root'], artifacts=bundle['Artifacts'], compiler=tools['gcc'])
            commands = base.command_bindings(bundle, suite.watch, base.COMMAND_COUNTS[name])
            for relative in ('results.json', 'artifacts.json', 'commands.json'):
                digest = bundle['Descriptor']['ArtifactsSha256'] if relative == 'artifacts.json' else bundle['Artifacts'][relative]
                output.put('experiments/' + name + '/' + relative, suite.watch.read(bundle['Root'] / relative, digest))
            experiments.append(dict(Name=name, Authority=copy.deepcopy(bundle['Descriptor']), Join=joined,
                Commands=commands, HistoricalRecordsValidated=True))
        for relative in ('results.json', 'artifacts.json', 'commands.json'):
            bundle = provenance['Bundle']
            digest = bundle['Descriptor']['ArtifactsSha256'] if relative == 'artifacts.json' else bundle['Artifacts'][relative]
            output.put('experiments/Declarations/' + relative, suite.watch.read(bundle['Root'] / relative, digest))
        copies = copy_inputs(records, composition_tools(selected, provenance['Inputs']), suite.watch.read, output)
        compiled, chains, effects, selected_proof, selected_compiled, joined, selected_join, compile_join, df, pf, provenance_join, final_facts, final_join, auxiliary_facts, auxiliary_join, census_facts, census_join, selected_final_facts, selected_final_join, image_facts, image_join, original_facts, original_join, control_facts, control_join, private_controls, private_files, private_join, private_state, readers = inspect_corpus(
            suite, modules, replay, inherited, leaves, slim, c, w, e, selected, selected_compile, tools, source_roles, facts, records,
            provenance['Inputs'], final_worker, auxiliary['Inputs'], selected_final, selected_image, original_images, selected_controls, output)
        admission_evidence = dict(Experiments=experiments, SourceFacts=facts, SourceInputs=copy.deepcopy(source_roles),
            SourceCopies=source_copies, CapturedSourceBuffers=captured_sources,
            ExecutedValidators=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin) for name, (relative, pin) in base.VALIDATORS.items()],
            ExecutedPredicates=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin) for name, (relative, pin) in source_api.HELPERS.items()],
            PolicyAuthority=copy.deepcopy(policy['Descriptor']),
            OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items() if key != 'Result'},
            Invocation=copy.deepcopy(invoked))
        suite.admitted.close()
        for bundle in (policy, *bundles.values()): replay.require_physical_closure(bundle['Result'], suite.watch)
        close_provenance(provenance, suite, replay, leaves)
        close_auxiliary(auxiliary, suite, replay)
        close_private_controls(private_state)
        output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete actual composition hash/physical closure')
        admission_evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        admission_expected = copy.deepcopy(admission_evidence)
        admission = dict(admission_evidence, Status=base.PASS, Error=None, PrimaryError=None, ClosingErrors=[],
            Scope=base.SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
            NativeCommandsExecuted=0, ExperimentsAdmitted=2, RetainedCommandsAuthenticated=58,
            ClosingFilesVerified=len(hashes), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
            **dict.fromkeys(base.NOCLAIMS, False), **dict.fromkeys(base.PHASES, True))
        evidence = dict(ExperimentAdmission=admission, CompileInputs=copy.deepcopy(c), WorkerInputs=copy.deepcopy(w),
            EffectInputs=copy.deepcopy(e), CompileFacts=compiled, WorkerChains=chains, LoweringEffects=effects,
            CompositionJoin=joined, InputCopies=copies, ToolAuthority=copy.deepcopy(tools),
            SelectedInputs=copy.deepcopy(selected), SelectedExperiments=selected_proof, SelectedJoin=selected_join,
            SelectedCompileInputs=copy.deepcopy(selected_compile), SelectedCompileFacts=selected_compiled, SelectedCompileJoin=compile_join,
            ProvenanceInputs=copy.deepcopy(provenance['Inputs']), DeclarationFacts=df, ProviderFacts=pf, ProvenanceJoin=provenance_join,
            FinalWorkerInputs=copy.deepcopy(final_worker), FinalWorkerFacts=final_facts, FinalWorkerJoin=final_join,
            AuxiliaryInputs=copy.deepcopy(auxiliary['Inputs']), AuxiliaryFacts=auxiliary_facts, AuxiliaryJoin=auxiliary_join,
            OriginalCensusFacts=census_facts, OriginalCensusJoin=census_join,
            SelectedFinalInputs=copy.deepcopy(selected_final), SelectedFinalFacts=selected_final_facts, SelectedFinalJoin=selected_final_join,
            SelectedImageInputs=copy.deepcopy(selected_image), SelectedImageFacts=image_facts, SelectedImageJoin=image_join,
            OriginalImageInputs=copy.deepcopy(original_images), OriginalImageFacts=original_facts, OriginalImageJoin=original_join,
            SelectedControlInputs=copy.deepcopy(selected_controls), SelectedControlFacts=control_facts, SelectedControlJoin=control_join,
            PrivateControls=private_controls, PrivateControlFiles=private_files, PrivateControlJoin=private_join,
            ExecutedReaderBuffers=readers, Invocation=copy.deepcopy(invoked))
        expected = copy.deepcopy(evidence)
        report.update(copy.deepcopy(evidence)); report.update(literals())
        require_report(report, expected, base, admission_expected, leaves, tools, private_state)
        output.seal(report); suite.admitted.close(); close_provenance(provenance, suite, replay, leaves); close_auxiliary(auxiliary, suite, replay); close_private_controls(private_state); output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'callback has no verdict authority')
            suite.admitted.close(); close_provenance(provenance, suite, replay, leaves); close_auxiliary(auxiliary, suite, replay); close_private_controls(private_state); output.verify()
        require_report(report, expected, base, admission_expected, leaves, tools, private_state)
    except BaseException as error:
        report.update(dict.fromkeys(PHASES, False))
        report.update(PrivateTransportControlsExecuted=0, PrivateCanonicalControlsExecuted=0, PrivateControlFilesVerified=0)
        output.revoke(report, error)
        raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
                 'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
                 'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256',
                 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256',
                 'isolation-build', 'isolation-receipt-sha256', 'isolation-artifacts-sha256',
                 'attributes-build', 'attributes-receipt-sha256', 'attributes-artifacts-sha256',
                 'declarations-build', 'declarations-receipt-sha256', 'declarations-artifacts-sha256',
                 'dumps-build', 'dumps-receipt-sha256', 'dumps-artifacts-sha256',
                 'selected-controls-build', 'selected-controls-receipt-sha256', 'selected-controls-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('composition cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('composition cannot execute shell commands')):
            run(parser.parse_args(argv), completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                RetainedCompilerExperimentFactsJoined=row['RetainedCompilerExperimentFactsJoined'],
                RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr); return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    return load('composition_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__': raise SystemExit(bootstrap())
