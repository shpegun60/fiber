"""Current paired archive selected-port compiler policy and own final ELF."""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-LTO-ARCHIVE-PORT-POLICY-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_SELECTED_PORT_SUPPORTED_POLICY_ONLY'
PINS = {
    'links': ('tools/fixtures/cm3_current_lto_archive_links/controls.py',
        '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'common': ('tools/fixtures/cm3_current_lto_archive_attributes/controls.py',
        '19EDE6CC96DC133AA212512EE6E3E953C63A34D43707B78DF487E49551526E35'),
    'utils': ('tools/fixtures/cm3_lto_port_policy/runner.py',
        'E06E55AC26B3828EDA54333DC7D5E0982DCC791694A2E9FE64E2A31C3BBE9AAB'),
    'policy': ('tools/fixtures/cm3_lto_port_policy/policy.py',
        '8FC3AD729BF8903D716E34579700FC22D417040156EFCF0B434D2C43D75F0CA0'),
    'policy_contract': ('tools/fixtures/cm3_lto_port_policy/CONTRACT.md',
        '05A871A63F6EDACA98AFFFEF7A78533F1F0CE8CE81023A9C7C2D489DC69781B9'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py',
        '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
    'attribute_runner': ('tools/fixtures/cm3_lto_attributes/runner.py',
        '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A'),
    'transport_roots': ('tools/fixtures/cm3_lto_roots/native.py',
        'D4BA0378FA50E11A570D40180149794B16EB0807E36DC902C19840E32D1AF05D'),
    'archive_parser': ('tools/fixtures/cm3_lto_archive/probe.py',
        'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'archive_base': ('tools/fixtures/cm3_current_lto_archive_links/archive.py',
        'ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC'),
    'payloads': ('tools/fixtures/cm3_current_lto_archive_port_policy/archive.py',
        'DFB492388ADA588A5A9A1279B5EEFF0395468E38C1817EB5E360FCA47AFA6216'),
    'workers': ('tools/fixtures/cm3_current_lto_archive_port_policy/workers.py',
        '3B9EBA8C77B0D4E177D3DE5F4CD924177999759027F90A985FBAD47E27342599'),
}
SELECTED = ('fiber/port/ARM_CM3/fiber_port.c', 'fiber/port/ARM_CM3/fiber_port_boot.c',
    'fiber/port/ARM_CM3/fiber_port_exception.c')
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
GROUPS = ('selected', 'stress-supported', 'stress-raw')
RAW_FLAGS = ('-finstrument-functions', '-fstack-protector-all', '-fprofile-arcs',
    '-ftest-coverage', '-fsanitize=undefined', '-fsanitize-coverage=trace-pc')
COUNTER_FLAGS = ('-fno-instrument-functions', '-fno-stack-protector', '-fno-profile-arcs',
    '-fno-test-coverage', '-fno-sanitize=all', '-fno-sanitize-coverage=trace-pc', '-mgeneral-regs-only')
PHASES = ('SourceProvidersValidated', 'SelectedSlimIRValidated', 'DriverAdapterValidated',
    'ActualWorkerPolicyValidated', 'WholeSelectedBodiesValidated', 'PairedStressValidated',
    'ArchiveReplacementValidated', 'ArchiveWorkerInputsValidated', 'FinalExecutableValidated',
    'InputClosureVerified', 'OutputSealVerified')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'RequiredCellSatisfied', 'FullABIProof',
    'FullSemanticABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'PolicyEquivalence', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified',
    'TypedDeclarationProbesValidated', 'FiveLinkControlsValidated', 'WholeSlotAccessIsolation',
    'PositiveLinkRevalidated', 'GeneralRegistersOnlyEffectProved', 'FullAttributeEquivalence',
    'TransitiveProtection', 'RuntimeLibraryProvided', 'RawAttributesAloneProved',
    'UnchangedOtherSixGeneratedBodies', 'FullInstructionSemantics', 'RawIRIdentityClaim')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-port-policy: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def digest(value):
    return type(value) is str and re.fullmatch('[A-F0-9]{64}', value) is not None


def evidence_hash(value):
    return sha((json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii'))


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


@contextlib.contextmanager
def no_process(phase):
    with patch('subprocess.Popen', side_effect=AssertionError('archive port policy ' + phase + ' cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('archive port policy ' + phase + ' cannot execute shell commands')):
        yield


def command_plan():
    labels = ['dump compiler specs']
    for group, stems in (('selected', tuple(Path(name).stem for name in SELECTED)),
            ('stress-supported', ('stress',)), ('stress-raw', ('stress',))):
        for stem in stems:
            labels.extend(('discover ' + group + ' ' + stem, 'compile ' + group + ' ' + stem,
                'inspect slim ' + stem, 'imports ' + group + ' ' + stem))
            if group == 'selected':
                labels.append('definitions ' + group + ' ' + stem)
        labels.extend(('lower ' + group, 'disassemble ' + group, 'disassemble worker ' + group))
    labels.extend(('create selected-policy archive', 'link final-supported',
        'disassemble final-supported', 'disassemble worker final-supported'))
    return tuple(labels)


def commands_pass(rows):
    return (type(rows) is list and len(rows) == 37 and all(type(row) is dict for row in rows)
        and tuple(row.get('Label') for row in rows) == command_plan()
        and all(row.get('State') == 'TERMINAL' and row.get('Status') == 'PASS'
            and type(row.get('Exit')) is int and row['Exit'] == 0
            and type(row.get('ExpectedExit')) is int and row['ExpectedExit'] == 0
            and row.get('TimedOut') is False and not row.get('JournalErrors') for row in rows))


def checked_cache(cache, evidence, message):
    need(type(cache) is dict and cache.get('Validated') is True
         and cache == dict(Validated=True, EvidenceSha256=evidence_hash(evidence)), message)


def require_report(report):
    need(type(report) is dict, 'literal selected archive policy report')
    exact = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, RequiredCellCount=2774,
        RequiredCellsSatisfied=0, BacklogCount=26, FreshLinksExecuted=1, FreshArchivesCreated=1,
        SelectedPolicyCompilations=5, ActualLoweringsExecuted=3)
    for key, value in exact.items():
        need(type(report.get(key)) is type(value) and report[key] == value, 'exact report field: ' + key)
    need(all(report.get(name) is True for name in PHASES)
         and all(report.get(name) is False for name in NONCLAIMS), 'own complete phases/nonclaims')
    need('Error' in report and report['Error'] is None and 'PrimaryError' in report
         and report['PrimaryError'] is None and report.get('ClosingErrors') == [], 'no primary/closing errors')
    need(commands_pass(report.get('Commands')) and digest(report.get('CommandsSha256')), 'exact terminal command plan')
    need(report.get('RawFlags') == list(RAW_FLAGS) and report.get('SupportedCounterFlags') == list(COUNTER_FLAGS),
         'explicit supported recipe, not attribute-only suppression')
    need(type(report.get('ScopeBacklog')) is list and len(report['ScopeBacklog']) == 26, 'complete backlog')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities),
         'nonempty exact input hash/physical coverage')
    for path, value in hashes.items():
        need(type(path) is str and path and digest(value), 'input path/hash')
        physical = identities[path]
        need(type(physical) is list and len(physical) == 4 and all(type(x) is int and x >= 0 for x in physical)
             and physical[2] > 0, 'input physical four-tuple')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] == len(hashes), 'all input closing')
    compiled, lowered = report.get('Compilations'), report.get('Lowerings')
    need(type(compiled) is list and len(compiled) == 5 and type(lowered) is list and len(lowered) == 3,
         'five compiled providers and three lowerings')
    source_rows = report.get('PositiveSources')
    need(type(source_rows) is list and len(source_rows) == 9, 'nine admitted original provider rows')
    for row, group, index, start, span in zip(compiled, ('selected',) * 3 + GROUPS[1:],
            (3, 4, 5, 3, 3), (1, 6, 11, 19, 26), (5, 5, 5, 4, 4)):
        supported = group != 'stress-raw'
        need(type(row) is dict and row.get('Group') == group and type(row.get('TemplateIndex')) is int
             and row['TemplateIndex'] == index and row.get('CommandIndices') == list(range(start, start + span)),
             'exact compile source/index/command role')
        need(row.get('CompileDependenciesVerified') is True and row.get('CpuFreeIncludes') is False
             and row.get('SupportedPolicy') is supported
             and row.get('OriginalSelectedSourceUnchanged') is (group == 'selected'), 'actual selected compile policy')
        need(digest(row.get('SourceSha256')) and digest(row.get('ObjectSha256')) and type(row.get('Object')) is str
             and type(row.get('SlimIR')) is dict and row['SlimIR'].get('SlimIR') is True
             and row['SlimIR'].get('Sha256') == row['ObjectSha256'] and row['SlimIR'].get('Object') == row['Object'],
             'own genuine slim source/object identities')
        original = source_rows[index]['CompileFlags']
        need(row.get('OriginalCompileFlags') == original and row.get('CompileFlags')
             == original + list(RAW_FLAGS) + (list(COUNTER_FLAGS) if supported else []), 'exact effective compile delta')
        before, after = row.get('DiscoveryDependencies'), row.get('Dependencies')
        need(type(before) is list and before and before == after, 'equal nonempty dependencies')
        if group == 'selected':
            need(row.get('Source') == source_rows[index]['Source']
                 and row['SourceSha256'] == source_rows[index]['SourceSha256'], 'unchanged original selected source bytes')
    need(len({row['Object'] for row in compiled}) == 5
         and compiled[-1]['SourceSha256'] == compiled[-2]['SourceSha256'], 'five distinct IRs, identical stress source')
    surface = report.get('IRDefinitionSurface')
    need(type(surface) is dict and surface.get('IRDefinitionsValidated') is True
         and type(surface.get('PublicFunctions')) is int and surface['PublicFunctions'] == 29
         and type(surface.get('CohortObjects')) is int and surface['CohortObjects'] == 2
         and type(surface.get('Definitions')) is list and len(surface['Definitions']) == 31, 'actual selected IR surface')
    checks = report.get('EvidenceChecks')
    need(type(checks) is dict and set(checks) == {*GROUPS, 'final'}, 'four actual machine inspection cache roles')
    for group, row, start in zip(GROUPS, lowered, (16, 23, 30)):
        need(type(row) is dict and row.get('Group') == group and row.get('CommandIndices') == [start, start + 1, start + 2]
             and row.get('SupportedPolicy') is (group != 'stress-raw')
             and row.get('OriginalCleanPredicateRejected') is (group == 'stress-raw'), 'exact lower/control roles')
        expected = compiled[:3] if group == 'selected' else [compiled[3 if group == 'stress-supported' else 4]]
        inputs = [dict(Path=item['Object'], Sha256=item['ObjectSha256']) for item in expected]
        need(row.get('Inputs') == inputs and type(row.get('ActualWorker')) is dict
             and row['ActualWorker'].get('WpaInputs') == inputs, 'own exact lowering cohort')
        checked_cache(checks[group], {key: row.get(key) for key in ('ActualWorker', 'Effects', 'WorkerEffects',
            'ObjectSha256', 'Disassembly', 'WorkerDisassembly')}, 'complete bound lower worker/effect evidence')
    replacement = report.get('SelectedArchive')
    need(type(replacement) is dict and digest(replacement.get('Sha256')) and replacement.get('CommandIndex') == 33
         and replacement.get('ReplacementValidated') is True and type(replacement.get('Evidence')) is dict,
         'own actual selected archive')
    facts = replacement['Evidence']
    need(facts.get('RuntimePayloadsBound') is True and facts.get('CommonPayloadsPreserved') is True
         and facts.get('OriginalPayloadsBound') is True and facts.get('IndexRowsIdentical') is True
         and facts.get('Scope') == 'NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_SELECTED_PAYLOAD_SUBSTITUTION_BYTES_ONLY'
         and type(facts.get('RequiredCellsSatisfied')) is int and facts['RequiredCellsSatisfied'] == 0,
         'bounded archive byte facts, not machine/policy verdict')
    members = facts.get('Members')
    need(type(members) is list and len(members) == 6 and [item.get('Name') for item in members] == list(MEMBERS),
         'six ordered replacement members')
    for index, member in enumerate(members):
        need(member.get('OriginalSha256') == source_rows[index]['ObjectSha256']
             and member.get('ReplacementSha256') == (source_rows[index]['ObjectSha256'] if index < 3
                 else compiled[index - 3]['ObjectSha256']), 'each old/new raw archive member binding')
    final = report.get('FinalLink')
    need(type(final) is dict and final.get('CommandIndices') == [34, 35, 36]
         and digest(final.get('Sha256')) and final.get('GlobalSupportedCounterPolicy') is True
         and final.get('UnchangedOtherSixGeneratedBodies') is False, 'own supported archive final')
    expected_inputs = [dict(Path=source_rows[index]['Object'], Sha256=source_rows[index]['ObjectSha256'])
        for index in (8, 7, 6)] + [dict(Path=replacement['Path'], Sha256=replacement['Sha256'])]
    need(final.get('ConsumedInputs') == expected_inputs, 'exact 8/7/6/new archive with no direct rescue')
    need(type(final.get('UnchangedOtherSixObjects')) is list
         and final['UnchangedOtherSixObjects'] == [dict(Index=index, Path=source_rows[index]['Object'],
             Sha256=source_rows[index]['ObjectSha256']) for index in (0, 1, 2, 6, 7, 8)], 'six unchanged original inputs')
    need(type(final.get('ExtractionRows')) is list and len(final['ExtractionRows']) == 6, 'six actual map extraction rows')
    worker = final.get('ActualWorker')
    need(type(worker) is dict and type(worker.get('ArchiveInputs')) is dict, 'own final archive worker input facts')
    archive_inputs = worker['ArchiveInputs']
    expected_ir = [dict(Kind='ExplicitIR', Ordinal=ordinal, Path=source_rows[index]['Object'],
        Sha256=source_rows[index]['ObjectSha256'], Name=Path(source_rows[index]['Object']).name,
        DataOffset=None, MemberOrdinal=None) for ordinal, index in enumerate((7, 6))]
    expected_entries = [row['Path'] for row in expected_ir]
    for ordinal, member in enumerate(members):
        offset = member.get('ReplacementDataOffset')
        need(type(offset) is int and offset >= 68, 'actual own replacement payload data offset')
        entry = replacement['Path'] + '@0x' + format(offset, 'x')
        expected_entries.append(entry)
        expected_ir.append(dict(Kind='ArchivePayload', Ordinal=ordinal + 2, MemberOrdinal=ordinal,
            Path=entry, Sha256=member['ReplacementSha256'], Name=member['Name'], DataOffset=offset))
    need(archive_inputs.get('Scope') == 'NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_WPA_INPUT_BYTES_ONLY'
         and archive_inputs.get('ArchivePath') == replacement['Path']
         and archive_inputs.get('ArchiveSha256') == replacement['Sha256']
         and archive_inputs.get('ArchiveFacts') == facts.get('ReplacementArchive')
         and archive_inputs.get('ExpectedOrderedEntries') == expected_entries
         and archive_inputs.get('Inputs') == expected_ir, 'complete own final WPA payload/offset bindings')
    need(type(final.get('Argv')) is list and final['Argv'] == report['Commands'][34].get('Argv')
         and [value for value in final['Argv'] if value.endswith(('.o', '.a'))]
            == [row['Path'] for row in expected_inputs], 'actual final command has no direct rescue')
    checked_cache(checks['final'], {key: final.get(key) for key in ('ActualWorker', 'Effects', 'WorkerEffects',
        'TransferRoots', 'Sha256', 'Disassembly', 'WorkerDisassembly')}, 'complete own final machine/vector/root evidence')


def succeeded(report):
    try:
        require_report(report)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return False
    return True


def force_failure(suite):
    suite.report.update(Status='FAIL', **dict.fromkeys((*PHASES, 'FrozenEvidenceRecordsValidated'), False))


def revoke_failure(suite, error):
    force_failure(suite)
    try:
        suite.modules['links'].revoke_failure(suite, suite.modules['recovery'], error)
    finally:
        force_failure(suite)


def final_arguments(suite):
    need(suite.selected_archive is not None, 'validated replacement archive before final recipe')
    original = next(row['Argv'] for row in suite.result['Commands'] if row['Label'] == 'link ordinary')
    inputs = [str(suite.objects[index]) for index in (8, 7, 6)] + [str(suite.archive)]
    need(original.count('-v') == 1 and [value for value in original if value.endswith(('.o', '.a'))] == inputs
         and not any('--emit-relocs' in value or value in RAW_FLAGS + COUNTER_FLAGS for value in original),
         'normal verbose actual captured archive route')
    directory = suite.output / 'final-supported'
    output, link_map = directory / 'image.elf', directory / 'image.map'
    argv = []
    for value in original:
        if value == str(suite.objects[8]):
            argv.extend(('-Wl,--emit-relocs', *RAW_FLAGS, *COUNTER_FLAGS))
            argv.append(value)
        elif value == str(suite.archive):
            argv.append(str(suite.selected_archive))
        elif value.startswith('-Wl,-Map='):
            argv.append('-Wl,-Map=' + str(link_map))
        elif value == suite.result['Links'][0]['Path']:
            argv.append(str(output))
        else:
            argv.append(value)
    expected = [str(suite.objects[index]) for index in (8, 7, 6)] + [str(suite.selected_archive)]
    need([value for value in argv if value.endswith(('.o', '.a'))] == expected, 'archive-only final route')
    return argv, output, link_map, expected, original


def final_worker_chain(suite, output, diagnostics):
    utils, policy = suite.modules['utils'], suite.modules['policy']
    prefix = str(output)
    wpa_file, ltrans_file = Path(prefix + '.ltrans_args'), Path(prefix + '.ltrans0.ltrans_args')
    wpa = utils.argument_lines(suite.watch.read(wpa_file))
    ltrans = utils.argument_lines(suite.watch.read(ltrans_file))
    response = Path(prefix + '.wpa.args.0')
    response_values = utils.argument_lines(suite.watch.read(response))
    explicit = [dict(Path=str(suite.objects[index]), Sha256=sha(suite.watch.read(suite.objects[index],
        suite.sources[index]['ObjectSha256']))) for index in (7, 6)]
    archive_raw = suite.watch.read(suite.selected_archive, suite.selected_archive_hash)
    inputs = suite.modules['workers'].inspect(wpa, response_values, str(suite.selected_archive), archive_raw, explicit,
        parse_archive=suite.modules['archive_parser'].archive_records,
        checked_archive=suite.modules['archive_base']._checked_archive)
    intermediate, machine = Path(prefix + '.ltrans0.o'), Path(prefix + '.ltrans0.ltrans.o')
    need(ltrans[-1] == str(intermediate) and ltrans.count('-o') == 1
         and ltrans[ltrans.index('-o') + 1] == str(machine), 'exact actual LTRANS machine chain')
    need(utils.argument_lines(suite.watch.read(Path(prefix + '.ltrans0.ltrans.args.0'))) == [str(intermediate)],
         'exact actual LTRANS response')
    listed = suite.watch.read(Path(prefix + '.ltrans.out')).decode('ascii').splitlines()
    need(len(listed) == 2 and re.fullmatch('[0-9]+', listed[0]) and listed[1] == str(intermediate), 'one WPA partition')
    need(not any(value.startswith('-specs=') for value in (*wpa, *ltrans)), 'no raw-stress specs in supported final')
    return dict(SupportedPolicy=True, EffectiveOptionsVerified=True,
        WpaOptions=policy.require_effective_options(wpa, supported=True),
        LtransOptions=policy.require_effective_options(ltrans, supported=True),
        ArchiveInputs=inputs, WpaArguments=str(wpa_file), LtransArguments=str(ltrans_file),
        WpaResponse=str(response), WpaResponseSha256=sha(suite.watch.read(response)),
        Intermediate=str(intermediate), IntermediateSha256=sha(suite.watch.read(intermediate)),
        Machine=str(machine), MachineSha256=sha(suite.watch.read(machine)),
        MachineHeader=suite.transport.require_elf32le(suite.watch.read(machine)), DriverSpecs=None,
        Execution=utils.worker_diagnostics(suite, diagnostics, output, supported=True))


def link_final(suite):
    utils = suite.modules['utils']
    argv, output, link_map, consumed, original = final_arguments(suite)
    need(not output.parent.exists(), 'fresh supported final namespace')
    output.parent.mkdir(parents=True)
    start = len(suite.commands)
    suite.verify_objects()
    result = suite.command(argv, 'link final-supported')
    need(result.stdout == b'' and result.stderr, 'actual verbose supported archive final link')
    wrapper = utils.saved_outputs(suite, output)
    worker = final_worker_chain(suite, output, result.stderr)
    dis = utils.disassemble(suite, output, 'disassemble final-supported')
    worker_dis = utils.disassemble(suite, Path(worker['Machine']), 'disassemble worker final-supported')
    extraction = suite.modules['archive_parser'].extraction_rows(suite.watch.read(link_map).decode('utf-8'),
        suite.selected_archive, list(MEMBERS))
    need(len(extraction) == 6, 'all six actual selected archive extraction rows')
    suite.report['FinalLink'] = dict(Path=str(output), Sha256=sha(suite.watch.read(output)), Map=str(link_map),
        MapSha256=sha(suite.watch.read(link_map)), Disassembly=dis, WorkerDisassembly=worker_dis,
        ActualWorker=worker, ExtractionRows=extraction, ConsumedInputs=[dict(Path=path,
            Sha256=sha(suite.watch.read(Path(path)))) for path in consumed],
        UnchangedOtherSixObjects=[dict(Index=index, Path=str(suite.objects[index]),
            Sha256=sha(suite.watch.read(suite.objects[index], suite.sources[index]['ObjectSha256'])))
            for index in (0, 1, 2, 6, 7, 8)], OriginalFinalStageArgv=copy.deepcopy(original),
        Argv=argv, WrapperArgs=str(wrapper), GlobalSupportedCounterPolicy=True,
        UnchangedOtherSixGeneratedBodies=False, OriginalTranslationUnitOwnership=False,
        CommandIndices=list(range(start, len(suite.commands))))
    suite.report['FreshLinksExecuted'] = 1
    suite.report['ArchiveWorkerInputsValidated'] = True
    suite.verify_objects()


def inspect_outputs(suite, modules):
    utils = modules['utils']
    rows, final = suite.report['Lowerings'], suite.report['FinalLink']
    need(tuple(row['Group'] for row in rows) == GROUPS, 'three own lowering roles')
    paths = [Path(value) for row in rows for value in (row['Object'], row['ActualWorker']['Machine'],
        row['Disassembly']['Path'], row['WorkerDisassembly']['Path'])]
    paths.extend(Path(value) for value in (final['Path'], final['Map'], final['Disassembly']['Path'],
        final['ActualWorker']['Machine'], final['WorkerDisassembly']['Path'], str(suite.objects[8])))
    need(len(paths) == len(set(paths)), 'distinct actual inspection roles')
    with modules['links'].immutable_reader(suite, paths) as (core, graph):
        for row in rows:
            group, raw = row['Group'], row['Group'] == 'stress-raw'
            aggregate, worker = core._ELF(Path(row['Object']), 'ET_REL'), core._ELF(Path(row['ActualWorker']['Machine']), 'ET_REL')
            dis = Path(row['Disassembly']['Path']).read_bytes()
            worker_dis = Path(row['WorkerDisassembly']['Path']).read_bytes()
            if group == 'selected':
                effects = modules['policy'].inspect_lowered(aggregate, core, dis, suite.report['IRDefinitionSurface'])
                worker_effects = modules['policy'].inspect_lowered(worker, core, worker_dis, suite.report['IRDefinitionSurface'])
                validated = (utils.machine_pass(effects, row['ObjectSha256'], row['Disassembly']['Sha256'])
                    and utils.machine_pass(worker_effects, row['ActualWorker']['MachineSha256'], row['WorkerDisassembly']['Sha256']))
            else:
                effects = modules['policy'].inspect_stress(aggregate, core, dis, modules['attributes'], supported=not raw)
                worker_effects = modules['policy'].inspect_stress(worker, core, worker_dis, modules['attributes'], supported=not raw)
                validated = (utils.stress_pass(modules['attribute_runner'], effects, row['ObjectSha256'], row['Disassembly']['Sha256'], raw=raw)
                    and utils.stress_pass(modules['attribute_runner'], worker_effects, row['ActualWorker']['MachineSha256'],
                        row['WorkerDisassembly']['Sha256'], raw=raw))
            need(validated and utils.worker_pass(row['ActualWorker'], supported=not raw), 'complete actual lower machine evidence')
            if raw:
                for image, text in ((aggregate, dis), (worker, worker_dis)):
                    utils.require_raw_stress_rejected(suite, image, core, text)
            row.update(Effects=effects, WorkerEffects=worker_effects, OriginalCleanPredicateRejected=raw)
            suite.report['EvidenceChecks'][group] = dict(Validated=True, EvidenceSha256=evidence_hash(
                {key: row[key] for key in ('ActualWorker', 'Effects', 'WorkerEffects',
                    'ObjectSha256', 'Disassembly', 'WorkerDisassembly')}))
        machine = core._ELF(Path(final['ActualWorker']['Machine']), 'ET_REL')
        image = core._ELF(Path(final['Path']), 'ET_EXEC')
        final['WorkerEffects'] = modules['policy'].inspect_lowered(machine, core,
            Path(final['WorkerDisassembly']['Path']).read_bytes(), suite.report['IRDefinitionSurface'], whole_image=True)
        final['Effects'] = modules['policy'].inspect_final(image, core,
            Path(final['Disassembly']['Path']).read_bytes(), suite.report['IRDefinitionSurface'])
        need(utils.worker_pass(final['ActualWorker']) and utils.machine_pass(final['WorkerEffects'],
             final['ActualWorker']['MachineSha256'], final['WorkerDisassembly']['Sha256'], mandatory=utils.PUBLIC_FUNCTIONS)
             and utils.machine_pass(final['Effects'], final['Sha256'], final['Disassembly']['Sha256'], mandatory=utils.PUBLIC_FUNCTIONS)
             and final['Effects']['FinalELF'] is True and final['WorkerEffects']['FinalELF'] is False,
             'own final and worker complete machine/vector evidence')
        transport = modules['transport_roots'].NativeCM3LTOImage(core, Path(final['ActualWorker']['Machine']),
            Path(final['Path']), Path(final['Disassembly']['Path']),
            provider_objects={final['ActualWorker']['Machine']: Path(final['ActualWorker']['Machine']),
                str(suite.objects[8]): suite.objects[8]}, link_map=Path(final['Map']))
        final['TransferRoots'] = [transport.function(name) for name in
            ('fiber_port_start_first_context', 'SVC_Handler', 'PendSV_Handler')]
        need(all(row.get('GeneratedMachineBoundRootPreservation') is True for row in final['TransferRoots']),
             'three own complete transfer roots, not reference parity')
        suite.report['EvidenceChecks']['final'] = dict(Validated=True, EvidenceSha256=evidence_hash(
            {key: final[key] for key in ('ActualWorker', 'Effects', 'WorkerEffects',
                'TransferRoots', 'Sha256', 'Disassembly', 'WorkerDisassembly')}))
        suite.report['ExecutedReaderBuffers'] = copy.deepcopy(graph.executed)
    suite.admitted.close()


def suite_type(base):
    class Suite(base):
        def __init__(self, args, admitted, modules, buffers):
            super().__init__(args, admitted, modules, buffers)
            backlog = self.watch.structured(ROOT / 'tools/freeze_cohorts.json')['scope_backlog']
            need(type(backlog) is list and len(backlog) == 26, 'current complete backlog')
            self.report.update(Status='FAIL', Scope=SCOPE, Compilations=[], Lowerings=[], EvidenceChecks={},
                ScopeBacklog=copy.deepcopy(backlog), BacklogCount=26, FreshLinksExecuted=0, FreshArchivesCreated=0,
                SelectedPolicyCompilations=0, ActualLoweringsExecuted=0, FrozenEvidenceRecordsValidated=False,
                RawFlags=list(RAW_FLAGS), SupportedCounterFlags=list(COUNTER_FLAGS), PositiveRecipeDelta=[])
            self.report.update(dict.fromkeys((*NONCLAIMS, *PHASES), False))
            self.selected_archive = self.selected_archive_hash = None
            self._policy_done = False

        def inspect_ir(self, obj):
            return super().inspect_ir(obj, Path(obj).stem)

        def verify_objects(self):
            super().verify_objects()
            if self.selected_archive_hash is not None:
                self.watch.read(self.selected_archive, self.selected_archive_hash)

        def build_archive(self):
            original = [self.watch.read(path, self.sources[index]['ObjectSha256']) for index, path in enumerate(self.objects[:6])]
            selected = [self.watch.read(Path(row['Object']), row['ObjectSha256']) for row in self.report['Compilations'][:3]]
            paths = [self.write_input('selected-archive/members/' + name, raw)
                for name, raw in zip(MEMBERS, [*original[:3], *selected])]
            archive = self.output / 'selected-archive/libcm3_context.a'
            need(not archive.exists(), 'fresh selected-policy archive')
            result = self.command([str(self.tools['ar']), '--plugin', str(self.plugin), 'rcsD', str(archive),
                *(str(path) for path in paths)], 'create selected-policy archive')
            need(result.stdout == result.stderr == b'', 'clean deterministic selected archive creation')
            self.record_output(archive)
            raw = self.watch.read(archive)
            facts = self.modules['payloads'].inspect_replacement(self.watch.read(self.archive, self.archive_hash),
                raw, original, selected, parse_archive=self.modules['archive_parser'].archive_records,
                checked_archive=self.modules['archive_base']._checked_archive)
            self.selected_archive, self.selected_archive_hash = archive, sha(raw)
            self.report.update(SelectedArchive=dict(Path=str(archive), Sha256=sha(raw), Original=str(self.archive),
                ReplacementValidated=True, Evidence=facts, CommandIndex=33,
                Members=[dict(Name=name, Path=str(path), Sha256=sha(self.watch.read(path))) for name, path in zip(MEMBERS, paths)]),
                FreshArchivesCreated=1, ArchiveReplacementValidated=True)

        def _verify_outputs(self):
            root = self.api.checked_path(self.output, directory=True)
            info = root.stat()
            need(root == self.output and (info.st_dev, info.st_ino) == self.output_identity, 'original output directory identity')
            super()._verify_outputs()

        def _failure(self, error):
            force_failure(self)
            try:
                super()._failure(error)
            finally:
                force_failure(self)

        def finish(self, error=None):
            with no_process('finalization'):
                return self._finish(error)

        def _finish(self, error=None):
            try:
                need(not self._finished, 'finish exactly once')
                self._finished = True
                if error is not None:
                    raise error
                need(self._started and self._policy_done and commands_pass(self.commands)
                     and all(self.report.get(name) is True for name in PHASES[:-2]), 'complete own selected policy stages')
                self.verify_objects()
                self.admitted.close()
                self._verify_outputs()
                hashes = {str(path): value for path, value in sorted(self.watch.hashes.items())}
                identities = {str(path): list(value) for path, value in sorted(self.admitted.outer_watch.identities.items())}
                self.report.update(Status=PASS, InputClosureVerified=True, OutputSealVerified=True,
                    Commands=self.commands, CommandsSha256=self.expected['commands.json'], InputHashes=hashes,
                    InputPhysicalIdentities=identities, ClosingFilesVerified=len(hashes))
                require_report(self.report)
                self._save('results.json', self.report)
                self._save('artifacts.json', dict(Artifacts={name: value for name, value in self.expected.items() if name != 'artifacts.json'}))
                self.admitted.close()
                self._verify_outputs()
                require_report(self.report)
            except BaseException as failure:
                revoke_failure(self, failure)
            return copy.deepcopy(self.report)
    return Suite


def prepare(args):
    with no_process('admission'):
        need(not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
             'fresh isolated unoptimized -I -S -B interpreter')
        buffers = {}
        for relative, expected in PINS.values():
            path = ROOT / relative
            raw = path.read_bytes()
            need(sha(raw) == expected, 'fixed helper hash: ' + relative)
            buffers[path] = raw
        for path in (Path(__file__).resolve(), HERE / 'CONTRACT.md'):
            buffers[path] = path.read_bytes()
        links = load('archive_port_policy_links', ROOT / PINS['links'][0], buffers[ROOT / PINS['links'][0]])
        original, inherited = links.prepare(args)
        admitted = original.admitted
        for path, raw in buffers.items():
            need(admitted.watch.read(path, sha(raw)) == raw, 'enrolled helper hash/physical bytes')
            need(path not in admitted.buffers or admitted.buffers[path] == raw, 'executed source conflict')
            admitted.buffers[path] = raw
        modules = dict(inherited, links=links)
        for name, (relative, _) in PINS.items():
            if name not in ('links', 'policy_contract'):
                path = ROOT / relative
                modules[name] = load('archive_port_policy_' + name, path, buffers[path])
        need(tuple(modules['utils'].RAW_FLAGS) == RAW_FLAGS and tuple(modules['utils'].COUNTER_FLAGS) == COUNTER_FLAGS
             and tuple(modules['utils'].SELECTED) == SELECTED
             and command_plan() == (*modules['utils'].command_plan()[:-3], 'create selected-policy archive',
                 *modules['utils'].command_plan()[-3:]), 'fixed utility recipe compatibility')
        admitted.close()
        suite = suite_type(type(original))(args, modules['common'].WorkerAdmissionFacade(admitted), modules, buffers)
    return suite, modules


def run(suite, modules):
    error = None
    try:
        suite.start()
        utils = modules['utils']
        sources = utils.source_buffers(suite)
        suite.report['SelectedSourceHashes'] = {name: sha(sources[name]) for name in SELECTED}
        result = suite.command([str(suite.tools['gcc']), '-dumpspecs'], 'dump compiler specs')
        need(result.stdout and result.stderr == b'', 'fresh clean authenticated specs')
        original = suite.write_input('driver/original.specs', result.stdout)
        adapter = modules['attributes'].adapt_specs(result.stdout)
        specs = suite.write_input('driver/no-auto-gcov.specs', adapter['Specs'])
        suite.report['DriverAdapter'] = {key: value for key, value in adapter.items() if key != 'Specs'}
        suite.report['DriverAdapter'].update(OriginalPath=str(original), AdaptedPath=str(specs))
        suite.report['DriverAdapterValidated'] = True
        selected = [utils.compile_ir(suite, 'selected', index) for index in (3, 4, 5)]
        suite.report['IRDefinitionSurface'] = modules['policy'].inspect_ir_definitions({role: row['IRDefinitions']
            for role, row in zip(('runtime', 'boot', 'exception'), suite.report['Compilations'])})
        suite.report.update(SourceProvidersValidated=True, SelectedSlimIRValidated=True)
        utils.lower(suite, 'selected', selected)
        stress = modules['policy'].stress_source(modules['attributes'])
        need(sha(stress['Source']) == stress['SourceSha256'], 'bound identical ordinary stress bytes')
        for group in GROUPS[1:]:
            obj = utils.compile_ir(suite, group, 3, stress_source=stress['Source'])
            utils.lower(suite, group, [obj], specs=specs if group == 'stress-raw' else None)
        suite.report['PairedStress'] = dict(SourceSha256=stress['SourceSha256'], SameSourceBytes=True,
            OnlyDifference='EXPLICIT_SEVEN_SUPPORTED_COUNTERFLAGS', RawAttributesProof=False)
        suite.build_archive()
        link_final(suite)
        inspect_outputs(suite, modules)
        suite.report.update(SelectedPolicyCompilations=5, ActualLoweringsExecuted=3,
            ActualWorkerPolicyValidated=True, WholeSelectedBodiesValidated=True,
            PairedStressValidated=True, FinalExecutableValidated=True)
        suite._policy_done = True
    except BaseException as failure:
        error = failure
    return suite.finish(error)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
            'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
            'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    suite = None
    try:
        suite, modules = prepare(args)
        report = run(suite, modules)
        with no_process('completion'):
            require_report(report)
            print(json.dumps({name: report[name] for name in ('Status', 'Scope', 'WholeSelectedBodiesValidated',
                'ArchiveReplacementValidated', 'ArchiveWorkerInputsValidated', 'FinalExecutableValidated',
                'FreshLinksExecuted', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
    except BaseException as failure:
        if suite is not None:
            try:
                revoke_failure(suite, failure)
            except BaseException as secondary:
                print('Failure diagnostics: ' + type(secondary).__name__ + ': ' + str(secondary), file=sys.stderr)
        print(type(failure).__name__ + ': ' + str(failure), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
