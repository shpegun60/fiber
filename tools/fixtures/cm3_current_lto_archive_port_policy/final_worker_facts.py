"""Pure retained selected-final worker provenance; no admission or machine effects."""
from copy import deepcopy
import hashlib
import json
import math
import ntpath
from pathlib import Path
import re
from types import SimpleNamespace as NS


SCOPE = 'CURRENT_CM3_O2_LTO_RETAINED_SELECTED_FINAL_WORKER_FACTS_ONLY'
MEMBERS = ('00-context_core.o', '01-context_runtime_state.o', '02-context_panic.o',
    '03-fiber_port.o', '04-fiber_port_boot.o', '05-fiber_port_exception.o')
STEMS = ('fiber_port', 'fiber_port_boot', 'fiber_port_exception')
SUFFIXES = ('.ltrans_args', '.ltrans0.ltrans_args', '.wpa.args.0', '.ltrans0.ltrans.args.0',
    '.ltrans.out', '.ltrans0.o', '.ltrans0.ltrans.o', '.ltrans0.ltrans.s', '.res')
COMMAND_KEYS = frozenset(('Argv', 'Cwd', 'Exit', 'ExpectedExit', 'Label', 'Seconds',
    'State', 'Status', 'TimedOut', 'Stdout', 'StdoutSha256', 'Stderr', 'StderrSha256'))
NONCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'FullCompilerComposition',
    'FreshCompilerExecuted', 'OsProcessTraceVerified', 'WrapperExecutionProved', 'ResolutionFileSemantics',
    'ArchiveReplacementRecomputed', 'ArchiveExtractionProved', 'FinalMachineEffectsRecomputed',
    'IRContentSemanticsProven', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FullABIProof', 'FinalReferenceParity', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified')
COUNTS = dict(FinalWorkerChains=1, CompilerReportedWorkerInvocations=2, AssemblerInvocations=1,
    ExplicitIRInputs=2, ArchivePayloadInputs=6, CommandsAuthenticated=1, NativeCommandsExecuted=0, RequiredCellsSatisfied=0)
PHASES = ('FreshFinalWorkerChainRecomputed', 'CompilerReportedProvenanceRecomputed', 'FinalWorkerInputsJoined')


def need(value, reason):
    if not value: raise ValueError('cm3-final-worker-facts: ' + reason)


def sha(raw): return hashlib.sha256(raw).hexdigest().upper()


def encoded(value): return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def same(actual, expected, reason): need(encoded(actual) == encoded(expected), reason)


def path(value):
    need(type(value) is str and re.match(r'^[A-Za-z]:\\', value) is not None
         and str(Path(value)) == value and not any(part in ('.', '..') for part in Path(value).parts)
         and all(part and not part.endswith((' ', '.')) and not any(char in part for char in '<>"|?*@:')
                 for part in Path(value).parts[1:]), 'canonical drive-absolute Windows path')
    need(not any(re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.].*)?', part)
                 for part in Path(value).parts[1:]), 'no device path alias')
    return Path(value)


def binding(value):
    need(type(value) is dict and set(value) == {'Path', 'Sha256'}, 'exact binding fields')
    path(value['Path'])
    need(type(value['Sha256']) is str and re.fullmatch('[A-F0-9]{64}', value['Sha256']) is not None,
         'uppercase SHA256 binding')
    return value


def command(value, root):
    need(type(value) is dict and COMMAND_KEYS <= set(value) <= COMMAND_KEYS | {'JournalErrors'}, 'closed command schema')
    need('JournalErrors' not in value or (type(value['JournalErrors']) is list and value['JournalErrors'] == []),
         'literal empty journal errors')
    need(type(value['Seconds']) in (int, float) and math.isfinite(value['Seconds']) and value['Seconds'] >= 0,
         'finite nonnegative command seconds')
    need(value['State'] == 'TERMINAL' and value['Status'] == 'PASS' and value['TimedOut'] is False
         and type(value['Exit']) is int and value['Exit'] == 0 and type(value['ExpectedExit']) is int
         and value['ExpectedExit'] == 0, 'literal successful terminal command')
    need(value['Cwd'] == str(root) and value['Label'] == 'link final-supported', 'own final command cwd/label')
    need(type(value['Argv']) is list and value['Argv'] and all(type(arg) is str and arg and '\0' not in arg
         for arg in value['Argv']), 'literal complete final command argv')


def _derive(authority, bind):
    need(type(authority) is dict and set(authority) == {'Root', 'Report', 'Artifacts', 'Native'}, 'exact input authority')
    root, report, artifacts, native = path(authority['Root']), authority['Report'], authority['Artifacts'], authority['Native']
    for value in (report, native):
        need(value['Profile'] == 'CM3' and value['Mode'] == 'O2-lto' and value['Linkage'] == 'archive'
             and value['LTO'] is True, 'same bounded CM3 archive profile')
    files = {}
    def enroll(value):
        binding(value); same(bind(value['Path'], value['Sha256']), value, 'binding cannot substitute bytes')
        need(value['Path'] not in files or files[value['Path']] == value, 'one shared input hash')
        files[value['Path']] = deepcopy(value); return deepcopy(value)
    def owned(value, digest=None):
        value = path(str(value)); need(value.is_relative_to(root), 'own selected output path')
        relative = value.relative_to(root).as_posix()
        need(relative in artifacts and (digest is None or digest == artifacts[relative]), 'owned manifest digest/' + relative)
        return enroll(dict(Path=str(value), Sha256=artifacts[relative]))
    need(type(report['Commands']) is list and len(report['Commands']) == 37, 'complete 37-command selected capture')
    final = report['FinalLink']; output = root / 'final-supported/image.elf'
    need(final['Path'] == str(output) and final['Map'] == str(output.with_suffix('.map'))
         and final['CommandIndices'] == [34, 35, 36] and all(type(index) is int for index in final['CommandIndices']),
         'fixed selected final prefix and command span')
    cmd = report['Commands'][34]; command(cmd, root); same(cmd['Argv'], final['Argv'], 'same final command argv')
    aggregate = owned(root / 'commands.json', report['CommandsSha256'])
    streams = dict(Journal=owned(root / 'commands/034.json'))
    for role, suffix in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
        name = 'commands/034.' + suffix
        need(cmd[role] == name, 'exact own final stream path')
        streams[role] = owned(root / name, cmd[role + 'Sha256'])
    compiler = enroll(dict(Path=native['CapturedCompiler'], Sha256=native['InputHashes'][native['CapturedCompiler']]))
    need(cmd['Argv'][0] == compiler['Path'], 'own independently admitted final driver')
    workers = {name: enroll(native['ResolvedWorkers'][name]) for name in ('lto1', 'as')}
    for value in (compiler, *workers.values()):
        need(native['InputHashes'].get(value['Path']) == report['InputHashes'].get(value['Path']) == value['Sha256'],
             'independent native/selected executable identity')
    need(len({value['Path'].casefold() for value in (compiler, *workers.values())}) == 3, 'three distinct tool identities')
    sources = native['Sources']; need(type(sources) is list and len(sources) == 9, 'nine original Native object roles')
    objects = [enroll(dict(Path=row['Object'], Sha256=row['ObjectSha256'])) for row in sources]
    need(len({row['Path'].casefold() for row in objects}) == 9, 'distinct original object roles')
    original = enroll(dict(Path=native['Archive']['Path'], Sha256=native['Archive']['Sha256']))
    selected = report['SelectedArchive']; archive = owned(root / 'selected-archive/libcm3_context.a', selected['Sha256'])
    need(selected['Path'] == archive['Path'] and selected['Original'] == original['Path']
         and archive['Path'].casefold() != original['Path'].casefold(), 'own replacement archive role')
    members = [owned(root / 'selected-archive/members' / name) for name in MEMBERS]
    same(selected['Members'], [dict(Name=name, **item) for name, item in zip(MEMBERS, members)], 'six own member-copy roles')
    compiles = report['Compilations'][:3]
    need(len(compiles) == 3, 'three selected replacement objects')
    replacement = []
    for index, (row, stem) in enumerate(zip(compiles, STEMS), 3):
        need(row['Group'] == 'selected' and type(row['TemplateIndex']) is int and row['TemplateIndex'] == index,
             'fixed selected replacement roles')
        obj = owned(root / 'ir/selected' / (stem + '.o'), row['ObjectSha256'])
        need(row['Object'] == obj['Path'], 'own selected object role'); replacement.append(obj)
    saved = {suffix: owned(str(output) + suffix) for suffix in SUFFIXES}
    final_binding = owned(output, final['Sha256']); link_map = owned(final['Map'], final['MapSha256'])
    wrapper = owned(final['WrapperArgs'])
    extras = [owned(root / name) for name in sorted(artifacts) if name.startswith('final-supported/')]
    same(final['ConsumedInputs'], [objects[index] for index in (8, 7, 6)] + [archive], 'exact final input byte cohort')
    need(len({value.casefold() for value in files}) == len(files), 'no case-aliased catalog inputs')
    return dict(CommandIndex=34, Command=deepcopy(cmd), Streams=streams, Aggregate=aggregate,
        Final=final_binding, LinkMap=link_map, Saved=saved, Wrapper=wrapper, FinalFiles=extras,
        Compiler=compiler, Workers=workers, NativeObjects=objects, OriginalArchive=original,
        Archive=archive, Members=members, SelectedObjects=replacement,
        ExplicitIR=[objects[index] for index in (7, 6)], RecordedActualWorker=deepcopy(final['ActualWorker']),
        Files=[files[name] for name in sorted(files)])


def inputs(bundle, native, bind):
    """Project already admitted records; authority authentication belongs to the caller."""
    report_fields = ('Profile', 'Mode', 'Linkage', 'LTO', 'InputHashes', 'Commands', 'CommandsSha256',
        'FinalLink', 'SelectedArchive', 'Compilations')
    native_fields = ('Profile', 'Mode', 'Linkage', 'LTO', 'InputHashes', 'CapturedCompiler', 'ResolvedWorkers',
        'Sources', 'Archive', 'Commands', 'Links')
    authority = dict(Root=str(bundle['Root']), Artifacts=deepcopy(bundle['Artifacts']),
        Report={key: deepcopy(bundle['Result'][key]) for key in report_fields},
        Native={key: deepcopy(native[key]) for key in native_fields})
    return dict(Authority=authority, **_derive(authority, bind))


def records(plan):
    same({key: value for key, value in plan.items() if key != 'Authority'},
         _derive(plan['Authority'], lambda p, h: dict(Path=p, Sha256=h)), 'canonical final worker plan')
    return deepcopy(plan['Files'])


def _json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, 'duplicate JSON key'); result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda value: need(False, 'nonfinite JSON/' + value))


def join(plan, facts):
    records(plan)
    need(type(facts) is dict and set(facts) == {'Scope', 'ActualWorker', *COUNTS, *PHASES, *NONCLAIMS}, 'exact final facts schema')
    need(facts['Scope'] == SCOPE and all(facts[key] is True for key in PHASES)
         and all(facts[key] is False for key in NONCLAIMS), 'bounded final worker phases/nonclaims')
    for name, value in COUNTS.items(): need(type(facts[name]) is int and facts[name] == value, 'literal final worker count/' + name)
    proof = facts['ActualWorker']
    same(proof, plan['RecordedActualWorker'], 'fresh chain equals own retained ActualWorker only after parsing')
    for name, suffix in (('WpaArguments', '.ltrans_args'), ('LtransArguments', '.ltrans0.ltrans_args'),
            ('WpaResponse', '.wpa.args.0'), ('Intermediate', '.ltrans0.o'), ('Machine', '.ltrans0.ltrans.o')):
        need(proof[name] == plan['Saved'][suffix]['Path'], 'own worker chain path/' + name)
        if name in ('WpaResponse', 'Intermediate', 'Machine'):
            need(proof[name + 'Sha256'] == plan['Saved'][suffix]['Sha256'], 'own worker chain digest/' + name)
    execution = proof['Execution']
    need(execution['CompilerReportedWorkerExecutionVerified'] is True and execution['OsProcessTraceVerified'] is False
         and execution['TranscriptSha256'] == plan['Streams']['Stderr']['Sha256'], 'own compiler-reported transcript')
    need(len(execution['WorkerInvocations']) == 2, 'two compiler-reported worker stages')
    for row, stage, suffix in zip(execution['WorkerInvocations'], ('-fwpa', '-fltrans'), ('.wpa.args.0', '.ltrans0.ltrans.args.0')):
        need(row['Stage'] == stage and row['Executable'] == plan['Workers']['lto1']['Path']
             and row['ExecutableSha256'] == plan['Workers']['lto1']['Sha256']
             and row['Response'] == plan['Saved'][suffix]['Path'] and row['ResponseSha256'] == plan['Saved'][suffix]['Sha256'],
             'own actual worker executable/stage/response binding')
    assembler = execution['Assembler']
    need(assembler['Executable'] == plan['Workers']['as']['Path']
         and assembler['ExecutableSha256'] == plan['Workers']['as']['Sha256'], 'own actual assembler identity')
    archive = proof['ArchiveInputs']
    need(archive['ArchivePath'] == plan['Archive']['Path'] and archive['ArchiveSha256'] == plan['Archive']['Sha256'],
         'same selected archive worker input')
    rows = archive['Inputs']; need(len(rows) == 8, 'eight final WPA byte inputs')
    for row, item in zip(rows[:2], plan['ExplicitIR']):
        same(dict(Path=row['Path'], Sha256=row['Sha256']), item, 'application7/expectation6 input byte join')
    payloads = plan['NativeObjects'][:3] + plan['SelectedObjects']
    for index, (row, member, payload) in enumerate(zip(rows[2:], plan['Members'], payloads)):
        need(row['Name'] == MEMBERS[index] and row['MemberOrdinal'] == index and row['Ordinal'] == index + 2
             and type(row['DataOffset']) is int and row['DataOffset'] >= 68
             and row['Path'] == plan['Archive']['Path'] + '@0x' + format(row['DataOffset'], 'x')
             and row['Sha256'] == member['Sha256'] == payload['Sha256'], 'own archive member offset/copy/payload join')
    return dict(FinalWorkerInputsJoined=True, Final=deepcopy(plan['Final']), Machine=deepcopy(plan['Saved']['.ltrans0.ltrans.o']),
        Intermediate=deepcopy(plan['Saved']['.ltrans0.o']), ExplicitIR=deepcopy(plan['ExplicitIR']),
        Archive=deepcopy(plan['Archive']), ArchiveInputs=deepcopy(rows), RequiredCellsSatisfied=0)


def inspect(plan, read, *, controls, utils, policy, workers, archive_parser, archive_base, transport):
    """Run unchanged parsers through a snapshot-only facade after complete byte preflight."""
    plan = deepcopy(plan); raw = {}
    for item in records(plan):
        data = read(Path(item['Path']), item['Sha256'])
        need(type(data) is bytes and sha(data) == item['Sha256'], 'complete immutable byte preflight')
        raw[item['Path']] = data
    same(_json(raw[plan['Aggregate']['Path']]), plan['Authority']['Report']['Commands'], 'complete command aggregate')
    same(_json(raw[plan['Streams']['Journal']['Path']]), plan['Command'], 'complete own command journal')
    need(raw[plan['Streams']['Stdout']['Path']] == b'' and raw[plan['Streams']['Stderr']['Path']], 'own verbose successful final streams')
    def snapshot(value, digest=None):
        name = str(value); need(name in raw, 'no foreign snapshot read')
        need(digest is None or sha(raw[name]) == digest, 'requested snapshot digest'); return raw[name]
    canonical = {ntpath.normcase(name): name for name in raw}
    def stable(value):
        name = canonical.get(ntpath.normcase(ntpath.normpath(str(value))))
        need(name is not None, 'only enrolled diagnostic path aliases'); return Path(name)
    native = plan['Authority']['Native']
    facade = NS(watch=NS(read=snapshot), modules=dict(utils=utils, policy=policy, workers=workers,
        archive_parser=archive_parser, archive_base=archive_base), api=NS(checked_path=stable),
        admitted=NS(base=NS(stable_path=stable)), result=dict(ResolvedWorkers=plan['Workers'],
            Commands=native['Commands'], Links=native['Links']), sources=native['Sources'],
        objects=[Path(row['Path']) for row in plan['NativeObjects']], archive=Path(plan['OriginalArchive']['Path']),
        selected_archive=Path(plan['Archive']['Path']), selected_archive_hash=plan['Archive']['Sha256'],
        output=Path(plan['Authority']['Root']), transport=transport)
    argv, output, link_map, consumed, original = controls.final_arguments(facade)
    same(argv, plan['Command']['Argv'], 'fresh original final recipe')
    need(str(output) == plan['Final']['Path'] and str(link_map) == plan['LinkMap']['Path'], 'own final/map recipe outputs')
    same(consumed, [plan['NativeObjects'][index]['Path'] for index in (8, 7, 6)] + [plan['Archive']['Path']], 'fresh archive-only final route')
    same(original, plan['Authority']['Report']['FinalLink']['OriginalFinalStageArgv'], 'same original final recipe source')
    proof = controls.final_worker_chain(facade, output, raw[plan['Streams']['Stderr']['Path']])
    need(utils.worker_pass(proof) is True, 'complete original worker success predicate')
    facts = dict(Scope=SCOPE, ActualWorker=proof, **COUNTS, **dict.fromkeys(PHASES, True), **dict.fromkeys(NONCLAIMS, False))
    join(plan, facts)
    return facts
