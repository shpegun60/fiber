"""Reparse retained hostile compiler worker chains, never receipt booleans."""
import copy
import hashlib
from pathlib import Path
from types import SimpleNamespace as NS


GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic',
          'stress-protected', 'stress-unprotected')
STARTS = (13, 19, 25, 31, 37, 43)
COMMON = ('context_core', 'context_runtime_state', 'context_panic')
SUFFIXES = ('', '.ltrans_args', '.ltrans0.ltrans_args', '.wpa.args.0',
            '.ltrans0.ltrans.args.0', '.ltrans.out', '.ltrans0.o',
            '.ltrans0.ltrans.o', '.ltrans0.ltrans.s')
NONCLAIMS = ('Qualification', 'FullCellSatisfied', 'FreshCompilerExecuted',
    'OsProcessTraceVerified', 'DependenciesRecomputed', 'SlimIRRecomputed',
    'MachineEffectsRecomputed', 'ResolutionFileSemantics', 'WrapperExecutionProved',
    'SourceToMachineSemanticProof', 'FullAttributeEquivalence', 'TransitiveProtection',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')


def need(value, message):
    if not value:
        raise ValueError('cm3-retained-worker-chains: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def execution_policy(proof, flags):
    forbidden = ('-fno-instrument-functions', '-finstrument-functions-exclude-',
        '-fno-stack-protector', '-fno-profile', '-fno-test-coverage', '-fno-sanitize', '-fno-lto')
    for marker, row in zip(('-fwpa', '-fltrans'), proof['Execution']['WorkerInvocations']):
        args = row['Argv']
        need(args.count(marker) == 1 and ('-fltrans' if marker == '-fwpa' else '-fwpa') not in args,
             'one actual invocation stage')
        need(all(args.count(flag) == 1 for flag in flags), 'each actual hostile flag exactly once')
        need(all(value in args for value in ('-mcpu=cortex-m3', '-mthumb', '-mfloat-abi=soft', '-O2')),
             'actual worker target and optimization present')
        for arg in args:
            need(not arg.startswith(forbidden), 'actual invocation hostile counterflag')
            need(not arg.startswith(('-fsanitize', '-fstack-protector', '-finstrument-functions', '-fprofile-arcs'))
                 or arg in flags, 'no contradictory actual stress option')
            for prefix, exact in (('-O', '-O2'), ('-mcpu=', '-mcpu=cortex-m3'),
                    ('-march=', '-march=armv7-m'), ('-mfloat-abi=', '-mfloat-abi=soft')):
                need(not arg.startswith(prefix) or arg == exact, 'actual invocation target/options')
            need(not arg.startswith('-mfpu=') and arg != '-marm', 'no actual foreign FPU or ARM state')
            need(not arg.startswith('-flto-partition=') or arg == '-flto-partition=one',
                 'actual single partition policy')
            need(arg != '-ffat-lto-objects', 'no actual fat fallback')
    args = proof['Execution']['Assembler']['Argv']
    need('-march=armv7-m' in args and '-mfloat-abi=soft' in args, 'actual assembler target')
    need(all(not arg.startswith('-march=') or arg == '-march=armv7-m' for arg in args)
         and all(not arg.startswith('-mfloat-abi=') or arg == '-mfloat-abi=soft' for arg in args),
         'no contradictory assembler target')


def inputs(bundle, native, binding):
    root, report = bundle['Root'], bundle['Result']
    artifacts = bundle['Artifacts']
    compiler = dict(Path=native['CapturedCompiler'], Sha256=native['InputHashes'][native['CapturedCompiler']])
    need(report['InputHashes'].get(compiler['Path']) == compiler['Sha256'], 'independent compiler identity')

    def owned(path, digest=None):
        path = Path(path)
        need(path.is_absolute() and path.is_relative_to(root), 'owned canonical worker input')
        name = path.relative_to(root).as_posix()
        need(name in artifacts and (digest is None or artifacts[name] == digest), 'worker manifest binding')
        result = binding(str(path), artifacts[name])
        expected = dict(Path=str(path), Sha256=artifacts[name])
        need(result == expected, 'binding cannot substitute worker input')
        return expected

    specs = owned(root / 'driver/no-auto-gcov.specs')
    original = owned(root / 'driver/original.specs')
    need(report['Commands'][0]['Argv'] == [compiler['Path'], '-dumpspecs'], 'actual specs producer')
    dump = owned(root / 'commands/000.stdout')
    plans = []
    rows = report['Lowerings']
    need(type(rows) is list and [row['Group'] for row in rows] == list(GROUPS), 'six fixed worker groups')
    positive = [owned(root / ('ir/positive/' + name + '.o')) for name in COMMON]
    flags = report['Compilations'][0]['CompileFlags']
    need(type(flags) is list and all(type(value) is str and value for value in flags), 'literal lowering flags')
    for index, (row, group, start) in enumerate(zip(rows, GROUPS, STARTS)):
        objects = copy.deepcopy(positive)
        if 1 <= index <= 3:
            objects[index - 1] = owned(root / ('ir/' + group + '/' + COMMON[index - 1] + '.o'))
        elif index >= 4:
            objects = [owned(root / ('ir/' + group + '/stress.o'))]
        need(row['Inputs'] == objects, 'exact ordered IR replacement cohort')
        lowered = root / ('lowered/' + group + '/aggregate.o')
        need(row['Object'] == str(lowered) and row['CommandIndices'] == [start, start + 1]
             and all(type(value) is int for value in row['CommandIndices']), 'own fixed lower command')
        command = report['Commands'][start]
        expected = [compiler['Path'], *flags, '-specs=' + specs['Path'], '-v',
            '-flto-partition=one', '-save-temps=obj', '-Wl,-plugin-opt=-save-temps',
            '-nostdlib', '-r', '-flinker-output=nolto-rel', *(item['Path'] for item in objects),
            '-o', str(lowered)]
        need(command['Argv'] == expected and command['Label'] == 'lower ' + group
             and command['Cwd'] == str(root), 'complete exact lower argv/cwd/label')
        files = [owned(Path(str(lowered) + suffix)) for suffix in SUFFIXES]
        need(files[0]['Sha256'] == row['ObjectSha256'], 'aggregate hash')
        streams = {}
        for role, extension in (('Stdout', 'stdout'), ('Stderr', 'stderr')):
            relative = 'commands/%03d.%s' % (start, extension)
            need(command[role] == relative, 'fixed own worker transcript path')
            streams[role] = owned(root / relative, command[role + 'Sha256'])
        plans.append(dict(Group=group, Lowered=str(lowered), Inputs=objects, Files=files,
            Command=copy.deepcopy(command), CommandIndex=start, Streams=streams))
    workers = copy.deepcopy({name: native['ResolvedWorkers'][name] for name in ('lto1', 'as')})
    for worker in workers.values():
        need(native['InputHashes'].get(worker['Path']) == worker['Sha256']
             and report['InputHashes'].get(worker['Path']) == worker['Sha256'], 'independent resolved worker hash')
    return dict(Plans=plans, Specs=specs, OriginalSpecs=original, DumpSpecs=dump, Workers=workers)


def inspect(plan, read, utils, attributes, *, checked_path, stable_path, require_elf32le):
    """All parsing calls below are original, pinned implementations."""
    raw = {}
    records = [plan[key] for key in ('Specs', 'OriginalSpecs', 'DumpSpecs')]
    records += list(plan['Workers'].values())
    for row in plan['Plans']:
        records += row['Inputs'] + row['Files'] + list(row['Streams'].values())
    for item in records:
        path, digest = item['Path'], item['Sha256']
        data = read(Path(path), digest)
        need(type(data) is bytes and sha(data) == digest, 'complete raw worker input preflight')
        need(path not in raw or raw[path] == data, 'single worker byte authority')
        raw[path] = data
    original = raw[plan['OriginalSpecs']['Path']]
    need(original == raw[plan['DumpSpecs']['Path']], 'saved original equals actual dumpspecs stdout')
    adapter = attributes.adapt_specs(original)
    need(adapter['Specs'] == raw[plan['Specs']['Path']], 'fresh exact no-auto-gcov specs adaptation')

    def snapshot(path, digest=None):
        data = raw[str(path)]
        need(digest is None or sha(data) == digest, 'snapshot digest')
        return data

    facade = NS(watch=NS(read=snapshot), modules={'attributes': attributes},
        api=NS(checked_path=checked_path), admitted=NS(base=NS(stable_path=stable_path)),
        result={'ResolvedWorkers': plan['Workers']}, transport=NS(require_elf32le=require_elf32le))
    results = []
    for row in plan['Plans']:
        need(raw[row['Streams']['Stdout']['Path']] == b'', 'empty successful lower stdout')
        machine, proof = utils.worker_chain(facade, Path(row['Lowered']),
            [Path(item['Path']) for item in row['Inputs']], Path(plan['Specs']['Path']),
            raw[row['Streams']['Stderr']['Path']])
        need(str(machine) == row['Files'][7]['Path']
             and proof['MachineSha256'] == row['Files'][7]['Sha256'], 'fresh chain reaches own machine')
        need(utils.worker_evidence_pass(proof) is True, 'fresh worker proof shape')
        execution_policy(proof, attributes.HOSTILE_FLAGS)
        results.append(dict(Group=row['Group'], CommandIndex=row['CommandIndex'], Worker=proof))
    return dict(Scope='CURRENT_CM3_O2_LTO_RETAINED_SIX_WORKER_CHAINS_ONLY',
        FreshWorkerOptionsRecomputed=True, CompilerReportedExecutionRecomputed=True,
        SpecsAdaptationRecomputed=True, WorkerChains=6, WorkerInvocations=12, AssemblerInvocations=6,
        RequiredCellsSatisfied=0, UnresolvedAttribution=[], Results=results,
        DriverAdapter={key: value for key, value in adapter.items() if key != 'Specs'},
        **dict.fromkeys(NONCLAIMS, False))
