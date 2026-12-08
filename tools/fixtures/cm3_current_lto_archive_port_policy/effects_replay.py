"""Recompute whole selected-image effects and fourteen complete common bodies."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE_SHA = '71C4FA51EA848F61B43D1B99FD481C2BA8614A4CEBAEBAB3C76685A6552E60FE'
LEAF_SHA = 'BACEF2D40D8BBBB43639CE1AAA27A221D2C34CC2E4319EEAE4C8B8D740B91D5E'
PASS = 'CURRENT-CM3-SELECTED-FINAL-COMMON-EFFECTS-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_COMMON_BODY_EFFECT_REPLAY_ONLY'
NOCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'WholeCellSatisfied', 'CompilerExperimentsComposed',
    'HostileFlagsValidated', 'FullAttributeEquivalence', 'TransitiveProtection', 'FullInstructionSemantics',
    'SourceToMachineSemanticProof', 'FullABIProof', 'FreshNegativeControlsExecuted', 'FinalReferenceParity',
    'HostedCIQualified', 'GlobalFreezeQualified', 'CpuExecution', 'BoardExecution')
PHASES = ('WholeImageCensusesRecomputed', 'CommonBodyEffectsInspected', 'CommonOriginsJoined',
    'InputClosureVerified', 'OutputSealVerified')
COMMON = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open', 'fiber_panic')
BOUND_COMMON = COMMON[:6] + COMMON[7:10] + COMMON[13:]
SLOT_COMMON = (COMMON[6], COMMON[12], COMMON[7], COMMON[8], COMMON[9], COMMON[4])
THREAD_COMMON = (COMMON[2], COMMON[5], COMMON[6])


def need(value, message):
    if not value:
        raise ValueError('cm3-selected-effects-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def prepare(args):
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and own and Path(__file__).read_bytes() == own, 'exact executed bootstrap bytes')
    raw = (HERE / 'placement_replay.py').read_bytes()
    need(sha(raw) == BASE_SHA, 'unchanged source/placement admission')
    base = load('effects_placement_admission', HERE / 'placement_replay.py', raw)
    prepared = base.prepare(args)
    suite, _, _, _, bundle, _, roles = prepared[1][2]
    sources = {Path(__file__).resolve(): own}
    for name in ('EFFECTS_REPLAY_CONTRACT.md', 'FINAL_COMMON_EFFECTS_CONTRACT.md', 'final_common_effects.py'):
        path = HERE / name
        sources[path] = path.read_bytes()
    need(sha(sources[HERE / 'final_common_effects.py']) == LEAF_SHA, 'exact common-effects predicate')
    for path, raw in sources.items():
        need(suite.watch.read(path, sha(raw)) == raw, 'same executed/enrolled effects source')
        need(path not in suite.admitted.buffers or suite.admitted.buffers[path] == raw, 'no source replacement')
        suite.admitted.buffers[path] = raw
    leaf = load('effects_common_body_leaf', HERE / 'final_common_effects.py', sources[HERE / 'final_common_effects.py'])
    producers = dump_producers(suite, bundle, roles['Native'])
    suite.admitted.close()
    return base, prepared, leaf, producers


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate producer journal key')
        result[key] = value
    return result


def dump_producers(suite, bundle, roles):
    proofs = []
    for index, role, output_role in ((35, 'Final', 'Disassembly'), (36, 'Machine', 'MachineDisassembly')):
        files, data = {}, {}
        for kind, suffix in (('Journal', 'json'), ('Stdout', 'stdout'), ('Stderr', 'stderr')):
            name = 'commands/%03d.%s' % (index, suffix)
            path, digest = bundle['Root'] / name, bundle['Artifacts'][name]
            files[kind] = dict(Path=str(path), Sha256=digest)
            data[kind] = suite.watch.read(path, digest)
        command = bundle['Result']['Commands'][index]
        need(encoded(json.loads(data['Journal'], object_pairs_hook=unique_object)) == encoded(command)
             and type(command['Exit']) is int and command['Exit'] == 0
             and type(command['ExpectedExit']) is int and command['ExpectedExit'] == 0
             and command['State'] == 'TERMINAL' and command['Status'] == 'PASS' and command['TimedOut'] is False
             and command['Cwd'] == str(bundle['Root'])
             and command['Argv'][1:] == ['-drwC', '-z', roles[role]['Path']], 'actual closed objdump command')
        need(command['Stdout'] == 'commands/%03d.stdout' % index
             and command['Stderr'] == 'commands/%03d.stderr' % index
             and command['StdoutSha256'] == sha(data['Stdout']) and command['StderrSha256'] == sha(data['Stderr'])
             and data['Stderr'] == b'' and data['Stdout'] == suite.watch.read(
                 Path(roles[output_role]['Path']), roles[output_role]['Sha256']), 'dump equals complete actual stdout')
        proofs.append(dict(Role=role, CommandIndex=index, Command=copy.deepcopy(command), Files=files,
            Disassembly=copy.deepcopy(roles[output_role]), JournalEqualsCommand=True,
            StdoutEqualsDisassembly=True, EmptyStderr=True))
    return proofs


def join_origins(effects, binding, slot, placement):
    need(effects['CommonBodyEffectsInspected'] is True and type(effects['ProtectedFunctions']) is int
         and effects['ProtectedFunctions'] == 14,
         'complete actual fourteen-function effects')
    actual = {row['Name']: row for row in effects['Origins']}
    need(len(actual) == 14 and [row['Name'] for row in effects['Origins']] == list(COMMON),
         'fourteen fixed distinct effects origins')
    catalogs = [('Bindings', list(binding['MandatoryDefinitions'].values()) + binding['AdditionalConsumerOrigins']),
        ('Slot', [row['Origin'] for row in slot['CommonBodies']]), ('Thread', placement['Origins'])]
    fields = ('Name', 'Provider', 'Original', 'Final', 'Size', 'SymbolOffset', 'Entry', 'InputSection',
        'InputSectionIndex', 'OutputSectionIndex', 'OutputSectionOffset', 'SectionAddress', 'SectionSize')
    rows = []
    for label, origins in catalogs:
        overlap = []
        for origin in origins:
            if origin['Name'] in actual:
                left = {key: origin[key] for key in fields}
                right = {key: actual[origin['Name']][key] for key in fields}
                need(encoded(left) == encoded(right), 'same exact common origin/' + label + '/' + origin['Name'])
                overlap.append(origin['Name'])
        need(len(overlap) == len(set(overlap)) and overlap, 'distinct nonempty common origin overlap/' + label)
        expected = {'Bindings': BOUND_COMMON, 'Slot': SLOT_COMMON, 'Thread': THREAD_COMMON}[label]
        need(set(overlap) == set(expected) and (label == 'Bindings' or overlap == list(expected)),
             'fixed common overlap catalog/' + label)
        rows.append(dict(Catalog=label, Names=overlap))
    need(len(rows[1]['Names']) == 6 and len(rows[2]['Names']) == 3, 'all six slot/three Thread origins joined')
    for key in ('MachineSha256', 'FinalSha256', 'LinkMapSha256'):
        need(type(effects[key]) is str and len(effects[key]) == 64
             and all(char in '0123456789ABCDEF' for char in effects[key])
             and effects[key] == binding[key] == slot[key] == placement[key], 'same actual effects image/' + key)
    return dict(CommonOriginsJoined=True, Catalogs=rows, RequiredCellsSatisfied=0)


def require_report(report, expected, base, baseline_expected, thread_leaf, validators, leaf):
    fields = dict(Status=PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0,
        NativeCommandsExecuted=0, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER')
    fields.update(dict.fromkeys(NOCLAIMS, False))
    fields.update(dict.fromkeys(PHASES, True))
    evidence = ('SourcePlacement', 'CommonEffects', 'CommonOriginJoin', 'IRDefinitionSurface', 'DumpProducers', 'Invocation')
    need(type(report) is dict and set(report) == set(fields) | set(evidence), 'exact terminal effects schema')
    for name, value in fields.items():
        need(type(report[name]) is type(value) and report[name] == value, 'literal effects field/' + name)
    for name in evidence:
        need(encoded(report[name]) == encoded(expected[name]), 'detached actual effects evidence/' + name)
    original = report['SourcePlacement']
    base.require_report(original, baseline_expected, thread_leaf, *validators)
    effects = report['CommonEffects']
    need(effects['Scope'] == leaf.SCOPE and type(effects['ProtectedFunctions']) is int
         and effects['ProtectedFunctions'] == 14 and len(effects['Bodies']) == 14
         and [row['Name'] for row in effects['Bodies']] == list(leaf.PROTECTED)
         and effects['CompleteCommonBodiesPreserved'] is True
         and effects['WholeImageNamedCompilerArtifactsAbsent'] is True
         and effects['ProtectedCloneNamesAbsent'] is True
         and type(effects['RequiredCellsSatisfied']) is int and effects['RequiredCellsSatisfied'] == 0
         and all(effects[key] is False for key in leaf.NONCLAIMS), 'bounded complete common-effect verdict')
    joined = join_origins(effects, original['Bindings']['BindingProof'], original['Isolation']['SlotProof'],
                          original['ThreadPlacement'])
    need(encoded(joined) == encoded(report['CommonOriginJoin']), 'fresh terminal common origin join')


def run(args, *, completed=None):
    args = argparse.Namespace(**copy.deepcopy(vars(args)))
    invocation = dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=copy.deepcopy(vars(args)))
    base, prepared, leaf, effect_producers = prepare(args)
    isolation_api, inherited, source_leaf, thread_leaf, source_helpers, source_roles = prepared
    binding_api, replay, state, binding_leaf, originals, producers, slot_leaf, slot_inputs = inherited
    suite, modules, policy, positive, bundle, captures, roles = state
    output = replay.Output(suite.output, suite.api)
    report = dict(Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[], Scope=SCOPE,
        Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
        RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER', Invocation=invocation)
    report.update(dict.fromkeys(NOCLAIMS, False))
    try:
        copies = []
        for index, (path, raw) in enumerate(sorted(suite.admitted.buffers.items())):
            name = 'source-buffers/%04d-%s' % (index, path.name)
            output.put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output.path / name), Sha256=sha(raw)))
        buffers, source_copies = {}, []
        for name, row in source_roles.items():
            raw = suite.watch.read(Path(row['Path']), row['Sha256'])
            buffers[name] = raw
            captured = 'source-inputs/' + name
            output.put(captured, raw)
            source_copies.append(dict(Name=name, Original=row['Path'], Captured=str(output.path / captured), Sha256=row['Sha256']))
        facts = source_leaf.inspect(buffers, source_helpers)
        binary_copies, paths = [], []
        for group, rows in list(roles.items()) + [('AttributeOriginals', originals), ('SlotInputs', slot_inputs)]:
            for role, row in rows.items():
                path = Path(row['Path']); paths.append(path)
                name = 'binary-inputs/' + group + '-' + role + path.suffix
                output.put(name, suite.watch.read(path, row['Sha256']))
                binary_copies.append(dict(Group=group, Role=role, Original=str(path), Captured=str(output.path / name), Sha256=row['Sha256']))
        for producer in producers:
            for kind, row in producer['Files'].items():
                output.put('producer-inputs/' + producer['Role'] + '-' + kind, suite.watch.read(Path(row['Path']), row['Sha256']))
        for producer in effect_producers:
            for kind, row in producer['Files'].items():
                output.put('effect-producers/' + producer['Role'] + '-' + kind,
                    suite.watch.read(Path(row['Path']), row['Sha256']))
        master, ledger = suite.admitted.master, suite.admitted.policy
        output.put('ledgers/MasterLedger.md', master); output.put('ledgers/PolicyLedger.md', ledger)
        with modules['links'].immutable_reader(suite, paths) as (core, graph), patch.object(Path, 'read_text', replay.immutable_text):
            root_helpers = {name: graph.load('effects_root_' + name, ROOT / row[0]) for name, row in replay.HELPERS.items()}
            binding_helpers = {name: graph.load('effects_binding_' + name, ROOT / row[0]) for name, row in binding_api.HELPERS.items()}
            slot_helpers = {name: graph.load('effects_slot_' + name, ROOT / row[0]) for name, row in isolation_api.HELPERS.items()}
            roots = positive.inspect(core, lambda path: Path(path).read_bytes(), bundle['Result'], captures,
                root_helpers, master, ledger, require_policy=policy.require_report)
            native = {role: Path(row['Path']) for role, row in roles['Native'].items()}
            image = core.FinalImage(native['Machine'], native['Final'], native['Disassembly'],
                provider_objects={str(native['Machine']): native['Machine'], str(native['Startup']): native['Startup']},
                link_map=native['LinkMap'], float_abi='soft')
            original_elfs = dict(Machine=core._ELF(Path(originals['OriginalMachine']['Path']), 'ET_REL'),
                                 Final=core._ELF(Path(originals['OriginalFinal']['Path']), 'ET_EXEC'))
            texts = {role: Path(originals[role + 'Attributes']['Path']).read_bytes() for role in ('Machine', 'Final')}
            bindings = binding_leaf.inspect(image, core, original_elfs, texts, binding_helpers)
            binding_join = binding_leaf.join_origins(roots['TransportRoots']['Native'], bindings['BindingProof'])
            source, assembly = (Path(slot_inputs[role]['Path']).read_bytes() for role in ('PortSource', 'GeneratedAssembly'))
            isolation = slot_leaf.inspect(source, assembly, image, core, bindings['BindingProof'], slot_helpers)
            placement = thread_leaf.inspect(facts, bindings['BindingProof'], isolation['SlotProof'])
            surface = copy.deepcopy(bundle['Result']['IRDefinitionSurface'])
            effects = leaf.inspect(image, core, dict(attributes=source_helpers['attributes'], slot_core=slot_helpers['slot_core'],
                policy=modules['policy']), native['MachineDisassembly'].read_bytes(), native['Disassembly'].read_bytes(), surface)
            origin_join = join_origins(effects, bindings['BindingProof'], isolation['SlotProof'], placement)
            inherited_evidence = dict(Replay=roots, Bindings=bindings, RootBindingJoin=binding_join, Isolation=isolation,
                ThreadPlacement=placement, SourceFacts=facts, SourceInputs=copy.deepcopy(source_roles), SourceCopies=source_copies,
                AttributeProducers=copy.deepcopy(producers), AttributeOriginals=copy.deepcopy(originals), SlotInputs=copy.deepcopy(slot_inputs),
                BinaryInputs=binary_copies, CapturedSourceBuffers=copies, ExecutedReaderBuffers=copy.deepcopy(graph.executed),
                ExecutedSourcePredicates=[dict(Name=name, Path=str(ROOT / relative), Sha256=pin)
                    for name, (relative, pin) in base.SOURCE_HELPERS.items()], Invocation=copy.deepcopy(invocation),
                PolicyAuthority=copy.deepcopy(bundle['Descriptor']),
                OriginalNativeAuthority={key: copy.deepcopy(value) for key, value in captures['Native'].items() if key != 'Result'})
        suite.admitted.close(); replay.require_physical_closure(bundle['Result'], suite.watch); output.verify()
        hashes, identities = suite.watch.hashes, suite.admitted.outer_watch.identities
        need(set(hashes) == set(identities), 'complete effect input hash/physical closure')
        inherited_evidence.update(InputHashes={str(path): digest for path, digest in sorted(hashes.items())},
            InputPhysicalIdentities={str(path): list(value) for path, value in sorted(identities.items())})
        baseline_expected = copy.deepcopy(inherited_evidence); baseline_expected['Roles'] = copy.deepcopy(roles)
        baseline = dict(inherited_evidence, Status=base.PASS, Error=None, PrimaryError=None, ClosingErrors=[], Scope=base.SCOPE,
            Profile='CM3', Mode='O2-lto', Linkage='archive', RequiredCellsSatisfied=0, NativeCommandsExecuted=0,
            TransportControlsExecuted=0, CanonicalControlsExecuted=0, ReadFiles=26, ReadBinaryFiles=18, ReadSourceFiles=8,
            ReadProducerFiles=6, ClosingFilesVerified=len(hashes), RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
            **dict.fromkeys(base.NOCLAIMS, False), **dict.fromkeys(base.PHASES, True))
        actual_evidence = dict(SourcePlacement=baseline, CommonEffects=effects, CommonOriginJoin=origin_join,
            IRDefinitionSurface=surface, DumpProducers=copy.deepcopy(effect_producers), Invocation=copy.deepcopy(invocation))
        expected = copy.deepcopy(actual_evidence)
        report.update(actual_evidence, Status=PASS, **dict.fromkeys(PHASES, True))
        validators = binding_helpers['binding_validator'], slot_helpers['slot_validator']
        require_report(report, expected, base, baseline_expected, thread_leaf, validators, leaf)
        output.seal(report); suite.admitted.close(); output.verify()
        if completed is not None:
            need(completed(copy.deepcopy(report)) is None, 'completion callback has no authority')
            suite.admitted.close(); output.verify()
        require_report(report, expected, base, baseline_expected, thread_leaf, validators, leaf)
    except BaseException as error:
        report.update(dict.fromkeys(PHASES, False)); output.revoke(report, error)
        raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256',
                 'reference-build', 'reference-receipt-sha256', 'reference-artifacts-sha256',
                 'inventory', 'inventory-receipt-sha256', 'inventory-artifacts-sha256',
                 'policy-build', 'policy-receipt-sha256', 'policy-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        with patch('subprocess.Popen', side_effect=AssertionError('effects replay cannot execute processes')), \
                patch('os.system', side_effect=AssertionError('effects replay cannot execute shell commands')):
            run(args, completed=lambda row: print(json.dumps(dict(Status=row['Status'],
                ProtectedFunctions=row['CommonEffects']['ProtectedFunctions'],
                RequiredCellsSatisfied=row['RequiredCellsSatisfied']), sort_keys=True), flush=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    return load('effects_exact_bootstrap', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
