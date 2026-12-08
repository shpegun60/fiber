"""Current archive admission with fresh bounded common hostile-LTO effects."""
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
PASS = 'CURRENT-CM3-LTO-ARCHIVE-ATTRIBUTES-PASS-NOT-QUALIFIED'
SCOPE = 'CURRENT_NATIVE_CM3_O2_LTO_ARCHIVE_COMMON_ATTRIBUTE_EFFECTS_ONLY'
PINS = {
    'links': ('tools/fixtures/cm3_current_lto_archive_links/controls.py',
        '0B808C1DC114C460FC43E30CD7599226A3C0D882B28D9B391326721E504F6F13'),
    'utils': ('tools/fixtures/cm3_lto_attributes/runner.py',
        '9C99D38EACC8F3E3B2B63F343CA79555A66264AC76A3CA11957D2BEB0745987A'),
    'attributes': ('tools/fixtures/cm3_lto_attributes/attributes.py',
        '93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0'),
    'ownership': ('tools/fixtures/cm0_final_cell/ownership.py',
        'F9971A707BC30FFA7AF0B816570ED476B2965F24369BC7A747C18784E5B0A552'),
}
COMMON = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c')
ROLES = ('engine', 'state', 'panic')
LOWERS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic', 'stress-protected', 'stress-unprotected')
MUTANTS = dict(zip(LOWERS[1:4], ('ctxrt_v1_current', 'fiber_internal_runtime_load_current_context', 'fiber_panic')))
ROOTS = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open',
    'fiber_panic')
RAW_FLAGS = ('-finstrument-functions', '-fstack-protector-all', '-fprofile-arcs',
    '-ftest-coverage', '-fsanitize=undefined', '-fsanitize-coverage=trace-pc')
PHASES = ('SourceOwnershipValidated', 'SourceAnnotationsValidated', 'CpuFreeHostileCommonValidated',
    'DriverAdapterValidated', 'ActualLtransOptionsValidated', 'ProtectedEffectsValidated',
    'AnnotationControlsValidated', 'DispatcherStressValidated', 'InputClosureVerified', 'OutputSealVerified')
NONCLAIMS = ('Qualification', 'CellContractSatisfied', 'RequiredCellSatisfied', 'FullABIProof',
    'FullSemanticABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'FinalReferenceParity', 'CanonicalProtocolValidated', 'PolicyEquivalence', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'CpuExecution', 'BoardExecution', 'HostedCIQualified', 'GlobalFreezeQualified',
    'TypedDeclarationProbesValidated', 'FiveLinkControlsValidated', 'WholeSlotAccessIsolation',
    'PositiveLinkRevalidated', 'GeneralRegistersOnlyEffectProved', 'FullAttributeEquivalence',
    'TransitiveProtection', 'RuntimeLibraryProvided', 'RawIRIdentityClaim')
PATH_ADAPTER = dict(LegacyUtilityApi='stable_path', AdmittedApi='stable',
    Kind='CALLER_OWNED_DELEGATING_FACADE', FrozenModuleMutated=False)


class WorkerBaseFacade:
    """Adapt only the historical lexical path spelling, not its authority."""
    def __init__(self, original):
        self.original = original

    def stable_path(self, value):
        return self.original.stable(value)

    def __getattr__(self, name):
        return getattr(self.original, name)


class WorkerAdmissionFacade:
    def __init__(self, original):
        self.original = original
        self.base = WorkerBaseFacade(original.base)

    def __getattr__(self, name):
        return getattr(self.original, name)


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-attributes: ' + message)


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
    with patch('subprocess.Popen', side_effect=AssertionError('archive attributes ' + phase + ' cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('archive attributes ' + phase + ' cannot execute shell commands')):
        yield


def command_plan():
    labels = ['dump compiler specs']
    groups = [('positive', [Path(name).stem for name in COMMON])]
    groups += [(group, [Path(COMMON[index]).stem]) for index, group in enumerate(LOWERS[1:4])]
    groups += [(group, ['stress']) for group in LOWERS[4:]]
    for group, stems in groups:
        for stem in stems:
            labels.extend(('discover ' + group + ' ' + stem, 'compile ' + group + ' ' + stem,
                'inspect slim ' + stem, 'imports ' + group + ' ' + stem))
        labels.extend(('lower ' + group, 'disassemble ' + group))
    return tuple(labels)


def commands_pass(commands):
    return (type(commands) is list and len(commands) == 45 and all(type(row) is dict for row in commands)
        and tuple(row.get('Label') for row in commands) == command_plan()
        and all(row.get('State') == 'TERMINAL' and row.get('Status') == 'PASS'
            and type(row.get('Exit')) is int and row['Exit'] == 0
            and type(row.get('ExpectedExit')) is int and row['ExpectedExit'] == 0
            and row.get('TimedOut') is False and not row.get('JournalErrors') for row in commands))


def require_report(report):
    need(type(report) is dict, 'literal current archive attribute report')
    exact = dict(Status=PASS, Scope=SCOPE, Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, RequiredCellCount=2774,
        RequiredCellsSatisfied=0, BacklogCount=26, FreshLinksExecuted=0,
        HostileCommonCompilations=8, ActualLoweringsExecuted=6)
    for key, value in exact.items():
        need(type(report.get(key)) is type(value) and report[key] == value, 'exact report field: ' + key)
    need(all(report.get(key) is True for key in PHASES)
         and all(report.get(key) is False for key in NONCLAIMS), 'own complete phases and nonclaims')
    need('Error' in report and report['Error'] is None and 'PrimaryError' in report
         and report['PrimaryError'] is None and report.get('ClosingErrors') == [], 'no primary or closing error')
    need(commands_pass(report.get('Commands')), 'exact terminal forty-five-command plan')
    need(type(report.get('ScopeBacklog')) is list and len(report['ScopeBacklog']) == 26, 'complete visible backlog')
    hashes, identities = report.get('InputHashes'), report.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities),
         'nonempty exact hash/physical input coverage')
    for path, value in hashes.items():
        need(type(path) is str and path and digest(value), 'input hash identity')
        identity = identities[path]
        need(type(identity) is list and len(identity) == 4 and all(type(x) is int and x >= 0 for x in identity)
             and identity[2] > 0, 'input physical four-tuple')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] == len(hashes),
         'all input closing identities')
    need(digest(report.get('CommandsSha256')), 'managed command aggregate identity')
    need(report.get('WorkerPathAdapter') == PATH_ADAPTER, 'single explicit lexical worker path adapter')
    compiled, lowered, mutants = (report.get(name) for name in ('Compilations', 'Lowerings', 'AnnotationControls'))
    need(type(compiled) is list and len(compiled) == 8 and type(lowered) is list and len(lowered) == 6
         and type(mutants) is list and len(mutants) == 3, 'exact compilation/lower/control cardinality')
    need(all(type(report.get(key)) is dict and set(report[key]) == set(LOWERS)
         for key in ('_WorkerChecks', '_EffectChecks')), 'exact six cached low-level evidence bindings')
    annotations = report.get('SourceAnnotations')
    need(type(annotations) is dict and type(annotations.get('ProtectedDefinitions')) is int
         and annotations['ProtectedDefinitions'] == 14 and type(annotations.get('ProtectedDeclarations')) is int
         and annotations['ProtectedDeclarations'] == 14 and type(annotations.get('Records')) is list
         and len(annotations['Records']) == 28, 'fourteen declaration/definition annotation carriers')
    sequence = [('positive', index) for index in range(3)]
    sequence += [(group, index) for index, group in enumerate(LOWERS[1:4])]
    sequence += [(group, 0) for group in LOWERS[4:]]
    by_group = {}
    compile_starts = (1, 5, 9, 15, 21, 27, 33, 39)
    for row, (group, index), start in zip(compiled, sequence, compile_starts):
        need(type(row) is dict and row.get('Group') == group and type(row.get('TemplateIndex')) is int
             and row['TemplateIndex'] == index and row.get('Role') == ROLES[index], 'exact IR source role/order')
        need(row.get('CommandIndices') == list(range(start, start + 4)), 'four exact compile-stage command owners')
        need(row.get('CompileDependenciesVerified') is True and row.get('CpuFreeIncludes') is True
             and type(row.get('SlimIR')) is dict and row['SlimIR'].get('SlimIR') is True
             and row['SlimIR'].get('Object') == row.get('Object')
             and row['SlimIR'].get('Sha256') == row.get('ObjectSha256'), 'own CPU-free genuine slim object')
        need(digest(row.get('SourceSha256')) and digest(row.get('ObjectSha256'))
             and type(row.get('Object')) is str and row['Object'], 'compiled source/object identities')
        flags = row.get('CompileFlags')
        need(type(flags) is list and tuple(flags[-6:]) == RAW_FLAGS
             and all(flags.count(flag) == 1 for flag in (*RAW_FLAGS, '-O2', '-flto', '-fno-fat-lto-objects'))
             and '-mcpu=cortex-m3' in flags and '-mthumb' in flags and '-mfloat-abi=soft' in flags,
             'effective exact hostile vector and captured target/slim mode')
        need(all(not flag.startswith('-O') or flag == '-O2' for flag in flags), 'no optimization override')
        need(not any(flag.startswith(('-fno-instrument-functions', '-finstrument-functions-exclude-',
             '-fno-stack-protector', '-fno-profile', '-fno-test-coverage', '-fno-sanitize', '-fno-lto'))
             for flag in flags), 'no hostile counterflag')
        before, after = row.get('DiscoveryDependencies'), row.get('Dependencies')
        need(type(before) is list and before and before == after
             and all(type(item) is dict and type(item.get('Path')) is str and digest(item.get('Sha256'))
                 for item in before), 'equal nonempty discovered/actual dependencies')
        by_group.setdefault(group, []).append(dict(Path=row['Object'], Sha256=row['ObjectSha256']))
    need(len({row['Object'] for row in compiled}) == 8, 'eight distinct actual IR outputs')
    positive = by_group['positive']
    for group, row, start in zip(LOWERS, lowered, (13, 19, 25, 31, 37, 43)):
        need(type(row) is dict and row.get('Group') == group and digest(row.get('ObjectSha256'))
             and digest(row.get('DisassemblySha256')) and type(row.get('Object')) is str,
             'ordered own actual lower identity')
        need(row.get('CommandIndices') == [start, start + 1], 'exact lower/disassembly command owners')
        mutation = group == 'stress-unprotected' or group in MUTANTS
        need(row.get('Mutation') == ('ctxrt_attribute_stress' if group == 'stress-unprotected' else MUTANTS.get(group))
             and row.get('Stress') is group.startswith('stress-')
             and row.get('OriginalProtectedPredicateRejected') is mutation
             and row.get('WorkerProtectedPredicateRejected') is mutation, 'exact intended effect-control role')
        expected = list(positive)
        if group in MUTANTS:
            index = LOWERS.index(group) - 1
            expected[index] = by_group[group][0]
        elif group.startswith('stress-'):
            expected = by_group[group]
        need(row.get('Inputs') == expected, 'lower consumes exact ordered original/replacement IR cohort')
        worker = row.get('ActualWorker')
        need(type(worker) is dict and worker.get('WpaInputs') == expected
             and worker.get('MachineSha256') == row.get('WorkerEffects', {}).get('ObjectSha256'),
             'actual worker own ordered inputs/machine')
        worker_check = report.get('_WorkerChecks', {}).get(group)
        effect_check = report.get('_EffectChecks', {}).get(group)
        need(type(worker_check) is dict and worker_check.get('Validated') is True
             and type(effect_check) is dict and effect_check.get('Validated') is True
             and worker_check == dict(Validated=True, EvidenceSha256=evidence_hash(worker))
             and effect_check == dict(Validated=True, EvidenceSha256=evidence_hash(
                 [row.get('Effects'), row.get('WorkerEffects')])),
             'frozen low-level worker/effect checks bind their complete current evidence')
    machines = [path for row in lowered for path in (row['Object'], row['ActualWorker'].get('Machine'))]
    need(all(type(path) is str and path for path in machines) and len(set(machines)) == 12,
         'twelve distinct own aggregate/worker machine roles')
    for index, (role, row) in enumerate(zip(ROLES, mutants)):
        group = 'mutant-' + role
        need(type(row) is dict and row.get('Role') == role and row.get('Function') == MUTANTS[group]
             and row.get('Detected') is True and row.get('OriginalProtectedPredicateRejected') is True
             and row.get('ReplacedIRRole') == role
             and row.get('UnchangedIR') == [item['Path'] for i, item in enumerate(positive) if i != index]
             and type(row.get('Edits')) is list and row['Edits'], 'three intended private-annotation controls')
    adapter = report.get('DriverAdapter')
    need(type(adapter) is dict and adapter.get('OnlyRemovedBytes') == '-lgcov'
         and adapter.get('InstrumentationCounterFlagsAdded') is False
         and digest(adapter.get('OriginalSha256')) and digest(adapter.get('AdaptedSha256')),
         'byte-bounded compiler specs adapter')
    stress = report.get('PairedStress')
    need(type(stress) is dict and stress.get('Function') == 'ctxrt_attribute_stress'
         and stress.get('OnlyDifference') == 'one CTXRT_DISPATCH_ATTR definition token'
         and digest(stress.get('ProtectedSha256')) and digest(stress.get('UnprotectedSha256'))
         and type(stress.get('RequiredFamilies')) is dict and set(stress['RequiredFamilies']) == {
             'FunctionInstrumentation', 'StackProtector', 'Profiling', 'UndefinedBehavior', 'SanitizerCoverage'},
         'paired dispatcher source identities and five explicit families')


def succeeded(report):
    try:
        require_report(report)
    except (ValueError, KeyError, TypeError, IndexError):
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


def suite_type(base):
    class Suite(base):
        def __init__(self, args, admitted, modules, buffers):
            super().__init__(args, admitted, modules, buffers)
            backlog = self.watch.structured(ROOT / 'tools/freeze_cohorts.json')['scope_backlog']
            need(type(backlog) is list and len(backlog) == 26, 'current complete backlog')
            self.report.update(Status='FAIL', Scope=SCOPE, Compilations=[], Lowerings=[], AnnotationControls=[],
                ScopeBacklog=copy.deepcopy(backlog), BacklogCount=26, FreshLinksExecuted=0,
                HostileCommonCompilations=0, ActualLoweringsExecuted=0, FrozenEvidenceRecordsValidated=False,
                _WorkerChecks={}, _EffectChecks={}, WorkerPathAdapter=copy.deepcopy(PATH_ADAPTER))
            self.report.update(dict.fromkeys((*NONCLAIMS, *PHASES), False))
            self._attributes_done = False

        def inspect_ir(self, obj):
            return super().inspect_ir(obj, Path(obj).stem)

        def _verify_outputs(self):
            root = self.api.checked_path(self.output, directory=True)
            info = root.stat()
            need(root == self.output and (info.st_dev, info.st_ino) == self.output_identity,
                 'original output directory identity before closing')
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
                need(self._started and self._attributes_done and commands_pass(self.commands)
                     and all(self.report.get(name) is True for name in PHASES[:-2]), 'complete own attribute stages')
                self.verify_objects()
                self.admitted.close()
                self._verify_outputs()
                hashes = {str(path): value for path, value in sorted(self.watch.hashes.items())}
                identities = {str(path): list(value) for path, value in sorted(self.admitted.outer_watch.identities.items())}
                self.report.update(Status=PASS, InputClosureVerified=True, OutputSealVerified=True,
                    Commands=self.commands, CommandsSha256=self.expected['commands.json'],
                    InputHashes=hashes, InputPhysicalIdentities=identities, ClosingFilesVerified=len(hashes))
                require_report(self.report)
                self._save('results.json', self.report)
                self._save('artifacts.json', dict(Artifacts={name: value for name, value in self.expected.items()
                    if name != 'artifacts.json'}))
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
        links = load('archive_attribute_links', ROOT / PINS['links'][0], buffers[ROOT / PINS['links'][0]])
        original, inherited = links.prepare(args)
        admitted = original.admitted
        for path, raw in buffers.items():
            need(admitted.watch.read(path, sha(raw)) == raw, 'enrolled helper hash/physical bytes')
            need(path not in admitted.buffers or admitted.buffers[path] == raw, 'executed source conflict')
            admitted.buffers[path] = raw
        modules = dict(inherited, links=links)
        for name, (relative, _) in PINS.items():
            if name != 'links':
                path = ROOT / relative
                modules[name] = load('archive_attribute_' + name, path, buffers[path])
        need(modules['utils'].command_plan() == command_plan()
             and tuple(modules['attributes'].HOSTILE_FLAGS) == RAW_FLAGS
             and tuple(modules['attributes'].PROTECTED) == ROOTS,
             'fixed utility role/recipe compatibility')
        admitted.close()
        suite = suite_type(type(original))(args, WorkerAdmissionFacade(admitted), modules, buffers)
    return suite, modules


def inspect_lowerings(suite, modules):
    rows = suite.report['Lowerings']
    need(tuple(row['Group'] for row in rows) == LOWERS, 'exact six completed lowering roles')
    paths = [Path(path) for row in rows for path in (row['Object'], row['ActualWorker']['Machine'])]
    need(len(set(paths)) == len(paths) == 12, 'twelve distinct actual lower/worker machine roles')
    with modules['links'].immutable_reader(suite, paths) as (core, graph):
        for row in rows:
            group, mutation, stress = row['Group'], row['Mutation'], row['Stress']
            image = core._ELF(Path(row['Object']), 'ET_REL')
            worker = core._ELF(Path(row['ActualWorker']['Machine']), 'ET_REL')
            effects = modules['attributes'].inspect_lowered(image, core, mutation=mutation, stress=stress)
            worker_effects = modules['attributes'].inspect_lowered(worker, core, mutation=mutation, stress=stress)
            rejected = worker_rejected = False
            if mutation is not None:
                try:
                    modules['attributes'].inspect_lowered(image, core, stress=stress)
                except modules['attributes'].Rejected:
                    rejected = True
                try:
                    modules['attributes'].inspect_lowered(worker, core, stress=stress)
                except modules['attributes'].Rejected:
                    worker_rejected = True
                need(rejected and worker_rejected, 'unchanged protected predicate rejects both actual intended mutants')
            need(effects['UnresolvedAttribution'] == worker_effects['UnresolvedAttribution'] == []
                 and effects['Status'] == worker_effects['Status'] and effects['Undefined'] == worker_effects['Undefined'],
                 'own lower and worker agree without unproved attribution')
            expected_status = ('CONTEXT-LTO-ANNOTATION-MUTANT-DETECTED' if mutation is not None
                else 'CONTEXT-LTO-DIRECT-ATTRIBUTE-CHECKS-PASS')
            need(effects['Status'] == worker_effects['Status'] == expected_status,
                 'explicit frozen bounded leaf status, not imported direct qualification')
            row.update(Effects=effects, WorkerEffects=worker_effects, OriginalProtectedPredicateRejected=rejected,
                WorkerProtectedPredicateRejected=worker_rejected)
            suite.report['_WorkerChecks'][group] = dict(
                Validated=modules['utils'].worker_evidence_pass(row['ActualWorker']),
                EvidenceSha256=evidence_hash(row['ActualWorker']))
            suite.report['_EffectChecks'][group] = dict(Validated=(
                modules['utils'].effects_pass(effects, group, row['ObjectSha256'])
                and modules['utils'].effects_pass(worker_effects, group, row['ActualWorker']['MachineSha256'])),
                EvidenceSha256=evidence_hash([effects, worker_effects]))
        suite.report['ExecutedReaderBuffers'] = copy.deepcopy(graph.executed)
    suite.admitted.close()


def run(suite, modules):
    error = None
    try:
        suite.start()
        utils, attrs = modules['utils'], modules['attributes']
        sources = utils.source_buffers(suite)
        suite.report['SourceOwnership'] = modules['ownership'].validate_common_sources(
            {name: sources[name] for name in modules['ownership'].REQUIRED_SOURCES})
        suite.report['SourceOwnershipValidated'] = True
        suite.report['SourceAnnotations'] = attrs.inspect_sources(sources)
        suite.report['SourceAnnotationsValidated'] = True
        result = suite.command([str(suite.tools['gcc']), '-dumpspecs'], 'dump compiler specs')
        need(result.stdout and result.stderr == b'', 'clean authenticated fresh compiler specs')
        original = suite.write_input('driver/original.specs', result.stdout)
        adapter = attrs.adapt_specs(result.stdout)
        specs = suite.write_input('driver/no-auto-gcov.specs', adapter['Specs'])
        suite.report['DriverAdapter'] = {key: value for key, value in adapter.items() if key != 'Specs'}
        suite.report['DriverAdapter'].update(OriginalPath=str(original), AdaptedPath=str(specs))
        suite.report['DriverAdapterValidated'] = True
        positive = [utils.compile_ir(suite, 'positive', index, suite.base / 'source', sources) for index in range(3)]
        suite.report['CpuFreeHostileCommonValidated'] = True
        utils.lower(suite, 'positive', positive, specs)
        for index, role in enumerate(ROLES):
            plan = attrs.annotation_mutant(role, sources)
            group = 'mutant-' + role
            root = utils.copy_sources(suite, group, plan['Sources'])
            replacement = utils.compile_ir(suite, group, index, root, plan['Sources'])
            cohort = list(positive)
            cohort[index] = replacement
            utils.lower(suite, group, cohort, specs, mutation=plan['Function'])
            suite.report['AnnotationControls'].append(dict(Role=role, Function=plan['Function'], Edits=plan['Edits'],
                ReplacedIRRole=role, UnchangedIR=[str(path) for i, path in enumerate(positive) if i != index],
                Detected=False, OriginalProtectedPredicateRejected=False))
        stress = attrs.stress_sources()
        for group, key, mutation in (('stress-protected', 'Protected', None),
                ('stress-unprotected', 'Unprotected', attrs.STRESS)):
            buffers = dict(sources, **{'stress.c': stress[key]})
            root = utils.copy_sources(suite, group, buffers)
            obj = utils.compile_ir(suite, group, 0, root, buffers, stress=True)
            utils.lower(suite, group, [obj], specs, mutation=mutation, stress=True)
        inspect_lowerings(suite, modules)
        for control, row in zip(suite.report['AnnotationControls'], suite.report['Lowerings'][1:4]):
            control.update(Detected=row['Effects']['CompiledAnnotationMutantDetected'],
                OriginalProtectedPredicateRejected=row['OriginalProtectedPredicateRejected'])
        suite.report.update(HostileCommonCompilations=8, ActualLoweringsExecuted=6,
            ProtectedEffectsValidated=True, AnnotationControlsValidated=True, DispatcherStressValidated=True,
            ActualLtransOptionsValidated=True, PairedStress=dict(Function=stress['Function'],
                RequiredFamilies=stress['RequiredFamilies'], OnlyDifference=stress['OnlyDifference'],
                ProtectedSha256=sha(stress['Protected']), UnprotectedSha256=sha(stress['Unprotected'])))
        suite._attributes_done = True
    except BaseException as failure:
        error = failure
    return suite.finish(error)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
            'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
            'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    suite = None
    try:
        suite, modules = prepare(parser.parse_args(argv))
        report = run(suite, modules)
        with no_process('completion'):
            require_report(report)
            print(json.dumps({name: report[name] for name in ('Status', 'Scope', 'ProtectedEffectsValidated',
                'AnnotationControlsValidated', 'DispatcherStressValidated', 'HostileCommonCompilations',
                'ActualLoweringsExecuted', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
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
