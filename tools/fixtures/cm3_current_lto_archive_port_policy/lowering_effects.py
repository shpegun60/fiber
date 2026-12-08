"""Pure fresh effect checks on twelve admitted aggregate/LTRANS machine roles."""
from copy import deepcopy
import hashlib
from pathlib import PurePath, PureWindowsPath
import re


GROUPS = ('positive', 'mutant-engine', 'mutant-state', 'mutant-panic',
          'stress-protected', 'stress-unprotected')
MUTATIONS = {'mutant-engine': 'ctxrt_v1_current',
    'mutant-state': 'fiber_internal_runtime_load_current_context',
    'mutant-panic': 'fiber_panic', 'stress-unprotected': 'ctxrt_attribute_stress'}
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_TWELVE_LOWERING_MACHINE_EFFECTS_ONLY'
NONCLAIMS = ('InputAuthenticationProof', 'WorkerExecutionRecomputed', 'WorkerOptionsRecomputed',
    'CompileDependenciesRecomputed', 'HostileFlagsRecomputed', 'SelectedFinalImageInspected',
    'SelectedFinalEffectsProven', 'AttributeCausalityProven', 'CompilerExperimentsComposed',
    'FullCompilerComposition', 'FullAttributeEquivalence', 'FullABIProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'WholeCellSatisfied',
    'RequiredCellSatisfied', 'CompilerExecution', 'CpuExecution', 'BoardExecution',
    'HostedCIQualified', 'GlobalFreezeQualified')
PASS = 'CONTEXT-LTO-DIRECT-ATTRIBUTE-CHECKS-PASS'
MUTANT = 'CONTEXT-LTO-ANNOTATION-MUTANT-DETECTED'


def need(value, message):
    if not value:
        raise ValueError('cm3-lowering-effects: ' + message)


def sha(raw):
    need(type(raw) is bytes, 'immutable machine bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def _path(value):
    need(type(value) is str and re.match(r'^[A-Za-z]:\\', value) is not None
         and str(PureWindowsPath(value)) == value, 'canonical drive-absolute Windows path')
    parts = value[3:].split('\\') if value[3:] else []
    need(all(part and part not in ('.', '..') and not part.endswith(('.', ' '))
         and not any(ord(char) < 32 or char in '<>:"/|?*' for char in part)
         and re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])', part.split('.')[0], re.I) is None
         for part in parts), 'unaliasable lexical Windows components')
    return PureWindowsPath(value)


def _binding(row):
    need(type(row) is dict and set(row) == {'Path', 'Sha256'}, 'exact machine binding fields')
    _path(row['Path'])
    need(type(row['Sha256']) is str and re.fullmatch('[A-F0-9]{64}', row['Sha256']) is not None,
         'uppercase machine SHA256')


def _plans(plans):
    need(type(plans) is list and len(plans) == 6, 'six fixed lowering plans')
    paths, root = [], None
    for group, row in zip(GROUPS, plans):
        need(type(row) is dict and set(row) == {'Group', 'Mutation', 'Stress', 'Object', 'Worker'}
             and type(row['Group']) is str and row['Group'] == group, 'complete ordered lowering plan')
        mutation, stress = MUTATIONS.get(group), group.startswith('stress-')
        need(type(row['Mutation']) is type(mutation) and row['Mutation'] == mutation
             and row['Stress'] is stress, 'literal fixed mutation/stress role')
        for role, filename in (('Object', 'aggregate.o'), ('Worker', 'aggregate.o.ltrans0.ltrans.o')):
            _binding(row[role])
            path = _path(row[role]['Path'])
            if root is None:
                root = path.parent.parent.parent
            need(str(root / 'lowered' / group / filename) == row[role]['Path'],
                 'one root and exact owned lowering role/' + group + '/' + role)
            paths.append(row[role]['Path'])
    need(len(set(path.casefold() for path in paths)) == 12, 'twelve distinct lexical machine roles')
    return deepcopy(plans)


def inputs(bundle, binding):
    """Derive roles from admitted metadata only; never reuse its Effects fields."""
    need(type(bundle) is dict and callable(binding), 'admitted attribute bundle and binding callback')
    root, report, artifacts = bundle.get('Root'), bundle.get('Result'), bundle.get('Artifacts')
    need(type(root) is str or isinstance(root, PurePath), 'literal admitted root')
    root = _path(str(root))
    need(type(report) is dict and type(artifacts) is dict
         and report.get('Profile') == 'CM3' and report.get('Mode') == 'O2-lto'
         and report.get('Linkage') == 'archive' and report.get('LTO') is True,
         'fixed native CM3 O2-LTO archive profile')
    rows = report.get('Lowerings')
    need(type(rows) is list and len(rows) == 6, 'six retained lowering records')
    plans = []
    for group, row in zip(GROUPS, rows):
        required = {'Group', 'Mutation', 'Stress', 'Object', 'ObjectSha256', 'ActualWorker'}
        need(type(row) is dict and required <= set(row) and type(row['ActualWorker']) is dict
             and {'Machine', 'MachineSha256'} <= set(row['ActualWorker']), 'complete retained machine roles')
        plan = dict(Group=row['Group'], Mutation=row['Mutation'], Stress=row['Stress'])
        for role, filename, path, digest in (
                ('Object', 'aggregate.o', row['Object'], row['ObjectSha256']),
                ('Worker', 'aggregate.o.ltrans0.ltrans.o', row['ActualWorker']['Machine'], row['ActualWorker']['MachineSha256'])):
            expected = str(root / 'lowered' / group / filename)
            need(type(path) is str and path == expected, 'exact capture-owned machine role/' + group + '/' + role)
            relative = 'lowered/' + group + '/' + filename
            need(type(digest) is str and artifacts.get(relative) == digest, 'manifest/recorded machine hash')
            plan[role] = dict(Path=path, Sha256=digest)
        plans.append(plan)
    plans = _plans(plans)
    for row in plans:
        for role in ('Object', 'Worker'):
            expected = row[role]
            actual = binding(expected['Path'], expected['Sha256'])
            _binding(actual)
            need(actual == expected, 'binding callback cannot substitute a role or hash')
    return deepcopy(plans)


def inspect(plans, images, core, attributes, utils):
    """Call only the unchanged effect predicate/checker, never a worker facade."""
    plans = _plans(plans)
    paths = {row[role]['Path'] for row in plans for role in ('Object', 'Worker')}
    need(type(images) is dict and all(type(path) is str for path in images) and set(images) == paths,
         'exact twelve supplied image roles')
    # Close the entire reader catalog before calling any effect helper.
    for row in plans:
        for role in ('Object', 'Worker'):
            image, digest = images[row[role]['Path']], row[role]['Sha256']
            need(type(image) is core._ELF and getattr(image, 'final', None) is False
                 and type(image.data) is bytes and image.data and sha(image.data) == digest,
                 'actual immutable own-hash ET_REL image/' + row['Group'] + '/' + role)
    results, rejected = [], 0
    for row in plans:
        group, mutation, stress = row['Group'], row['Mutation'], row['Stress']
        proofs = []
        for role in ('Object', 'Worker'):
            image, digest = images[row[role]['Path']], row[role]['Sha256']
            proof = attributes.inspect_lowered(image, core, mutation=mutation, stress=stress)
            need(type(proof) is dict and utils.effects_pass(proof, group, digest) is True,
                 'unchanged complete effect proof/' + group + '/' + role)
            need(proof.get('Status') == (MUTANT if mutation is not None else PASS)
                 and type(proof.get('ObjectSha256')) is str and proof['ObjectSha256'] == digest
                 and type(proof.get('UnresolvedAttribution')) is list and not proof['UnresolvedAttribution'],
                 'expected fresh disposition/hash without unresolved attribution')
            undefined = proof.get('Undefined')
            need(type(undefined) is list and all(type(name) is str and name for name in undefined)
                 and len(undefined) == len(set(undefined)), 'literal unique undefined-name evidence')
            proofs.append(deepcopy(proof))
        need(proofs[0]['Undefined'] == proofs[1]['Undefined'], 'aggregate and worker undefined evidence agree')
        clean = []
        for role in ('Object', 'Worker'):
            rejected_here = False
            if mutation is not None:
                try:
                    attributes.inspect_lowered(images[row[role]['Path']], core, stress=stress)
                except attributes.Rejected as error:
                    need(type(error) is attributes.Rejected, 'exact unchanged clean-predicate rejection class')
                    rejected_here = True
                need(rejected_here, 'unchanged clean predicate must reject actual mutant/' + group + '/' + role)
                rejected += 1
            clean.append(rejected_here)
        results.append(dict(Group=group, Mutation=mutation, Stress=stress, Object=deepcopy(row['Object']),
            Worker=deepcopy(row['Worker']), Effects=proofs[0], WorkerEffects=proofs[1],
            OriginalCleanPredicateRejected=clean[0], WorkerCleanPredicateRejected=clean[1]))
    need(rejected == 8, 'eight actual unchanged clean-predicate rejections')
    return dict(Scope=SCOPE, FreshEffectsRecomputed=True, MachineCount=12, CleanPredicateRejects=rejected,
        UnresolvedAttribution=[], Results=results, RequiredCellsSatisfied=0, **dict.fromkeys(NONCLAIMS, False))
