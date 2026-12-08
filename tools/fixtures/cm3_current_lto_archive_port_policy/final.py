"""Bind the selected-policy final to its own roots and paired reference.

No admission, process, filesystem read or qualification is implemented here.
The enclosing reader authenticates the policy/captures/helpers and supplies
immutable file reads for both this leaf and the injected ELF implementations.
"""
import copy
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re


ROLES = ('Machine', 'Final', 'Disassembly', 'LinkMap', 'Startup', 'MachineDisassembly')
SIDES = ('Native', 'Reference')
HELPERS = ('native_roots', 'reference_roots', 'native_protocol', 'reference_protocol',
    'decoder', 'checker', 'join', 'archive_join')
SCOPE = 'CURRENT_CM3_O2_LTO_ARCHIVE_SELECTED_FINAL_SIX_ROOT_REPLAY_ONLY'
NONCLAIMS = ('Qualification', 'RequiredCellSatisfied', 'FinalReferenceParity', 'FullABIProof',
    'FullInstructionSemantics', 'SourceIRProof', 'OriginalTranslationUnitOwnership',
    'UnchangedOtherSixGeneratedBodies', 'OrdinaryRootPreservationProven',
    'ArchiveExtractionQualified', 'HostedCIQualified', 'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified')


class Rejected(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Rejected('current-cm3-archive-selected-final: ' + message)


def sha(raw):
    need(type(raw) is bytes, 'literal immutable bytes')
    return hashlib.sha256(raw).hexdigest().upper()


def same(left, right, message):
    encoded = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    need(encoded(left) == encoded(right), message)


def binding(path, digest):
    need(type(path) is str and re.match(r'^[A-Za-z]:\\', path) is not None
         and not any(ord(char) < 32 for char in path), 'literal drive-absolute Windows path')
    parts = path[3:].split('\\')
    need(all(part and part not in ('.', '..') and not part.endswith(('.', ' '))
         and not any(char in '<>:"/|?*' for char in part) for part in parts), 'unaliasable file components')
    need(str(PureWindowsPath(path)) == path, 'canonical lexical file spelling')
    need(type(digest) is str and re.fullmatch('[A-F0-9]{64}', digest) is not None, 'uppercase file SHA256')
    return dict(Path=path, Sha256=digest)


def role_bindings(policy, captures, *, require_policy):
    """Derive, never accept overrides for, the twelve actual binary roles."""
    need(callable(require_policy), 'caller-authenticated exact policy verdict')
    need(require_policy(policy) is None, 'policy validator must raise on rejection and return None on success')
    need(type(captures) is dict and set(captures) == set(SIDES), 'two actual paired capture descriptors')
    for side, count in zip(SIDES, (66, 41)):
        group = captures[side]
        need(type(group) is dict and set(group) == {'Root', 'Result', 'ReceiptSha256', 'ManifestSha256'},
             'closed capture descriptor')
        binding(group['Root'] + '\\results.json', group['ReceiptSha256'])
        binding(group['Root'] + '\\artifacts.json', group['ManifestSha256'])
        same(policy['CaptureGroups'][side], dict(Build=group['Root'], ReceiptSha256=group['ReceiptSha256'],
            ArtifactsSha256=group['ManifestSha256'], CommandsReconstructed=count), 'same policy capture authority/' + side)
        result = group['Result']
        need(type(result) is dict and result.get('Profile') == 'CM3' and result.get('Mode') == 'O2-lto'
             and result.get('Linkage') == 'archive' and result.get('LTO') is True, 'same exact capture profile/' + side)
    native, reference = (captures[side]['Result'] for side in SIDES)
    same(policy['PositiveSources'], native['Sources'], 'selected final uses same nine original providers')
    need(reference.get('ReferenceCommit') == 'a50edad08b29052631aa469d4df6e6ec7ff68878', 'exact reference pin')
    final, worker = policy['FinalLink'], policy['FinalLink']['ActualWorker']
    startup = native['Sources'][8]
    rows = dict(Native=dict(Machine=binding(worker['Machine'], worker['MachineSha256']),
        Final=binding(final['Path'], final['Sha256']), Disassembly=copy.deepcopy(final['Disassembly']),
        LinkMap=binding(final['Map'], final['MapSha256']),
        Startup=binding(startup['Object'], startup['ObjectSha256']),
        MachineDisassembly=copy.deepcopy(final['WorkerDisassembly'])))
    links = [row for row in reference['Links'] if row.get('Kind') == 'emit-relocs']
    need(len(links) == 1 and len(reference['Sources']) == 4, 'one actual emitted reference and native startup3')
    link, startup = links[0], reference['Sources'][3]
    directory = PureWindowsPath(captures['Reference']['Root']) / 'emit-relocs'
    need(link['Path'] == str(directory / 'image.elf') and link['Map'] == str(directory / 'image.map')
         and link['Machine'] == str(directory / 'image.elf.ltrans0.ltrans.o'), 'fixed emitted reference paths')
    rows['Reference'] = dict(Machine=binding(link['Machine'], link['MachineSha256']),
        Final=binding(link['Path'], link['Sha256']),
        Disassembly=binding(str(directory / 'image.elf.dis'), link['EntireDirectoryArtifacts']['image.elf.dis']),
        LinkMap=binding(link['Map'], link['MapSha256']),
        Startup=binding(startup['Object'], startup['ObjectSha256']),
        MachineDisassembly=binding(str(directory / 'image.elf.ltrans0.ltrans.o.dis'),
            link['EntireDirectoryArtifacts']['image.elf.ltrans0.ltrans.o.dis']))
    keys = []
    for side in SIDES:
        need(set(rows[side]) == set(ROLES), 'exact six reader roles/' + side)
        for role in ROLES:
            row = rows[side][role]
            need(type(row) is dict and set(row) == {'Path', 'Sha256'}, 'closed binary binding/' + role)
            same(row, binding(row['Path'], row['Sha256']), 'literal role binding/' + role)
            keys.append(row['Path'].casefold())
    need(len(set(keys)) == 12, 'twelve distinct logical file roles, not alternate providers')
    return rows


def inspect(core, read, policy, captures, helpers, master_ledger, policy_ledger, *, require_policy):
    """Recompute own-side preservation and the existing six-root canonical join.

    The caller must run the frozen transport/canonical negative controls in its
    enclosing witness before awarding their credit. None is inherited here.
    """
    need(callable(read) and type(helpers) is dict and set(helpers) == set(HELPERS), 'exact admitted reader/helper API')
    rows = role_bindings(policy, captures, require_policy=require_policy)
    need(type(master_ledger) is bytes and type(policy_ledger) is bytes, 'admitted raw ledgers')
    reads, roots, views = [], {}, {}
    for side in SIDES:
        for role in ROLES:
            row = rows[side][role]
            need(sha(read(row['Path'])) == row['Sha256'], 'own immutable role bytes/' + side + '/' + role)
            reads.append(dict(Side=side, Role=role, **row))
        paths = {role: Path(row['Path']) for role, row in rows[side].items()}
        adapter, protocol = helpers[side.lower() + '_roots'], helpers[side.lower() + '_protocol']
        factory = adapter.NativeCM3LTOImage if side == 'Native' else adapter.ReferenceCM3LTOImage
        image = factory(core, paths['Machine'], paths['Final'], paths['Disassembly'],
            provider_objects={str(paths['Machine']): paths['Machine'], str(paths['Startup']): paths['Startup']},
            link_map=paths['LinkMap'])
        roots[side] = [image.function(name) for name in adapter.ROOTS]
        need(len(roots[side]) == 3 and all(row.get('GeneratedMachineBoundRootPreservation') is True
             and row.get('CanonicalProtocolValidated') is False for row in roots[side]), 'three complete own roots/' + side)
        decoded = helpers['decoder'].Object(paths['Machine'], paths['MachineDisassembly'])
        view = protocol.NativeProtocolView if side == 'Native' else protocol.ReferenceProtocolView
        views[side] = view(decoded, image)
    proof = helpers['archive_join'].check_archive_pair(views['Native'], views['Reference'], helpers['checker'],
        master_ledger.decode('ascii'), policy_ledger.decode('ascii'), helpers['join'])
    need(proof.get('CanonicalProtocolValidated') is True and type(proof.get('ClosedBodies')) is int
         and proof['ClosedBodies'] == 6 and type(proof.get('RequiredCellsSatisfied')) is int
         and proof['RequiredCellsSatisfied'] == 0, 'existing exact six-root archive join')
    need(require_policy(policy) is None, 'closing policy validator must raise on rejection and return None on success')
    for row in reads:
        need(sha(read(row['Path'])) == row['Sha256'], 'closing immutable role bytes/' + row['Role'])
    return dict(Scope=SCOPE, Inputs=rows, TransportRoots=roots, CanonicalJoin=proof,
        ReadInputs=reads, ReadFiles=12, MasterLedgerSha256=sha(master_ledger), PolicyLedgerSha256=sha(policy_ledger),
        OwnFinalInputsBound=True, FreshFinalCanonicalRootsRecomputed=True, CanonicalProtocolValidated=True,
        TransportControlsExecuted=0, CanonicalControlsExecuted=0, RequiredCellsSatisfied=0,
        **dict.fromkeys(NONCLAIMS, False))
