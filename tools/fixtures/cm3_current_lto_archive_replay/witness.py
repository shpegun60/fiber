"""Replay current-E9 CM3 archive roots and mechanisms; never qualify a cell."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PINS = {
    'replay': ('tools/freeze_replay.py', '142BDDE647122DB2D66EF66E4C44A33ECEAA9292FFE304EF3C7CBCC740283275'),
    'capture': ('tools/fixtures/cm3_current_lto_archive/capture.py', '0007D32D308F9359F28579A0878749A854C444460D51CED1F80AD05572E85045'),
    'legacy': ('tools/fixtures/cm3_lto_archive_join/witness.py', 'FFD12847C2362F4145F5F1693A7AAFD9FEAC0D30FAA2CC1AF8FF35F179753C4E'),
    'admission': ('tools/fixtures/cm3_current_lto_replay/os_admission.py', 'DA5EB7F209A1787A8C909267B258D7E5B835E64B77785ACCF052306D9D91E857'),
    'failure': ('tools/fixtures/cm3_current_lto_replay/witness.py', '7AFE40E8344E0E9329004BB4D9682606251C9FB05E7B17A3233BF16F1798AC4A'),
}
CAPTURE_CONTRACT_SHA = '316FA3FB860DB5CD34927DE8C987BB142683B7FDE04EAF7DEBC01373A2CA4AF6'
SOURCE = '69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313'
CONTRACT = 'CURRENT_E9_CM3_O2_LTO_ARCHIVE_REPLAY_V1'
NONCLAIMS = ('Qualification', 'FinalReferenceParity', 'FullABIProof', 'FullSemanticABIProof',
    'CompleteObjectProof', 'InstructionEquivalence', 'PolicyEquivalence', 'SourceIRProof',
    'SourceToIRSemanticProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'KernelRuntimeProof', 'HandlerRoutingProven', 'CpuExecution', 'BoardExecution',
    'GlobalFreezeQualified', 'HostedCIQualified', 'RequiredCellSatisfied',
    'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven', 'OrdinaryRootPreservationProven',
    'ProducerCompilersReexecuted', 'NativeControlsReused')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-replay: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def select():
    return dict(Status='CM3-LTO-ARCHIVE-JOIN-PASS-NOT-QUALIFIED',
        Scope='CM3_O2_LTO_P4_B16_ARCHIVE_SIX_CLOSED_ROOT_JOIN_ONLY', Profile='CM3',
        Mode='O2-lto', Linkage='archive',
        Cohort='cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default',
        CurrentReplayContract=CONTRACT, SourceInventorySha256=SOURCE,
        ReferenceCommit='a50edad08b29052631aa469d4df6e6ec7ff68878',
        ClosedBodies=6, TransportControlsExecuted=32, CanonicalControlsExecuted=2,
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0, RequiredCellCount=2774)


def require_report(report, *, sealed):
    need(type(report) is dict, 'literal replay report')
    for field, value in select().items():
        need(type(report.get(field)) is type(value) and report[field] == value, 'exact replay field: ' + field)
    need('Error' in report and report['Error'] is None and 'PrimaryError' in report
         and report['PrimaryError'] is None and report.get('ClosingErrors') == [], 'no primary or closing error')
    for field in ('CanonicalProtocolValidated', 'FinalRootRelocationProof', 'ImmutableInputsConsumed',
                  'MutantsReexecuted', 'InputClosureVerified'):
        need(report.get(field) is True, 'literal replay completion: ' + field)
    need(all(report.get(field) is False for field in NONCLAIMS), 'no stronger qualification claims')
    proof = report.get('JoinProof')
    need(type(proof) is dict and type(proof.get('ClosedBodies')) is int and proof['ClosedBodies'] == 6
         and proof.get('CanonicalProtocolValidated') is True, 'full unchanged joined proof')
    mechanisms = report.get('Mechanisms')
    need(type(mechanisms) is list and len(mechanisms) == 3
         and len({row['Name'] for row in mechanisms}) == 3, 'three distinct mechanisms')
    protocol = proof.get('ProtocolProof')
    need(type(protocol) is dict and protocol.get('Verdict') == 'CM3-CLOSED-ROOTS-PASS'
         and type(protocol.get('ClosedBodies')) is int and protocol['ClosedBodies'] == 6
         and type(protocol.get('RootEvidence')) is list and len(protocol['RootEvidence']) == 6,
         'six complete canonical body records')
    need(type(protocol.get('Mechanisms')) is list and len(protocol['Mechanisms']) == 3
         and len({row['Name'] for row in protocol['Mechanisms']}) == 3
         and protocol['Mechanisms'] == mechanisms, 'same three complete protocol mechanisms')
    differences = protocol.get('DifferenceIds')
    need(type(differences) is list and differences and all(type(value) is str for value in differences)
         and len(set(differences)) == len(differences), 'explicit unique protocol differences')
    roots, sides = proof.get('Roots'), report.get('RecomputedSides')
    need(type(roots) is dict and type(sides) is dict and set(roots) == set(sides) == {'Native', 'Reference'},
         'both independently replayed root/twin cohorts')
    for side in ('Native', 'Reference'):
        need(type(roots[side]) is list and len(roots[side]) == 3
             and len({row['Name'] for row in roots[side]}) == 3, 'three unique complete side roots')
        twins = sides[side].get('Twins')
        need(type(twins) is dict and twins.get('Identical') is True
             and type(twins.get('Segments')) is list and twins['Segments'], 'actual within-side twin surface')
    for field in ('InputDrift', 'CapturedInputDrift', 'UnexpectedOutputMembers', 'MissingDeclaredOutputMembers'):
        if field in report:
            need(type(report[field]) is list and report[field] == [], 'no recorded drift or membership error')
    controls = report.get('Controls')
    need(type(controls) is dict and set(controls) == {'Native', 'Reference'}, 'both control cohorts')
    for rows in controls.values():
        need(type(rows) is dict and set(rows) == {'Transport', 'Canonical'}
             and type(rows['Transport']) is list and len(rows['Transport']) == 16
             and type(rows['Canonical']) is list and len(rows['Canonical']) == 1, 'complete actual control lists')
        for key, count in (('Transport', 5), ('Canonical', 6)):
            need(all(type(row) is dict and row.get('Status') == 'PASS'
                 and row.get('ImmutableInputBuffersConsumed') is True
                 and type(row.get('ClosingFilesVerified')) is int and row['ClosingFilesVerified'] == count
                 and type(row.get('Files')) is list and len(row['Files']) == count for row in rows[key]),
                 'complete closed actual controls')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] > 0,
         'nonempty input closing')
    if sealed:
        need(report.get('OutputSealVerified') is True, 'verified intended-byte output seal')


def succeeded(report):
    try:
        require_report(report, sealed=True)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return True


def require_capture_closure(witness, bundle):
    result, root, artifacts = (bundle[key] for key in ('Result', 'Root', 'Artifacts'))
    inputs = witness.watch.structured(root / 'inputs.json', artifacts['inputs.json'])
    hashes, identities = result.get('InputHashes'), result.get('InputPhysicalIdentities')
    need(type(hashes) is dict and hashes and type(identities) is dict and set(hashes) == set(identities),
         'complete recorded hash/physical capture surfaces')
    rows = inputs['Watched']
    need(type(rows) is list and len(rows) == len(hashes)
         and {row['Path']: row['Sha256'] for row in rows} == hashes, 'capture input catalog/receipt equality')
    for name, digest in hashes.items():
        path = witness.api.regular(name)
        witness.watch.read(path, witness.api.digest_text(digest))
        identity = identities[name]
        info = path.stat()
        need(type(identity) is list and len(identity) == 4 and all(type(value) is int for value in identity)
             and identity == [info.st_dev, info.st_ino, info.st_nlink, info.st_size],
             'recorded capture physical identity still matches: ' + str(path))


def require_capture_side(result, side):
    need(type(result) is dict and type(side) is str and side in ('Native', 'Reference'), 'exact capture side')
    need(result.get('CurrentCaptureRoute') == 'CM3/O2-lto/archive/' + side.lower(), 'exact current side route')
    if side == 'Reference':
        need(result.get('SeedSide') == 'Reference' and result.get('NativeBuilt') is False
             and result.get('ReferenceBuilt') is True, 'reference constructor side facts')
    else:
        need(result.get('ReferenceBuilt') is False and 'SeedSide' not in result and 'NativeBuilt' not in result,
             'native constructor schema without reference-only side fields')


def witness_type(legacy, capture, replay, admission_helpers, *, extra_sources):
    need(type(extra_sources) is dict and extra_sources, 'immutable bootstrap buffers')
    sources = {legacy.stable(path): raw for path, raw in extra_sources.items()}
    need(len(sources) == len(extra_sources) and all(type(raw) is bytes for raw in sources.values()),
         'unique immutable bootstrap bytes')
    required = {ROOT / relative for relative, _ in PINS.values()} | {
        Path(__file__).resolve(), HERE / 'CONTRACT.md', ROOT / 'tools/fixtures/cm3_current_lto_archive/CONTRACT.md'}
    need(required <= set(sources), 'complete current/archive/bootstrap source buffers')
    need(legacy.stable(legacy.__file__) == ROOT / PINS['legacy'][0]
         and legacy.stable(capture.__file__) == ROOT / PINS['capture'][0]
         and legacy.ROOT == capture.ROOT == ROOT, 'fixed archive/capture module source identities')

    class CurrentWitness(legacy.Witness):
        def __init__(self, args):
            outer = replay.Closure()
            self.outer_watch, self.replay_api = outer, replay
            self.output = replay.checked_path(args.output_dir, directory=True, fresh=True)
            self.buffers, self.groups, self.identities = {}, {}, {}
            for path, raw in sources.items():
                need(outer.read(path, sha(raw)) == raw, 'executed bootstrap source/physical binding')
                self._buffer(path, raw)
            producer = dict(Path=str(ROOT / PINS['capture'][0]), Sha256=PINS['capture'][1])
            admission = replay.Admission(outer)
            descriptor = admission_helpers._descriptor
            current_descriptor = descriptor(replay, args.inventory, args.inventory_receipt_sha256,
                                            args.inventory_artifacts_sha256)
            current = admission.snapshot(current_descriptor, current=True)
            replay.same(current['SourceInventorySha256'], SOURCE, 'fixed current E9 inventory')
            need(type(current['Required']['RequiredCellCount']) is int
                 and current['Required']['RequiredCellCount'] == 2774, 'complete current plan')
            bundles, environments = {}, {}
            for side in ('Native', 'Reference'):
                prefix = side.lower()
                selected = descriptor(replay, getattr(args, prefix + '_build'),
                    getattr(args, prefix + '_receipt_sha256'), getattr(args, prefix + '_artifacts_sha256'))
                bundle = admission.bundle(selected)
                admission.require_inventory_binding(bundle, current, required=True)
                result = bundle['Result']
                capture.require_capture(result, capture.select(prefix), sealed=True)
                replay.same(result['CaptureProducer'], producer, 'authenticated actual current capture producer')
                replay.same(admission_helpers._declared_descriptor(replay, result['CurrentInventory']),
                            current_descriptor, 'same independently admitted inventory')
                need(replay.checked_path(result['SourceInventoryReceipt'], directory=True) == current['Bundle']['Root'],
                     'capture inventory authority')
                require_capture_side(result, side)
                seed_descriptor = descriptor(replay, result['SeedBuild'], result['SeedReceiptSha256'],
                                             result['SeedArtifactsSha256'])
                replay.same(admission_helpers._declared_descriptor(replay, result['SeedAuthority']),
                            seed_descriptor, 'independent ordinary Seed authority')
                environment = capture.prepare(SimpleNamespace(side=prefix, seed_build=seed_descriptor['Build'],
                    seed_receipt_sha256=seed_descriptor['ReceiptSha256'],
                    seed_artifacts_sha256=seed_descriptor['ArtifactsSha256'],
                    inventory=current_descriptor['Build'], inventory_receipt_sha256=current_descriptor['ReceiptSha256'],
                    inventory_artifacts_sha256=current_descriptor['ArtifactsSha256'],
                    archiver_sha256=result['Archiver']['Sha256'], output_dir=str(self.output)))
                replay.same(environment['Current']['Bundle']['Descriptor'], current_descriptor, 'prepared current inventory')
                replay.same(environment['Group']['Descriptor'], seed_descriptor, 'prepared exact ordinary Seed')
                replay.same(environment['Producer'], producer, 'same captured producer bytes')
                replay.same(result['FrozenCaptureHelpers'], environment['Helpers'], 'complete current capture helper pins')
                bundles[side], environments[side] = bundle, environment
            need(bundles['Native']['Root'] != bundles['Reference']['Root'], 'distinct paired captures')
            self.api = environments['Native']['Modules']['api']
            self.watch = environments['Native']['Direct'].CombinedClosure(
                self.api, environments['Native']['Seed'].closure, outer)
            for side, environment in environments.items():
                admission_helpers._merge_environment(self, environment)
                bundle = bundles[side]
                admission_helpers._capture_inputs(self, bundle)
                require_capture_closure(self, bundle)
                root, result, artifacts = (bundle[key] for key in ('Root', 'Result', 'Artifacts'))
                seed = environment['Seed']
                need(seed.inventory == current['Bundle']['Root'], 'current inventory in both Seeds')
                self.groups[side] = dict(Root=root, Result=result, Artifacts=artifacts, Seed=seed,
                    ReceiptSha256=bundle['Descriptor']['ReceiptSha256'],
                    ManifestSha256=bundle['Descriptor']['ArtifactsSha256'],
                    CommandsAuthenticated=66 if side == 'Native' else 41)
            for relative, pin in legacy.FIXED.items():
                self._buffer(ROOT / relative, self.watch.read(ROOT / relative, pin))
            self.base = legacy.load('current_archive_native_predicates', ROOT / legacy.NATIVE,
                                    self.buffers[ROOT / legacy.NATIVE])
            for relative, pin in self.base.FIXED.items():
                self._buffer(ROOT / relative, self.watch.read(ROOT / relative, pin))
            for environment in environments.values():
                for path, raw in environment['Watch'].buffers.items():
                    self._buffer(path, self.watch.read(path, sha(raw)))
            for path, raw in tuple(outer.buffers.items()):
                self._buffer(path, raw)
            for side, group in self.groups.items():
                seed, result, root = (group[key] for key in ('Seed', 'Result', 'Root'))
                ledger = seed.inventory / 'inputs/FREERTOS_ASM_PARITY.md'
                need(ledger in seed.originals, 'captured current master ledger in both Seeds')
                master = self.watch.read(ledger, seed.originals[ledger]['Sha256'])
                group['MasterLedgerBytes'] = master
                if side == 'Native':
                    self.base.require_capture_scope(result)
                    facade = SimpleNamespace(root=root, seed=seed, result=result, api=self.api, watch=self.watch,
                        artifacts=group['Artifacts'],
                        _artifact=lambda path, expected=None, g=group: self._artifact(g, path, expected),
                        _json=lambda path, g=group: self._json(g, path))
                    native_producer = environments[side]['Modules']['archive']
                    self.base.Witness._commands(facade, native_producer)
                    group['RawLinkRecords'] = copy.deepcopy(facade.raw_link_records)
                    group['Roles'] = self.base.Witness._roles(facade)
                else:
                    legacy.require_reference_scope(result)
                    self._reference_commands(group, environments[side]['Modules']['reference_archive'],
                                             environments[side]['Modules']['reference'])
                    emit = root / 'emit-relocs'
                    paths = dict(Machine=emit / 'image.elf.ltrans0.ltrans.o', Final=emit / 'image.elf',
                        Disassembly=emit / 'image.elf.dis', LinkMap=emit / 'image.map',
                        Startup=Path(result['Sources'][3]['Object']), Plain=root / 'ordinary/image.elf',
                        MachineDisassembly=emit / 'image.elf.ltrans0.ltrans.o.dis')
                    group['Roles'] = {role: dict(Path=path, Bytes=self._artifact(group, path),
                        Sha256=artifacts[path.relative_to(root).as_posix()]) for role, path in paths.items()}
            native, reference = self.groups['Native'], self.groups['Reference']
            need(native['Seed'].inventory == reference['Seed'].inventory
                 and native['MasterLedgerBytes'] == reference['MasterLedgerBytes'], 'same captured current ledger')
            self.master = native['MasterLedgerBytes']
            self.policy = self.watch.read(ROOT / legacy.POLICY, legacy.POLICY_SHA)
            files = [row['Path'] for group in self.groups.values() for row in group['Roles'].values()]
            need(len(files) == 14 and all(not path.samefile(other)
                 for index, path in enumerate(files) for other in files[:index]), 'fourteen distinct positive binary roles')
            need(native['Roles']['Machine']['Bytes'] != reference['Roles']['Machine']['Bytes'], 'distinct actual machines')
            git_rows = [row for row in reference['Seed'].commands if row['Label'] == 'reference git rev-parse']
            need(len(git_rows) == 2 and git_rows[0]['Argv'][0] == git_rows[1]['Argv'][0], 'one recorded Git provenance tool')
            self.provenance_git = self.api.regular(git_rows[0]['Argv'][0])
            need(self.provenance_git in reference['Seed'].originals and self.provenance_git in self.watch.hashes
                 and not any(self.provenance_git.is_relative_to(group['Root']) for group in self.groups.values()),
                 'external nonexecuted Git provenance identity')
            interpreter = self.api.regular(self.base.interpreter_path())
            self.watch.read(interpreter)
            denied = {ROOT, *outer.denied, *(group['Root'] for group in self.groups.values()),
                      *(path.parent for path in self.watch.hashes)}
            need(not self.output.exists() and all(not self.output.is_relative_to(path)
                 and not path.is_relative_to(self.output) for path in denied), 'fresh output disjoint from all input roots')
            for path in self.watch.hashes:
                self.identities[path] = self._physical(path)
            self.close()
            self.expected = {'results.json', 'artifacts.json'}
            self.report = dict(select(), Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[],
                CanonicalProtocolValidated=False, FinalRootRelocationProof=False, ClosedBodies=0,
                TransportControlsExecuted=0, CanonicalControlsExecuted=0,
                InputClosureVerified=False, OutputSealVerified=False, ImmutableInputsConsumed=False,
                MutantsReexecuted=False, SourceInventoryReceipt=str(current['Bundle']['Root']),
                CurrentInventory=copy.deepcopy(current_descriptor), CurrentCaptureProducer=producer,
                CurrentReplaySources=[dict(Path=str(path), Sha256=sha(raw)) for path, raw in sorted(sources.items())],
                Interpreter=dict(ModulePath=str(interpreter), Sha256=self.watch.hashes[interpreter], Version=sys.version),
                NonexecutedGitProvenanceTool=dict(Path=str(self.provenance_git),
                    Sha256=self.watch.hashes[self.provenance_git], PhysicalIdentity=self.identities[self.provenance_git]))
            self.report.update(dict.fromkeys(NONCLAIMS, False))

        def close(self):
            self.watch.close()
            for group in self.groups.values():
                group['Seed'].closure.close()
            for path, identity in self.identities.items():
                need(self._physical(path) == identity, 'physical identity changed: ' + str(path))

        def _seal(self):
            passed = self.report.get('Status') == select()['Status']
            if passed:
                require_report(self.report, sealed=False)
                need(set(self.api.files_under(self.output)) - {'results.json', 'artifacts.json'}
                     == self.expected - {'results.json', 'artifacts.json'}, 'exact predetermined output membership')
            else:
                self.report.update(InputClosureVerified=False, CanonicalProtocolValidated=False,
                                   FinalRootRelocationProof=False, ImmutableInputsConsumed=False)
                self.report['PrimaryError'] = self.report.get('PrimaryError') or self.report.get('Error')
            self.report['OutputSealVerified'] = passed
            self.report['InputHashes'] = {str(path): digest for path, digest in sorted(self.watch.hashes.items())}
            self.report['InputPhysicalIdentities'] = {str(path): list(identity)
                for path, identity in sorted(self.outer_watch.identities.items())}
            need(set(self.report['InputHashes']) == set(self.report['InputPhysicalIdentities']), 'complete physical input surface')
            receipt = encoded(self.report)
            self.sealed = {name: sha(path.read_bytes()) for name, path in self.api.files_under(self.output).items()
                           if name not in ('results.json', 'artifacts.json')}
            self.sealed['results.json'] = sha(receipt)
            manifest = encoded(dict(Artifacts=self.sealed))
            self.output_manifest_sha = sha(manifest)
            (self.output / 'results.json').write_bytes(receipt)
            (self.output / 'artifacts.json').write_bytes(manifest)
            need((self.output / 'results.json').read_bytes() == receipt
                 and (self.output / 'artifacts.json').read_bytes() == manifest, 'exact intended LF seal bytes')
            self.api.same({name: sha(path.read_bytes()) for name, path in self.api.files_under(self.output).items()
                           if name != 'artifacts.json'}, self.sealed, 'complete post-manifest output closure')

    return CurrentWitness


def prepare(args):
    need(not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         'fresh isolated unoptimized -I -S -B interpreter')
    need(not any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules), 'no inherited ELF parser state')
    sources = {}
    for relative, pin in (*PINS.values(), ('tools/fixtures/cm3_current_lto_archive/CONTRACT.md', CAPTURE_CONTRACT_SHA)):
        path = ROOT / relative
        raw = path.read_bytes()
        need(sha(raw) == pin, 'fixed authenticated source: ' + relative)
        sources[path] = raw
    for path in (Path(__file__).resolve(), HERE / 'CONTRACT.md'):
        sources[path] = path.read_bytes()
    modules = {name: load('_current_cm3_archive_replay_' + name, ROOT / row[0], sources[ROOT / row[0]])
               for name, row in PINS.items()}
    witness = witness_type(modules['legacy'], modules['capture'], modules['replay'], modules['admission'],
                           extra_sources=sources)(args)
    return witness, modules


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
                 'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
                 'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    witness, modules = None, None
    with patch('subprocess.Popen', side_effect=AssertionError('archive replay cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('archive replay cannot execute shell commands')):
        try:
            witness, modules = prepare(args)
            need(witness.run() is True, 'archive replay failed: ' + str(witness.report.get('Error')))
            require_report(witness.report, sealed=True)
            modules['replay'].report_evidence('CM3/O2-lto/archive', witness.report)
            print(json.dumps({key: witness.report.get(key) for key in ('Status', 'Mode', 'Linkage', 'ClosedBodies',
                'TransportControlsExecuted', 'CanonicalControlsExecuted', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
        except BaseException as error:
            if witness is not None and witness.output.exists():
                try:
                    modules['failure'].revoke_failure(witness, error)
                except BaseException as closing:
                    print('Failure evidence could not be persisted: ' + type(closing).__name__ + ': ' + str(closing), file=sys.stderr)
            print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
