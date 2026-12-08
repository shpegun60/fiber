"""Capture current CM3 O2-lto archives on either side; never qualify a cell."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PINS = {
    'replay': ('tools/freeze_replay.py', '142BDDE647122DB2D66EF66E4C44A33ECEAA9292FFE304EF3C7CBCC740283275'),
    'direct': ('tools/fixtures/cm3_current_lto_capture/capture.py', '1191CDCDA9FC9312B09858D6439674DBCA19ABFCE5B0108F3575AEF3C65C0852'),
    'archive': ('tools/fixtures/cm3_lto_archive/probe.py', 'E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7'),
    'reference_archive': ('tools/fixtures/cm3_reference_lto_archive/probe.py', '966501D5AB3F8D5EC33375514FC9CA5E43833564DBFA6684D0C1A4E61702BB3B'),
}
DIRECT_CONTRACT_SHA = '103BA538B11930BDD736CFF4756A8E9C7EAE4E07FF26726892CBAA7433B59D80'
SOURCE_SHA = '69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313'
REFERENCE_PIN = 'a50edad08b29052631aa469d4df6e6ec7ff68878'
ARCHIVER_SHA = 'F90685490B207A237A5BD0D32CDC35A8653E682D9313BBE12907712D128299A5'
COHORT = 'cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default'
CONTRACT = 'CURRENT_CM3_LTO_ARCHIVE_CAPTURE_V1'
NONCLAIMS = ('Qualification', 'FullABIProof', 'FullSemanticABIProof', 'SourceIRProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated',
    'FinalRootRelocationProof', 'FinalReferenceParity', 'PolicyEquivalence', 'CompleteObjectProof',
    'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'HostedCIQualified', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven', 'OrdinaryOwnerContractSatisfied',
    'OrdinaryOwnerContractChecked', 'ReferenceKernelAvailable', 'SchedulerSemanticsProven',
    'CSourceSemanticProof', 'HandlerRoutingProven')


def need(condition, message):
    if not condition:
        raise ValueError('cm3-current-lto-archive: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def module(name, path, raw):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    return result


def select(side):
    need(type(side) is str and side in ('native', 'reference'), 'one exact capture side')
    native = side == 'native'
    return dict(Side=side, Mode='O2-lto', SeedMode='O2', Profile='CM3', Cohort=COHORT,
        Route='CM3/O2-lto/archive/' + side, Linkage='archive', TranslationUnits=9 if native else 4,
        SlimIRObjects=8 if native else 3, DriverCommands=66 if native else 41,
        ArchiveMemberIndices=list(range(6)) if native else [0],
        ExplicitObjectIndices=[8, 7, 6] if native else [3, 2, 1],
        Scope=('NATIVE' if native else 'PINNED_REFERENCE') + '_CM3_O2_LTO_INDEXED_ARCHIVE_CAPTURE_ONLY')


def prepare(args):
    model = select(args.side)
    need(getattr(args, 'mode', 'O2-lto') == 'O2-lto', 'only O2-lto archive capture')
    need(not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         'fresh isolated unoptimized -I -S -B Python required')
    path, pin = PINS['replay']
    path = ROOT / path
    raw = path.read_bytes()
    need(sha(raw) == pin, 'fixed outer admission bootstrap')
    bootstrap = module('_current_cm3_archive_bootstrap', path, raw).Closure()
    need(bootstrap.read(path, pin) == raw, 'executed outer admission buffer')
    relative, pin = PINS['direct']
    path = ROOT / relative
    raw = bootstrap.read(path, pin)
    direct = module('_current_cm3_archive_direct', path, raw)
    env = direct.prepare(SimpleNamespace(**dict(vars(args), mode='O2-lto')))
    seed, watch, api = env['Seed'], env['Watch'], env['Modules']['api']
    bootstrap.close()
    for source, digest in bootstrap.hashes.items():
        seed.closure.read(source, digest)
        need(watch.identities[source] == bootstrap.identities[source], 'bootstrap physical identity handoff')
    seed.closure.read(path.with_name('CONTRACT.md'), DIRECT_CONTRACT_SHA)
    for name in ('archive', 'reference_archive'):
        relative, pin = PINS[name]
        path = ROOT / relative
        raw = seed.closure.read(path, pin)
        env['Modules'][name] = direct.module('_current_cm3_archive_' + name, path, raw)
    producer = Path(__file__).resolve()
    seed.closure.read(producer)
    seed.closure.read(HERE / 'CONTRACT.md')
    archiver_sha = api.digest_text(args.archiver_sha256)
    if args.side == 'reference':
        need(archiver_sha == ARCHIVER_SHA == env['Modules']['reference_archive'].ARCHIVER_SHA,
             'fixed reference archiver SHA256')
    seed.archive_tool = env['Modules']['archive'].admit_archiver(api, seed, archiver_sha)
    denied = watch.denied | {p.parent for p in watch.hashes}
    need(all(not seed.output.is_relative_to(root) and not root.is_relative_to(seed.output) for root in denied),
         'output overlaps admitted archive/helper inputs')
    seed.closure.close()
    env.update(Model=model, Direct=direct, Producer=dict(Path=str(producer), Sha256=watch.hashes[producer]))
    env['Helpers'] += [dict(Path=str(ROOT / relative), Sha256=pin)
                      for name, (relative, pin) in PINS.items() if name != 'replay']
    return env


def require_capture(report, model, *, sealed):
    for field in ('Profile', 'Mode', 'SeedMode', 'Cohort', 'Scope', 'Linkage', 'TranslationUnits',
                  'SlimIRObjects', 'ArchiveMemberIndices', 'ExplicitObjectIndices'):
        need(type(report.get(field)) is type(model[field]) and report[field] == model[field], 'capture field: ' + field)
    need(all(type(index) is int for field in ('ArchiveMemberIndices', 'ExplicitObjectIndices')
             for index in report[field]), 'literal archive provider indices')
    need(report.get('CaptureContract') == CONTRACT and report.get('CurrentCaptureRoute') == model['Route']
         and report.get('SourceInventorySha256') == SOURCE_SHA, 'current archive capture identity')
    need(report.get('Status') == 'PASS' and 'Error' in report and report['Error'] is None
         and 'PrimaryError' in report and report['PrimaryError'] is None and report.get('ClosingErrors') == []
         and report.get('InputClosureVerified') is True, 'successful capture and input closing')
    need(report.get('LTO') is True and report.get('RequiredCellSatisfied') is False
         and type(report.get('RequiredCellsSatisfied')) is int and report['RequiredCellsSatisfied'] == 0
         and type(report.get('RequiredCellCount')) is int and report['RequiredCellCount'] == 2774,
         'literal zero qualification credit')
    need(all(report.get(name) is False for name in NONCLAIMS), 'non-promoting archive capture')
    need(report.get('ArchiveCaptureComplete') is True and report.get('NoForcedExtraction') is True,
         'actual unforced archive capture')
    for field in ('SavedMachineObjects', 'FinalExecutableLinks'):
        need(type(report.get(field)) is int and report[field] == 2, 'both machine/final twins: ' + field)
    sources, links, commands = (report.get(field) for field in ('Sources', 'Links', 'Commands'))
    need(type(sources) is list and len(sources) == model['TranslationUnits']
         and type(links) is list and len(links) == 2, 'all source units and twin links')
    need(report.get('TwinLoadImageCompared') is True and report.get('TwinLoadImageIdentical') is True
         and report.get('TwinAllocatedSectionsIdentical') is True and report.get('TwinLoadImages', {}).get('Identical') is True,
         'structural load-image twins')
    need(type(commands) is list and len(commands) == model['DriverCommands']
         and all(row.get('Status') == 'PASS' and type(row.get('Exit')) is int and row['Exit'] == 0
                 and row.get('State') == 'TERMINAL' and row.get('TimedOut') is False
                 and 'Error' in row and row['Error'] is None and row.get('ClosingErrors') == [] for row in commands),
         'exact terminal successful archive driver commands')
    archive = report.get('Archive', {})
    count = len(model['ArchiveMemberIndices'])
    need(type(archive.get('MemberCount')) is int and archive['MemberCount'] == count
         and type(archive.get('Members')) is list and len(archive['Members']) == count
         and archive.get('Format') == 'GNU-ar-regular-32bit-index'
         and archive.get('DeterministicHeaderMetadata') is True
         and archive.get('RepeatedBuildByteDeterminismProven') is False, 'actual regular indexed archive')
    need(all(type(row.get('SourceIndex')) is int for row in archive['Members'])
         and [row['SourceIndex'] for row in archive['Members']] == model['ArchiveMemberIndices'], 'exact archive members')
    for row in archive['Members']:
        source = sources[row['SourceIndex']]
        need(row.get('Object') == source.get('Object') and row.get('Source') == source.get('Source')
             and row.get('Sha256') == source.get('ObjectSha256'), 'archive member/source byte binding')
    need({row.get('Member') for row in archive.get('Index', [])} == {row['Name'] for row in archive['Members']},
         'actual index covers every member')
    need([row.get('Kind') for row in links] == ['ordinary', 'emit-relocs'], 'exact twin link kinds')
    providers = [*(sources[index]['Object'] for index in model['ExplicitObjectIndices']), archive['Path']]
    for link in links:
        rows = link.get('ArchiveExtractionRows')
        need(link.get('LinkInputs') == providers and link.get('Archive') == archive['Path']
             and link.get('ArchiveSha256') == archive.get('Sha256')
             and type(rows) is list and len(rows) == count
             and {row.get('Member') for row in rows} == {row['Name'] for row in archive['Members']},
             'exact providers and actual map extraction for each twin')
    if model['Side'] == 'reference':
        need(report.get('ReferenceBuilt') is True and report.get('ReferenceCommit') == REFERENCE_PIN
             and report.get('Archiver', {}).get('Sha256') == ARCHIVER_SHA, 'built pinned reference and archiver')
    if sealed:
        need(report.get('OutputSealVerified') is True, 'verified intended-byte output seal')


def coalesce_twin_helper(inputs, helper, pin):
    catalog, positions, duplicate = [], {}, None
    for row in inputs:
        need(type(row) is dict and set(row) == {'Original', 'Captured', 'Sha256'}
             and all(type(value) is str for value in row.values()), 'exact captured input catalog row')
        original = row['Original']
        if original not in positions:
            positions[original] = len(catalog)
            catalog.append(row)
        else:
            need(duplicate is None and original == helper and row['Sha256'] == pin
                 and row == catalog[positions[original]], 'only the identical prebound twin-helper repeat')
            duplicate = dict(copy.deepcopy(row), RawRows=2, RetainedRows=1,
                Positions=[positions[original], len(catalog)], RawBindings=[copy.deepcopy(row), copy.deepcopy(row)])
    need(duplicate is not None, 'one exact legacy twin-helper repeat required')
    return catalog, duplicate


def probe_type(env):
    modules, model, seed = (env[key] for key in ('Modules', 'Model', 'Seed'))
    api = modules['api']
    base = (modules['archive'].probe_type(api) if model['Side'] == 'native' else
            modules['reference_archive'].probe_type(api, modules['reference'], modules['archive']))

    class Probe(base):
        def __init__(self, selected, args):
            super().__init__(selected, args)
            self.report.update(dict.fromkeys(NONCLAIMS, False))
            self.report.update(CaptureContract=CONTRACT, CurrentCaptureRoute=model['Route'],
                SourceInventorySha256=SOURCE_SHA, RequiredCellCount=2774, PrimaryError=None, ClosingErrors=[],
                CurrentInventory=copy.deepcopy(env['Current']['Bundle']['Descriptor']),
                SeedAuthority=copy.deepcopy(env['Group']['Descriptor']), ConstructorBootstrap=copy.deepcopy(env['Bootstrap']),
                CaptureProducer=copy.deepcopy(env['Producer']), FrozenCaptureHelpers=copy.deepcopy(env['Helpers']))

        def verify_tools(self):
            super().verify_tools()
            for path, digest in self.tool_hashes.items():
                seed.closure.read(path, digest)

        def command(self, argv, label, *, cwd=None, timeout=120):
            return modules['commands'].command(self, api, argv, label, cwd=cwd, timeout=timeout)

        def compare_twins(self):
            super().compare_twins()
            relative, pin = env['Direct'].BUFFER_PINS['binding']
            self.inputs[:], self.report['CoalescedTwinHelperInput'] = coalesce_twin_helper(self.inputs, str(ROOT / relative), pin)

        def write_seal(self):
            if self.report.get('Status') == 'PASS':
                require_capture(self.report, model, sealed=False)
                need(len({row['Original'] for row in self.inputs}) == len(self.inputs), 'unique captured input providers')
                authority = env['Group']['Descriptor']
                need(Path(self.report['SeedBuild']) == env['Group']['Root']
                     and self.report['SeedReceiptSha256'] == authority['ReceiptSha256']
                     and self.report['SeedArtifactsSha256'] == authority['ArtifactsSha256'], 'independently admitted seed used')
                need(Path(self.report['SourceInventoryReceipt']) == env['Current']['Bundle']['Root'], 'admitted inventory used')
            else:
                self.report.update(InputClosureVerified=False, OutputSealVerified=False)
                if self.report.get('PrimaryError') is None:
                    self.report['PrimaryError'] = self.report.get('Error')
            self.report['InputHashes'] = {str(p): digest for p, digest in seed.closure.hashes.items()}
            self.report['InputPhysicalIdentities'] = {str(p): list(identity) for p, identity in env['Watch'].identities.items()}
            need(set(self.report['InputHashes']) == set(self.report['InputPhysicalIdentities']), 'complete physical input identities')
            self.report['OutputSealVerified'] = self.report.get('Status') == 'PASS'
            receipt = encoded(self.report)
            expected = {name: sha(path.read_bytes()) for name, path in api.files_under(self.output).items()
                        if name not in ('results.json', 'artifacts.json')}
            expected['results.json'] = sha(receipt)
            manifest = encoded(dict(Artifacts=expected))
            self.manifest_hash = sha(manifest)
            (self.output / 'results.json').write_bytes(receipt)
            (self.output / 'artifacts.json').write_bytes(manifest)
            api.same({name: sha(path.read_bytes()) for name, path in api.files_under(self.output).items()
                      if name != 'artifacts.json'}, expected, 'intended receipt and exact output membership')
            need((self.output / 'artifacts.json').read_bytes() == manifest, 'intended manifest bytes')
            need((self.output / 'results.json').read_bytes() == receipt, 'intended receipt bytes')
            return expected

        def persist_failure_evidence(self):
            self.report.update(InputClosureVerified=False, OutputSealVerified=False)
            receipt = encoded(self.report)
            (self.output / 'results.json').write_bytes(receipt)
            expected = {name: sha(path.read_bytes()) for name, path in api.files_under(self.output).items()
                        if name not in ('results.json', 'artifacts.json')}
            expected['results.json'] = sha(receipt)
            manifest = encoded(dict(Artifacts=expected))
            (self.output / 'artifacts.json').write_bytes(manifest)
            need((self.output / 'results.json').read_bytes() == receipt, 'fallback FAIL receipt bytes')
            need((self.output / 'artifacts.json').read_bytes() == manifest, 'fallback FAIL manifest bytes')

    return Probe


def run(env):
    seed = env['Seed']
    probe = probe_type(env)(seed, env['Args'])
    seed.output.mkdir(parents=True)
    error = None
    try:
        probe.build()
    except BaseException as failure:
        error = failure
        message = type(failure).__name__ + ': ' + str(failure)
        if probe.report.get('PrimaryError') is None:
            probe.report['PrimaryError'] = message
        elif probe.report['PrimaryError'] != message:
            probe.report['ClosingErrors'].append('build closing: ' + message)
    try:
        finished = probe.finish(error)
    except BaseException as failure:
        env['Direct'].force_failure(probe, failure)
    else:
        if finished is not True or not succeeded(probe.report, env['Model']['Side']):
            env['Direct'].force_failure(probe, ValueError('finish result and complete sealed archive capture must agree'))
    return probe.report


def succeeded(report, side):
    try:
        require_capture(report, select(side), sealed=True)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return False
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--side', required=True, choices=('native', 'reference'))
    for name in ('seed-build', 'seed-receipt-sha256', 'seed-artifacts-sha256', 'inventory',
                 'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'archiver-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        report = run(prepare(args))
    except BaseException as failure:
        print('Current CM3 archive capture failed: ' + type(failure).__name__ + ': ' + str(failure), file=sys.stderr)
        return 1
    print(json.dumps({name: report.get(name) for name in ('Status', 'CurrentCaptureRoute', 'Error',
        'InputClosureVerified', 'OutputSealVerified', 'RequiredCellsSatisfied')}, sort_keys=True))
    return 0 if succeeded(report, args.side) else 1


if __name__ == '__main__':
    raise SystemExit(main())
