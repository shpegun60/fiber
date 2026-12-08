"""Recompute current CM3 archive-LTO runtime bindings without running tools."""
import argparse
import hashlib
import importlib.abc
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PASS = 'CURRENT-CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED'
SCOPE = 'NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_RUNTIME_BINDINGS_ONLY'
CONTRACT = 'CURRENT_E9_CM3_O2_LTO_ARCHIVE_RUNTIME_BINDINGS_V1'
SOURCE = '69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313'
ARCHIVE_CONTRACT_SHA = 'D2EA14121DE5908574CEF708DE5D1E3F5C66845B38BE673CAF06E7C91877525F'
PINS = {
    'archive': ('tools/fixtures/cm3_current_lto_archive_replay/witness.py',
        '2AEAD445028E43420BAA4CA8306F386AC21B5CF5052F8427BB1F28059155CB51'),
    'link': ('tools/fixtures/cm3_lto_link_contract/audit.py',
        '9D6B4E1694A8C0A2D7F2E1C7B6D108B58B103131DD7C19D45CD08238E4CED759'),
    'bindings': ('tools/fixtures/cm3_lto_runtime_bindings/bindings.py',
        'A8C994427DDE61619AB789D62E198B24DEC0B05EF8D1EE8E1C28BE86536E4C3B'),
}
FORWARD = ('fiber_port_context_init', 'fiber_port_runtime_memory_barrier', 'fiber_port_panic_wait',
    'fiber_port_require_scheduler_configuration_environment', 'fiber_port_runtime_prepare_start',
    'fiber_port_runtime_select_first', 'fiber_port_runtime_start_first', 'fiber_port_runtime_schedule')
REVERSE = ('fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_task_return')
NONCLAIMS = ('Qualification', 'TypedABIProof', 'FullABIProof', 'FullSemanticABIProof',
    'SourceIRProof', 'SourceToIRSemanticProof', 'SourceToMachineSemanticProof',
    'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated', 'FinalRootRelocationProof',
    'InstructionEquivalence', 'PolicyEquivalence', 'FinalReferenceParity', 'CompleteObjectProof',
    'KernelRuntimeProof', 'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'HostedCIQualified',
    'RequiredCellSatisfied', 'ProducerCompilersReexecuted', 'ArchiveExtractionQualified',
    'WeakAliasPrecedenceProven', 'ReferenceBindingsInspected', 'FreshLinksExecuted')


def need(value, message):
    if not value:
        raise ValueError('current-cm3-archive-bindings: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load(name, path, raw):
    result = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    sys.modules[name] = result
    exec(compile(raw, str(path), 'exec'), result.__dict__)
    return result


def require_proof(proof, *, emit_relocs):
    need(type(emit_relocs) is bool and type(proof) is dict
         and proof.get('Status') == 'CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED'
         and proof.get('Scope') == 'NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_RUNTIME_BINDINGS_ONLY'
         and proof.get('Profile') == 'CM3' and proof.get('Mode') == 'O2-lto'
         and proof.get('Linkage') == 'archive' and proof.get('EmitRelocs') is emit_relocs,
         'fixed archive-specific own-machine binding verdict')
    for field in ('RuntimeProviderBindingsValidated', 'FinalLinkContractValidated',
                  'OriginalStartupVectorRelocationsAudited'):
        need(proof.get(field) is True, 'literal binding completion: ' + field)
    counts = dict(MandatoryDefinitionCount=30, AdditionalConsumerCount=3, ForwardProviderCount=8,
        ReverseProviderCount=4, ReverseReferenceCount=5, ReverseBLReferences=4,
        TaskReturnABS32References=1, ColdAnchorReadCount=2, StartupVectorReferenceCount=3,
        OriginalBindingRelocations=10, AppliedBindingRelocations=10 if emit_relocs else 0,
        RequiredCellsSatisfied=0)
    need(all(type(proof.get(key)) is int and proof[key] == value for key, value in counts.items()),
         'literal complete binding counts')
    for field, count in (('ForwardProviders', 8), ('ReverseProviders', 4), ('ReverseReferences', 5),
                         ('ColdAnchorReads', 2), ('StartupVectors', 3), ('AdditionalConsumerOrigins', 3)):
        need(type(proof.get(field)) is list and len(proof[field]) == count
             and all(type(row) is dict and row for row in proof[field]), 'complete binding evidence: ' + field)
    for field, names in (('ForwardProviders', FORWARD), ('ReverseProviders', REVERSE)):
        need(tuple(row.get('Name') for row in proof[field]) == names, 'exact named providers: ' + field)
    link = proof.get('LinkContract')
    need(type(link) is dict and link.get('Status') == 'CM3-LTO-ARCHIVE-LINK-CONTRACT-PASS-NOT-QUALIFIED'
         and link.get('Scope') == 'NATIVE_CM3_O2_LTO_ARCHIVE_FINAL_LINK_CONTRACT_ONLY'
         and link.get('Profile') == 'CM3' and link.get('Mode') == 'O2-lto'
         and link.get('Linkage') == 'archive' and link.get('EmitRelocs') is emit_relocs
         and link.get('FinalLinkContractValidated') is True
         and type(link.get('Symbols')) is dict and len(link['Symbols']) == 26,
         'fresh retained archive-specific link contract')
    need(type(link.get('OriginalPointerRelocations')) is int and link['OriginalPointerRelocations'] == 7
         and type(link.get('AppliedPointerRelocations')) is int
         and link['AppliedPointerRelocations'] == (7 if emit_relocs else 0), 'all pointer-table REL roles')
    need(type(link.get('RequiredCellsSatisfied')) is int and link['RequiredCellsSatisfied'] == 0,
         'nested link contract grants no required-cell credit')
    for field in ('Qualification', 'FullABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof',
                  'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated', 'InstructionEquivalence',
                  'PolicyEquivalence', 'FinalReferenceParity', 'CompleteObjectProof', 'KernelRuntimeProof',
                  'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'RequiredCellSatisfied'):
        need(link.get(field) is False, 'no nested link promotion: ' + field)
    mandatory = proof.get('MandatoryDefinitions')
    need(type(mandatory) is dict and len(mandatory) == 30
         and not set(REVERSE).intersection(link['Symbols'])
         and set(mandatory) == set(link['Symbols']) | set(REVERSE), 'complete definition surface')
    combined = dict(link['Symbols'], **{row['Name']: row for row in proof['ReverseProviders']})
    need(encoded(mandatory) == encoded(combined)
         and all(type(row) is dict and row.get('Name') == name
             and type(row.get('Original')) is dict and row['Original']
             and type(row.get('Final')) is dict and row['Final'] for name, row in mandatory.items()),
         'raw own-machine/final definition records')
    need(all(encoded(row) == encoded(mandatory[row['Name']]) for row in proof['ForwardProviders']),
         'forward records belong to mandatory definitions')
    consumers = proof['AdditionalConsumerOrigins']
    need(tuple(row.get('Name') for row in consumers) == ('fiber_port_scheduler_pick_first_from_start',
        'fiber_port_scheduler_pick_next_from_pendsv', 'fiber_port_init_context_frame')
         and all(type(row.get('Original')) is dict and row['Original'].get('name') == row['Name']
             and type(row.get('Final')) is dict and row['Final'].get('name') == row['Name'] for row in consumers),
         'three actual additional consumer extents')
    for field in ('Qualification', 'TypedABIProof', 'FullABIProof', 'FullSemanticABIProof', 'SourceIRProof',
                  'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated',
                  'InstructionEquivalence', 'PolicyEquivalence', 'FinalReferenceParity', 'CompleteObjectProof',
                  'KernelRuntimeProof', 'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'RequiredCellSatisfied',
                  'AllStartupVectorRelocationsAudited', 'OtherReverseConsumersAudited', 'CallerBodySemanticsProven',
                  'CalleeRegisterPreservationProven', 'ControlFlowOrDominanceProven', 'ArchiveExtraction',
                  'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven'):
        need(proof.get(field) is False, 'no stronger binding claim: ' + field)
    return proof


def select():
    return dict(Status=PASS, Scope=SCOPE, CurrentBindingsContract=CONTRACT, Profile='CM3', Mode='O2-lto',
        Linkage='archive', SourceInventorySha256=SOURCE,
        Cohort='cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default',
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, NativeCommandsExecuted=0,
        MutationControlsExecuted=0, RequiredCellCount=2774, RequiredCellsSatisfied=0)


def require_report(report, *, sealed):
    need(type(report) is dict, 'literal bindings report')
    for field, value in select().items():
        need(type(report.get(field)) is type(value) and report[field] == value, 'exact report field: ' + field)
    need('Error' in report and report['Error'] is None and 'PrimaryError' in report
         and report['PrimaryError'] is None and report.get('ClosingErrors') == [], 'no primary/closing error')
    for field in ('RuntimeProviderBindingsValidated', 'FinalLinkContractValidated', 'ImmutableInputsConsumed',
                  'InputClosureVerified', 'ArchiveAdmissionValidated'):
        need(report.get(field) is True, 'literal report completion: ' + field)
    need(all(report.get(field) is False for field in NONCLAIMS), 'no stronger archive component claims')
    rows = report.get('Links')
    need(type(rows) is list and len(rows) == 2 and [row.get('Kind') for row in rows] == ['ordinary', 'emit-relocs'],
         'two independently inspected own-machine twins')
    for row in rows:
        require_proof(row.get('Proof'), emit_relocs=row['Kind'] == 'emit-relocs')
    need(type(report.get('Twins')) is dict and report['Twins'].get('Identical') is True
         and type(report['Twins'].get('Segments')) is list and report['Twins']['Segments'], 'actual load twins')
    need(type(report.get('ClosingFilesVerified')) is int and report['ClosingFilesVerified'] > 0,
         'nonempty actual input closing')
    if sealed:
        need(report.get('OutputSealVerified') is True, 'intended-byte output seal')


def succeeded(report):
    try:
        require_report(report, sealed=True)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return True


def revoke_failure(witness, recovery, error):
    def force():
        witness.report.update(Status='FAIL', RuntimeProviderBindingsValidated=False, FinalLinkContractValidated=False,
            ArchiveAdmissionValidated=False, InputClosureVerified=False, OutputSealVerified=False, ImmutableInputsConsumed=False)

    def fail(message):
        try:
            witness._fail(message)
        finally:
            force()

    def seal():
        force()
        return witness._seal()

    force()
    facade = SimpleNamespace(report=witness.report, output=witness.output, replay_api=witness.replay_api,
        _fail=fail, _seal=seal)
    try:
        recovery.revoke_failure(facade, error)
    finally:
        force()


def witness_type(modules, sources):
    archive = modules['archive']
    parent = archive.witness_type(modules['legacy'], modules['capture'], modules['replay'], modules['admission'],
                                  extra_sources=sources)

    class Witness(parent):
        def __init__(self, args):
            super().__init__(args)
            self.created_output = False
            admission = self.report
            self.report = dict(select(), Status='FAIL', Error=None, PrimaryError=None, ClosingErrors=[],
                InputClosureVerified=False, OutputSealVerified=False, ImmutableInputsConsumed=False,
                RuntimeProviderBindingsValidated=False, FinalLinkContractValidated=False, ArchiveAdmissionValidated=True,
                CurrentInventory=admission['CurrentInventory'], SourceInventoryReceipt=admission['SourceInventoryReceipt'],
                CurrentCaptureProducer=admission['CurrentCaptureProducer'], Interpreter=admission['Interpreter'],
                NonexecutedGitProvenanceTool=admission['NonexecutedGitProvenanceTool'],
                BootstrapSources=[dict(Path=str(path), Sha256=sha(raw)) for path, raw in sorted(sources.items())],
                CaptureGroups={side: dict(Build=str(group['Root']), ReceiptSha256=group['ReceiptSha256'],
                    ArtifactsSha256=group['ManifestSha256'], CommandsReconstructed=group['CommandsAuthenticated'])
                    for side, group in self.groups.items()})
            self.report.update(dict.fromkeys(NONCLAIMS, False))

        def copy(self, relative, raw):
            need(type(relative) is str and not Path(relative).is_absolute() and '..' not in Path(relative).parts,
                 'safe predetermined copy path')
            target = self.output / relative
            self.declare(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            need(self.watch.read(target, sha(raw)) == raw, 'exact copied bytes')
            return target

        def audit(self):
            loader_path = ROOT / self.base.LOADER
            loader = archive.load('current_archive_bindings_loader', loader_path, self.buffers[loader_path])
            graph = loader.FrozenSources(self.buffers)
            group = self.groups['Native']
            package = group['Seed'].root / 'python/elftools'
            parser = {}
            for path in self.buffers:
                if path.is_relative_to(package):
                    parts = list(path.relative_to(package.parent).with_suffix('').parts)
                    is_package = parts[-1] == '__init__'
                    if is_package:
                        parts.pop()
                    name = '.'.join(parts)
                    need(name not in parser, 'unique captured parser module')
                    parser[name] = path, is_package
            need('elftools' in parser and not any(name == 'elftools' or name.startswith('elftools.')
                 for name in sys.modules), 'initially unimported complete parser source')

            class Finder(importlib.abc.MetaPathFinder):
                def find_spec(inner, fullname, path=None, target=None):
                    if fullname != 'elftools' and not fullname.startswith('elftools.'):
                        return None
                    need(fullname in parser and target is None, 'unknown immutable parser module')
                    source, is_package = parser[fullname]
                    spec = graph.spec(fullname, source)
                    if is_package:
                        spec.submodule_search_locations = [str(source.parent)]
                    return spec

            self.report['Sources'] = [dict(Original=str(path), Sha256=sha(raw),
                Captured=str(self.copy('source-buffers/%04d-%s' % (index, path.name), raw)))
                for index, (path, raw) in enumerate(sorted(self.buffers.items()))]
            snapshots = dict(self.buffers)
            startup = self.api.regular(group['Result']['Sources'][8]['Object'])
            by_kind, binaries = {}, []
            for link in group['Result']['Links']:
                kind = link['Kind']
                final, machine = Path(link['Path']), Path(link['Machine'])
                roles = dict(Machine=machine, Final=final, Disassembly=Path(str(final) + '.dis'),
                    LinkMap=Path(link['Map']), Startup=startup, Attributes=Path(str(final) + '.readelf'),
                    MachineAttributes=Path(str(machine) + '.readelf'))
                need(len(set(roles.values())) == 7 and all(not path.samefile(other)
                     for index, path in enumerate(roles.values()) for other in list(roles.values())[:index]),
                     'seven distinct physical roles per native twin')
                for role, path in roles.items():
                    raw = self._artifact(group, path)
                    value = group['Artifacts'][path.relative_to(group['Root']).as_posix()]
                    key = path.resolve()
                    need(key not in snapshots or snapshots[key] == raw, 'shared immutable input conflict')
                    snapshots[key] = raw
                    binaries.append(dict(Kind=kind, Role=role, Original=str(path), Sha256=value,
                        Captured=str(self.copy('binary-inputs/%s/%s%s' % (kind, role, path.suffix), raw))))
                by_kind[kind] = roles
            need(list(by_kind) == ['ordinary', 'emit-relocs'], 'actual ordered native machine twins')

            def read_bytes(path):
                key = path.resolve()
                need(key in snapshots, 'unknown immutable reader input')
                return snapshots[key]

            def read_text(path, encoding=None, errors=None, newline=None):
                need(newline is None and encoding in (None, 'ascii', 'utf-8') and errors in (None, 'strict'),
                     'exact immutable text decoder')
                return read_bytes(path).decode(encoding or 'utf-8', errors or 'strict')

            previous = list(sys.meta_path)
            try:
                sys.meta_path.insert(0, Finder())
                with graph.active(), patch.object(Path, 'read_bytes', read_bytes), patch.object(Path, 'read_text', read_text):
                    core = graph.load('current_archive_bindings_core', ROOT / self.base.CORE)
                    low_link = graph.load('current_archive_bindings_link_predicates', ROOT / PINS['link'][0])
                    original = graph.load('current_archive_bindings_reference_predicates', ROOT / PINS['bindings'][0])
                    pure = graph.load('current_archive_bindings_inspector', HERE / 'bindings.py')
                    proofs = []
                    for kind, roles in by_kind.items():
                        image = core.FinalImage(roles['Machine'], roles['Final'], roles['Disassembly'],
                            provider_objects={str(roles['Machine']): roles['Machine'], str(startup): startup},
                            link_map=roles['LinkMap'], float_abi='soft')
                        proof = pure.inspect(image, core, low_link, original, read_text(roles['Attributes'], 'ascii'),
                            emit_relocs=kind == 'emit-relocs',
                            machine_attributes_text=read_text(roles['MachineAttributes'], 'ascii'))
                        require_proof(proof, emit_relocs=kind == 'emit-relocs')
                        proofs.append(dict(Kind=kind, Proof=proof))
                    twins = core.compare_load_images(by_kind['ordinary']['Final'], by_kind['emit-relocs']['Final'])
                    self.api.same(twins, group['Result']['TwinLoadImages'], 'fresh native archive load twins')
                self.report.update(Links=proofs, Twins=twins, BinaryInputs=binaries,
                    ExecutedSourceBuffers=graph.executed, ImmutableInputsConsumed=True,
                    RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True)
            finally:
                sys.meta_path[:] = previous

        def _fail(self, message):
            self.report.update(Status='FAIL', Error=self.report.get('Error') or message,
                InputClosureVerified=False, OutputSealVerified=False, ImmutableInputsConsumed=False,
                RuntimeProviderBindingsValidated=False, FinalLinkContractValidated=False, ArchiveAdmissionValidated=False)

        def _seal(self):
            passed = self.report.get('Status') == PASS
            if passed:
                require_report(self.report, sealed=False)
                need(set(self.api.files_under(self.output)) - {'results.json', 'artifacts.json'}
                     == self.expected - {'results.json', 'artifacts.json'}, 'exact predetermined output membership')
            else:
                self._fail(self.report.get('Error') or 'incomplete bindings attempt')
            self.report['OutputSealVerified'] = passed
            self.report['InputHashes'] = {str(path): value for path, value in sorted(self.watch.hashes.items())}
            self.report['InputPhysicalIdentities'] = {str(path): list(value)
                for path, value in sorted(self.outer_watch.identities.items())}
            need(set(self.report['InputHashes']) == set(self.report['InputPhysicalIdentities']),
                 'exact input hash/physical binding coverage')
            receipt = encoded(self.report)
            artifacts = {name: sha(path.read_bytes()) for name, path in self.api.files_under(self.output).items()
                         if name not in ('results.json', 'artifacts.json')}
            artifacts['results.json'] = sha(receipt)
            manifest = encoded(dict(Artifacts=artifacts))
            (self.output / 'results.json').write_bytes(receipt)
            (self.output / 'artifacts.json').write_bytes(manifest)
            need((self.output / 'results.json').read_bytes() == receipt
                 and (self.output / 'artifacts.json').read_bytes() == manifest, 'intended LF result/manifest bytes')
            self.api.same({name: sha(path.read_bytes()) for name, path in self.api.files_under(self.output).items()
                           if name != 'artifacts.json'}, artifacts, 'complete late output hash closure')
            if passed:
                self.close()
                self.api.same({name: sha(path.read_bytes()) for name, path in self.api.files_under(self.output).items()
                               if name != 'artifacts.json'}, artifacts, 'post-closing output membership and bytes')
                need((self.output / 'artifacts.json').read_bytes() == manifest, 'post-closing intended manifest bytes')

        def run(self):
            self.output.mkdir(parents=True, exist_ok=False)
            self.created_output = True
            self.audit()
            self.close()
            self.report.update(Status=PASS, InputClosureVerified=True, ClosingFilesVerified=len(self.watch.hashes))
            self._seal()
            return True

    return Witness


def prepare(args):
    need(not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         'fresh isolated unoptimized -I -S -B interpreter required')
    need(not any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules), 'no inherited ELF parser')
    sources = {}

    def pinned(relative, expected):
        path = ROOT / relative
        raw = path.read_bytes()
        need(sha(raw) == expected, 'authenticated fixed helper: ' + relative)
        need(path not in sources or sources[path] == raw, 'duplicate helper source conflict')
        sources[path] = raw
        return path, raw

    for relative, expected in PINS.values():
        pinned(relative, expected)
    archive = load('current_cm3_archive_bindings_admission', ROOT / PINS['archive'][0], sources[ROOT / PINS['archive'][0]])
    for relative, expected in archive.PINS.values():
        pinned(relative, expected)
    pinned('tools/fixtures/cm3_current_lto_archive/CONTRACT.md', archive.CAPTURE_CONTRACT_SHA)
    pinned('tools/fixtures/cm3_current_lto_archive_replay/CONTRACT.md', ARCHIVE_CONTRACT_SHA)
    for path in (Path(__file__).resolve(), HERE / 'bindings.py', HERE / 'CONTRACT.md'):
        sources[path] = path.read_bytes()
    modules = {name: load('current_archive_bindings_' + name, ROOT / row[0], sources[ROOT / row[0]])
               for name, row in archive.PINS.items()}
    modules['archive'] = archive
    return witness_type(modules, sources)(args), modules


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'reference-build',
                 'reference-receipt-sha256', 'reference-artifacts-sha256', 'inventory',
                 'inventory-receipt-sha256', 'inventory-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    witness, modules = None, None
    with patch('subprocess.Popen', side_effect=AssertionError('archive bindings cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('archive bindings cannot execute shell commands')):
        try:
            witness, modules = prepare(args)
            need(witness.run() is True, 'complete archive bindings attempt required')
            require_report(witness.report, sealed=True)
            print(json.dumps({key: witness.report.get(key) for key in ('Status', 'Scope',
                'NativeCommandsReconstructed', 'ReferenceCommandsReconstructed', 'RuntimeProviderBindingsValidated',
                'InputClosureVerified', 'OutputSealVerified', 'RequiredCellsSatisfied')}, sort_keys=True), flush=True)
        except BaseException as error:
            if witness is not None and witness.created_output:
                try:
                    revoke_failure(witness, modules['failure'], error)
                except BaseException as secondary:
                    print('Failure evidence could not be persisted: ' + type(secondary).__name__ + ': ' + str(secondary), file=sys.stderr)
            print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
