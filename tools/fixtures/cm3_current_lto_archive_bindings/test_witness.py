"""Synthetic report/proof contract controls only; no capture admission or tools."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / 'witness.py'
CASE_ROOT = None
subject = None
PROOF_NONCLAIMS = (
    'Qualification', 'TypedABIProof', 'FullABIProof', 'FullSemanticABIProof', 'SourceIRProof',
    'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated',
    'InstructionEquivalence', 'PolicyEquivalence', 'FinalReferenceParity', 'CompleteObjectProof',
    'KernelRuntimeProof', 'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'RequiredCellSatisfied',
    'AllStartupVectorRelocationsAudited', 'OtherReverseConsumersAudited', 'CallerBodySemanticsProven',
    'CalleeRegisterPreservationProven', 'ControlFlowOrDominanceProven', 'ArchiveExtraction',
    'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven')
LINK_NONCLAIMS = (
    'Qualification', 'FullABIProof', 'SourceIRProof', 'SourceToMachineSemanticProof',
    'OriginalTranslationUnitOwnership', 'CanonicalProtocolValidated', 'InstructionEquivalence',
    'PolicyEquivalence', 'FinalReferenceParity', 'CompleteObjectProof', 'KernelRuntimeProof',
    'CpuExecution', 'BoardExecution', 'GlobalFreezeQualified', 'RequiredCellSatisfied')
REPORT_NONCLAIMS = (
    'Qualification', 'TypedABIProof', 'FullABIProof', 'FullSemanticABIProof', 'SourceIRProof',
    'SourceToIRSemanticProof', 'SourceToMachineSemanticProof', 'OriginalTranslationUnitOwnership',
    'CanonicalProtocolValidated', 'FinalRootRelocationProof', 'InstructionEquivalence', 'PolicyEquivalence',
    'FinalReferenceParity', 'CompleteObjectProof', 'KernelRuntimeProof', 'CpuExecution', 'BoardExecution',
    'GlobalFreezeQualified', 'HostedCIQualified', 'RequiredCellSatisfied', 'ProducerCompilersReexecuted',
    'ArchiveExtractionQualified', 'WeakAliasPrecedenceProven', 'ReferenceBindingsInspected', 'FreshLinksExecuted')


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def load_subject(raw):
    spec = importlib.util.spec_from_file_location('_synthetic_archive_bindings_contract', SUBJECT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(raw, str(SUBJECT), 'exec'), module.__dict__)
    return module


def proof_fixture(emit):
    """Model report shape, never machine instruction or actual provider evidence."""
    def symbol(name):
        return dict(Name=name, Original=dict(name=name, Synthetic=True), Final=dict(name=name, Synthetic=True))

    fixed = {name: symbol(name) for name in (*subject.FORWARD, *('synthetic-%02d' % i for i in range(18)))}
    reverse = [symbol(name) for name in subject.REVERSE]
    link = dict(Status='CM3-LTO-ARCHIVE-LINK-CONTRACT-PASS-NOT-QUALIFIED',
        Scope='NATIVE_CM3_O2_LTO_ARCHIVE_FINAL_LINK_CONTRACT_ONLY', Profile='CM3', Mode='O2-lto',
        Linkage='archive', EmitRelocs=emit, FinalLinkContractValidated=True, Symbols=copy.deepcopy(fixed),
        OriginalPointerRelocations=7, AppliedPointerRelocations=7 if emit else 0, RequiredCellsSatisfied=0)
    link.update(dict.fromkeys(LINK_NONCLAIMS, False))
    proof = dict(Status='CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED',
        Scope='NATIVE_CM3_O2_LTO_ARCHIVE_MERGED_MACHINE_RUNTIME_BINDINGS_ONLY',
        Profile='CM3', Mode='O2-lto', Linkage='archive', EmitRelocs=emit,
        RuntimeProviderBindingsValidated=True, FinalLinkContractValidated=True,
        OriginalStartupVectorRelocationsAudited=True, MandatoryDefinitionCount=30, AdditionalConsumerCount=3,
        ForwardProviderCount=8, ReverseProviderCount=4, ReverseReferenceCount=5, ReverseBLReferences=4,
        TaskReturnABS32References=1, ColdAnchorReadCount=2, StartupVectorReferenceCount=3,
        OriginalBindingRelocations=10, AppliedBindingRelocations=10 if emit else 0, RequiredCellsSatisfied=0,
        LinkContract=link, MandatoryDefinitions=dict(copy.deepcopy(fixed), **{row['Name']: copy.deepcopy(row) for row in reverse}),
        ForwardProviders=[copy.deepcopy(fixed[name]) for name in subject.FORWARD], ReverseProviders=reverse,
        ReverseReferences=[dict(Synthetic=i) for i in range(5)],
        ColdAnchorReads=[dict(Synthetic=i) for i in range(2)], StartupVectors=[dict(Synthetic=i) for i in range(3)],
        AdditionalConsumerOrigins=[symbol(name) for name in ('fiber_port_scheduler_pick_first_from_start',
            'fiber_port_scheduler_pick_next_from_pendsv', 'fiber_port_init_context_frame')])
    proof.update(dict.fromkeys(PROOF_NONCLAIMS, False))
    return proof


def report_fixture():
    report = dict(Status='CURRENT-CM3-LTO-ARCHIVE-RUNTIME-BINDINGS-PASS-NOT-QUALIFIED',
        Scope='NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_RUNTIME_BINDINGS_ONLY',
        CurrentBindingsContract='CURRENT_E9_CM3_O2_LTO_ARCHIVE_RUNTIME_BINDINGS_V1',
        Profile='CM3', Mode='O2-lto', Linkage='archive',
        SourceInventorySha256='69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313',
        Cohort='cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default',
        NativeCommandsReconstructed=66, ReferenceCommandsReconstructed=41, NativeCommandsExecuted=0,
        MutationControlsExecuted=0, RequiredCellCount=2774, RequiredCellsSatisfied=0,
        Error=None, PrimaryError=None, ClosingErrors=[], RuntimeProviderBindingsValidated=True,
        FinalLinkContractValidated=True, ImmutableInputsConsumed=True, InputClosureVerified=True,
        ArchiveAdmissionValidated=True, OutputSealVerified=True, ClosingFilesVerified=1,
        Links=[dict(Kind='ordinary', Proof=proof_fixture(False)), dict(Kind='emit-relocs', Proof=proof_fixture(True))],
        Twins=dict(Identical=True, Segments=[dict(Synthetic=True)]))
    report.update(dict.fromkeys(REPORT_NONCLAIMS, False))
    return report


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.directory = CASE_ROOT / self._testMethodName
        self.directory.mkdir()
        (self.directory / 'positive-proof.json').write_bytes(encoded(proof_fixture(True)))
        (self.directory / 'positive-report.json').write_bytes(encoded(report_fixture()))

    def reject_proof(self, proof, emit=True):
        with self.assertRaises((ValueError, KeyError, TypeError, AttributeError)):
            subject.require_proof(proof, emit_relocs=emit)

    def test_valid_ordinary_emit_proofs_are_nonmutating(self):
        for emit in (False, True):
            proof = proof_fixture(emit)
            before = encoded(proof)
            self.assertIs(subject.require_proof(proof, emit_relocs=emit), proof)
            self.assertEqual(encoded(proof), before)
        for emit in (0, 1, None, 'true'):
            with self.subTest(emit=emit):
                self.reject_proof(proof_fixture(True), emit)

    def test_proof_routes_literal_counts_and_completion_flags(self):
        good = proof_fixture(True)
        for field, bad in (('Status', 'PASS'), ('Scope', 'direct'), ('Profile', 'CM4'),
                           ('Mode', 'Os-lto'), ('Linkage', 'direct'), ('EmitRelocs', 1)):
            with self.subTest(field=field):
                self.reject_proof(dict(good, **{field: bad}))
        counts = ('MandatoryDefinitionCount', 'AdditionalConsumerCount', 'ForwardProviderCount',
            'ReverseProviderCount', 'ReverseReferenceCount', 'ReverseBLReferences', 'TaskReturnABS32References',
            'ColdAnchorReadCount', 'StartupVectorReferenceCount', 'OriginalBindingRelocations',
            'AppliedBindingRelocations', 'RequiredCellsSatisfied')
        for field in counts:
            for bad in (True, False, float(good[field]), str(good[field]), None, good[field] + 1):
                with self.subTest(field=field, value=bad):
                    self.reject_proof(dict(good, **{field: bad}))
        for field in ('RuntimeProviderBindingsValidated', 'FinalLinkContractValidated', 'OriginalStartupVectorRelocationsAudited'):
            for bad in (1, False, None):
                with self.subTest(field=field, value=bad):
                    self.reject_proof(dict(good, **{field: bad}))
        self.reject_proof(proof_fixture(False), True)

    def test_proof_provider_closure_and_raw_records(self):
        for field in ('ForwardProviders', 'ReverseProviders', 'ReverseReferences', 'ColdAnchorReads',
                      'StartupVectors', 'AdditionalConsumerOrigins'):
            for bad in ([], (), [{}], None):
                with self.subTest(field=field, value=bad):
                    self.reject_proof(dict(proof_fixture(True), **{field: bad}))
        for field in ('ForwardProviders', 'ReverseProviders'):
            bad = proof_fixture(True)
            bad[field][0]['Name'] = 'foreign-provider'
            self.reject_proof(bad)
        for field in ('Original', 'Final'):
            bad = proof_fixture(True)
            bad['MandatoryDefinitions'][subject.FORWARD[0]][field] = {}
            self.reject_proof(bad)
        bad = proof_fixture(True)
        bad['ForwardProviders'][0]['Final']['Synthetic'] = False
        self.reject_proof(bad)
        bad = proof_fixture(True)
        del bad['MandatoryDefinitions'][subject.REVERSE[0]]
        self.reject_proof(bad)
        bad = proof_fixture(True)
        bad['LinkContract']['Symbols'][subject.REVERSE[0]] = bad['ReverseProviders'][0]
        self.reject_proof(bad)
        bad = proof_fixture(True)
        bad['AdditionalConsumerOrigins'][0]['Original']['name'] = 'foreign-consumer'
        self.reject_proof(bad)

    def test_proof_rejects_every_limited_semantic_nonclaim(self):
        for field in PROOF_NONCLAIMS:
            for bad in (True, 0, None, 'false'):
                with self.subTest(field=field, value=bad):
                    self.reject_proof(dict(proof_fixture(True), **{field: bad}))
            bad = proof_fixture(True)
            del bad[field]
            self.reject_proof(bad)

    def test_nested_link_scopes_counts_and_nonclaims(self):
        mutations = [('Status', 'CM3-LTO-DIRECT-LINK-CONTRACT-PASS-NOT-QUALIFIED'),
            ('Scope', 'NATIVE_CM3_O2_LTO_DIRECT_FINAL_LINK_CONTRACT_ONLY'), ('Profile', 'CM4'),
            ('Mode', 'Os-lto'), ('Linkage', 'direct'), ('EmitRelocs', 1), ('FinalLinkContractValidated', 1),
            ('OriginalPointerRelocations', 7.0), ('AppliedPointerRelocations', 7.0),
            ('RequiredCellsSatisfied', False), ('RequiredCellsSatisfied', 1)]
        mutations += [(field, bad) for field in LINK_NONCLAIMS for bad in (True, 0, None)]
        for field, bad in mutations:
            with self.subTest(field=field, value=bad):
                proof = proof_fixture(True)
                proof['LinkContract'][field] = bad
                self.reject_proof(proof)
        for field in LINK_NONCLAIMS:
            proof = proof_fixture(True)
            del proof['LinkContract'][field]
            self.reject_proof(proof)
        proof = proof_fixture(False)
        proof['LinkContract']['AppliedPointerRelocations'] = 7
        self.reject_proof(proof, False)

    def test_report_exact_types_nonclaims_and_errors(self):
        good = report_fixture()
        self.assertTrue(subject.succeeded(good))
        before = encoded(good)
        subject.require_report(good, sealed=True)
        self.assertEqual(encoded(good), before)
        counts = ('NativeCommandsReconstructed', 'ReferenceCommandsReconstructed', 'NativeCommandsExecuted',
            'MutationControlsExecuted', 'RequiredCellCount', 'RequiredCellsSatisfied', 'ClosingFilesVerified')
        for field in counts:
            for bad in (True, False, float(good[field]), str(good[field]), None):
                with self.subTest(field=field, value=bad):
                    self.assertFalse(subject.succeeded(dict(good, **{field: bad})))
        for field in REPORT_NONCLAIMS:
            for bad in (True, 0, None):
                with self.subTest(field=field, value=bad):
                    self.assertFalse(subject.succeeded(dict(good, **{field: bad})))
        for field, bad in (('Status', 'PASS'), ('Scope', 'direct'), ('Mode', 'Os-lto'), ('Linkage', 'direct'),
                           ('Error', 'failure'), ('PrimaryError', 'earlier'), ('ClosingErrors', ['late']),
                           ('NativeCommandsReconstructed', 57), ('ReferenceCommandsReconstructed', 0)):
            self.assertFalse(subject.succeeded(dict(good, **{field: bad})))

    def test_report_requires_ordered_full_twins_and_literal_closure(self):
        for bad in (None, {}, [], 'PASS'):
            self.assertFalse(subject.succeeded(bad))
        for field in ('RuntimeProviderBindingsValidated', 'FinalLinkContractValidated', 'ImmutableInputsConsumed',
                      'InputClosureVerified', 'ArchiveAdmissionValidated', 'OutputSealVerified'):
            for bad in (1, False, None):
                self.assertFalse(subject.succeeded(dict(report_fixture(), **{field: bad})))
        for rows in ([], list(reversed(report_fixture()['Links'])), [report_fixture()['Links'][0]] * 2):
            self.assertFalse(subject.succeeded(dict(report_fixture(), Links=rows)))
        for twins in ({}, dict(Identical=1, Segments=[{}]), dict(Identical=True, Segments=[])):
            self.assertFalse(subject.succeeded(dict(report_fixture(), Twins=twins)))
        report = report_fixture()
        report['Links'][0]['Proof']['LinkContract']['Qualification'] = True
        self.assertFalse(subject.succeeded(report))

    def test_unsealed_report_does_not_claim_successful_seal(self):
        report = report_fixture()
        report['OutputSealVerified'] = False
        subject.require_report(report, sealed=False)
        self.assertFalse(subject.succeeded(report))
        report['Links'][1]['Proof']['AppliedBindingRelocations'] = 0
        with self.assertRaises(ValueError):
            subject.require_report(report, sealed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    if output.exists() or output.is_relative_to(ROOT) or ROOT.is_relative_to(output):
        parser.error('fresh external retained output required')
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error('fresh unoptimized -I -S -B interpreter required')
    output.mkdir(parents=True, exist_ok=False)
    global CASE_ROOT, subject
    CASE_ROOT = output / 'cases'
    CASE_ROOT.mkdir()
    paths = sorted(path for path in HERE.iterdir() if path.is_file() and path.suffix in ('.py', '.md'))
    buffers = {path: path.read_bytes() for path in paths}
    sources = []
    for path, raw in buffers.items():
        target = output / 'source-buffers' / path.name
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(raw)
        sources.append(dict(Original=str(path), Captured=target.relative_to(output).as_posix(),
                            Sha256=sha(raw), Size=len(raw)))
    log = io.StringIO()
    with patch('subprocess.Popen', side_effect=AssertionError('synthetic contract tests cannot execute processes')), \
            patch('os.system', side_effect=AssertionError('synthetic contract tests cannot execute shell commands')), \
            redirect_stdout(log), redirect_stderr(log):
        subject = load_subject(buffers[SUBJECT])
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ContractTests)
        if suite.countTestCases() != 8:
            raise ValueError('exact eight-method bounded contract suite required')
        result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    (output / 'tests.log').write_text(log.getvalue(), encoding='utf-8', newline='\n')

    def inventory():
        files = {}
        for path in sorted(output.rglob('*')):
            if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('retained fixture reparse/symlink forbidden')
            if path.is_file() and path.name not in ('results.json', 'fixture-manifest.json'):
                raw = path.read_bytes()
                files[path.relative_to(output).as_posix()] = dict(Size=len(raw), Sha256=sha(raw))
        return files

    initial = inventory()
    closing_sources = {str(path): sha(path.read_bytes()) for path in buffers}
    copied = all((output / row['Captured']).read_bytes() == buffers[Path(row['Original'])] for row in sources)
    source_closed = all(closing_sources[str(path)] == sha(raw) for path, raw in buffers.items())
    fixture_closed = initial == inventory()
    complete = (result.wasSuccessful() and result.testsRun == 8 and not result.skipped and
                not result.expectedFailures and not result.unexpectedSuccesses and copied and source_closed and fixture_closed)
    report = dict(Status='PASS' if complete else 'FAIL', Tests=result.testsRun, Failures=len(result.failures),
        Errors=len(result.errors), Skipped=len(result.skipped), Scope='SYNTHETIC_ARCHIVE_BINDINGS_REPORT_PROOF_CONTRACTS_ONLY',
        SourceBuffers=sources, ClosingSourceHashes=closing_sources, SourceCopiesVerified=copied,
        SourceClosureVerified=source_closed, FixtureClosureVerified=fixture_closed, AccountingVerified=complete,
        FixtureInventorySha256=sha(encoded(initial)), FixturesRetained=True,
        Admission=False, ActualCaptureRead=False, ActualELFTested=False, CompilerInvocations=0,
        CpuExecution=False, BoardExecution=False, Qualification=False, RequiredCellsSatisfied=0,
        FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    receipt = encoded(report)
    (output / 'results.json').write_bytes(receipt)
    manifest = encoded(dict(Scope='RETAINED_SYNTHETIC_HOST_BYTES_ONLY', SourceBuffers=sources,
        Artifacts=dict(initial, **{'results.json': dict(Size=len(receipt), Sha256=sha(receipt))})))
    (output / 'fixture-manifest.json').write_bytes(manifest)
    if (initial != inventory() or (output / 'results.json').read_bytes() != receipt
            or (output / 'fixture-manifest.json').read_bytes() != manifest
            or any(path.read_bytes() != raw for path, raw in buffers.items())):
        raise ValueError('post-accounting retained artifact/source closing failed')
    print(json.dumps(dict(Status=report['Status'], Receipt=str(output / 'results.json'), Sha256=sha(receipt),
                         ManifestSha256=sha(manifest)), sort_keys=True), flush=True)
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
