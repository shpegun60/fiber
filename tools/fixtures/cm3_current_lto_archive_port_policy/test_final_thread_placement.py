"""Retained pure-host three-function placement tests; metadata is synthetic."""
import argparse
import builtins
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
INPUTS = {}
EVENTS = []
subject = None
THREAD = ('ctxrt_v1_current', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context')
PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
PROTECTED = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open',
    'fiber_panic')
FIELDS = ('Name', 'Provider', 'Original', 'Final', 'Size', 'SymbolOffset', 'Entry',
    'InputSection', 'InputSectionIndex', 'OutputSectionIndex', 'OutputSectionOffset', 'SectionAddress', 'SectionSize')
NONCLAIMS = ('InputAuthenticationProof', 'ElfReaderExecuted', 'SourceToMachineSemanticProof',
    'AttributeEffectsProven', 'WholeCellSatisfied', 'RequiredCellSatisfied',
    'GlobalFreezeQualified', 'BoardExecution', 'CpuExecution')
SECTION = '.text.fiber_runtime_thread_functions'
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_THREE_THREAD_FUNCTION_PLACEMENT_JOIN_ONLY'


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def inject(name, path, raw):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__dict__['__executed_source_bytes__'] = raw
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def fixture():
    hashes = {path: sha(('synthetic source ' + path).encode('ascii')) for path in PATHS}
    declarations = {name: PATHS[3] for name in PROTECTED[1:6]}
    declarations.update({name: PATHS[4] for name in (PROTECTED[0],) + PROTECTED[7:10]})
    declarations.update({name: PATHS[5] for name in (PROTECTED[6],) + PROTECTED[10:13]})
    declarations[PROTECTED[-1]] = PATHS[6]
    definitions = {name: PATHS[0] for name in PROTECTED[:6]}
    definitions.update({name: PATHS[1] for name in PROTECTED[6:13]})
    definitions[PROTECTED[-1]] = PATHS[2]
    records = []
    for name in PROTECTED:
        for site, paths in (('Declaration', declarations), ('Definition', definitions)):
            path = paths[name]
            records.append(dict(Name=name, Site=site, Path=path, SourceSha256=hashes[path],
                AnchorSha256=sha(('synthetic anchor ' + name + '/' + site).encode('ascii'))))
    facts = dict(Status='PASS', SourceFactsOnly=True, TextualCommonSourcePredicatesValidated=True,
        SourceAnnotationsValidated=True, Scope='CM3_CURRENT_LTO_ARCHIVE_PORT_POLICY_SOURCE_PREDICATES_ONLY',
        SourcePaths=list(PATHS), ProtectedFunctions=list(PROTECTED), ThreadAnnotatedFunctions=list(THREAD),
        SourceHashes=hashes, RequiredCellsSatisfied=0, SourceAnnotations=dict(ProtectedDefinitions=14,
            ProtectedDeclarations=14, GeneratedEffectsValidated=False, RequiredCellCount=0, Records=records))
    image = dict(MachineSha256='A' * 64, FinalSha256='B' * 64, LinkMapSha256='C' * 64)
    base = dict(Profile='CM3', Mode='O2-lto', Linkage='archive', EmitRelocs=True, RequiredCellsSatisfied=0, **image)
    binding = dict(base, RuntimeProviderBindingsValidated=True, MachineProvider='synthetic-own-machine',
        MandatoryDefinitions={}, LinkContract=dict(Symbols={}, FinalLinkContractValidated=True, LinkMapSha256=image['LinkMapSha256']))
    slot = dict(base, SlotIsolationValidated=True, CommonBodies=[])
    for index, (name, offset, size) in enumerate(zip(THREAD, (0, 16, 40), (8, 12, 16))):
        def symbol(value, section, identity):
            return dict(name=name, value=value | 1, size=size, kind='STT_FUNC', binding='STB_GLOBAL',
                        section=section, visibility='STV_DEFAULT', index=identity)
        origin = dict(Name=name, Provider=binding['MachineProvider'], InputSection=SECTION,
            InputSectionIndex=5, OutputSectionIndex=2, SectionAddress=0x08001000, SectionSize=96,
            SymbolOffset=offset, Entry=0x08001000 + offset, OutputSectionOffset=0x1000 + offset, Size=size,
            Original=symbol(offset, 5, index + 10), Final=symbol(0x08001000 + offset, 2, index + 30))
        if index < 2:
            origin.update(OutputSection='.text', GeneratedMachineOriginBound=True, StartupOriginBound=False)
            binding['MandatoryDefinitions'][name] = origin
            binding['LinkContract']['Symbols'][name] = copy.deepcopy(origin)
        else:
            slot['CommonBodies'].append(dict(Name=name, CompleteBodyValidated=True, Origin=origin))
    for index in range(28): binding['MandatoryDefinitions']['synthetic-definition-%02d' % index] = dict(Synthetic=True)
    for index in range(24): binding['LinkContract']['Symbols']['synthetic-symbol-%02d' % index] = dict(Synthetic=True)
    for name in ('fiber_internal_runtime_context_configuration_is_open', 'fiber_internal_runtime_select_scheduler_candidate',
                 'fiber_internal_runtime_publish_current_context', 'fiber_internal_runtime_require_current_context', 'ctxrt_v1_set_dispatcher'):
        slot['CommonBodies'].append(dict(Name=name, CompleteBodyValidated=True, Origin=dict(Name=name)))
    return SimpleNamespace(facts=facts, binding=binding, slot=slot)


def origin(item, index):
    return item.binding['MandatoryDefinitions'][THREAD[index]] if index < 2 else item.slot['CommonBodies'][0]['Origin']


def relink(item):
    for name in THREAD[:2]:
        item.binding['LinkContract']['Symbols'][name] = copy.deepcopy(item.binding['MandatoryDefinitions'][name])


def place(row, offset, *, address=0x08001000, output_base=0x08000000, size=None, extent=96):
    if size is not None: row['Size'] = size
    row.update(SymbolOffset=offset, Entry=address + offset, OutputSectionOffset=address + offset - output_base,
               SectionAddress=address, SectionSize=extent)
    row['Original'].update(value=offset | 1, size=row['Size'])
    row['Final'].update(value=row['Entry'] | 1, size=row['Size'])


def inspect(item):
    return subject.inspect(item.facts, item.binding, item.slot)


class Tests(unittest.TestCase):
    def reject(self, item, label, pattern='.'):
        before = copy.deepcopy((item.facts, item.binding, item.slot))
        with self.assertRaisesRegex(ValueError, pattern) as raised: inspect(item)
        self.assertEqual((item.facts, item.binding, item.slot), before)
        EVENTS.append(dict(Test=self._testMethodName, Case=label, Rejection=str(raised.exception)))

    def test_exact_source_buffer_and_independent_fixed_catalogs(self):
        self.assertEqual(subject.__executed_source_bytes__, INPUTS[HERE / 'final_thread_placement.py'])
        self.assertEqual(subject.THREAD, THREAD)
        self.assertEqual(subject.SOURCE_PATHS, PATHS)
        self.assertEqual(subject.PROTECTED, PROTECTED)
        self.assertEqual(subject.ORIGIN_FIELDS, FIELDS)
        self.assertEqual(subject.NONCLAIMS, NONCLAIMS)
        self.assertEqual(subject.SECTION, SECTION)
        self.assertEqual(subject.SCOPE, SCOPE)

    def test_positive_ordered_detached_origins_six_anchors_and_bounded_claims(self):
        item = fixture()
        before = copy.deepcopy((item.facts, item.binding, item.slot))
        result = inspect(item)
        self.assertEqual(set(result), set(NONCLAIMS) | {'Scope', 'ThreadPlacementJoined', 'Origins',
            'SourceAnnotationAnchors', 'MachineSha256', 'FinalSha256', 'LinkMapSha256', 'RequiredCellsSatisfied'})
        self.assertEqual(result['Scope'], SCOPE)
        self.assertIs(result['ThreadPlacementJoined'], True)
        self.assertEqual([row['Name'] for row in result['Origins']], list(THREAD))
        self.assertEqual([(row['Name'], row['Site']) for row in result['SourceAnnotationAnchors']],
            [(name, site) for name in THREAD for site in ('Declaration', 'Definition')])
        self.assertEqual(result['Origins'], [origin(item, index) for index in range(3)])
        for field in NONCLAIMS: self.assertIs(result[field], False)
        self.assertIs(type(result['RequiredCellsSatisfied']), int)
        self.assertEqual(result['RequiredCellsSatisfied'], 0)
        for field in ('MachineSha256', 'FinalSha256', 'LinkMapSha256'):
            self.assertEqual(result[field], item.binding[field])
        self.assertEqual((item.facts, item.binding, item.slot), before)
        result['Origins'][0]['Original']['value'] = 999
        result['SourceAnnotationAnchors'][0]['AnchorSha256'] = '0' * 64
        self.assertEqual((item.facts, item.binding, item.slot), before)
        self.assertNotIn('OutputSection', result['Origins'][2])
        self.assertNotIn('GeneratedMachineOriginBound', result['Origins'][2])

    def test_positive_sizes_addresses_section_end_and_adjacent_functions_are_not_frozen(self):
        for address, base in ((0x2000, 0x1000), (0xFFFFFF80, 0xFFFFFF00)):
            item = fixture()
            for index, (offset, size) in enumerate(((0, 2), (2, 6), (8, 20))):
                place(origin(item, index), offset, address=address, output_base=base, size=size, extent=128)
            relink(item)
            result = inspect(item)
            self.assertEqual([row['Size'] for row in result['Origins']], [2, 6, 20])

    def test_source_facts_literal_flags_catalogs_and_hashes(self):
        for field, value in (('Status', 'OLD-PASS'), ('SourceFactsOnly', 1),
                ('TextualCommonSourcePredicatesValidated', 1), ('SourceAnnotationsValidated', False), ('Scope', 'ELF_PROOF')):
            item = fixture(); item.facts[field] = value; self.reject(item, field)
        for field in ('SourcePaths', 'ProtectedFunctions', 'ThreadAnnotatedFunctions'):
            for label in ('reordered', 'short', 'tuple'):
                item = fixture()
                if label == 'reordered': item.facts[field].reverse()
                elif label == 'short': item.facts[field].pop()
                else: item.facts[field] = tuple(item.facts[field])
                self.reject(item, field + '/' + label)
        for label in ('missing', 'extra', 'lowercase', 'short', 'bool'):
            item = fixture()
            hashes = item.facts['SourceHashes']
            if label == 'missing': hashes.pop(PATHS[0])
            elif label == 'extra': hashes['foreign.c'] = 'A' * 64
            else: hashes[PATHS[0]] = {'lowercase': 'a' * 64, 'short': 'A' * 63, 'bool': True}[label]
            self.reject(item, 'source hashes/' + label)

    def test_all_annotation_anchors_exact_identity_source_hash_order_and_schema(self):
        for index in range(28):
            for field, value in (('Name', 'foreign'), ('Site', 'Other'), ('Path', 'foreign.c'),
                                 ('SourceSha256', '0' * 64), ('AnchorSha256', 'a' * 64)):
                item = fixture(); item.facts['SourceAnnotations']['Records'][index][field] = value
                self.reject(item, '%d/%s' % (index, field))
        for label in ('missing', 'extra', 'reordered', 'tuple', 'row-extra', 'row-missing'):
            item = fixture(); rows = item.facts['SourceAnnotations']['Records']
            if label == 'missing': rows.pop()
            elif label == 'extra': rows.append(copy.deepcopy(rows[0]))
            elif label == 'reordered': rows[0], rows[1] = rows[1], rows[0]
            elif label == 'tuple': item.facts['SourceAnnotations']['Records'] = tuple(rows)
            elif label == 'row-extra': rows[0]['Unknown'] = True
            else: rows[0].pop('AnchorSha256')
            self.reject(item, label)

    def test_annotation_counts_schema_and_zero_credit_type_boundaries(self):
        for field, value in (('ProtectedDefinitions', 14.0), ('ProtectedDefinitions', 13),
                ('ProtectedDeclarations', 14.0), ('ProtectedDeclarations', 15),
                ('GeneratedEffectsValidated', 0), ('GeneratedEffectsValidated', True),
                ('RequiredCellCount', False), ('RequiredCellCount', 1)):
            item = fixture(); item.facts['SourceAnnotations'][field] = value; self.reject(item, field + '=' + repr(value))
        item = fixture(); item.facts['SourceAnnotations']['Unknown'] = False; self.reject(item, 'annotation extra field')
        for side in ('facts', 'binding', 'slot'):
            for value in (False, True, 0.0, '0', 1):
                item = fixture(); getattr(item, side)['RequiredCellsSatisfied'] = value
                self.reject(item, side + '/credit=' + repr(value))

    def test_binding_slot_profile_phases_and_same_image_hashes(self):
        for side, phase in (('binding', 'RuntimeProviderBindingsValidated'), ('slot', 'SlotIsolationValidated')):
            for field, value in ((phase, 1), (phase, False), ('EmitRelocs', 1), ('EmitRelocs', False),
                    ('Profile', 'CM55'), ('Mode', 'O3'), ('Linkage', 'direct')):
                item = fixture(); getattr(item, side)[field] = value; self.reject(item, side + '/' + field)
            for field in ('MachineSha256', 'FinalSha256', 'LinkMapSha256'):
                for value in ('0' * 64, 'a' * 64, True):
                    item = fixture(); getattr(item, side)[field] = value; self.reject(item, side + '/' + field)
        item = fixture(); item.binding['LinkContract']['LinkMapSha256'] = '0' * 64; self.reject(item, 'link contract map')

    def test_complete_catalogs_origin_schema_and_type_exact_link_identity(self):
        for label in ('mandatory-count', 'symbol-count', 'link-phase', 'body-count', 'body-first-name',
                      'body-complete-int', 'provider-empty', 'provider-type'):
            item = fixture()
            if label == 'mandatory-count': item.binding['MandatoryDefinitions'].pop('synthetic-definition-00')
            elif label == 'symbol-count': item.binding['LinkContract']['Symbols'].pop('synthetic-symbol-00')
            elif label == 'link-phase': item.binding['LinkContract']['FinalLinkContractValidated'] = 1
            elif label == 'body-count': item.slot['CommonBodies'].pop()
            elif label == 'body-first-name': item.slot['CommonBodies'][0]['Name'] = 'other loader'
            elif label == 'body-complete-int': item.slot['CommonBodies'][0]['CompleteBodyValidated'] = 1
            elif label == 'provider-empty': item.binding['MachineProvider'] = ''
            else: item.binding['MachineProvider'] = True
            self.reject(item, label)
        for index in range(3):
            for label in ('missing', 'extra', 'wrong-name', 'wrong-provider', 'wrong-input'):
                item = fixture(); row = origin(item, index)
                if label == 'missing': row.pop('Size')
                elif label == 'extra': row['Unknown'] = True
                elif label == 'wrong-name': row['Name'] = 'foreign'
                elif label == 'wrong-provider': row['Provider'] = 'startup'
                else: row['InputSection'] = '.text.other'
                relink(item); self.reject(item, '%d/%s' % (index, label))
        for index in (0, 1):
            for field, value in (('OutputSection', '.thread'), ('GeneratedMachineOriginBound', 1), ('StartupOriginBound', 0)):
                item = fixture(); origin(item, index)[field] = value; relink(item); self.reject(item, str(index) + '/' + field)
            item = fixture(); item.binding['LinkContract']['Symbols'][THREAD[index]]['Original']['value'] = True
            self.reject(item, 'mandatory/link nested type identity/' + str(index))

    def test_raw_symbols_exact_schema_kind_binding_visibility_thumb_and_integer_types(self):
        for index in range(3):
            for site in ('Original', 'Final'):
                for field, value in (('name', 'other'), ('kind', 'STT_OBJECT'), ('binding', 'STB_LOCAL'),
                        ('visibility', 'STV_HIDDEN'), ('value', True), ('value', 0), ('size', 8.0),
                        ('section', True), ('index', False), ('index', 0), ('index', 1 << 32)):
                    item = fixture(); origin(item, index)[site][field] = value; relink(item)
                    self.reject(item, '%d/%s/%s=%r' % (index, site, field, value))
                for label in ('schema-extra', 'schema-missing', 'even-thumb', 'size-mismatch', 'section-mismatch'):
                    item = fixture(); symbol = origin(item, index)[site]
                    if label == 'schema-extra': symbol['Unknown'] = 1
                    elif label == 'schema-missing': symbol.pop('index')
                    elif label == 'even-thumb': symbol['value'] &= ~1
                    elif label == 'size-mismatch': symbol['size'] += 2
                    else: symbol['section'] += 1
                    relink(item); self.reject(item, '%d/%s/%s' % (index, site, label))

    def test_origin_literal_uint_alignment_containment_and_arithmetic(self):
        fields = ('Size', 'SymbolOffset', 'Entry', 'InputSectionIndex', 'OutputSectionIndex',
                  'OutputSectionOffset', 'SectionAddress', 'SectionSize')
        for field in fields:
            for value in (True, False, -1, 1.0, '1', 1 << 32):
                item = fixture(); origin(item, 0)[field] = value; relink(item)
                self.reject(item, field + '=' + repr(value))
        for label in ('zero-size', 'zero-section', 'odd-size', 'odd-offset', 'odd-entry', 'odd-output',
                      'odd-address', 'odd-extent', 'outside-section', 'overflow-section', 'entry-arithmetic', 'negative-output-base'):
            item = fixture(); row = origin(item, 0)
            if label == 'zero-size': row['Size'] = 0
            elif label == 'zero-section': row['SectionSize'] = 0
            elif label == 'odd-size': place(row, 0, size=7)
            elif label == 'odd-offset': place(row, 1)
            elif label == 'odd-entry': row['Entry'] += 1
            elif label == 'odd-output': row['OutputSectionOffset'] += 1
            elif label == 'odd-address': place(row, 0, address=0x08001001)
            elif label == 'odd-extent': row['SectionSize'] = 95
            elif label == 'outside-section': place(row, 92)
            elif label == 'overflow-section': place(row, 0, address=0xFFFFFFF0, output_base=0xFFFFFF00)
            elif label == 'entry-arithmetic': row['Entry'] += 2; row['Final']['value'] = row['Entry'] | 1
            else: row['OutputSectionOffset'] = row['Entry'] + 2
            relink(item); self.reject(item, label)

    def test_shared_full_section_nonoverlap_and_distinct_symbol_identities(self):
        for label in ('input-index', 'output-index', 'address', 'extent', 'output-base', 'overlap',
                      'same-original-index', 'same-final-index'):
            item = fixture(); row = origin(item, 2)
            if label == 'input-index': row['InputSectionIndex'] += 1; row['Original']['section'] += 1
            elif label == 'output-index': row['OutputSectionIndex'] += 1; row['Final']['section'] += 1
            elif label == 'address': place(row, 40, address=row['SectionAddress'] + 2)
            elif label == 'extent': row['SectionSize'] += 2
            elif label == 'output-base': row['OutputSectionOffset'] += 2
            elif label == 'overlap': place(row, 4)
            elif label == 'same-original-index': row['Original']['index'] = origin(item, 0)['Original']['index']
            else: row['Final']['index'] = origin(item, 0)['Final']['index']
            self.reject(item, label)

    def test_pure_inspection_opens_no_files_and_never_mutates_rejected_inputs(self):
        item = fixture()
        with patch.object(Path, 'read_bytes', side_effect=AssertionError('no source reads')), \
                patch.object(Path, 'read_text', side_effect=AssertionError('no text reads')), \
                patch.object(builtins, 'open', side_effect=AssertionError('no filesystem reads')):
            self.assertIs(inspect(item)['ThreadPlacementJoined'], True)
            item.slot['FinalSha256'] = '0' * 64
            self.reject(item, 'pure rejection', 'same image/FinalSha256')


def main(argv=None):
    global INPUTS, subject
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--output-dir', required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('fresh unoptimized -I -S -B interpreter required')
    if any(name == 'elftools' or name.startswith('elftools.') for name in sys.modules): raise ValueError('no ELF parsers')
    own = globals().get('__executed_source_bytes__')
    if type(own) is not bytes or not own or Path(__file__).read_bytes() != own: raise ValueError('exact host bootstrap bytes required')
    output = Path(args.output_dir).resolve()
    if output.exists(): raise ValueError('fresh host output required')
    output.mkdir(parents=True, exist_ok=False)
    INPUTS = {Path(__file__).resolve(): own}
    for name in ('final_thread_placement.py', 'FINAL_THREAD_PLACEMENT_CONTRACT.md'):
        INPUTS[HERE / name] = (HERE / name).read_bytes()
    subject = inject('thread_placement_host_subject', HERE / 'final_thread_placement.py', INPUTS[HERE / 'final_thread_placement.py'])
    intended, captured = {}, []
    def put(name, raw):
        target = output / name; target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
        intended[name] = sha(raw)
    for index, (path, raw) in enumerate(sorted(INPUTS.items())):
        name = 'sources/%02d-%s' % (index, path.name); put(name, raw)
        captured.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
    stream = io.StringIO()
    imported = builtins.__import__
    def host_import(name, *args, **kwargs):
        if name == 'elftools' or name.startswith('elftools.'): raise AssertionError('no ELF parser')
        return imported(name, *args, **kwargs)
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream), \
            patch('subprocess.Popen', side_effect=AssertionError('no native processes')), \
            patch('os.system', side_effect=AssertionError('no shell execution')), patch.object(builtins, '__import__', host_import):
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    put('unittest.log', stream.getvalue().encode('utf-8'))
    put('diagnostics.json', encoded(dict(Events=EVENTS)))
    closing = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw: closing.append(str(path) + ': source drift')
        except OSError as error: closing.append(str(path) + ': ' + str(error))
    report = dict(Status='PASS' if result.wasSuccessful() and not closing else 'FAIL',
        Scope='PURE_HOST_SYNTHETIC_THREE_THREAD_FUNCTION_PLACEMENT_ONLY', TestsRun=result.testsRun,
        Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
        ExpectedFailures=len(result.expectedFailures), UnexpectedSuccesses=len(result.unexpectedSuccesses),
        DiagnosticEvents=len(EVENTS), SourceClosureVerified=not closing, ClosingErrors=closing,
        CapturedSources=captured, RuntimeSourceExecution='COMPILE_EXACT_INJECTED_BUFFER',
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv)), NativeCommandsExecuted=0,
        RequiredCellsSatisfied=0, ActualCaptureInspected=False, RealELFParsed=False, HostedCIQualified=False)
    report.update(dict.fromkeys(NONCLAIMS, False))
    put('results.json', encoded(report))
    manifest = encoded(dict(Artifacts=intended)); (output / 'artifacts.json').write_bytes(manifest)
    actual = {path.relative_to(output).as_posix(): path for path in output.rglob('*') if path.is_file()}
    if set(actual) != set(intended) | {'artifacts.json'} or any(sha(actual[name].read_bytes()) != digest for name, digest in intended.items()):
        raise ValueError('exact host artifact membership/hashes')
    receipt = (output / 'results.json').read_bytes()
    if receipt != encoded(report) or (output / 'artifacts.json').read_bytes() != manifest: raise ValueError('exact host receipt/manifest bytes')
    print(json.dumps(dict(Status=report['Status'], TestsRun=report['TestsRun'], Failures=report['Failures'],
        Errors=report['Errors'], Skipped=report['Skipped'], DiagnosticEvents=len(EVENTS),
        SourceClosureVerified=report['SourceClosureVerified'], ResultsSha256=sha(receipt),
        ArtifactsSha256=sha(manifest), Output=str(output)), sort_keys=True))
    return 0 if report['Status'] == 'PASS' else 1


def bootstrap():
    path = Path(__file__).resolve()
    return inject('thread_placement_host_bootstrapped_runtime', path, path.read_bytes()).main()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
