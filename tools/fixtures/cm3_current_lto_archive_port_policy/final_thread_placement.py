"""Pure three-function source-annotation and same-final placement metadata join."""
from copy import deepcopy


THREAD = ('ctxrt_v1_current', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context')
NONCLAIMS = ('InputAuthenticationProof', 'ElfReaderExecuted', 'SourceToMachineSemanticProof',
    'AttributeEffectsProven', 'WholeCellSatisfied', 'RequiredCellSatisfied',
    'GlobalFreezeQualified', 'BoardExecution', 'CpuExecution')
SOURCE_PATHS = ('context/context_core.c', 'context/context_runtime_state.c', 'context/context_panic.c',
    'context/context_api_decl.h', 'context/context_runtime_port_abi.h', 'context/context_runtime_state.h',
    'context/context_panic.h', 'tools/runtime_sources.json')
PROTECTED = ('fiber_internal_task_return', 'ctxrt_v1_init', 'ctxrt_v1_current', 'ctxrt_v1_start',
    'ctxrt_v1_set_dispatcher', 'ctxrt_v1_yield', 'fiber_internal_runtime_load_current_context',
    'fiber_internal_runtime_select_scheduler_candidate', 'fiber_internal_runtime_publish_current_context',
    'fiber_internal_runtime_require_current_context', 'fiber_internal_scheduler_is_configured',
    'fiber_internal_runtime_close_context_configuration', 'fiber_internal_runtime_context_configuration_is_open',
    'fiber_panic')
ORIGIN_FIELDS = ('Name', 'Provider', 'Original', 'Final', 'Size', 'SymbolOffset', 'Entry',
    'InputSection', 'InputSectionIndex', 'OutputSectionIndex', 'OutputSectionOffset', 'SectionAddress', 'SectionSize')
SYMBOL_FIELDS = {'name', 'value', 'size', 'kind', 'binding', 'section', 'visibility', 'index'}
SECTION = '.text.fiber_runtime_thread_functions'
SCOPE = 'CURRENT_CM3_O2_LTO_SELECTED_FINAL_THREE_THREAD_FUNCTION_PLACEMENT_JOIN_ONLY'


def _need(value, detail):
    if not value:
        raise ValueError('cm3-final-thread-placement: ' + detail)


def _same(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(actual) is dict:
        return (set(actual) == set(expected)
                and all(_same(actual[key], expected[key]) for key in actual))
    if type(actual) is list:
        return len(actual) == len(expected) and all(_same(a, b) for a, b in zip(actual, expected))
    return actual == expected


def _hash(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789ABCDEF' for c in value)


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value <= 0xFFFFFFFF


def _anchors(facts):
    _need(type(facts) is dict and facts.get('Status') == 'PASS' and facts.get('SourceFactsOnly') is True
          and facts.get('TextualCommonSourcePredicatesValidated') is True
          and facts.get('SourceAnnotationsValidated') is True
          and facts.get('Scope') == 'CM3_CURRENT_LTO_ARCHIVE_PORT_POLICY_SOURCE_PREDICATES_ONLY',
          'fresh fixed source-only predicate facts')
    for key, expected in (('SourcePaths', list(SOURCE_PATHS)), ('ProtectedFunctions', list(PROTECTED)),
                          ('ThreadAnnotatedFunctions', list(THREAD))):
        _need(_same(facts.get(key), expected), 'fixed source catalog/' + key)
    hashes, annotations = facts.get('SourceHashes'), facts.get('SourceAnnotations')
    _need(type(hashes) is dict and set(hashes) == set(SOURCE_PATHS)
          and all(type(key) is str and _hash(value) for key, value in hashes.items()), 'eight source hashes')
    _need(type(annotations) is dict and set(annotations) == {'ProtectedDefinitions', 'ProtectedDeclarations',
          'Records', 'GeneratedEffectsValidated', 'RequiredCellCount'}, 'source annotation schema')
    for key, expected in (('ProtectedDefinitions', 14), ('ProtectedDeclarations', 14),
                          ('GeneratedEffectsValidated', False), ('RequiredCellCount', 0)):
        _need(_same(annotations[key], expected), 'source annotation boundary/' + key)
    declarations = dict.fromkeys(PROTECTED[1:6], SOURCE_PATHS[3])
    declarations.update(dict.fromkeys((PROTECTED[0],) + PROTECTED[7:10], SOURCE_PATHS[4]))
    declarations.update(dict.fromkeys((PROTECTED[6],) + PROTECTED[10:13], SOURCE_PATHS[5]))
    declarations[PROTECTED[13]] = SOURCE_PATHS[6]
    definitions = dict.fromkeys(PROTECTED[:6], SOURCE_PATHS[0])
    definitions.update(dict.fromkeys(PROTECTED[6:13], SOURCE_PATHS[1]))
    definitions[PROTECTED[13]] = SOURCE_PATHS[2]
    expected = [(name, site, paths[name]) for name in PROTECTED
                for site, paths in (('Declaration', declarations), ('Definition', definitions))]
    rows = annotations['Records']
    _need(type(rows) is list and len(rows) == 28, 'fourteen declaration/definition pairs')
    for row, identity in zip(rows, expected):
        _need(type(row) is dict and set(row) == {'Name', 'Site', 'Path', 'SourceSha256', 'AnchorSha256'}
              and _same([row['Name'], row['Site'], row['Path']], list(identity))
              and _same(row['SourceSha256'], hashes[identity[2]]) and _hash(row['AnchorSha256']),
              'exact named source annotation anchor')
    return [deepcopy(row) for name in THREAD for row in rows if row['Name'] == name]


def _origin(origin, name, provider, *, binding):
    extra = {'OutputSection', 'GeneratedMachineOriginBound', 'StartupOriginBound'} if binding else set()
    _need(type(origin) is dict and set(origin) == set(ORIGIN_FIELDS) | extra, 'raw origin schema/' + name)
    _need(_same(origin['Name'], name) and _same(origin['Provider'], provider)
          and _same(origin['InputSection'], SECTION), 'named generated-machine input section/' + name)
    if binding:
        _need(_same(origin['OutputSection'], '.text') and origin['GeneratedMachineOriginBound'] is True
              and origin['StartupOriginBound'] is False, 'binding output section and provider role')
    for key in ('Size', 'SymbolOffset', 'Entry', 'InputSectionIndex', 'OutputSectionIndex',
                'OutputSectionOffset', 'SectionAddress', 'SectionSize'):
        minimum = 1 if key in ('Size', 'SectionSize', 'InputSectionIndex', 'OutputSectionIndex') else 0
        _need(_integer(origin[key], minimum), 'literal bounded origin integer/' + key)
    for site, section, start in (('Original', 'InputSectionIndex', 'SymbolOffset'),
                                  ('Final', 'OutputSectionIndex', 'Entry')):
        symbol = origin[site]
        _need(type(symbol) is dict and set(symbol) == SYMBOL_FIELDS, 'complete raw symbol schema')
        for key, expected in (('name', name), ('kind', 'STT_FUNC'), ('binding', 'STB_GLOBAL'),
                              ('visibility', 'STV_DEFAULT')):
            _need(_same(symbol[key], expected), 'exact raw symbol/' + key)
        _need(all(_integer(symbol[key], 1) for key in ('section', 'index', 'value', 'size'))
              and symbol['section'] == origin[section] and symbol['size'] == origin['Size']
              and symbol['value'] == (origin[start] | 1), 'Thumb symbol/section/size/offset arithmetic')
    _need(all(origin[key] % 2 == 0 for key in ('Size', 'SymbolOffset', 'Entry', 'OutputSectionOffset',
          'SectionAddress')) and origin['SymbolOffset'] + origin['Size'] <= origin['SectionSize']
          and origin['SectionAddress'] + origin['SectionSize'] <= 1 << 32
          and origin['SectionAddress'] + origin['SymbolOffset'] == origin['Entry']
          and 0 <= origin['Entry'] - origin['OutputSectionOffset'] <= origin['SectionAddress'],
          'bounded complete function and full input-section placement')


def inspect(source_facts, binding_proof, slot_proof):
    """Join caller-validated fresh proofs from one immutable actual image."""
    anchors = _anchors(source_facts)
    _need(type(binding_proof) is dict and type(slot_proof) is dict, 'literal binding and slot proofs')
    for proof in (source_facts, binding_proof, slot_proof):
        _need(_same(proof.get('RequiredCellsSatisfied'), 0), 'zero inherited cell credit')
    for proof, phase in ((binding_proof, 'RuntimeProviderBindingsValidated'), (slot_proof, 'SlotIsolationValidated')):
        _need(proof.get(phase) is True and proof.get('EmitRelocs') is True
              and _same([proof.get(k) for k in ('Profile', 'Mode', 'Linkage')], ['CM3', 'O2-lto', 'archive']),
              'caller-validated emitted archive proof')
    hashes = {}
    for key in ('MachineSha256', 'FinalSha256', 'LinkMapSha256'):
        _need(_hash(binding_proof.get(key)) and _same(binding_proof[key], slot_proof.get(key)), 'same image/' + key)
        hashes[key] = binding_proof[key]
    mandatory, link = binding_proof.get('MandatoryDefinitions'), binding_proof.get('LinkContract')
    _need(type(mandatory) is dict and len(mandatory) == 30 and type(link) is dict
          and type(link.get('Symbols')) is dict and len(link['Symbols']) == 26
          and link.get('FinalLinkContractValidated') is True
          and _same(link.get('LinkMapSha256'), hashes['LinkMapSha256']), 'complete same-map binding catalogs')
    bodies = slot_proof.get('CommonBodies')
    _need(type(bodies) is list and len(bodies) == 6 and type(bodies[0]) is dict
          and _same(bodies[0].get('Name'), THREAD[2]) and bodies[0].get('CompleteBodyValidated') is True,
          'first complete slot body is the current-context loader')
    origins = [mandatory.get(name) for name in THREAD[:2]] + [bodies[0].get('Origin')]
    provider = binding_proof.get('MachineProvider')
    _need(type(provider) is str and bool(provider), 'actual generated-machine provider identity')
    for index, (name, origin) in enumerate(zip(THREAD, origins)):
        _origin(origin, name, provider, binding=index < 2)
        if index < 2:
            _need(_same(origin, link['Symbols'].get(name)), 'identical mandatory/link-contract definition/' + name)
    placement = lambda row: [row[k] for k in ('Provider', 'InputSection', 'InputSectionIndex', 'SectionAddress',
        'SectionSize', 'OutputSectionIndex')] + [row['Entry'] - row['OutputSectionOffset']]
    _need(all(_same(placement(row), placement(origins[0])) for row in origins), 'same full section placement into .text')
    for key in ('SymbolOffset', 'Entry', 'OutputSectionOffset'):
        ranges = sorted((row[key], row[key] + row['Size']) for row in origins)
        _need(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), 'nonoverlapping Thread functions/' + key)
    _need(all(len({row[site]['index'] for row in origins}) == 3 for site in ('Original', 'Final')),
          'three distinct raw symbol identities')
    return dict(Scope=SCOPE, ThreadPlacementJoined=True, Origins=deepcopy(origins), SourceAnnotationAnchors=anchors,
        **hashes, RequiredCellsSatisfied=0, **dict.fromkeys(NONCLAIMS, False))
