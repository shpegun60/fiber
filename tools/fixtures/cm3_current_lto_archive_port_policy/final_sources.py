"""Pure fixed-source predicate adapter; authentication belongs to the caller."""

import hashlib


SOURCE_PATHS = (
    "context/context_core.c",
    "context/context_runtime_state.c",
    "context/context_panic.c",
    "context/context_api_decl.h",
    "context/context_runtime_port_abi.h",
    "context/context_runtime_state.h",
    "context/context_panic.h",
    "tools/runtime_sources.json",
)
OWNERSHIP_PATHS = (SOURCE_PATHS[0], SOURCE_PATHS[1], SOURCE_PATHS[2], SOURCE_PATHS[7])
ANNOTATION_PATHS = SOURCE_PATHS[:7]
SOURCE_ROLES = dict(engine=SOURCE_PATHS[0], state=SOURCE_PATHS[1], panic=SOURCE_PATHS[2])
ENGINE = (
    "fiber_internal_task_return", "ctxrt_v1_init", "ctxrt_v1_current",
    "ctxrt_v1_start", "ctxrt_v1_set_dispatcher", "ctxrt_v1_yield",
)
STATE = (
    "fiber_internal_runtime_load_current_context",
    "fiber_internal_runtime_select_scheduler_candidate",
    "fiber_internal_runtime_publish_current_context",
    "fiber_internal_runtime_require_current_context",
    "fiber_internal_scheduler_is_configured",
    "fiber_internal_runtime_close_context_configuration",
    "fiber_internal_runtime_context_configuration_is_open",
)
PANIC = "fiber_panic"
COLD = "fiber_internal_scheduler_store_pick_next"
PROTECTED = ENGINE + STATE + (PANIC,)
THREAD = ("ctxrt_v1_current", "ctxrt_v1_yield", STATE[0])
SCOPE = "CM3_CURRENT_LTO_ARCHIVE_PORT_POLICY_SOURCE_PREDICATES_ONLY"
NONCLAIMS = (
    "InputAuthenticationProof", "HelperAuthenticationProof", "DependencyProof",
    "CompileProof", "CompilerExecution", "CpuFreeCommonValidated",
    "GeneratedEffectsValidated", "AttributeEffectsProven", "ThreadPlacementProven",
    "ActualProviderProof", "OriginalTranslationUnitOwnership", "SelectedFinalInputsBound",
    "SelectedFinalProof", "RuntimeProviderBindingsValidated", "SlotIsolationValidated",
    "SourceToMachineSemanticProof", "FullABIProof", "FullSemanticABIProof",
    "ElfProof", "CpuExecution", "BoardExecution", "CIExecuted",
    "WholeCellSatisfied", "RequiredCellSatisfied", "GlobalFreezeQualified",
)


class Rejected(ValueError):
    pass


def _need(condition, detail):
    if not condition:
        raise Rejected("REJECT:FINAL-SOURCES:" + detail)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def _same(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return (actual.keys() == expected.keys()
                and all(_same(actual[key], value) for key, value in expected.items()))
    if type(expected) in (tuple, list):
        return len(actual) == len(expected) and all(map(_same, actual, expected))
    return actual == expected


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789ABCDEF" for c in value)


def _detach(value):
    if type(value) is dict:
        _need(all(type(key) is str for key in value), "literal evidence keys")
        return {key: _detach(item) for key, item in value.items()}
    if type(value) is list:
        return [_detach(item) for item in value]
    _need(type(value) in (str, int, bool), "literal JSON evidence values")
    return value


def inspect(buffers, helpers):
    """Recompute textual ownership and annotations on exactly SOURCE_PATHS.

    helpers is exactly {ownership, attributes}, already authenticated by the
    caller. No identity, file, compiler, dependency or selected-final admission
    is performed here. Helper rejection exceptions propagate unchanged.
    """
    _need(type(buffers) is dict and all(type(key) is str for key in buffers)
          and set(buffers) == set(SOURCE_PATHS), "exact eight source paths")
    _need(all(type(raw) is bytes and raw and raw.isascii() and b"\0" not in raw
              for raw in buffers.values()), "nonempty ASCII source bytes without NUL")
    _need(type(helpers) is dict and all(type(key) is str for key in helpers)
          and set(helpers) == {"ownership", "attributes"}, "exact helper roles")
    ownership, attributes = helpers["ownership"], helpers["attributes"]
    for actual, expected in (
        (getattr(ownership, "REQUIRED_SOURCES", None), OWNERSHIP_PATHS),
        (getattr(ownership, "ROLE_SOURCES", None), SOURCE_ROLES),
        (getattr(attributes, "SOURCES", None), SOURCE_ROLES),
        (getattr(attributes, "PROTECTED", None), PROTECTED),
        (getattr(attributes, "THREAD", None), THREAD),
    ):
        _need(_same(actual, expected), "frozen helper source catalog")
    admitted = dict(buffers)
    hashes = {path: _sha(admitted[path]) for path in SOURCE_PATHS}
    owner = ownership.validate_common_sources({path: admitted[path] for path in OWNERSHIP_PATHS})
    annotations = attributes.inspect_sources({path: admitted[path] for path in ANNOTATION_PATHS})

    # These checks bind retained helper metadata, not a second source parser.
    owner = _detach(owner)
    annotations = _detach(annotations)
    _need(type(owner) is dict and type(annotations) is dict, "predicate result objects")
    owner_fixed = dict(
        Status="PASS", Scope="CM0_COMMON_SOURCE_BOUNDARY_PREDICATES_ONLY", SourceFactsOnly=True,
        CanonicalPrivateStorageDeclarations=True, RuntimeSourceManifestMatched=True,
        InputAuthenticationProof=False, ActualProviderProof=False, DependencyProof=False, ElfProof=False,
        CompileProof=False, CompilerExecution=False, FullABIProof=False, FullSemanticABIProof=False,
        ArbitraryPointerAliasProof=False, CpuExecution=False, BoardExecution=False,
        RequiredCellSatisfied=False, RequiredCellsSatisfied=0, GlobalFreezeQualified=False,
    )
    _need(set(owner) == set(owner_fixed) | {
        "SourceRoles", "SourceHashes", "AuthoredIncludes", "CheckedFunctions"}, "ownership result schema")
    _need(all(_same(owner[key], value) for key, value in owner_fixed.items()), "ownership scope/nonclaims")
    _need(_same(owner["SourceRoles"], SOURCE_ROLES)
          and _same(owner["SourceHashes"], {path: hashes[path] for path in OWNERSHIP_PATHS}),
          "ownership input hashes/roles")
    facts = owner["CheckedFunctions"]
    expected_functions = (tuple((name, SOURCE_PATHS[0]) for name in ENGINE)
                          + tuple((name, SOURCE_PATHS[1]) for name in (COLD,) + STATE)
                          + ((PANIC, SOURCE_PATHS[2]),))
    _need(type(facts) is list and len(facts) == 15, "fifteen ownership function facts")
    for row, (name, path) in zip(facts, expected_functions):
        _need(type(row) is dict and set(row) == {
            "Source", "Function", "Signature", "CheckedBodyTextSha256"}, "ownership function schema")
        _need(_same(row["Function"], name) and _same(row["Source"], path)
              and type(row["Signature"]) is str and bool(row["Signature"])
              and _digest(row["CheckedBodyTextSha256"]), "ownership function identity")

    _need(set(annotations) == {"ProtectedDefinitions", "ProtectedDeclarations", "Records",
                               "GeneratedEffectsValidated", "RequiredCellCount"}, "annotation result schema")
    for key, value in dict(ProtectedDefinitions=14, ProtectedDeclarations=14,
                           GeneratedEffectsValidated=False, RequiredCellCount=0).items():
        _need(_same(annotations[key], value), "annotation counts/nonclaims")
    declarations = {name: SOURCE_PATHS[3] for name in ENGINE[1:]}
    declarations.update({name: SOURCE_PATHS[4] for name in (ENGINE[0],) + STATE[1:4]})
    declarations.update({name: SOURCE_PATHS[5] for name in (STATE[0],) + STATE[4:]})
    declarations[PANIC] = SOURCE_PATHS[6]
    definitions = {name: SOURCE_PATHS[0] for name in ENGINE}
    definitions.update({name: SOURCE_PATHS[1] for name in STATE})
    definitions[PANIC] = SOURCE_PATHS[2]
    expected_records = [(name, site, paths[name]) for name in PROTECTED
                        for site, paths in (("Declaration", declarations), ("Definition", definitions))]
    rows = annotations["Records"]
    _need(type(rows) is list and len(rows) == 28, "twenty-eight annotation anchors")
    for row, (name, site, path) in zip(rows, expected_records):
        _need(type(row) is dict and set(row) == {
            "Name", "Site", "Path", "SourceSha256", "AnchorSha256"}, "annotation anchor schema")
        _need(_same(row["Name"], name) and _same(row["Site"], site) and _same(row["Path"], path)
              and _same(row["SourceSha256"], hashes[path]) and _digest(row["AnchorSha256"]),
              "annotation anchor identity/hash")
    return dict(
        Status="PASS", Scope=SCOPE, SourceFactsOnly=True,
        TextualCommonSourcePredicatesValidated=True, SourceAnnotationsValidated=True,
        SourcePaths=list(SOURCE_PATHS), SourceRoles=dict(SOURCE_ROLES), SourceHashes=hashes,
        OwnershipPaths=list(OWNERSHIP_PATHS), AnnotationPaths=list(ANNOTATION_PATHS),
        ProtectedFunctions=list(PROTECTED), ThreadAnnotatedFunctions=list(THREAD),
        Ownership=owner, SourceAnnotations=annotations, RequiredCellsSatisfied=0,
        **{name: False for name in NONCLAIMS},
    )
