"""Pure common-payload archive substitution facts, not isolation qualification.

The caller admits both the unchanged GNU32 parser and the frozen archive-links
_checked_archive helper. No helper loading, I/O, archive decoding or tool use
occurs here. Supplied common bytes may equal their originals; this component
binds bytes, not their compilation flags, source isolation, ABI or IR meaning.
Raw index entries are preserved facts, not object-symbol-definition proof.
"""

import copy


MEMBER_NAMES = (
    "00-context_core.o", "01-context_runtime_state.o", "02-context_panic.o",
    "03-fiber_port.o", "04-fiber_port_boot.o", "05-fiber_port_exception.o",
)
SCOPE = "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_COMMON_PAYLOAD_SUBSTITUTION_BYTES_ONLY"
NONCLAIMS = (
    "ToolExecuted", "CompilerExecuted", "ArchiveExtraction", "ArchiveExtractionQualified",
    "ArchiveQualification", "IndexDefinesPayloadSymbolsProven", "ProviderObjectIdentityProven",
    "TargetArchitectureProven", "SlimIRProven", "ABICompatibilityProven", "FullABIProof",
    "FullSemanticABIProof", "SourceIRProof", "SourceToMachineSemanticProof",
    "SourceBodyIsolationProven", "GeneratedSlotIsolationProven", "IsolationCompilationProven",
    "OriginalTranslationUnitOwnership", "FinalLinkRevalidated", "RuntimeProof",
    "WeakAliasPrecedenceProven", "CpuExecution", "BoardExecution", "HostedCIQualified",
    "GlobalFreezeQualified", "Qualification", "RequiredCellSatisfied",
)


class Rejected(ValueError):
    pass


def _need(condition, message):
    if not condition:
        raise Rejected("cm3-current-archive-isolation: " + message)


def inspect_replacement(original_raw, replacement_raw, original_payloads, replacement_common_payloads,
                        *, parse_archive, checked_archive):
    """Bind three supplied common payloads while preserving runtime bytes/index.

    Each archive uses its own parsed header offsets. Ordered symbol/member
    pairs, including duplicate rows and both anchor spellings, must be identical;
    this is not the separate v1-to-v2 replacement control. Caller authentication
    of helpers, compiler attempts, extraction and final links remains required.
    """
    _need(type(original_raw) is bytes and type(replacement_raw) is bytes,
          "literal raw archive bytes required")
    _need(type(original_payloads) in (tuple, list) and len(original_payloads) == 6
          and all(type(payload) is bytes for payload in original_payloads),
          "literal tuple/list of six original byte payloads required")
    _need(type(replacement_common_payloads) in (tuple, list) and len(replacement_common_payloads) == 3
          and all(type(payload) is bytes for payload in replacement_common_payloads),
          "literal tuple/list of three replacement common byte payloads required")
    _need(callable(parse_archive) and callable(checked_archive), "caller-admitted parser and checked helper required")
    original, before = checked_archive(original_raw, parse_archive)
    replacement, after = checked_archive(replacement_raw, parse_archive)
    _need([row["Name"] for row in original["Members"]] == list(MEMBER_NAMES)
          and [row["Name"] for row in replacement["Members"]] == list(MEMBER_NAMES),
          "exact ordered six member names")
    _need(before == list(original_payloads), "all six original raw payloads must match supplied bytes")
    _need(after[:3] == list(replacement_common_payloads), "common raw payloads must match supplied bytes")
    _need(after[3:] == list(original_payloads[3:]), "runtime member3/4/5 raw payloads must remain identical")
    old_rows = [(row["Name"], row["Member"]) for row in original["Index"]]
    new_rows = [(row["Name"], row["Member"]) for row in replacement["Index"]]
    _need(old_rows == new_rows, "all index symbol/member rows must preserve order and multiplicity")

    members, changed = [], []
    for ordinal, (old, new) in enumerate(zip(original["Members"], replacement["Members"])):
        differs = before[ordinal] != after[ordinal]
        if differs:
            changed.append(ordinal)
        members.append(dict(Ordinal=ordinal, Name=MEMBER_NAMES[ordinal], Role="common" if ordinal < 3 else "runtime",
            PayloadChanged=differs, OriginalSize=old["Size"], ReplacementSize=new["Size"],
            OriginalSha256=old["Sha256"], ReplacementSha256=new["Sha256"],
            OriginalHeaderOffset=old["HeaderOffset"], ReplacementHeaderOffset=new["HeaderOffset"],
            OriginalDataOffset=old["DataOffset"], ReplacementDataOffset=new["DataOffset"],
            OriginalHeaderSha256=old["HeaderSha256"], ReplacementHeaderSha256=new["HeaderSha256"]))
    result = dict(Scope=SCOPE, Linkage="archive", ExpectedProfile="CM3", ExpectedMode="O2-lto",
        OriginalArchive=copy.deepcopy(original), ReplacementArchive=copy.deepcopy(replacement), Members=members,
        OriginalPayloadsBound=True, CommonPayloadsBound=True, RuntimePayloadsPreserved=True, IndexRowsIdentical=True,
        ChangedMemberIndices=changed, ChangedMemberCount=len(changed),
        IndexRows=[dict(Name=name, Member=member) for name, member in old_rows], RequiredCellsSatisfied=0)
    result.update({name: False for name in NONCLAIMS})
    return result
