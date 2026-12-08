"""Pure selected-runtime archive payload substitution, not policy proof.

The caller admits the GNU32 parser and frozen archive-links _checked_archive
helper. No helper loading, I/O, decoding or tool execution occurs in this leaf.
Supplied runtime bytes may equal their originals. Raw index rows do not prove
payload symbol definitions, instruction effects, compilation, ABI or slim IR.
"""

import copy


MEMBER_NAMES = (
    "00-context_core.o", "01-context_runtime_state.o", "02-context_panic.o",
    "03-fiber_port.o", "04-fiber_port_boot.o", "05-fiber_port_exception.o",
)
SCOPE = "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_SELECTED_PAYLOAD_SUBSTITUTION_BYTES_ONLY"
NONCLAIMS = (
    "ToolExecuted", "CompilerExecuted", "ArchiveExtraction", "ArchiveExtractionQualified",
    "ArchiveQualification", "IndexDefinesPayloadSymbolsProven", "ProviderObjectIdentityProven",
    "TargetArchitectureProven", "SlimIRProven", "ABICompatibilityProven", "FullABIProof",
    "FullSemanticABIProof", "SourceIRProof", "SourceToMachineSemanticProof",
    "PortPolicyEffectsProven", "OriginalTranslationUnitOwnership", "FinalLinkRevalidated",
    "RuntimeProof", "WeakAliasPrecedenceProven", "CpuExecution", "BoardExecution",
    "HostedCIQualified", "GlobalFreezeQualified", "Qualification", "RequiredCellSatisfied",
)


class Rejected(ValueError):
    pass


def _need(condition, message):
    if not condition:
        raise Rejected("cm3-current-archive-port-policy: " + message)


def inspect_replacement(original_raw, replacement_raw, original_payloads, replacement_runtime_payloads,
                        *, parse_archive, checked_archive):
    """Bind supplied members3/4/5, preserving common bytes and every index row.

    Ordered symbol/member pairs retain multiplicity, without requiring a fixed
    row count or an anchor substitution. The caller-supplied checker binds each
    archive's index offsets to that archive's own actual member headers.
    """
    _need(type(original_raw) is bytes and type(replacement_raw) is bytes,
          "literal raw archive bytes required")
    _need(type(original_payloads) in (tuple, list) and len(original_payloads) == 6
          and all(type(payload) is bytes for payload in original_payloads),
          "literal tuple/list of six original byte payloads required")
    _need(type(replacement_runtime_payloads) in (tuple, list) and len(replacement_runtime_payloads) == 3
          and all(type(payload) is bytes for payload in replacement_runtime_payloads),
          "literal tuple/list of three replacement runtime byte payloads required")
    _need(callable(parse_archive) and callable(checked_archive),
          "caller-admitted parser and checked helper required")
    original, before = checked_archive(original_raw, parse_archive)
    replacement, after = checked_archive(replacement_raw, parse_archive)
    _need([row["Name"] for row in original["Members"]] == list(MEMBER_NAMES)
          and [row["Name"] for row in replacement["Members"]] == list(MEMBER_NAMES),
          "exact ordered six member names")
    _need(before == list(original_payloads), "all six original raw payloads must match supplied bytes")
    _need(after[:3] == list(original_payloads[:3]), "common member0/1/2 raw payloads must remain identical")
    _need(after[3:] == list(replacement_runtime_payloads), "runtime raw payloads must match supplied bytes")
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
        OriginalPayloadsBound=True, RuntimePayloadsBound=True, CommonPayloadsPreserved=True, IndexRowsIdentical=True,
        ChangedMemberIndices=changed, ChangedMemberCount=len(changed),
        IndexRows=[dict(Name=name, Member=member) for name, member in old_rows], RequiredCellsSatisfied=0)
    result.update({name: False for name in NONCLAIMS})
    return result
