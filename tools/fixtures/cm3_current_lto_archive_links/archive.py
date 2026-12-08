"""Pure single-member archive byte control, not extraction or link evidence.

The caller supplies the admitted, unchanged GNU32 archive_records parser. This
module neither loads helpers nor reads files. Index rows are raw archive facts,
not proof that an object defines the named symbols or has compatible ABI/IR.
Offsets are checked against each archive's own headers, never against the old
layout. Only the six payloads and the specified index substitution are compared;
unrelated deterministic header encodings need not be byte-identical.
"""

import copy
import hashlib


MEMBER_NAMES = (
    "00-context_core.o", "01-context_runtime_state.o", "02-context_panic.o",
    "03-fiber_port.o", "04-fiber_port_boot.o", "05-fiber_port_exception.o",
)
V1_ANCHOR = "fiber_internal_runtime_port_abi_v1_anchor"
V2_ANCHOR = "fiber_internal_runtime_port_abi_v2_anchor"
PASS = "CM3-LTO-ARCHIVE-REPLACEMENT-BYTE-CONTROL-PASS-NOT-QUALIFIED"
SCOPE = "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_SINGLE_MEMBER_REPLACEMENT_BYTES_ONLY"
NONCLAIMS = (
    "ToolExecuted", "CompilerExecuted", "ArchiveExtraction", "ArchiveExtractionQualified",
    "ArchiveQualification", "IndexDefinesPayloadSymbolsProven", "ProviderObjectIdentityProven",
    "TargetArchitectureProven", "SlimIRProven", "ABICompatibilityProven", "FullABIProof",
    "FullSemanticABIProof", "SourceIRProof", "SourceToMachineSemanticProof",
    "OriginalTranslationUnitOwnership", "FinalLinkRevalidated", "RuntimeProof",
    "WeakAliasPrecedenceProven", "CpuExecution", "BoardExecution", "HostedCIQualified",
    "GlobalFreezeQualified", "Qualification", "RequiredCellSatisfied",
)


class Rejected(ValueError):
    pass


def _need(condition, message):
    if not condition:
        raise Rejected("cm3-current-archive-replacement: " + message)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def _checked_archive(raw, parse_archive):
    facts = parse_archive(raw)
    _need(type(facts) is dict and facts.get("Format") == "GNU-ar-regular-32bit-index"
          and facts.get("DeterministicHeaderMetadata") is True,
          "admitted parser must return deterministic regular GNU32 facts")
    _need(type(facts.get("Size")) is int and facts["Size"] == len(raw)
          and facts.get("Sha256") == _sha(raw), "parser raw size/hash binding")
    members, records, index = (facts.get(key) for key in ("Members", "Records", "Index"))
    _need(type(members) is list and len(members) == 6 and type(records) is list and records
          and type(index) is list and index, "complete six-member/index/record facts")
    _need(all(type(row) is dict for row in members + records + index), "literal parser rows")
    _need([row.get("Name") for row in members] == list(MEMBER_NAMES), "exact ordered six member names")
    record_offsets = set()
    for row in records:
        _need(all(type(row.get(key)) is int for key in ("HeaderOffset", "DataOffset", "Size")),
              "literal raw record offsets/sizes")
        header, data, size = (row[key] for key in ("HeaderOffset", "DataOffset", "Size"))
        _need(header >= 8 and header % 2 == 0 and data == header + 60 and size >= 0
              and data + size <= len(raw) and header not in record_offsets,
              "bounded distinct raw record/header offsets")
        record_offsets.add(header)
        _need(row.get("HeaderSha256") == _sha(raw[header:data])
              and row.get("Sha256") == _sha(raw[data:data + size]), "raw record header/payload hashes")
    _need(records[0].get("RawName") == "/", "leading GNU32 index record")
    by_header, payloads = {}, []
    for ordinal, member in enumerate(members):
        _need(type(member.get("Ordinal")) is int and member["Ordinal"] == ordinal,
              "literal ordered member ordinals")
        _need(all(type(member.get(key)) is int for key in ("HeaderOffset", "DataOffset", "Size")),
              "literal member offsets/sizes")
        header, data, size = (member[key] for key in ("HeaderOffset", "DataOffset", "Size"))
        matching = [row for row in records if row["HeaderOffset"] == header]
        _need(len(matching) == 1 and all(member.get(key) == matching[0].get(key) for key in
              ("RawName", "HeaderSha256", "DataOffset", "Size", "Sha256", "Mode")),
              "member must bind its own actual raw header/record")
        _need(header not in by_header, "distinct member headers")
        by_header[header] = member["Name"]
        payloads.append(raw[data:data + size])
    for row in index:
        _need(type(row.get("Name")) is str and row["Name"]
              and type(row.get("HeaderOffset")) is int
              and by_header.get(row["HeaderOffset"]) == row.get("Member"),
              "index offset must point at this archive's actual member header")
    _need({row["HeaderOffset"] for row in index} == set(by_header), "index covers all six fresh member headers")
    return facts, payloads


def inspect_replacement(original_raw, replacement_raw, original_payloads, changed_payload, *, parse_archive):
    """Check exactly one changed payload and a v1-to-v2 archive-index control.

    Non-anchor index row order and multiplicity must be identical. The sole
    anchor may occur at a different row position after rebuilding the index.
    Parser authentication, tools, actual extraction, object definitions and
    final links remain caller obligations and are not established here.
    """
    _need(type(original_raw) is bytes and type(replacement_raw) is bytes, "literal raw archive bytes required")
    _need(type(original_payloads) in (tuple, list) and len(original_payloads) == 6
          and all(type(payload) is bytes for payload in original_payloads),
          "literal tuple/list of six original byte payloads required")
    _need(type(changed_payload) is bytes and changed_payload != original_payloads[1],
          "runtime-state replacement bytes must really differ")
    _need(callable(parse_archive), "caller-admitted archive parser required")
    original, before = _checked_archive(original_raw, parse_archive)
    replacement, after = _checked_archive(replacement_raw, parse_archive)
    _need(before == list(original_payloads), "original raw slices must equal all six supplied original payloads")
    expected = list(original_payloads)
    expected[1] = changed_payload
    _need(after == expected, "replacement must change only member1 to the supplied changed bytes")

    old_rows = [(row["Name"], row["Member"]) for row in original["Index"]]
    new_rows = [(row["Name"], row["Member"]) for row in replacement["Index"]]
    owner = MEMBER_NAMES[1]
    _need([row for row in old_rows if row[0] == V1_ANCHOR] == [(V1_ANCHOR, owner)]
          and not any(name == V2_ANCHOR for name, _ in old_rows), "original has exactly one v1 anchor in member1 and no v2")
    _need([row for row in new_rows if row[0] == V2_ANCHOR] == [(V2_ANCHOR, owner)]
          and not any(name == V1_ANCHOR for name, _ in new_rows), "replacement has exactly one v2 anchor in member1 and no v1")
    old_other = [row for row in old_rows if row[0] != V1_ANCHOR]
    new_other = [row for row in new_rows if row[0] != V2_ANCHOR]
    _need(old_other == new_other, "all other index symbol/member rows must preserve order and multiplicity")

    members = []
    for ordinal, (old, new) in enumerate(zip(original["Members"], replacement["Members"])):
        members.append(dict(Ordinal=ordinal, Name=MEMBER_NAMES[ordinal], PayloadChanged=ordinal == 1,
            OriginalSize=old["Size"], ReplacementSize=new["Size"],
            OriginalSha256=old["Sha256"], ReplacementSha256=new["Sha256"],
            OriginalHeaderOffset=old["HeaderOffset"], ReplacementHeaderOffset=new["HeaderOffset"],
            OriginalHeaderSha256=old["HeaderSha256"], ReplacementHeaderSha256=new["HeaderSha256"]))
    result = dict(Status=PASS, Scope=SCOPE, Linkage="archive", ExpectedProfile="CM3", ExpectedMode="O2-lto",
        OriginalArchive=copy.deepcopy(original), ReplacementArchive=copy.deepcopy(replacement), Members=members,
        ChangedMemberIndex=1, ChangedMemberName=owner, ChangedPayloadSha256=_sha(changed_payload),
        OriginalPayloadsBound=True, OnlyRuntimeStatePayloadChanged=True,
        IndexAnchorSubstitutionChecked=True, OtherIndexRowsIdentical=True,
        PreservedIndexRows=[dict(Name=name, Member=member) for name, member in old_other],
        RequiredCellsSatisfied=0)
    result.update({name: False for name in NONCLAIMS})
    return result
