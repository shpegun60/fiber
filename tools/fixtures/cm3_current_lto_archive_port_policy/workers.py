"""Pure archive WPA input-byte boundary, not worker execution or policy proof.

The caller authenticates the helpers, source files, explicit IR hashes and argv
decoding. Supply the admitted GNU32 parser and archive-links _checked_archive.
This leaf performs no helper loading, argument decoding, filesystem or tool I/O.
Archive index rows remain raw ordered facts, not payload symbol definitions.
"""

import copy
import hashlib
import re


MEMBER_NAMES = (
    "00-context_core.o", "01-context_runtime_state.o", "02-context_panic.o",
    "03-fiber_port.o", "04-fiber_port_boot.o", "05-fiber_port_exception.o",
)
SCOPE = "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_WPA_INPUT_BYTES_ONLY"


class Rejected(ValueError):
    pass


def _need(condition, message):
    if not condition:
        raise Rejected("cm3-current-archive-port-policy-workers: " + message)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def _argument(value):
    return (type(value) is str and bool(value) and value == value.strip()
            and not any(ord(char) < 32 or ord(char) == 127 or char in "\"'" for char in value))


def _path(value, suffix):
    _need(_argument(value) and re.match(r"^[A-Za-z]:[/\\]", value) is not None,
          "drive-absolute literal Windows path required")
    parts = re.split(r"[/\\]", value[3:])
    _need(all(part and part not in (".", "..") and not part.endswith((".", " "))
              and not any(char in '<>:"|?*@' for char in part) for part in parts),
          "unaliased lexical Windows path components required")
    _need(not any(re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:[.].*)?", part)
                  for part in parts), "no Windows device-name path aliases")
    _need(value.lower().endswith(suffix), "expected " + suffix + " path suffix")
    return value.replace("/", "\\").lower()


def _argv(value):
    _need(type(value) is list and value and all(_argument(item) for item in value),
          "nonempty literal normalized str argv list required")


def _positional_input(value):
    if value.startswith("-"):
        return False
    lowered = value.lower()
    return (lowered.endswith((".o", ".a")) or ".a@" in lowered
            or "@0x" in lowered or value.startswith("@"))


def inspect(wpa_arguments, response_arguments, archive_path, archive_raw, explicit_ir,
            *, parse_archive, checked_archive):
    """Bind application7/expectation6 followed by six own-offset archive inputs.

    explicit_ir is the caller-authenticated pair in application7/expectation6
    order; this function cannot infer source identity or hash files from argv.
    Returned ordinals describe input order; MemberOrdinal describes ar order.
    Exact argv spelling is preserved, never normalized into an accepted alias.
    """
    _argv(wpa_arguments)
    _argv(response_arguments)
    archive_key = _path(archive_path, ".a")
    _need(type(archive_raw) is bytes, "literal raw archive bytes required")
    _need(type(explicit_ir) is list and len(explicit_ir) == 2,
          "two ordered caller-authenticated explicit IR records required")
    identities, inputs, expected = set(), [], []
    for ordinal, row in enumerate(explicit_ir):
        _need(type(row) is dict and set(row) == {"Path", "Sha256"},
              "literal explicit Path/Sha256 records required")
        key = _path(row["Path"], ".o")
        _need(key not in identities and key != archive_key, "distinct explicit input paths required")
        identities.add(key)
        _need(type(row["Sha256"]) is str and re.fullmatch(r"[0-9A-Fa-f]{64}", row["Sha256"]) is not None,
              "literal explicit IR SHA256 required; caller authenticates its file")
        expected.append(row["Path"])
        inputs.append(dict(Kind="ExplicitIR", Ordinal=ordinal, Path=row["Path"], Sha256=row["Sha256"],
                           Name=re.split(r"[/\\]", row["Path"])[-1], DataOffset=None, MemberOrdinal=None))

    _need(callable(parse_archive) and callable(checked_archive),
          "caller-admitted GNU parser and checked archive helper required")
    checked = checked_archive(archive_raw, parse_archive)
    _need(type(checked) is tuple and len(checked) == 2, "checked archive facts/payload pair required")
    facts, payloads = checked
    _need(type(facts) is dict and facts.get("Format") == "GNU-ar-regular-32bit-index"
          and facts.get("DeterministicHeaderMetadata") is True
          and type(facts.get("Size")) is int and facts["Size"] == len(archive_raw)
          and facts.get("Sha256") == _sha(archive_raw), "checked facts must bind actual raw archive")
    members, index = facts.get("Members"), facts.get("Index")
    _need(type(members) is list and len(members) == 6 and all(type(row) is dict for row in members)
          and [row.get("Name") for row in members] == list(MEMBER_NAMES), "exact ordered six member names")
    _need(type(payloads) is list and len(payloads) == 6 and all(type(raw) is bytes for raw in payloads),
          "six actual checked payload byte slices required")
    _need(type(index) is list and index and all(type(row) is dict for row in index),
          "all ordered archive index rows required")
    headers = {}
    for ordinal, member in enumerate(members):
        _need(all(type(member.get(key)) is int for key in ("Ordinal", "HeaderOffset", "DataOffset", "Size")),
              "literal member ordinals, offsets and sizes required")
        header, data, size = (member[key] for key in ("HeaderOffset", "DataOffset", "Size"))
        _need(member["Ordinal"] == ordinal and header >= 8 and header % 2 == 0
              and header not in headers and data == header + 60 and size >= 0
              and data + size <= len(archive_raw), "bounded distinct own member offsets required")
        payload = archive_raw[data:data + size]
        _need(payload == payloads[ordinal] and member.get("Sha256") == _sha(payload)
              and member.get("HeaderSha256") == _sha(archive_raw[header:data]),
              "member payload/header must bind its actual raw slices")
        headers[header] = member["Name"]
        entry = archive_path + "@0x" + format(data, "x")
        expected.append(entry)
        inputs.append(dict(Kind="ArchivePayload", Ordinal=ordinal + 2, MemberOrdinal=ordinal,
                           Path=entry, Sha256=member["Sha256"], Name=member["Name"], DataOffset=data))
    _need(all(type(row.get("Name")) is str and row["Name"]
              and type(row.get("HeaderOffset")) is int
              and headers.get(row["HeaderOffset"]) == row.get("Member") for row in index)
          and {row["HeaderOffset"] for row in index} == set(headers),
          "ordered index rows must cover this archive's six actual headers")

    _need(response_arguments == expected, "actual response must equal exact ordered eight inputs")
    _need(len(wpa_arguments) > 8 and wpa_arguments[-8:] == expected,
          "actual full WPA argv must end in the exact contiguous eight-input tail")
    prefix = wpa_arguments[:-8]
    _need(prefix.count("-fwpa") == 1, "one exact -fwpa stage required")
    _need(not any(_positional_input(value) for value in prefix),
          "no earlier positional object/archive/member/response inputs or rescues")
    _need(all(wpa_arguments.count(entry) == 1 for entry in expected), "each expected WPA input occurs once")
    return dict(Scope=SCOPE, ArchivePath=archive_path, ArchiveSha256=_sha(archive_raw),
                ArchiveFacts=copy.deepcopy(facts), ExpectedOrderedEntries=list(expected), Inputs=inputs)
