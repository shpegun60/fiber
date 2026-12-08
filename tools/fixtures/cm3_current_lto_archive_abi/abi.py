"""Pure current CM3 O2-lto/archive declaration/provider metadata admission.

The unchanged ordinary helper supplies the independent type oracle, bounded
CPP scanner and eighteen fixed E9 source pins. No direct receipt inspector is
called and no helper globals are changed. Import authenticates helper bytes;
public calls only inspect caller-supplied bytes and declarations.

ActualCompileDependencies bind supplied project bytes to declared InputHashes.
The producer pin and archive recipe below are metadata checks, not authentication
of producer/object/archive/external bytes. Capture admission, commands, Seed
discovery equality, raw archive/index/extraction, ELF evidence and closing seals
remain outer obligations. Neither declarations nor slim IR prove LTO semantics.
"""

import copy
import hashlib
import json
from pathlib import Path
import types


ORDINARY_SHA256 = "43F2E49D638D0E586A24AD2B32D0B8D86C58CC9A63E134EF6AF064437278CAE5"
EXPECTED_PRODUCER_SHA256 = "0007D32D308F9359F28579A0878749A854C444460D51CED1F80AD05572E85045"
MODE = "O2-lto"
ADAPTER_SCOPE = "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_DECLARATION_PROVIDER_ADMISSION_ONLY"
ARCHIVE_MEMBER_INDICES = (0, 1, 2, 3, 4, 5)
EXPLICIT_OBJECT_INDICES = (8, 7, 6)


def _load_ordinary():
    path = Path(__file__).resolve().parents[1] / "ordinary_final_cell" / "abi.py"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest().upper() != ORDINARY_SHA256:
        raise ValueError("cm3-current-archive-abi: frozen ordinary helper source identity")
    value = types.ModuleType("_cm3_current_archive_abi_frozen_ordinary")
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), value.__dict__)
    return value


_ordinary = _load_ordinary()
Rejected = _ordinary.Rejected
SLOT = _ordinary.SLOT
FORWARD = _ordinary.FORWARD
REVERSE = _ordinary.REVERSE
ATTRIBUTE_QUERIES = _ordinary.ATTRIBUTE_QUERIES
UNPROVEN_ATTRIBUTES = _ordinary.UNPROVEN_ATTRIBUTES


def _need(condition, message):
    if not condition:
        raise Rejected("cm3-current-archive-abi: " + message)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def profile_contract():
    facts = _ordinary.profile_contract("CM3")
    facts.update(Mode=MODE, AllowedModes=[MODE], LTO=True, Linkage="archive",
                 ExpectedProducerSha256=EXPECTED_PRODUCER_SHA256,
                 ArchiveMemberIndices=list(ARCHIVE_MEMBER_INDICES),
                 ExplicitObjectIndices=list(EXPLICIT_OBJECT_INDICES))
    return facts


def source_order():
    return _ordinary.source_order("CM3")


def source_hashes():
    return _ordinary.source_hashes("CM3")


def _metadata():
    facts = profile_contract()
    return dict(Profile="CM3", Cohort=facts["Cohort"], Mode=MODE, Linkage="archive",
                LTO=True, AllowedModes=[MODE], TargetContract=facts, AdapterScope=ADAPTER_SCOPE)


def _scope():
    return dict(_ordinary._core._scope(), ArchiveExtraction=False,
                ArchiveExtractionQualified=False, WeakAliasPrecedenceProven=False,
                CaptureProducerBytesAuthenticated=False, ArchiveBytesAuthenticated=False,
                OriginalTranslationUnitOwnership=False)


def _decorate(record):
    result = copy.deepcopy(record)
    result.update(_metadata(), Scope=_scope())
    return result


def emit_probes():
    """Unchanged CM3 oracle bytes: two accepts and three absent-slot probes.

    Supported queries and noreturn pointer types retain the independent oracle.
    no_sanitize reflection is unsupported (GCC14 query ICE); the same-attempt
    CPP scan and accepted compilation remain required, not attribute-effect
    proof. Legacy cm0_abi identifiers do not change the admitted target.
    """
    return {name: _decorate(row) for name, row in _ordinary.emit_probes("CM3").items()}


def inspect_sources(sources):
    """Check eighteen unchanged CM3/E9 raw source identities."""
    return _decorate(_ordinary.inspect_sources("CM3", sources))


def inspect_preprocessed_attributes(raw):
    """Scan twelve canonical declarations; header origins need outer admission."""
    return _decorate(_ordinary.inspect_preprocessed_attributes("CM3", raw))


def _parse(raw):
    _need(type(raw) is bytes, "receipt must be authenticated bytes")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_ordinary._core._object,
                            parse_constant=lambda value: _need(False, "nonfinite JSON: " + value))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Rejected("cm3-current-archive-abi: invalid receipt JSON") from error
    _need(type(result) is dict, "receipt must be an object")
    return result


def _input_hashes(value):
    _need(type(value) is dict and value, "capture InputHashes declarations required")
    result, folded = {}, set()
    for path, digest in value.items():
        path = _ordinary._core._path(path)
        _need(path.casefold() not in folded, "duplicate/aliased declared input")
        folded.add(path.casefold())
        result[path] = _ordinary._core._hash(digest)
    return result


def _flags(value):
    _need(type(value) is list and value and all(type(flag) is str for flag in value),
          "literal compile flags required")
    result, include_path = [], False
    for flag in value:
        if include_path:
            result.append(_ordinary._core._path(flag))
            include_path = False
        elif flag == "-include":
            result.append(flag)
            include_path = True
        elif flag.startswith("-I"):
            result.append("-I" + _ordinary._core._path(flag[2:]))
        else:
            result.append(flag)
    _need(not include_path, "missing forced-include path")
    return result


def _expected_flags(root, index, relative):
    if index == 8:
        return ["-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft", "-O2", "-g0", "-DPILOT_HAS_VTOR=1"]
    include = ("tools/fixtures/classic_final_image", "fiber/port/ARM_CM3", "fiber/port",
               "fiber", "context", "")
    return (["-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft", "-O2", "-std=gnu11", "-g0",
             "-ffreestanding", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra",
             "-Werror=implicit-function-declaration", "-Werror=attributes", "-Werror=ignored-attributes",
             "-DFIBER_PORT_ARMV7M=1", "-DFIBER_PORT_BUILD_SELECTED=1", "-DFIBER_SCHEDULER_BASEPRI=16"]
            + ["-I" + root + ("/" + item if item else "") for item in include]
            + ["-I" + root[:-7] + "/cmsis", "-include", root + "/tools/fixtures/classic_final_image/main.h",
               "-I" + root + "/" + relative.rsplit("/", 1)[0], "-flto", "-fno-fat-lto-objects"])


def _archive_recipe(receipt, rows, capture):
    """Check declarations only; deliberately no archive decoder or map parser."""
    path, digest = _ordinary._core._path, _ordinary._core._hash
    for key, expected in (("ArchiveMemberIndices", ARCHIVE_MEMBER_INDICES),
                          ("ExplicitObjectIndices", EXPLICIT_OBJECT_INDICES)):
        value = receipt.get(key)
        _need(type(value) is list and all(type(index) is int for index in value)
              and value == list(expected), "exact literal " + key)
    archive = receipt.get("Archive")
    _need(type(archive) is dict, "archive declaration required")
    archive_path = capture + "/archive/libcm3_context.a"
    _need(path(archive.get("Path")) == archive_path, "archive path")
    archive_hash = digest(archive.get("Sha256"))
    _need(archive.get("Format") == "GNU-ar-regular-32bit-index"
          and type(archive.get("MemberCount")) is int and archive["MemberCount"] == 6,
          "regular indexed six-member archive declaration")
    members = archive.get("Members")
    _need(type(members) is list and len(members) == 6, "six ordered member declarations")
    bound = []
    for index, member in enumerate(members):
        _need(type(member) is dict and type(member.get("SourceIndex")) is int
              and member["SourceIndex"] == index and type(member.get("Ordinal")) is int
              and member["Ordinal"] == index, "literal member source index/order")
        row = rows[index]
        obj = path(row["Object"])
        _need(member.get("Name") == obj.rsplit("/", 1)[-1]
              and path(member.get("Object")) == obj
              and path(member.get("Source")) == path(row["Source"])
              and digest(member.get("Sha256")) == digest(row["ObjectSha256"]),
              "member source/object/hash binding")
        bound.append(dict(SourceIndex=index, Name=member["Name"], Object=obj,
                          DeclaredObjectSha256=digest(member["Sha256"])))
    providers = [*(path(rows[index]["Object"]) for index in EXPLICIT_OBJECT_INDICES), archive_path]
    links = receipt.get("Links")
    _need(type(links) is list and len(links) == 2, "two final link declarations required")
    for kind, link in zip(("ordinary", "emit-relocs"), links):
        _need(type(link) is dict and link.get("Kind") == kind, "ordered final link kinds")
        inputs = link.get("LinkInputs")
        _need(type(inputs) is list and [path(value) for value in inputs] == providers,
              "startup8/application7/expectation6 must precede archive")
        _need(path(link.get("Archive")) == archive_path
              and digest(link.get("ArchiveSha256")) == archive_hash, "twin archive binding")
    return dict(Path=archive_path, DeclaredSha256=archive_hash, Members=bound,
                ArchiveMemberIndices=list(ARCHIVE_MEMBER_INDICES),
                ExplicitObjectIndices=list(EXPLICIT_OBJECT_INDICES), LinkInputs=providers)


def inspect_provider_dependencies(sources, receipt_bytes, *, source_root, capture_root):
    """Bind nine real-schema LTO TU/dependency declarations and archive recipe.

    Supplied project bytes are checked; all output hashes and producer identity
    remain declarations. Receipt PASS is neither required nor trusted as proof.
    """
    inspection = inspect_sources(sources)
    receipt = _parse(receipt_bytes)
    facts = profile_contract()
    for key, expected in (("Profile", "CM3"), ("Mode", MODE), ("Cohort", facts["Cohort"]),
                          ("Linkage", "archive"), ("SourceInventorySha256", facts["SourceInventorySha256"]),
                          ("CaptureContract", "CURRENT_CM3_LTO_ARCHIVE_CAPTURE_V1"),
                          ("CurrentCaptureRoute", "CM3/O2-lto/archive/native")):
        _need(type(receipt.get(key)) is str and receipt[key] == expected, "wrong " + key)
    _need(receipt.get("LTO") is True, "LTO must be literal true")
    for key, expected in (("TranslationUnits", 9), ("SlimIRObjects", 8)):
        _need(type(receipt.get(key)) is int and receipt[key] == expected, "literal " + key)
    rows = receipt.get("Sources")
    _need(type(rows) is list and len(rows) == 9, "exact ordered nine source records required")
    path = _ordinary._core._path
    root, capture = path(source_root), path(capture_root)
    _need(root.endswith("/source"), "source_root must end in /source")
    _need(not root.casefold().startswith(capture.casefold() + "/")
          and not capture.casefold().startswith(root.casefold() + "/")
          and root.casefold() != capture.casefold(), "source/capture roots overlap")
    declared = _input_hashes(receipt.get("InputHashes"))
    producer = receipt.get("CaptureProducer")
    _need(type(producer) is dict, "capture producer declaration required")
    producer_path = path(producer.get("Path"))
    _need(producer_path.endswith("/tools/fixtures/cm3_current_lto_archive/capture.py")
          and _ordinary._core._hash(producer.get("Sha256")) == EXPECTED_PRODUCER_SHA256
          and declared.get(producer_path) == EXPECTED_PRODUCER_SHA256,
          "current archive producer pin/InputHashes binding")
    bound, external = [], {}
    for index, (relative, row) in enumerate(zip(source_order(), rows)):
        _need(type(row) is dict, "source row must be an object")
        source, digest = root + "/" + relative, _sha(sources[relative])
        _need(path(row.get("Source")) == source, "source order/path mismatch")
        _need(_ordinary._core._hash(row.get("SourceSha256")) == digest, "source hash mismatch")
        stem = relative.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        obj = capture + "/objects/" + format(index, "02d") + "-" + stem + ".o"
        dep = obj[:-2] + ".d"
        _need(path(row.get("Object")) == obj and path(row.get("DependencyFile")) == dep,
              "capture object/dependency index/path mismatch")
        object_hash = _ordinary._core._hash(row.get("ObjectSha256"))
        _need(row.get("SlimIR") is (index != 8), "eight declared slim C inputs and native startup required")
        flags = _flags(row.get("CompileFlags"))
        _need(flags == _expected_flags(root, index, relative), "fixed CM3/O2-lto compile flag recipe")
        _need(row.get("CompileDependenciesVerified") is True, "dependencies not declared verified")
        actual = _ordinary._core._dependencies(row.get("ActualCompileDependencies"))
        if "Dependencies" in row:
            _need(_ordinary._core._dependencies(row["Dependencies"]) == actual,
                  "optional declared/actual dependency records differ")
        _need(actual.get(source) == digest, "own source actual dependency missing/different")
        captured = []
        for name, dependency_hash in actual.items():
            _need(declared.get(name) == dependency_hash, "actual dependency not equal to declared capture input")
            if name.casefold().startswith(root.casefold() + "/"):
                _need(name.startswith(root + "/"), "case-aliased project dependency root")
                relative_name = name[len(root) + 1:]
                _need(relative_name in sources and _sha(sources[relative_name]) == dependency_hash,
                      "captured project dependency bytes missing/different: " + relative_name)
                captured.append(relative_name)
            else:
                _need(name not in external or external[name] == dependency_hash, "external dependency hash conflict")
                external[name] = dependency_hash
        mandatory = {relative}
        if index <= 4:
            mandatory.update(("context/context_port_abi.h", "context/context_api_attributes.h",
                              "context/context_api_types.h", "fiber/fiber_api_attributes.h"))
        if index in (0, 1, 3, 4):
            mandatory.add("context/context_runtime_port_abi.h")
        _need(mandatory <= set(captured), "canonical provider header dependency missing")
        bound.append(dict(ObjectIndex=index, Source=relative, Object=obj, DependencyFile=dep,
                          DeclaredObjectSha256=object_hash, DeclaredSlimIR=index != 8,
                          CompileFlags=flags, Dependencies=sorted(captured)))
    archive = _archive_recipe(receipt, rows, capture)
    return dict(_metadata(), ReceiptSha256=_sha(receipt_bytes), SourceInspection=inspection,
                DeclaredProviderDependenciesBound=True, DeclaredDependencyAuthority="CAPTURE_INPUT_HASHES",
                DeclaredArchiveRecipeBound=True, DeclaredArchive=archive,
                DeclaredCaptureProducer=dict(Path=producer_path, Sha256=EXPECTED_PRODUCER_SHA256),
                SeedDiscoveryDependencySetCompared=False, SourceRoot=root, CaptureRoot=capture,
                Providers=bound, UnverifiedExternalDependencies=[dict(Path=name, Sha256=digest)
                    for name, digest in sorted(external.items())], Scope=_scope())
