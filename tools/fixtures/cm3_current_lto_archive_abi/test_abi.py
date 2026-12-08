"""Retained host-only CM3 archive ABI metadata controls, never admission."""

import argparse
import ast
from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback
import types
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / "abi.py"
ORDINARY = HERE.parent / "ordinary_final_cell/abi.py"
CORE = HERE.parent / "cm0_final_cell/abi.py"
DIRECT = HERE.parent / "cm3_lto_abi_controls/abi.py"
PRODUCER = HERE.parent / "cm3_current_lto_archive/capture.py"
PRODUCER_SHA = "0007D32D308F9359F28579A0878749A854C444460D51CED1F80AD05572E85045"
PINS = {ORDINARY: "43F2E49D638D0E586A24AD2B32D0B8D86C58CC9A63E134EF6AF064437278CAE5",
        CORE: "F5AA5CE6BD21130249D571D0AA03BD72C735DA04832C2B6DBF13EFD548CB4F4B",
        DIRECT: "672508E25F984A6F3F7224E019395C874C2745786D318390699F80BCCD055CC6",
        PRODUCER: PRODUCER_SHA}
HEADERS = ("context/context_port_abi.h", "context/context_runtime_port_abi.h",
           "context/context_api_attributes.h", "context/context_api_types.h", "context/context_panic.h",
           "context/context_runtime_state.h", "fiber/fiber_api_attributes.h", "fiber/fiber_runtime_port_abi.h",
           "fiber/port/fiber_port_runtime_abi.h")
ORDER = ("context/context_core.c", "context/context_runtime_state.c", "context/context_panic.c",
         "fiber/port/ARM_CM3/fiber_port.c", "fiber/port/ARM_CM3/fiber_port_boot.c",
         "fiber/port/ARM_CM3/fiber_port_exception.c", "fiber/port/fiber_port_context_cohort_expectation.c",
         "tools/fixtures/classic_final_image/application.c", "tools/fixtures/classic_final_image/startup.S")
SOURCE_ROOT = "C:/synthetic/seed/Native/source"
CAPTURE_ROOT = "C:/synthetic/capture/native-O2-lto"
PRODUCER_PATH = "C:/synthetic/repo/tools/fixtures/cm3_current_lto_archive/capture.py"
COHORT = "cm3-cortex-m3-soft-nofpu-none-v1-mpu0-p4-b16-aapcs-default"
INVENTORY = "69A66CB09D699EA45A30B21BF4DBCD569CBE637A7770125E76EE64323D862313"
NAMES = ("fiber_port_context_init", "fiber_port_runtime_memory_barrier", "fiber_port_panic_wait",
         "fiber_port_require_scheduler_configuration_environment", "fiber_port_runtime_prepare_start",
         "fiber_port_runtime_select_first", "fiber_port_runtime_start_first", "fiber_port_runtime_schedule",
         "fiber_internal_runtime_select_scheduler_candidate", "fiber_internal_runtime_publish_current_context",
         "fiber_internal_runtime_require_current_context", "fiber_internal_task_return")
PROTOTYPES = (
    "void fiber_port_context_init(CtxrtContextV1 *context, void *stack_begin, void *stack_end, CtxrtEntryFnV1 entry, void *arg);",
    "void fiber_port_runtime_memory_barrier(void);", "void fiber_port_panic_wait(void);",
    "void fiber_port_require_scheduler_configuration_environment(void);", "void fiber_port_runtime_prepare_start(void);",
    "CtxrtContextV1 *fiber_port_runtime_select_first(void);", "void fiber_port_runtime_start_first(CtxrtContextV1 *first);",
    "void fiber_port_runtime_schedule(void);",
    "CtxrtContextV1 *fiber_internal_runtime_select_scheduler_candidate(CtxrtContextV1 *current);",
    "void fiber_internal_runtime_publish_current_context(CtxrtContextV1 *next);",
    "void fiber_internal_runtime_require_current_context(void);", "void fiber_internal_task_return(void);")
ATTRIBUTE = '__attribute__((no_sanitize("address", "undefined", "thread"))) '
EXPECTED_METHODS = 14
BUFFERS = {}
ABI = None
OUTPUT = None
CASE_COUNT = 0


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("ascii")


def retained(value):
    if type(value) in (bytes, bytearray):
        return dict(Type=type(value).__name__, Hex=value.hex())
    if type(value) in (tuple, list):
        return [retained(item) for item in value]
    if type(value) is dict:
        return {key: retained(item) for key, item in value.items()}
    return value


def sources():
    return {name: BUFFERS[ROOT / name] for name in HEADERS + ORDER}


def cpp():
    return ('# 1 "' + SOURCE_ROOT + '/context/context_port_abi.h" 1\n'
            + "\n".join(ATTRIBUTE + row for row in PROTOTYPES[:8])
            + '\n# 1 "' + SOURCE_ROOT + '/context/context_runtime_port_abi.h" 1\n'
            + "\n".join(ATTRIBUTE + row for row in PROTOTYPES[8:]) + "\n").encode("ascii")


def flags(index):
    if index == 8:
        return ["-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft", "-O2", "-g0", "-DPILOT_HAS_VTOR=1"]
    return ["-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft", "-O2", "-std=gnu11", "-g0",
        "-ffreestanding", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra",
        "-Werror=implicit-function-declaration", "-Werror=attributes", "-Werror=ignored-attributes",
        "-DFIBER_PORT_ARMV7M=1", "-DFIBER_PORT_BUILD_SELECTED=1", "-DFIBER_SCHEDULER_BASEPRI=16",
        "-I" + SOURCE_ROOT + "/tools/fixtures/classic_final_image", "-I" + SOURCE_ROOT + "/fiber/port/ARM_CM3",
        "-I" + SOURCE_ROOT + "/fiber/port", "-I" + SOURCE_ROOT + "/fiber", "-I" + SOURCE_ROOT + "/context",
        "-I" + SOURCE_ROOT, "-IC:/synthetic/seed/Native/cmsis", "-include",
        SOURCE_ROOT + "/tools/fixtures/classic_final_image/main.h",
        "-I" + SOURCE_ROOT + "/" + ORDER[index].rsplit("/", 1)[0], "-flto", "-fno-fat-lto-objects"]


def receipt():
    data, rows, inputs = sources(), [], {PRODUCER_PATH: PRODUCER_SHA}
    for index, name in enumerate(ORDER):
        names = {name}
        if index <= 4:
            names.update(("context/context_port_abi.h", "context/context_api_attributes.h",
                          "context/context_api_types.h", "fiber/fiber_api_attributes.h"))
        if index in (0, 1, 3, 4):
            names.add("context/context_runtime_port_abi.h")
        deps = [dict(Path=SOURCE_ROOT + "/" + item, Sha256=sha(data[item])) for item in sorted(names)]
        deps.append(dict(Path=CAPTURE_ROOT + "/toolchain/include/stdint.h", Sha256="B" * 64))
        inputs.update({row["Path"]: row["Sha256"] for row in deps})
        stem = name.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        obj = CAPTURE_ROOT + "/objects/" + format(index, "02d") + "-" + stem + ".o"
        rows.append(dict(Source=SOURCE_ROOT + "/" + name, SourceSha256=sha(data[name]),
            Object=obj, DependencyFile=obj[:-2] + ".d", ObjectSha256="A" * 64, CompileFlags=flags(index),
            SlimIR=index != 8, CompileDependenciesVerified=True, ActualCompileDependencies=deps))
    archive = dict(Path=CAPTURE_ROOT + "/archive/libcm3_context.a", Sha256="C" * 64,
        Format="GNU-ar-regular-32bit-index", MemberCount=6, Members=[dict(Ordinal=index, SourceIndex=index,
            Name=rows[index]["Object"].rsplit("/", 1)[-1], Object=rows[index]["Object"],
            Source=rows[index]["Source"], Sha256=rows[index]["ObjectSha256"]) for index in range(6)])
    return dict(Profile="CM3", Cohort=COHORT, Mode="O2-lto", Linkage="archive", LTO=True,
        TranslationUnits=9, SlimIRObjects=8, Sources=rows, InputHashes=inputs, SourceInventorySha256=INVENTORY,
        CaptureProducer=dict(Path=PRODUCER_PATH, Sha256=PRODUCER_SHA),
        CaptureContract="CURRENT_CM3_LTO_ARCHIVE_CAPTURE_V1", CurrentCaptureRoute="CM3/O2-lto/archive/native",
        ArchiveMemberIndices=list(range(6)), ExplicitObjectIndices=[8, 7, 6], Archive=archive,
        Links=[dict(Kind=kind, Archive=archive["Path"], ArchiveSha256=archive["Sha256"],
                    LinkInputs=[rows[index]["Object"] for index in (8, 7, 6)] + [archive["Path"]])
               for kind in ("ordinary", "emit-relocs")])


def no_processes():
    stack = ExitStack()
    stack.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("host controls cannot start processes")))
    stack.enter_context(patch.object(os, "system", side_effect=AssertionError("host controls cannot execute commands")))
    return stack


class AbiTests(unittest.TestCase):
    def setUp(self):
        self.directory = OUTPUT / self._testMethodName
        self.directory.mkdir(exist_ok=False)
        self.calls = 0

    def invoke(self, name, *args, **kwargs):
        global CASE_COUNT
        self.calls += 1
        CASE_COUNT += 1
        directory = self.directory / ("%03d" % self.calls)
        directory.mkdir()
        directory.joinpath("input.json").write_bytes(encoded(dict(Call=name, Args=retained(args), Kwargs=retained(kwargs))))
        function = ABI
        for item in name.split("."):
            function = getattr(function, item)
        try:
            result = function(*args, **kwargs)
        except Exception as error:
            directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RAISED", Type=type(error).__name__, Error=str(error))))
            raise
        directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RETURNED", Result=retained(result))))
        return result

    def inspect(self, value=None, data=None, **kwargs):
        return self.invoke("inspect_provider_dependencies", sources() if data is None else data,
            encoded(receipt() if value is None else value), source_root=kwargs.get("source_root", SOURCE_ROOT),
            capture_root=kwargs.get("capture_root", CAPTURE_ROOT))

    def no_credit(self, record):
        self.assertEqual((record["Profile"], record["Mode"], record["Linkage"]), ("CM3", "O2-lto", "archive"))
        self.assertEqual(record["AdapterScope"], "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_DECLARATION_PROVIDER_ADMISSION_ONLY")
        self.assertEqual(record["TargetContract"]["Linkage"], "archive")
        self.assertIs(type(record["Scope"]["RequiredCellsSatisfied"]), int)
        self.assertEqual(record["Scope"]["RequiredCellsSatisfied"], 0)
        for key, value in record["Scope"].items():
            if key != "RequiredCellsSatisfied":
                self.assertIs(value, False, key)

    def test_archive_contract_and_five_independent_oracle_sources(self):
        before = self.invoke("_ordinary.profile_contract", "CM3")
        facts = self.invoke("profile_contract")
        self.assertEqual((facts["Architecture"], facts["FloatABI"], facts["SchedulerBASEPRI"]), ("ARMV7M", "soft", 16))
        self.assertEqual(facts["ExpectedProducerSha256"], PRODUCER_SHA)
        self.assertEqual(facts["AllowedModes"], ["O2-lto"])
        self.assertEqual(facts["ArchiveMemberIndices"], list(range(6)))
        self.assertEqual(facts["ExplicitObjectIndices"], [8, 7, 6])
        expected, probes = self.invoke("_ordinary.emit_probes", "CM3"), self.invoke("emit_probes")
        self.assertEqual(tuple(probes), ("types.c", "attributes.c", "slot_read.c", "slot_write.c", "slot_address.c"))
        for name, row in probes.items():
            self.no_credit(row)
            self.assertEqual(row["Source"], expected[name]["Source"])
            self.assertEqual(row["SourceSha256"], sha(row["Source"].encode("ascii")))
            self.assertIs(row["ExpectedCompile"], name in ("types.c", "attributes.c"))
        self.assertIn("cm0_expected_noreturn_void", probes["types.c"]["Source"])
        self.assertIn("!defined(__ARM_ARCH_7M__)", probes["types.c"]["Source"])
        self.assertIn("ICE", str(probes["attributes.c"]["UnprovenAttributes"]))
        facts["AllowedModes"].append("O3-lto")
        self.assertEqual(self.invoke("profile_contract")["AllowedModes"], ["O2-lto"])
        self.assertEqual(self.invoke("_ordinary.profile_contract", "CM3"), before)

    def test_eighteen_sources_are_independent_fixed_raw_pins(self):
        row = self.invoke("inspect_sources", sources())
        self.no_credit(row)
        self.assertEqual(len(row["Sources"]), 18)
        self.assertEqual(tuple(ABI.source_order()), ORDER)
        for kind in ("missing", "changed", "alias", "nonbytes", "traversal"):
            data = sources()
            if kind == "missing":
                del data[HEADERS[0]]
            elif kind == "changed":
                data[HEADERS[0]] += b" "
            elif kind == "alias":
                data[HEADERS[0].upper()] = data[HEADERS[0]]
            elif kind == "nonbytes":
                data[HEADERS[0]] = bytearray(data[HEADERS[0]])
            else:
                data["context/../context/x.h"] = b""
            with self.subTest(kind=kind), self.assertRaises(ABI.Rejected):
                self.invoke("inspect_sources", data)

    def test_twelve_cpp_declarations_keep_no_sanitize_limit(self):
        row = self.invoke("inspect_preprocessed_attributes", cpp())
        self.no_credit(row)
        self.assertEqual((row["ForwardDeclarations"], row["ReverseDeclarations"]), (8, 4))
        self.assertEqual(len(row["Declarations"]), 12)
        for raw in (cpp().replace(b'"thread"', b'"memory"', 1), cpp() + ATTRIBUTE.encode() + PROTOTYPES[8].encode(),
                    cpp().replace(b"context/context_port_abi.h", b"context/foreign.h"),
                    cpp().replace(b"no_sanitize", b"no_instrument_function", 1)):
            with self.subTest(raw=raw[:80]), self.assertRaises(ABI.Rejected):
                self.invoke("inspect_preprocessed_attributes", raw)

    def test_actual_compile_schema_archive_recipe_and_truthful_byte_limits(self):
        value = receipt()
        value["Status"] = "FAIL"
        row = self.inspect(value)
        self.no_credit(row)
        self.assertTrue(row["DeclaredProviderDependenciesBound"])
        self.assertTrue(row["DeclaredArchiveRecipeBound"])
        self.assertIs(row["SeedDiscoveryDependencySetCompared"], False)
        self.assertEqual(row["DeclaredDependencyAuthority"], "CAPTURE_INPUT_HASHES")
        self.assertEqual([item["DeclaredSlimIR"] for item in row["Providers"]], [True] * 8 + [False])
        self.assertEqual([item["Source"] for item in row["Providers"]], list(ORDER))
        self.assertEqual(row["DeclaredArchive"]["LinkInputs"], value["Links"][0]["LinkInputs"])
        self.assertEqual(row["ReceiptSha256"], sha(encoded(value)))
        self.assertEqual(row["UnverifiedExternalDependencies"],
                         [dict(Path=CAPTURE_ROOT + "/toolchain/include/stdint.h", Sha256="B" * 64)])
        self.assertNotIn("ArchiveExtractionRows", row["DeclaredArchive"])

    def test_producer_inventory_and_native_archive_route_are_not_direct(self):
        controls = (("CaptureContract", "CURRENT_CM3_LTO_CAPTURE_V1"),
                    ("CurrentCaptureRoute", "CM3/O2-lto/direct/native"),
                    ("CurrentCaptureRoute", "CM3/O2-lto/archive/reference"),
                    ("SourceInventorySha256", "A" * 64))
        for field, bad in controls:
            value = receipt()
            value[field] = bad
            with self.subTest(field=field), self.assertRaises(ABI.Rejected):
                self.inspect(value)
        for kind in ("missing", "old-pin", "bad-path", "missing-input", "wrong-input", "boolean-pin"):
            value = receipt()
            if kind == "missing":
                del value["CaptureProducer"]
            elif kind == "old-pin":
                value["CaptureProducer"]["Sha256"] = "1191CDCDA9FC9312B09858D6439674DBCA19ABFCE5B0108F3575AEF3C65C0852"
            elif kind == "bad-path":
                value["CaptureProducer"]["Path"] = PRODUCER_PATH.replace("cm3_current_lto_archive", "cm3_current_lto_capture")
            elif kind == "missing-input":
                del value["InputHashes"][PRODUCER_PATH]
            elif kind == "wrong-input":
                value["InputHashes"][PRODUCER_PATH] = "F" * 64
            else:
                value["CaptureProducer"]["Sha256"] = True
            with self.subTest(kind=kind), self.assertRaises(ABI.Rejected):
                self.inspect(value)

    def test_exact_typed_target_mode_and_nine_translation_units(self):
        for field, bad in (("Profile", "CM4"), ("Mode", "O2"), ("Mode", True), ("Mode", "Os-lto"),
                ("Cohort", COHORT.replace("b16", "b32")), ("Linkage", "direct"), ("LTO", 1),
                ("TranslationUnits", 9.0), ("TranslationUnits", True), ("SlimIRObjects", 8.0)):
            value = receipt()
            value[field] = bad
            with self.subTest(field=field, bad=bad), self.assertRaises(ABI.Rejected):
                self.inspect(value)
        for rows in (receipt()["Sources"][:-1], receipt()["Sources"] + [receipt()["Sources"][0]]):
            value = receipt()
            value["Sources"] = rows
            with self.assertRaises(ABI.Rejected):
                self.inspect(value)

    def test_source_order_and_object_dependency_paths_and_roots(self):
        for field in ("Source", "SourceSha256", "Object", "DependencyFile", "ObjectSha256", "order"):
            value = receipt()
            if field == "order":
                value["Sources"][0], value["Sources"][1] = value["Sources"][1], value["Sources"][0]
            else:
                value["Sources"][0][field] = "F" * 64 if field.endswith("Sha256") else CAPTURE_ROOT + "/wrong"
            with self.subTest(field=field), self.assertRaises(ABI.Rejected):
                self.inspect(value)
        for options in (dict(source_root=CAPTURE_ROOT), dict(capture_root=SOURCE_ROOT),
                        dict(capture_root=SOURCE_ROOT + "/child"), dict(source_root=True)):
            with self.subTest(options=options), self.assertRaises(ABI.Rejected):
                self.inspect(**options)

    def test_exact_genuine_slim_lto_flags_and_native_startup(self):
        for index, change in ((0, "-O3"), (0, "-mcpu=cortex-m4"), (0, "-DFIBER_SCHEDULER_BASEPRI=32"),
                (0, "-ffat-lto-objects"), (0, "-DFIBER_PORT_SCHEDULER_BASEPRI=16"), (8, "-flto")):
            value = receipt()
            value["Sources"][index]["CompileFlags"].append(change)
            with self.subTest(index=index, change=change), self.assertRaises(ABI.Rejected):
                self.inspect(value)
        for field, bad in (("SlimIR", 1), ("SlimIR", False), ("CompileDependenciesVerified", 1),
                           ("CompileFlags", [True]), ("CompileFlags", flags(0)[:-2])):
            value = receipt()
            value["Sources"][0][field] = bad
            with self.subTest(field=field), self.assertRaises(ABI.Rejected):
                self.inspect(value)

    def test_own_canonical_dependencies_and_declared_input_authority(self):
        for target in (ORDER[0], "context/context_port_abi.h", "context/context_runtime_port_abi.h",
                       "context/context_api_attributes.h", "fiber/fiber_api_attributes.h"):
            value = receipt()
            value["Sources"][0]["ActualCompileDependencies"] = [row for row in
                value["Sources"][0]["ActualCompileDependencies"] if row["Path"] != SOURCE_ROOT + "/" + target]
            with self.subTest(target=target), self.assertRaises(ABI.Rejected):
                self.inspect(value)
        for kind in ("missing-input", "changed-input", "aliased-input", "duplicate", "extra-project", "empty"):
            value = receipt()
            deps = value["Sources"][0]["ActualCompileDependencies"]
            name = deps[0]["Path"]
            if kind == "missing-input":
                del value["InputHashes"][name]
            elif kind == "changed-input":
                value["InputHashes"][name] = "F" * 64
            elif kind == "aliased-input":
                value["InputHashes"][name.upper()] = value["InputHashes"][name]
            elif kind == "duplicate":
                deps.append(copy.deepcopy(deps[0]))
            elif kind == "extra-project":
                name = SOURCE_ROOT + "/uncaptured.h"
                deps.append(dict(Path=name, Sha256="F" * 64))
                value["InputHashes"][name] = "F" * 64
            else:
                value["Sources"][0]["ActualCompileDependencies"] = []
            with self.subTest(kind=kind), self.assertRaises(ABI.Rejected):
                self.inspect(value)

    def test_optional_dependencies_cannot_replace_actual_schema(self):
        value = receipt()
        for row in value["Sources"]:
            row["Dependencies"] = copy.deepcopy(row["ActualCompileDependencies"])
        self.inspect(value)
        value["Sources"][0]["Dependencies"][0]["Sha256"] = "F" * 64
        with self.assertRaises(ABI.Rejected):
            self.inspect(value)
        value = receipt()
        value["Sources"][0]["Dependencies"] = value["Sources"][0].pop("ActualCompileDependencies")
        with self.assertRaises(ABI.Rejected):
            self.inspect(value)

    def test_archive_members_and_indices_are_exact_and_not_boolean_aliases(self):
        for kind in ("indices", "explicit", "bool-index", "member-count", "missing", "member-index",
                     "bool-source", "bool-ordinal", "name", "object", "source", "hash", "format", "path"):
            value = receipt()
            archive, member = value["Archive"], value["Archive"]["Members"][0]
            if kind == "indices":
                value["ArchiveMemberIndices"] = list(range(5))
            elif kind == "explicit":
                value["ExplicitObjectIndices"] = [6, 7, 8]
            elif kind == "bool-index":
                value["ArchiveMemberIndices"][0] = False
            elif kind == "member-count":
                archive["MemberCount"] = 6.0
            elif kind == "missing":
                archive["Members"].pop()
            elif kind == "member-index":
                member["SourceIndex"] = 1
            elif kind == "bool-source":
                member["SourceIndex"] = False
            elif kind == "bool-ordinal":
                member["Ordinal"] = False
            elif kind in ("name", "object", "source", "hash"):
                member[{"name": "Name", "object": "Object", "source": "Source", "hash": "Sha256"}[kind]] = "F" * 64
            elif kind == "format":
                archive["Format"] = "thin"
            else:
                archive["Path"] = CAPTURE_ROOT + "/other.a"
            with self.subTest(kind=kind), self.assertRaises(ABI.Rejected):
                self.inspect(value)

    def test_both_twin_recipes_require_startup_application_expectation_before_archive(self):
        for twin in (0, 1):
            for kind in ("order", "missing", "direct", "archive-first", "forced", "kind", "hash", "archive"):
                value = receipt()
                link = value["Links"][twin]
                if kind == "order":
                    link["LinkInputs"][0], link["LinkInputs"][1] = link["LinkInputs"][1], link["LinkInputs"][0]
                elif kind == "missing":
                    link["LinkInputs"].pop(2)
                elif kind == "direct":
                    link["LinkInputs"] = [row["Object"] for row in value["Sources"]]
                elif kind == "archive-first":
                    link["LinkInputs"] = link["LinkInputs"][-1:] + link["LinkInputs"][:-1]
                elif kind == "forced":
                    link["LinkInputs"].insert(0, "--whole-archive")
                elif kind == "kind":
                    link["Kind"] = "ordinary" if twin else "emit-relocs"
                elif kind == "hash":
                    link["ArchiveSha256"] = "D" * 64
                else:
                    link["Archive"] = CAPTURE_ROOT + "/other.a"
                with self.subTest(twin=twin, kind=kind), self.assertRaises(ABI.Rejected):
                    self.inspect(value)
        value = receipt()
        value["Links"].pop()
        with self.assertRaises(ABI.Rejected):
            self.inspect(value)

    def test_pure_calls_no_direct_verdict_delegation_and_unchanged_low_level_recipe(self):
        data, value = sources(), receipt()
        before = copy.deepcopy(value)
        with patch("builtins.open", side_effect=AssertionError("pure call opened file")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("pure call read file")):
            self.inspect(value, data)
            self.invoke("emit_probes")
            self.invoke("inspect_preprocessed_attributes", cpp())
        self.assertEqual(value, before)
        self.assertEqual(data, sources())
        actual, old = ast.parse(BUFFERS[SUBJECT]), ast.parse(BUFFERS[DIRECT])
        for tree in (actual,):
            self.assertFalse(any(isinstance(node, ast.Attribute) and node.attr == "inspect_provider_dependencies"
                                 for node in ast.walk(tree)))
        for name in ("_flags", "_expected_flags", "_input_hashes"):
            bodies = [next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name).body
                      for tree in (actual, old)]
            self.assertEqual(ast.dump(ast.Module(body=bodies[0], type_ignores=[])),
                             ast.dump(ast.Module(body=bodies[1], type_ignores=[])))
        with patch.object(Path, "read_bytes", return_value=b"raise AssertionError('unauthenticated execution')\n"), \
                self.assertRaisesRegex(ValueError, "source identity"):
            self.invoke("_load_ordinary")

    def test_malformed_duplicate_nonfinite_and_nonbytes_receipts_reject(self):
        for raw in (b"[]", b"null", b"true", b"{", b"\xff", b'{"Mode":1,"mode":2}',
                    b'{"x":NaN}', b'{"x":Infinity}', "not bytes", bytearray(b"{}")):
            with self.subTest(raw=raw), self.assertRaises(ABI.Rejected):
                self.invoke("inspect_provider_dependencies", sources(), raw,
                            source_root=SOURCE_ROOT, capture_root=CAPTURE_ROOT)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    global OUTPUT, ABI, BUFFERS, CASE_COUNT
    OUTPUT = args.output_dir.resolve()
    if OUTPUT.exists() or args.output_dir.is_symlink() or OUTPUT.is_relative_to(ROOT) or ROOT.is_relative_to(OUTPUT):
        parser.error("fresh external durable output required")
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        parser.error("fresh unoptimized isolated -I -S -B Python required")
    paths = (Path(__file__).resolve(), SUBJECT, *PINS, *(ROOT / name for name in HEADERS + ORDER))
    BUFFERS = {path: path.read_bytes() for path in paths}
    opening = {str(path): sha(raw) for path, raw in BUFFERS.items()}
    OUTPUT.mkdir(parents=True, exist_ok=False)
    OUTPUT.joinpath("source-buffers").mkdir()
    copies = []
    for index, (path, raw) in enumerate(BUFFERS.items()):
        relative = "source-buffers/%02d-%s" % (index, path.name)
        OUTPUT.joinpath(relative).write_bytes(raw)
        copies.append(dict(Original=str(path), Captured=relative, Size=len(raw), Sha256=sha(raw)))
    report = dict(Status="FAIL", Tests=0, FixtureCases=0, ExpectedTestMethods=EXPECTED_METHODS,
        Failures=0, Errors=0, Skipped=0, FailureDetails=[], SourceHashes=opening, SourceBuffers=copies,
        Scope="PURE_SYNTHETIC_CURRENT_CM3_O2_LTO_ARCHIVE_ABI_METADATA_CONTROLS_ONLY",
        SyntheticReceipts=True, Admission=False, ActualCaptureRead=False, ActualCompilerExecuted=False,
        ActualELFTested=False, TargetExecuted=False, Qualification=False, FullABIProof=False,
        FullSemanticABIProof=False, RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
    CASE_COUNT = 0
    try:
        for path, expected in PINS.items():
            if sha(BUFFERS[path]) != expected:
                raise ValueError("frozen helper/source pin mismatch: " + str(path))
        ABI = types.ModuleType("_current_archive_abi_host_subject")
        ABI.__file__ = str(SUBJECT)

        def loader_bytes(path):
            if path in (ORDINARY, CORE):
                return BUFFERS[path]
            raise AssertionError("unexpected import-time file read: " + str(path))

        with no_processes():
            with patch.object(Path, "read_bytes", loader_bytes):
                exec(compile(BUFFERS[SUBJECT], str(SUBJECT), "exec"), ABI.__dict__)
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(AbiTests)
            if suite.countTestCases() != EXPECTED_METHODS:
                raise ValueError("exact fourteen implemented test methods required")
            result = unittest.TextTestRunner(verbosity=2).run(suite)
        report.update(Status="PASS" if result.wasSuccessful() and not result.skipped else "FAIL",
            Tests=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
            FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    except Exception:
        report.update(Status="FAIL", Errors=report["Errors"] + 1, Error=traceback.format_exc())

    def inventory():
        return {path.relative_to(OUTPUT).as_posix(): dict(Size=path.stat().st_size, Sha256=sha(path.read_bytes()))
                for path in sorted(OUTPUT.rglob("*")) if path.is_file()
                and path.relative_to(OUTPUT).as_posix() not in ("fixture-manifest.json", "results.json")}

    retained_files = inventory()
    manifest = encoded(dict(Scope="SYNTHETIC_FIXTURE_BYTES_NOT_PRODUCTION_ADMISSION", SourceBuffers=copies, Files=retained_files))
    manifest_path = OUTPUT / "fixture-manifest.json"
    manifest_path.write_bytes(manifest)
    first = inventory()
    closing = {str(path): sha(path.read_bytes()) for path in paths}
    copies_match = all(first.get(row["Captured"]) == dict(Size=row["Size"], Sha256=row["Sha256"]) for row in copies)
    complete = (report["Status"] == "PASS" and report["Tests"] == EXPECTED_METHODS and retained_files == first
                and opening == closing and copies_match and manifest_path.read_bytes() == manifest)
    report.update(Status="PASS" if complete else "FAIL", FixtureCases=CASE_COUNT, RetainedFiles=len(retained_files),
        FixtureManifest="fixture-manifest.json", FixtureManifestSha256=sha(manifest),
        FixtureInventorySha256=sha(encoded(retained_files)), ClosingFixtureInventorySha256=sha(encoded(first)),
        SecondClosingFixtureInventorySha256=sha(encoded(first)), SourceDrift=opening != closing,
        ClosingSourceHashes=closing, SecondClosingSourceHashes=dict(closing), FixtureClosingChecks=2,
        SourceClosureVerified=opening == closing, AccountingVerified=complete)
    receipt_path = OUTPUT / "results.json"
    intended = encoded(report)
    receipt_path.write_bytes(intended)
    second = inventory()
    second_sources = {str(path): sha(path.read_bytes()) for path in paths}
    complete = (complete and first == second and second_sources == opening
                and receipt_path.read_bytes() == intended and manifest_path.read_bytes() == manifest)
    report.update(Status="PASS" if complete else "FAIL", AccountingVerified=complete,
        SecondClosingSourceHashes=second_sources, SourceDrift=opening != closing or opening != second_sources,
        SourceClosureVerified=opening == closing == second_sources,
        SecondClosingFixtureInventorySha256=sha(encoded(second)))
    final = encoded(report)
    if final != intended:
        receipt_path.write_bytes(final)
    if receipt_path.read_bytes() != final:
        raise ValueError("intended durable host receipt bytes")
    print(json.dumps(dict(Status=report["Status"], Receipt=str(receipt_path), Sha256=sha(final))), flush=True)
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
