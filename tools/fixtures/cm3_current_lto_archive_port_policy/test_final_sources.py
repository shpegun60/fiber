"""Retained synthetic host tests for the pure fixed-source adapter only."""

import argparse
import ast
import builtins
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PINS = {
    "ownership": ("tools/fixtures/cm0_final_cell/ownership.py",
                  "F9971A707BC30FFA7AF0B816570ED476B2965F24369BC7A747C18784E5B0A552"),
    "attributes": ("tools/fixtures/cm3_lto_attributes/attributes.py",
                   "93275A5903A67CB2DAEABB76BEF1431B052878BB478455E54343DB20881E83C0"),
}
PATHS = (
    "context/context_core.c", "context/context_runtime_state.c", "context/context_panic.c",
    "context/context_api_decl.h", "context/context_runtime_port_abi.h",
    "context/context_runtime_state.h", "context/context_panic.h", "tools/runtime_sources.json",
)
ENGINE = (
    "fiber_internal_task_return", "ctxrt_v1_init", "ctxrt_v1_current", "ctxrt_v1_start",
    "ctxrt_v1_set_dispatcher", "ctxrt_v1_yield",
)
STATE = (
    "fiber_internal_runtime_load_current_context", "fiber_internal_runtime_select_scheduler_candidate",
    "fiber_internal_runtime_publish_current_context", "fiber_internal_runtime_require_current_context",
    "fiber_internal_scheduler_is_configured", "fiber_internal_runtime_close_context_configuration",
    "fiber_internal_runtime_context_configuration_is_open",
)
PANIC = "fiber_panic"
COLD = "fiber_internal_scheduler_store_pick_next"
PROTECTED = ENGINE + STATE + (PANIC,)
THREAD = (ENGINE[2], ENGINE[5], STATE[0])
SIGNATURES = (
    "void fiber_internal_task_return(void)",
    "void ctxrt_v1_init(CtxrtContextV1 *context, void *stack_begin, void *stack_end, CtxrtEntryFnV1 entry, void *arg)",
    "CtxrtContextV1 *ctxrt_v1_current(void)",
    "void ctxrt_v1_start(void)",
    "void ctxrt_v1_set_dispatcher(CtxrtDispatchFnV1 dispatch, void *user)",
    "void ctxrt_v1_yield(void)",
    "void fiber_internal_scheduler_store_pick_next(CtxrtDispatchFnV1 pick_next, void *user)",
    "CtxrtContextV1 *fiber_internal_runtime_load_current_context(void)",
    "CtxrtContextV1 *fiber_internal_runtime_select_scheduler_candidate(CtxrtContextV1 *current)",
    "void fiber_internal_runtime_publish_current_context(CtxrtContextV1 *next)",
    "void fiber_internal_runtime_require_current_context(void)",
    "uint32_t fiber_internal_scheduler_is_configured(void)",
    "void fiber_internal_runtime_close_context_configuration(void)",
    "uint32_t fiber_internal_runtime_context_configuration_is_open(void)",
    "void fiber_panic(char code)",
)
FUNCTIONS = ENGINE + (COLD,) + STATE + (PANIC,)
SIGNATURE = dict(zip(FUNCTIONS, SIGNATURES))
DECLARATIONS = dict.fromkeys(ENGINE[1:], PATHS[3])
DECLARATIONS.update(dict.fromkeys((ENGINE[0],) + STATE[1:4], PATHS[4]))
DECLARATIONS.update(dict.fromkeys((STATE[0],) + STATE[4:], PATHS[5]))
DECLARATIONS[PANIC] = PATHS[6]
DEFINITIONS = dict.fromkeys(ENGINE, PATHS[0])
DEFINITIONS.update(dict.fromkeys(STATE + (COLD,), PATHS[1]))
DEFINITIONS[PANIC] = PATHS[2]
OUTPUT = None
INTENDED = {}
EVENTS = []
INPUTS = {}
HELPERS = {}
subject = None


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def inject(name, path, raw):
    module = ModuleType(name)
    module.__file__ = str(path)
    module.__dict__["__executed_source_bytes__"] = raw
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def put(name, raw):
    target = OUTPUT / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    INTENDED[name] = sha(raw)


def annotations(name):
    if name == COLD:
        return ""
    tokens = ["CTXRT_API_ATTR_SENSITIVE", "CTXRT_GENERAL_REGS_ONLY"]
    if name in THREAD:
        tokens.append("CTXRT_API_THREAD_FUNCTION")
    if name in (ENGINE[0], ENGINE[3], PANIC):
        tokens.append("CTXRT_API_NORETURN")
    return "\n".join(tokens) + "\n"


def synthetic_buffers():
    """Literal synthetic text, deliberately never compiled or read from runtime."""
    includes = (
        ("context_api_decl.h", "context_panic.h", "context_runtime_port_abi.h",
         "context_runtime_state.h", "context_port_abi.h"),
        ("context_runtime_state.h", "context_panic.h", "context_runtime_port_abi.h"),
        ("context_panic.h", "context_port_abi.h"),
    )
    storage = (
        "",
        '''const unsigned char fiber_internal_runtime_port_abi_v1_anchor = (unsigned char)FIBER_RUNTIME_PORT_ABI_VERSION;
CtxrtContextV1 *volatile fiber_internal_runtime_current_context_slot
    __attribute__((section(".bss.fiber_runtime_current_context_slot"))) = 0;
static CtxrtDispatchFnV1 volatile fiber_internal_runtime_scheduler_pick_next = 0;
static void *volatile fiber_internal_runtime_scheduler_user = 0;
static volatile uint32_t fiber_internal_runtime_scheduler_first_selection_started = 0;
static volatile uint32_t fiber_internal_runtime_context_configuration_closed = 0;
''',
        "static volatile char fiber_internal_fallback_panic_code = 0;\n",
    )
    bodies = (
        "fiber_panic('R');",
        "fiber_port_context_init(context, stack_begin, stack_end, entry, arg);",
        "return fiber_internal_runtime_load_current_context();",
        '''FIBER_REQUIRE(fiber_internal_scheduler_is_configured() != 0u, 'K');
FIBER_REQUIRE(ctxrt_v1_current() == 0, 'k');
fiber_internal_runtime_close_context_configuration();
fiber_port_runtime_prepare_start();
CtxrtContextV1 *const first = fiber_port_runtime_select_first();
fiber_internal_runtime_publish_current_context(first);
fiber_port_runtime_start_first(first);''',
        '''fiber_port_require_scheduler_configuration_environment();
fiber_internal_scheduler_store_pick_next(dispatch, user);''',
        "fiber_port_runtime_schedule();",
        '''fiber_internal_runtime_scheduler_pick_next = pick_next;
fiber_internal_runtime_scheduler_user = user;''',
        "return fiber_internal_runtime_current_context_slot;",
        '''CtxrtDispatchFnV1 pick_next = fiber_internal_runtime_scheduler_pick_next;
void *user = fiber_internal_runtime_scheduler_user;
fiber_internal_runtime_scheduler_first_selection_started = 1u;
CtxrtContextV1 *const next = pick_next(current, user);
FIBER_REQUIRE(next != 0, 'N');
return next;''',
        '''FIBER_REQUIRE(next != 0, 'N');
fiber_internal_runtime_current_context_slot = next;''',
        "FIBER_REQUIRE(fiber_internal_runtime_current_context_slot != 0, 'N');",
        "return fiber_internal_runtime_scheduler_pick_next != 0;",
        '''fiber_port_runtime_memory_barrier();
FIBER_REQUIRE(fiber_internal_runtime_context_configuration_closed == 0u, 'C');
fiber_internal_runtime_context_configuration_closed = 1u;
fiber_port_runtime_memory_barrier();''',
        '''return fiber_internal_runtime_context_configuration_closed == 0u
    && fiber_internal_runtime_current_context_slot == 0
    && fiber_internal_runtime_scheduler_first_selection_started == 0u;''',
        '''fiber_internal_fallback_panic_code = code;
fiber_port_runtime_memory_barrier();
fiber_port_panic_wait();
FIBER_API_UNREACHABLE();''',
    )
    text = {path: "/* Synthetic host fixture; not a compilation input. */\n" for path in PATHS[:7]}
    for index, path in enumerate(PATHS[:3]):
        text[path] += "".join('#include "' + header + '"\n' for header in includes[index]) + storage[index]
    for name, body in zip(FUNCTIONS, bodies):
        text[DEFINITIONS[name]] += annotations(name) + SIGNATURE[name] + "\n{\n" + body + "\n}\n"
        if name != COLD:
            text[DECLARATIONS[name]] += annotations(name) + SIGNATURE[name] + ";\n"
    result = {path: text[path].encode("ascii") for path in PATHS[:7]}
    result[PATHS[7]] = encoded(dict(schema_version=1, providers=dict(
        engine=PATHS[0], state=PATHS[1], panic=PATHS[2], optional_configuration="context/context_configuration.c"),
        compatibility=dict(legacy_compat=["fiber/fiber_core.c"], facade_bridge=[])))
    return result


def retain_inputs(prefix, buffers):
    rows = []
    if isinstance(buffers, dict):
        for index, (key, value) in enumerate(buffers.items()):
            row = dict(Key=repr(key), KeyType=type(key).__name__, ValueType=type(value).__name__)
            if isinstance(value, (bytes, bytearray)):
                name = prefix + "/inputs/%02d.bin" % index
                put(name, bytes(value))
                row.update(Captured=name, Sha256=sha(bytes(value)))
            else:
                row["Value"] = repr(value)
            rows.append(row)
    put(prefix + "/inputs.json", encoded(dict(Synthetic=True, ContainerType=type(buffers).__name__, Rows=rows)))


class Tests(unittest.TestCase):
    def call(self, buffers=None, helpers=None, *, reject=False, label=""):
        buffers = synthetic_buffers() if buffers is None else buffers
        helpers = HELPERS if helpers is None else helpers
        prefix = "cases/%04d" % len(EVENTS)
        event = dict(Test=self.id(), Label=label, Case=prefix, ExpectedRejection=reject)
        EVENTS.append(event)
        retain_inputs(prefix, buffers)
        try:
            result = subject.inspect(buffers, helpers)
        except ValueError as error:
            event.update(Outcome="REJECT", Exception=type(error).__name__, Detail=str(error))
            put(prefix + "/rejection.json", encoded(event))
            if not reject:
                raise
            return None
        except Exception as error:
            event.update(Outcome="ERROR", Exception=type(error).__name__, Detail=str(error))
            put(prefix + "/error.json", encoded(event))
            raise
        event["Outcome"] = "PASS"
        put(prefix + "/result.json", encoded(result))
        if reject:
            self.fail("expected rejection: " + label)
        return result

    def proxies(self, owner=None, attribute=None):
        ownership = SimpleNamespace(**{key: value for key, value in vars(HELPERS["ownership"]).items()
                                      if not key.startswith("__")})
        attributes = SimpleNamespace(**{key: value for key, value in vars(HELPERS["attributes"]).items()
                                       if not key.startswith("__")})
        if owner is not None:
            ownership.validate_common_sources = owner
        if attribute is not None:
            attributes.inspect_sources = attribute
        return dict(ownership=ownership, attributes=attributes)

    def test_positive_exact_frozen_predicate_results_and_no_credit(self):
        buffers = synthetic_buffers()
        result = self.call(buffers)
        self.assertEqual(subject.SOURCE_PATHS, PATHS)
        self.assertEqual(result["SourcePaths"], list(PATHS))
        self.assertEqual(result["SourceHashes"], {path: sha(buffers[path]) for path in PATHS})
        self.assertEqual(result["Ownership"], HELPERS["ownership"].validate_common_sources(
            {path: buffers[path] for path in (PATHS[0], PATHS[1], PATHS[2], PATHS[7])}))
        self.assertEqual(result["SourceAnnotations"], HELPERS["attributes"].inspect_sources(
            {path: buffers[path] for path in PATHS[:7]}))
        self.assertEqual(result["Ownership"]["Scope"], "CM0_COMMON_SOURCE_BOUNDARY_PREDICATES_ONLY")
        self.assertEqual([row["Function"] for row in result["Ownership"]["CheckedFunctions"]], list(FUNCTIONS))
        self.assertEqual(result["ProtectedFunctions"], list(PROTECTED))
        self.assertNotIn(COLD, result["ProtectedFunctions"])
        self.assertEqual(result["ThreadAnnotatedFunctions"], list(THREAD))
        self.assertIs(type(result["RequiredCellsSatisfied"]), int)
        self.assertEqual(result["RequiredCellsSatisfied"], 0)
        for flag in subject.NONCLAIMS:
            self.assertIs(result[flag], False, flag)
        self.assertIs(result["SourceAnnotations"]["GeneratedEffectsValidated"], False)
        self.assertEqual(result["SourceAnnotations"]["RequiredCellCount"], 0)

    def test_exact_subsets_and_original_bytes_passed_once(self):
        buffers = synthetic_buffers()
        calls = []
        def owner(values):
            calls.append(("ownership", values))
            return HELPERS["ownership"].validate_common_sources(values)
        def attribute(values):
            calls.append(("attributes", values))
            return HELPERS["attributes"].inspect_sources(values)
        self.call(buffers, self.proxies(owner, attribute))
        self.assertEqual([name for name, values in calls], ["ownership", "attributes"])
        for (_, values), paths in zip(calls, ((PATHS[0], PATHS[1], PATHS[2], PATHS[7]), PATHS[:7])):
            self.assertEqual(tuple(values), paths)
            self.assertIsNot(values, buffers)
            for path, raw in values.items():
                self.assertIs(raw, buffers[path])

    def test_all_annotation_rows_have_literal_names_sites_paths_and_hashes(self):
        buffers = synthetic_buffers()
        result = self.call(buffers)
        rows = result["SourceAnnotations"]["Records"]
        self.assertEqual(len(rows), 28)
        for index, name in enumerate(PROTECTED):
            for offset, (site, path, ending) in enumerate((
                ("Declaration", DECLARATIONS[name], ";"), ("Definition", DEFINITIONS[name], "\n{"),
            )):
                row = rows[2 * index + offset]
                anchor = (annotations(name) + SIGNATURE[name] + ending).encode("ascii")
                self.assertEqual(row, dict(Name=name, Site=site, Path=path,
                                          SourceSha256=sha(buffers[path]), AnchorSha256=sha(anchor)))

    def test_fresh_detached_output_and_input_order_independence(self):
        buffers = synthetic_buffers()
        before = dict(buffers)
        owner_report = HELPERS["ownership"].validate_common_sources({p: buffers[p] for p in subject.OWNERSHIP_PATHS})
        attribute_report = HELPERS["attributes"].inspect_sources({p: buffers[p] for p in PATHS[:7]})
        helpers = self.proxies(lambda _: owner_report, lambda _: attribute_report)
        first = self.call(buffers, helpers)
        first["Ownership"]["CheckedFunctions"][0]["Function"] = "changed"
        first["SourceAnnotations"]["Records"][0]["Name"] = "changed"
        first["SourcePaths"].clear()
        first["SourceRoles"].clear()
        self.assertEqual(buffers, before)
        self.assertEqual(owner_report["CheckedFunctions"][0]["Function"], ENGINE[0])
        self.assertEqual(attribute_report["Records"][0]["Name"], ENGINE[0])
        second = self.call(dict(reversed(list(buffers.items()))), helpers)
        self.assertEqual(second, self.call(buffers))

    def test_harmless_comment_rehashes_exact_affected_source(self):
        buffers = synthetic_buffers()
        first = self.call(buffers)
        buffers[PATHS[0]] = b"/* independently changed synthetic comment */\n" + buffers[PATHS[0]]
        second = self.call(buffers)
        self.assertNotEqual(first["SourceHashes"][PATHS[0]], second["SourceHashes"][PATHS[0]])
        for path in PATHS[1:]:
            self.assertEqual(first["SourceHashes"][path], second["SourceHashes"][path])
        for row in second["SourceAnnotations"]["Records"]:
            self.assertEqual(row["SourceSha256"], second["SourceHashes"][row["Path"]])

    def test_missing_extra_aliased_or_nonliteral_input_roles(self):
        class Mapping(dict):
            pass
        for path in PATHS:
            buffers = synthetic_buffers()
            del buffers[path]
            self.call(buffers, reject=True, label="missing " + path)
        for key in ("extra.h", PATHS[0].upper(), "./" + PATHS[0], PATHS[0].replace("/", "\\"), 17):
            buffers = synthetic_buffers()
            buffers[key] = b"extra"
            self.call(buffers, reject=True, label="extra " + repr(key))
        for buffers in (Mapping(synthetic_buffers()), list(synthetic_buffers()), (), "source paths"):
            self.call(buffers, reject=True, label="container " + type(buffers).__name__)

    def test_source_values_are_exact_nonempty_ascii_bytes(self):
        class Bytes(bytes):
            pass
        for path in PATHS:
            for value in (b"", b"\x00", b"\x80", "not bytes", bytearray(b"mutable"), Bytes(b"subclass")):
                buffers = synthetic_buffers()
                buffers[path] = value
                self.call(buffers, reject=True, label=path + " " + type(value).__name__ + " " + repr(value))

    def test_helper_roles_and_catalogs_are_closed(self):
        for helpers in ({}, {"ownership": HELPERS["ownership"]}, dict(HELPERS, reader=object()),
                        {"Ownership": HELPERS["ownership"], "attributes": HELPERS["attributes"]}, []):
            self.call(helpers=helpers, reject=True, label="helper roles")
        for role, key, value in (
            ("ownership", "REQUIRED_SOURCES", list(subject.OWNERSHIP_PATHS)),
            ("ownership", "REQUIRED_SOURCES", tuple(reversed(subject.OWNERSHIP_PATHS))),
            ("ownership", "ROLE_SOURCES", dict(engine="other.c")),
            ("attributes", "SOURCES", {}),
            ("attributes", "PROTECTED", PROTECTED[:-1]),
            ("attributes", "PROTECTED", list(PROTECTED)),
            ("attributes", "THREAD", THREAD[:-1]),
        ):
            helpers = self.proxies()
            setattr(helpers[role], key, value)
            self.call(helpers=helpers, reject=True, label=role + "." + key)

    def test_real_ownership_body_storage_include_and_cpu_rejections(self):
        mutations = (
            (PATHS[0], b"fiber_port_runtime_schedule();", b"missing_schedule();"),
            (PATHS[0], b"fiber_port_context_init(context, stack_begin, stack_end, entry, arg);", b"missing_init();"),
            (PATHS[0], b"fiber_port_require_scheduler_configuration_environment();", b"missing_environment();"),
            (PATHS[0], b"fiber_port_runtime_prepare_start();", b"fiber_port_runtime_prepare();"),
            (PATHS[0], b'#include "context_api_decl.h"', b'#include "fiber_port_selected.h"'),
            (PATHS[0], b"fiber_panic('R');", b"fiber_panic('R'); __get_IPSR();"),
            (PATHS[0], b"fiber_panic('R');", b"fiber_panic('R'); context->sp = 0;"),
            (PATHS[0], b"fiber_panic('R');", b"fiber_panic('R'); fiber_internal_runtime_current_context_slot = 0;"),
            (PATHS[1], b"fiber_internal_runtime_scheduler_first_selection_started = 1u;",
             b"fiber_internal_runtime_scheduler_first_selection_started = 0u;"),
            (PATHS[1], b"fiber_internal_runtime_context_configuration_closed = 1u;",
             b"fiber_internal_runtime_context_configuration_closed = 0u;"),
            (PATHS[1], b"static void *volatile fiber_internal_runtime_scheduler_user = 0;",
             b"static void *volatile renamed_scheduler_user = 0;"),
            (PATHS[2], b"fiber_port_panic_wait();", b"missing_panic_wait();"),
        )
        for path, before, after in mutations:
            buffers = synthetic_buffers()
            self.assertIn(before, buffers[path])
            buffers[path] = buffers[path].replace(before, after, 1)
            self.call(buffers, reject=True, label=path + " " + before.decode("ascii"))

    def test_real_ownership_manifest_rejections(self):
        for raw in (
            b"{}", b"not json", b'{"schema_version":1,"schema_version":1}',
            b'{"schema_version":1,"Schema_Version":1}',
            synthetic_buffers()[PATHS[7]].replace(b'"schema_version": 1', b'"schema_version": true'),
            synthetic_buffers()[PATHS[7]].replace(b"context/context_core.c", b"context/alternate.c"),
        ):
            buffers = synthetic_buffers()
            buffers[PATHS[7]] = raw
            self.call(buffers, reject=True, label="manifest " + repr(raw[:80]))

    def test_every_annotation_site_requires_both_protection_tokens(self):
        for name in PROTECTED:
            for site, path, ending in (("Declaration", DECLARATIONS[name], ";"),
                                       ("Definition", DEFINITIONS[name], "\n{")):
                for token in ("CTXRT_API_ATTR_SENSITIVE", "CTXRT_GENERAL_REGS_ONLY"):
                    buffers = synthetic_buffers()
                    before = (annotations(name) + SIGNATURE[name] + ending).encode("ascii")
                    after = before.replace((token + "\n").encode("ascii"), b"", 1)
                    self.assertEqual(buffers[path].count(before), 1)
                    buffers[path] = buffers[path].replace(before, after, 1)
                    self.call(buffers, reject=True, label=name + " " + site + " missing " + token)

    def test_duplicate_protection_tokens_and_wrong_thread_noreturn(self):
        for site, path in (("Definition", PATHS[0]), ("Declaration", PATHS[3])):
            for token in (b"CTXRT_API_ATTR_SENSITIVE", b"CTXRT_GENERAL_REGS_ONLY"):
                buffers = synthetic_buffers()
                buffers[path] = buffers[path].replace(token + b"\n", token + b"\n" + token + b"\n", 1)
                self.call(buffers, reject=True, label=site + " duplicate " + token.decode("ascii"))
        for name in PROTECTED:
            for token, wanted in (("CTXRT_API_THREAD_FUNCTION", name in THREAD),
                                  ("CTXRT_API_NORETURN", name in (ENGINE[0], ENGINE[3], PANIC))):
                for site, path, ending in (("Declaration", DECLARATIONS[name], ";"),
                                           ("Definition", DEFINITIONS[name], "\n{")):
                    buffers = synthetic_buffers()
                    before = (annotations(name) + SIGNATURE[name] + ending).encode("ascii")
                    after = (before.replace((token + "\n").encode("ascii"), b"", 1) if wanted
                             else (token + "\n").encode("ascii") + before)
                    buffers[path] = buffers[path].replace(before, after, 1)
                    self.call(buffers, reject=True, label=name + " " + site + " wrong " + token)

    def test_missing_or_duplicate_annotation_carrier_anchor(self):
        name = ENGINE[2]
        path = DECLARATIONS[name]
        anchor = (annotations(name) + SIGNATURE[name] + ";\n").encode("ascii")
        for replacement in (b"", anchor + anchor):
            buffers = synthetic_buffers()
            buffers[path] = buffers[path].replace(anchor, replacement, 1)
            self.call(buffers, reject=True, label="absent/duplicate declaration carrier")

    def test_helper_evidence_promotion_counts_and_hash_rejections(self):
        buffers = synthetic_buffers()
        owner = HELPERS["ownership"].validate_common_sources({p: buffers[p] for p in subject.OWNERSHIP_PATHS})
        attributes = HELPERS["attributes"].inspect_sources({p: buffers[p] for p in PATHS[:7]})
        for key, value in (("CompileProof", True), ("RequiredCellsSatisfied", False),
                           ("SourceFactsOnly", 1), ("Scope", subject.SCOPE), ("ExtraProof", True)):
            changed = copy.deepcopy(owner)
            changed[key] = value
            self.call(buffers, self.proxies(lambda _: changed), reject=True, label="ownership " + key)
        for key, value in (("ProtectedDefinitions", True), ("ProtectedDeclarations", 13),
                           ("GeneratedEffectsValidated", 0), ("RequiredCellCount", False), ("ExtraProof", True)):
            changed = copy.deepcopy(attributes)
            changed[key] = value
            self.call(buffers, self.proxies(attribute=lambda _: changed), reject=True, label="annotation " + key)
        for label in ("owner-hash", "owner-name", "owner-count", "owner-row-extra", "owner-role",
                      "anchor-hash", "source-hash", "site", "path", "name", "row-order", "row-count", "row-extra"):
            changed_owner, changed_attr = copy.deepcopy(owner), copy.deepcopy(attributes)
            if label == "owner-hash": changed_owner["SourceHashes"][PATHS[0]] = "0" * 64
            elif label == "owner-name": changed_owner["CheckedFunctions"][0]["Function"] = COLD
            elif label == "owner-count": changed_owner["CheckedFunctions"].pop()
            elif label == "owner-row-extra": changed_owner["CheckedFunctions"][0]["Proof"] = True
            elif label == "owner-role": changed_owner["SourceRoles"]["engine"] = PATHS[1]
            elif label == "anchor-hash": changed_attr["Records"][0]["AnchorSha256"] = "not a digest"
            elif label == "source-hash": changed_attr["Records"][0]["SourceSha256"] = "0" * 64
            elif label == "site": changed_attr["Records"][0]["Site"] = "Definition"
            elif label == "path": changed_attr["Records"][0]["Path"] = PATHS[0]
            elif label == "name": changed_attr["Records"][0]["Name"] = COLD
            elif label == "row-order": changed_attr["Records"].reverse()
            elif label == "row-count": changed_attr["Records"].pop()
            elif label == "row-extra": changed_attr["Records"][0]["Proof"] = True
            self.call(buffers, self.proxies(lambda _: changed_owner, lambda _: changed_attr), reject=True, label=label)

    def test_no_io_loading_process_or_import_during_leaf_call(self):
        buffers = synthetic_buffers()
        denied = AssertionError("pure leaf must not perform IO/loading/process/import")
        with contextlib.ExitStack() as stack:
            for target, name in ((builtins, "open"), (builtins, "__import__"),
                                 (Path, "open"), (Path, "read_bytes"), (Path, "read_text"),
                                 (Path, "write_bytes"), (Path, "write_text"),
                                 (subprocess, "Popen"), (os, "system")):
                stack.enter_context(patch.object(target, name, side_effect=denied))
            result = subject.inspect(buffers, HELPERS)
        self.assertEqual(result, self.call(buffers))
        tree = ast.parse(INPUTS[HERE / "final_sources.py"].decode("ascii"))
        imports = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))]
        self.assertEqual(len(imports), 1)
        self.assertIsInstance(imports[0], ast.Import)
        self.assertEqual([alias.name for alias in imports[0].names], ["hashlib"])


def closure_errors():
    errors = []
    for path, raw in INPUTS.items():
        try:
            if path.read_bytes() != raw:
                errors.append(str(path) + ": input drift")
        except OSError as error:
            errors.append(str(path) + ": " + str(error))
    return errors


def seal(report):
    put("results.json", encoded(report))
    manifest = encoded(dict(SchemaVersion=1, Synthetic=True, Artifacts=dict(INTENDED)))
    (OUTPUT / "artifacts.json").write_bytes(manifest)
    return manifest


def verify_seal(report, manifest):
    files = {path.relative_to(OUTPUT).as_posix(): path for path in OUTPUT.rglob("*") if path.is_file()}
    if set(files) != set(INTENDED) | {"artifacts.json"}:
        raise ValueError("exact intended host artifact membership")
    for name, digest in INTENDED.items():
        if sha(files[name].read_bytes()) != digest:
            raise ValueError("host artifact hash drift: " + name)
    if (OUTPUT / "results.json").read_bytes() != encoded(report):
        raise ValueError("exact host result bytes")
    if (OUTPUT / "artifacts.json").read_bytes() != manifest:
        raise ValueError("exact host manifest bytes")


def main(argv=None):
    global OUTPUT, subject
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError("fresh unoptimized -I -S -B interpreter required")
    if any(name == "elftools" or name.startswith("elftools.") for name in sys.modules):
        raise ValueError("no ELF parser permitted")
    own = globals().get("__executed_source_bytes__")
    if type(own) is not bytes or Path(__file__).read_bytes() != own:
        raise ValueError("execute exact captured runner buffer")
    allowed = (ROOT.parents[3] / "_artifacts" / "fiber").resolve()
    output = Path(args.output_dir).resolve()
    if output.parent != allowed or output.exists():
        raise ValueError("fresh direct child of experiments/_artifacts/fiber required")
    output.mkdir(parents=True, exist_ok=False)
    OUTPUT = output
    captured, closing, primary = [], [], None
    result = None
    log, stdout, stderr = io.StringIO(), io.StringIO(), io.StringIO()
    try:
        INPUTS[Path(__file__).resolve()] = own
        for name in ("final_sources.py", "FINAL_SOURCES_CONTRACT.md"):
            path = HERE / name
            INPUTS[path] = path.read_bytes()
        for relative, digest in PINS.values():
            path = ROOT / relative
            INPUTS[path] = path.read_bytes()
        for index, (path, raw) in enumerate(INPUTS.items()):
            name = "sources/%02d-%s" % (index, path.name)
            put(name, raw)
            captured.append(dict(Original=str(path), Captured=name, Sha256=sha(raw)))
        for role, (relative, digest) in PINS.items():
            raw = INPUTS[ROOT / relative]
            if sha(raw) != digest:
                raise ValueError("frozen predicate pin: " + role)
        imported = builtins.__import__
        def host_import(name, *values, **options):
            if name == "elftools" or name.startswith("elftools."):
                raise AssertionError("no ELF parser in synthetic host lane")
            return imported(name, *values, **options)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("no native processes")), \
                patch.object(os, "system", side_effect=AssertionError("no shell commands")), \
                patch.object(builtins, "__import__", host_import):
            subject = inject("final_sources_host_leaf", HERE / "final_sources.py", INPUTS[HERE / "final_sources.py"])
            for role, (relative, _) in PINS.items():
                HELPERS[role] = inject("final_sources_host_" + role, ROOT / relative, INPUTS[ROOT / relative])
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
            result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    except Exception as error:
        primary = dict(Type=type(error).__name__, Detail=str(error))
        import traceback
        traceback.print_exc(file=log)
    closing.extend(closure_errors())
    put("unittest.log", log.getvalue().encode("utf-8"))
    put("stdout.log", stdout.getvalue().encode("utf-8"))
    put("stderr.log", stderr.getvalue().encode("utf-8"))
    put("diagnostics.json", encoded(dict(Events=EVENTS, PrimaryError=primary)))
    report = dict(
        Status="PASS" if result is not None and result.wasSuccessful() and not closing and primary is None else "FAIL",
        Scope="SYNTHETIC_HOST_FINAL_SOURCES_PREDICATES_ONLY", Synthetic=True,
        TestsRun=0 if result is None else result.testsRun,
        Failures=0 if result is None else len(result.failures), Errors=0 if result is None else len(result.errors),
        Skipped=0 if result is None else len(result.skipped),
        ExpectedFailures=0 if result is None else len(result.expectedFailures),
        UnexpectedSuccesses=0 if result is None else len(result.unexpectedSuccesses),
        Cases=len(EVENTS), ExpectedRejections=sum(event["ExpectedRejection"] for event in EVENTS),
        CapturedSources=captured, HelperPins={role: digest for role, (_, digest) in PINS.items()},
        Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv), PythonVersion=sys.version,
                        Isolated=sys.flags.isolated, NoSite=sys.flags.no_site,
                        DontWriteBytecode=sys.dont_write_bytecode, Optimize=sys.flags.optimize),
        RuntimeSourceExecution="COMPILE_EXACT_CAPTURED_PYTHON_BUFFERS_ONLY",
        InputClosureVerified=not closing, ClosingErrors=closing, PrimaryError=primary,
        ActualCaptureInspected=False, RuntimeSourcesRead=False, RealELFParsed=False,
        NativeCommandsExecuted=0, RequiredCellsSatisfied=0,
        GeneratedEffectsValidated=False, CpuFreeCommonValidated=False, SelectedFinalInputsBound=False,
        WholeCellSatisfied=False, BoardExecution=False, CIExecuted=False, GlobalFreezeQualified=False,
    )
    manifest = seal(report)
    try:
        verify_seal(report, manifest)
        late = closure_errors()
        if late:
            raise ValueError("late input closure: " + repr(late))
        verify_seal(report, manifest)
    except Exception as error:
        report["Status"] = "FAIL"
        report["InputClosureVerified"] = False
        report["ClosingErrors"].append(type(error).__name__ + ": " + str(error))
        # Preserve the attempt and primary diagnostic; never replace it with PASS.
        try:
            manifest = seal(report)
        except OSError:
            pass
    print(json.dumps(dict(Status=report["Status"], TestsRun=report["TestsRun"], Failures=report["Failures"],
                          Errors=report["Errors"], Cases=report["Cases"],
                          ExpectedRejections=report["ExpectedRejections"],
                          ResultsSha256=sha(encoded(report)), ArtifactsSha256=sha(manifest),
                          Output=str(OUTPUT)), sort_keys=True))
    return 0 if report["Status"] == "PASS" else 1


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    return inject("final_sources_host_bootstrapped_runner", path, raw).main()


if __name__ == "__main__":
    raise SystemExit(bootstrap())
