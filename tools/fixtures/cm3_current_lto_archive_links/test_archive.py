"""Retained synthetic archive replacement controls; no tools or admission."""

import argparse
import ast
from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / "archive.py"
PARSER = HERE.parent / "cm3_lto_archive/probe.py"
PARSER_SHA256 = "E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7"
NAMES = ("00-context_core.o", "01-context_runtime_state.o", "02-context_panic.o",
         "03-fiber_port.o", "04-fiber_port_boot.o", "05-fiber_port_exception.o")
V1 = "fiber_internal_runtime_port_abi_v1_anchor"
V2 = "fiber_internal_runtime_port_abi_v2_anchor"
PAYLOADS = tuple(b"synthetic-not-an-object-" + bytes([index, 0, 255]) + b"x" * index for index in range(6))
CHANGED = b"synthetic-changed-state-not-IR\x00\xfe\xff-with-a-different-length"
subject = parser_api = None
OUTPUT = None
BUFFERS = {}
CASE_COUNT = 0
DEFAULT = object()


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("ascii")


def retained(value):
    if type(value) in (bytes, bytearray, memoryview):
        return dict(Type=type(value).__name__, Hex=bytes(value).hex())
    if type(value) in (tuple, list):
        return dict(Type=type(value).__name__, Items=[retained(item) for item in value])
    if type(value) is dict:
        return {key: retained(item) for key, item in value.items()}
    return value


def header(name, size, mode="100644"):
    fields = ((name, 16), ("0", 12), ("0", 6), ("0", 6), (mode, 8), (str(size), 10))
    if any(len(value) > width for value, width in fields):
        raise ValueError("synthetic ar header overflow")
    return "".join(value.ljust(width) for value, width in fields).encode("ascii") + b"`\n"


def member(name, payload, mode="100644"):
    return header(name, len(payload), mode) + payload + (b"\n" if len(payload) & 1 else b"")


def symbols(anchor=V1):
    return [("synthetic_core", 0), ("synthetic_state", 1), (anchor, 1),
            ("synthetic_state_read", 1), ("synthetic_panic", 2), ("synthetic_port", 3),
            ("synthetic_boot", 4), ("synthetic_exception", 5), ("synthetic_extra_core", 0)]


def archive(payloads=PAYLOADS, *, names=NAMES, entries=None):
    """Independent invented GNU32 bytes; not an ELF or slim-IR fixture."""
    entries = symbols() if entries is None else entries
    if len(names) != len(payloads):
        raise ValueError("synthetic member/name mismatch")
    table, name_offsets = b"", []
    for name in names:
        name_offsets.append(len(table))
        table += name.encode("ascii") + b"/\n"
    names_raw = b"".join(name.encode("ascii") + b"\0" for name, _ in entries)
    index_size = 4 + 4 * len(entries) + len(names_raw)
    index_padding = b"\0" if index_size & 1 else b""
    index_size += len(index_padding)
    table_record = member("//", table, "")
    position = 8 + 60 + index_size + len(table_record)
    offsets, records = [], []
    for at, payload in zip(name_offsets, payloads):
        offsets.append(position)
        record = member("/" + str(at), payload)
        records.append(record)
        position += len(record)
    index = (struct.pack(">I", len(entries))
             + b"".join(struct.pack(">I", offsets[ordinal]) for _, ordinal in entries)
             + names_raw + index_padding)
    return SimpleNamespace(raw=b"!<arch>\n" + member("/", index, "") + table_record + b"".join(records),
        offsets=offsets, index_data=68, index_size=len(index), entries=entries,
        table_header=8 + 60 + len(index), payloads=payloads)


def pair(changed=CHANGED):
    payloads = list(PAYLOADS)
    payloads[1] = changed
    return archive(), archive(payloads, entries=symbols(V2))


def replace(raw, offset, value):
    return raw[:offset] + value + raw[offset + len(value):]


def no_processes():
    stack = ExitStack()
    stack.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("synthetic archive controls cannot start processes")))
    stack.enter_context(patch.object(os, "system", side_effect=AssertionError("synthetic archive controls cannot execute commands")))
    return stack


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.directory = OUTPUT / self._testMethodName
        self.directory.mkdir(exist_ok=False)
        self.calls = 0

    def inspect(self, original=DEFAULT, replacement=DEFAULT, payloads=PAYLOADS, changed=CHANGED,
                *, parse_archive=DEFAULT, parser_label="admitted-frozen-archive_records"):
        global CASE_COUNT
        CASE_COUNT += 1
        self.calls += 1
        old, new = pair()
        original = old.raw if original is DEFAULT else original
        replacement = new.raw if replacement is DEFAULT else replacement
        directory = self.directory / ("%03d" % self.calls)
        directory.mkdir()
        directory.joinpath("input.json").write_bytes(encoded(dict(
            Original=retained(original), Replacement=retained(replacement),
            OriginalPayloads=retained(payloads), ChangedPayload=retained(changed), Parser=parser_label)))
        for name, raw in (("original.a", original), ("replacement.a", replacement)):
            if type(raw) is bytes:
                directory.joinpath(name).write_bytes(raw)
        function = parser_api.archive_records if parse_archive is DEFAULT else parse_archive
        try:
            result = subject.inspect_replacement(original, replacement, payloads, changed, parse_archive=function)
        except Exception as error:
            directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RAISED", Type=type(error).__name__, Error=str(error))))
            raise
        directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RETURNED", Result=result)))
        return result

    def rejects(self, **kwargs):
        with self.assertRaises(ValueError):
            self.inspect(**kwargs)

    def test_exact_payload_binding_and_complete_hash_facts(self):
        for payloads in (PAYLOADS, list(PAYLOADS)):
            old, new = pair()
            result = self.inspect(payloads=payloads)
            self.assertEqual(result["Status"], "CM3-LTO-ARCHIVE-REPLACEMENT-BYTE-CONTROL-PASS-NOT-QUALIFIED")
            self.assertEqual(result["Scope"], "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_SINGLE_MEMBER_REPLACEMENT_BYTES_ONLY")
            self.assertEqual(result["Linkage"], "archive")
            self.assertEqual(result["OriginalArchive"], parser_api.archive_records(old.raw))
            self.assertEqual(result["ReplacementArchive"], parser_api.archive_records(new.raw))
            self.assertEqual(result["OriginalArchive"]["Sha256"], sha(old.raw))
            self.assertEqual(result["ReplacementArchive"]["Sha256"], sha(new.raw))
            self.assertEqual([row["PayloadChanged"] for row in result["Members"]], [False, True, False, False, False, False])
            self.assertEqual(result["ChangedPayloadSha256"], sha(CHANGED))
            self.assertIs(type(result["RequiredCellsSatisfied"]), int)
            self.assertEqual(result["RequiredCellsSatisfied"], 0)
            for name in subject.NONCLAIMS:
                self.assertIs(result[name], False, name)

    def test_different_member_lengths_use_fresh_header_offsets_not_old_layout(self):
        variants = (b"", b"z", PAYLOADS[1][:-1], PAYLOADS[1] + b"\x00", CHANGED + b"\x00",
                    b"X" + PAYLOADS[1][1:])
        for changed in variants:
            old, new = pair(changed)
            result = self.inspect(original=old.raw, replacement=new.raw, changed=changed)
            self.assertEqual(result["Members"][1]["ReplacementSize"], len(changed))
            fresh = {row["Name"]: row["HeaderOffset"] for row in result["ReplacementArchive"]["Members"]}
            for row in result["ReplacementArchive"]["Index"]:
                self.assertEqual(row["HeaderOffset"], fresh[row["Member"]])
            delta = len(changed) + (len(changed) & 1) - len(PAYLOADS[1]) - (len(PAYLOADS[1]) & 1)
            self.assertEqual(new.offsets[2] - old.offsets[2], delta)

    def test_literal_bytes_tuple_list_and_real_change_required(self):
        old, new = pair()
        for raw in (None, True, "!<arch>\n", bytearray(old.raw), memoryview(old.raw)):
            self.rejects(original=raw)
            self.rejects(replacement=raw)
        for payloads in (None, True, b"abcdef", PAYLOADS[:-1], PAYLOADS + (b"extra",), {}):
            self.rejects(payloads=payloads)
        for index in range(6):
            payloads = list(PAYLOADS)
            payloads[index] = bytearray(payloads[index])
            self.rejects(payloads=payloads)
        for changed in (None, True, bytearray(CHANGED), memoryview(CHANGED), PAYLOADS[1]):
            self.rejects(changed=changed)
        self.rejects(original=b"", replacement=new.raw)
        self.rejects(parse_archive=False, parser_label="noncallable")
        self.rejects(parse_archive=None, parser_label="noncallable-none")

    def test_original_six_payloads_must_match_actual_raw_slices(self):
        for index in range(6):
            payloads = list(PAYLOADS)
            payloads[index] += b"not-the-original"
            self.rejects(payloads=payloads)

    def test_only_member_one_can_change_to_exact_changed_bytes(self):
        for index in range(6):
            payloads = list(PAYLOADS)
            payloads[1] = CHANGED
            payloads[index] += b"unauthorized-payload"
            self.rejects(replacement=archive(payloads, entries=symbols(V2)).raw)
        old, _ = pair()
        self.rejects(replacement=old.raw)
        self.rejects(changed=CHANGED + b"different-claimed-bytes")

    def test_exact_member_names_order_and_count_on_both_sides(self):
        for side in ("original", "replacement"):
            for kind in ("reordered", "wrong-name", "duplicate", "five", "seven"):
                names, payloads = list(NAMES), list(PAYLOADS)
                entries = symbols(V1 if side == "original" else V2)
                if side == "replacement":
                    payloads[1] = CHANGED
                if kind == "reordered":
                    names[0], names[1] = names[1], names[0]
                elif kind == "wrong-name":
                    names[3] = "03-other_port.o"
                elif kind == "duplicate":
                    names[5] = names[0]
                elif kind == "five":
                    names.pop()
                    payloads.pop()
                    entries = [row for row in entries if row[1] < 5]
                else:
                    names.append("06-extra.o")
                    payloads.append(b"extra")
                    entries.append(("synthetic_extra", 6))
                self.rejects(**{side: archive(payloads, names=names, entries=entries).raw})

    def test_original_v1_and_replacement_v2_are_single_exact_member_one_anchors(self):
        for side in ("original", "replacement"):
            anchor, forbidden = (V1, V2) if side == "original" else (V2, V1)
            for kind in ("missing", "duplicate", "wrong-owner", "forbidden"):
                entries = symbols(anchor)
                if kind == "missing":
                    entries = [row for row in entries if row[0] != anchor]
                elif kind == "duplicate":
                    entries.append((anchor, 1))
                elif kind == "wrong-owner":
                    entries = [(name, 0 if name == anchor else owner) for name, owner in entries]
                else:
                    entries.append((forbidden, 1))
                payloads = list(PAYLOADS)
                if side == "replacement":
                    payloads[1] = CHANGED
                self.rejects(**{side: archive(payloads, entries=entries).raw})

    def test_other_index_order_multiplicity_names_and_member_binding_are_preserved(self):
        payloads = list(PAYLOADS)
        payloads[1] = CHANGED
        for kind in ("order", "missing", "added", "name", "owner"):
            entries = symbols(V2)
            if kind == "order":
                entries[0], entries[-1] = entries[-1], entries[0]
            elif kind == "missing":
                entries.pop()
            elif kind == "added":
                entries.append(entries[0])
            elif kind == "name":
                entries[0] = ("different_core", 0)
            else:
                entries[0] = (entries[0][0], 1)
            self.rejects(replacement=archive(payloads, entries=entries).raw)
        old_entries = symbols() + [("synthetic_duplicate", 3)] * 2
        new_entries = symbols(V2) + [("synthetic_duplicate", 3)] * 2
        anchor = new_entries.pop(2)
        new_entries.append(anchor)
        result = self.inspect(original=archive(entries=old_entries).raw,
                              replacement=archive(payloads, entries=new_entries).raw)
        self.assertTrue(result["OtherIndexRowsIdentical"])
        self.assertEqual([row["Name"] for row in result["PreservedIndexRows"]].count("synthetic_duplicate"), 2)

    def test_raw_grammar_headers_lengths_determinism_padding_and_index_bounds(self):
        old, new = pair()
        for side, fixture in (("original", old), ("replacement", new)):
            raw, first = fixture.raw, fixture.offsets[0]
            odd = next(index for index, payload in enumerate(fixture.payloads) if len(payload) & 1)
            pad = fixture.offsets[odd] + 60 + len(fixture.payloads[odd])
            mutants = (b"!<thin>\n" + raw[8:], raw[:8] + b"short", raw + b"\n", raw[:-1],
                replace(raw, first + 58, b"??"), replace(raw, first + 16, b"1".ljust(12)),
                replace(raw, first + 28, b"1".ljust(6)), replace(raw, first + 34, b"1".ljust(6)),
                replace(raw, first + 40, b"100648  "), replace(raw, first + 48, b"9999999999"),
                replace(raw, first + 48, b"01        "), replace(raw, pad, b"\0"),
                replace(raw, fixture.index_data, struct.pack(">I", 0)),
                replace(raw, fixture.index_data, struct.pack(">I", 999999)),
                replace(raw, fixture.index_data + 4, struct.pack(">I", first + 1)),
                replace(raw, fixture.index_data + 4, struct.pack(">I", fixture.table_header)),
                replace(raw, fixture.index_data + 4, struct.pack(">I", len(raw) + 2)))
            for index, mutant in enumerate(mutants):
                with self.subTest(side=side, mutant=index):
                    self.rejects(**{side: mutant})

    def test_stale_old_offsets_cannot_substitute_for_new_header_targets(self):
        old, new = pair()
        self.assertNotEqual(old.offsets[2], new.offsets[2])
        for symbol_index, (_, member_index) in enumerate(new.entries):
            if member_index < 2:
                continue
            stale = replace(new.raw, new.index_data + 4 + symbol_index * 4,
                            struct.pack(">I", old.offsets[member_index]))
            self.rejects(replacement=stale)

    def test_parser_result_shapes_and_fresh_header_bindings_fail_closed(self):
        for kind in ("format", "deterministic", "raw-size", "raw-hash", "ordinal", "member-size",
                     "header-size", "header-hash", "payload-hash", "index-bool", "index-target"):
            for side in (0, 1):
                calls = []

                def malformed(raw):
                    facts = parser_api.archive_records(raw)
                    call = len(calls)
                    calls.append(raw)
                    if call != side:
                        return facts
                    if kind == "format":
                        facts["Format"] = "thin"
                    elif kind == "deterministic":
                        facts["DeterministicHeaderMetadata"] = 1
                    elif kind == "raw-size":
                        facts["Size"] = True
                    elif kind == "raw-hash":
                        facts["Sha256"] = "F" * 64
                    elif kind == "ordinal":
                        facts["Members"][0]["Ordinal"] = False
                    elif kind == "member-size":
                        facts["Members"][0]["Size"] = True
                    elif kind == "header-size":
                        facts["Records"][0]["Size"] = True
                    elif kind == "header-hash":
                        facts["Records"][0]["HeaderSha256"] = "F" * 64
                    elif kind == "payload-hash":
                        facts["Records"][0]["Sha256"] = "F" * 64
                    elif kind == "index-bool":
                        facts["Index"][0]["HeaderOffset"] = False
                    else:
                        facts["Index"][0]["HeaderOffset"] += 2
                    return facts

                with self.subTest(kind=kind, side=side):
                    self.rejects(parse_archive=malformed, parser_label="malformed-%s-side%d" % (kind, side))

    def test_pure_calls_exact_two_parser_buffers_no_input_or_report_alias_mutation(self):
        old, new = pair()
        payloads = list(PAYLOADS)
        before = copy.deepcopy(payloads)
        calls, facts = [], []

        def admitted(raw):
            calls.append(raw)
            result = parser_api.archive_records(raw)
            facts.append(result)
            return result

        with patch("builtins.open", side_effect=AssertionError("pure inspector opened file")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("pure inspector read file")):
            result = self.inspect(original=old.raw, replacement=new.raw, payloads=payloads, parse_archive=admitted)
        self.assertEqual(calls, [old.raw, new.raw])
        self.assertEqual(payloads, before)
        self.assertEqual(result["OriginalArchive"], facts[0])
        result["OriginalArchive"]["Index"][0]["Name"] = "mutated-return-only"
        self.assertNotEqual(result["OriginalArchive"], facts[0])
        tree = ast.parse(BUFFERS[SUBJECT])
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imports, {"copy", "hashlib"})
        self.assertFalse(any(isinstance(node, (ast.ImportFrom, ast.AsyncFunctionDef)) for node in ast.walk(tree)))


def load(name, path, raw):
    value = ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), value.__dict__)
    return value


def main(argv=None):
    args_parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    args_parser.add_argument("--output-dir", type=Path, required=True)
    args = args_parser.parse_args(argv)
    global OUTPUT, BUFFERS, subject, parser_api, CASE_COUNT
    OUTPUT = args.output_dir.resolve()
    if OUTPUT.exists() or args.output_dir.is_symlink() or OUTPUT.is_relative_to(ROOT) or ROOT.is_relative_to(OUTPUT):
        args_parser.error("fresh external durable output required")
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        args_parser.error("fresh unoptimized isolated -I -S -B Python required")
    paths = (Path(__file__).resolve(), SUBJECT, PARSER)
    BUFFERS = {path: path.read_bytes() for path in paths}
    opening = {str(path): sha(raw) for path, raw in BUFFERS.items()}
    OUTPUT.mkdir(parents=True, exist_ok=False)
    OUTPUT.joinpath("source-buffers").mkdir()
    copies = []
    for index, (path, raw) in enumerate(BUFFERS.items()):
        relative = "source-buffers/%02d-%s" % (index, path.name)
        OUTPUT.joinpath(relative).write_bytes(raw)
        copies.append(dict(Original=str(path), Captured=relative, Size=len(raw), Sha256=sha(raw)))
    report = dict(Status="FAIL", Tests=0, FixtureCases=0, ExpectedTestMethods=0,
        Failures=0, Errors=0, Skipped=0, FailureDetails=[], SourceHashes=opening, SourceBuffers=copies,
        Scope="PURE_SYNTHETIC_CM3_ARCHIVE_REPLACEMENT_BYTE_CONTROLS_ONLY",
        SyntheticInputs=True, Admission=False, ActualCaptureRead=False, CompilerInvocations=0,
        ActualELFTested=False, CpuExecution=False, BoardExecution=False, Qualification=False,
        RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
    CASE_COUNT = 0
    try:
        if sha(BUFFERS[PARSER]) != PARSER_SHA256:
            raise ValueError("fixed archive parser source pin mismatch")
        with no_processes():
            parser_api = load("_archive_replacement_frozen_parser", PARSER, BUFFERS[PARSER])
            subject = load("_archive_replacement_subject", SUBJECT, BUFFERS[SUBJECT])
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(ArchiveTests)
            report["ExpectedTestMethods"] = suite.countTestCases()
            if not report["ExpectedTestMethods"]:
                raise ValueError("nonempty host test suite required")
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
    manifest = encoded(dict(Scope="SYNTHETIC_ARCHIVE_BYTES_NOT_ADMISSION", SourceBuffers=copies, Files=retained_files))
    manifest_path = OUTPUT / "fixture-manifest.json"
    manifest_path.write_bytes(manifest)
    first = inventory()
    closing = {str(path): sha(path.read_bytes()) for path in paths}
    copies_match = all(first.get(row["Captured"]) == dict(Size=row["Size"], Sha256=row["Sha256"]) for row in copies)
    complete = (report["Status"] == "PASS" and report["Tests"] == report["ExpectedTestMethods"]
        and retained_files == first and opening == closing and copies_match and manifest_path.read_bytes() == manifest)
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
