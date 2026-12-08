"""Retained host-only common-payload archive controls, not compiler proof."""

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
from types import ModuleType
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / "archive.py"
PARSER = HERE.parent / "cm3_lto_archive/probe.py"
CHECKER = HERE.parent / "cm3_current_lto_archive_links/archive.py"
FIXTURE = CHECKER.with_name("test_archive.py")
PINS = {
    PARSER: "E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7",
    CHECKER: "ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC",
    FIXTURE: "380DC34E0D9707009E03843D60CCD3050F604BCFFC27CED6225C9D1D917A0539",
}
NAMES = ("00-context_core.o", "01-context_runtime_state.o", "02-context_panic.o",
         "03-fiber_port.o", "04-fiber_port_boot.o", "05-fiber_port_exception.o")
COMMON = (b"synthetic-isolated-core\x00\xff", b"synthetic-isolated-state-with-longer-bytes\x00",
          b"synthetic-isolated-panic\x01")
DEFAULT = object()
subject = parser_api = checker = fixture = None
OUTPUT = None
BUFFERS = {}
CASE_COUNT = 0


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


def pair(common=COMMON, *, entries=None):
    entries = fixture.symbols() if entries is None else entries
    return (fixture.archive(entries=entries),
            fixture.archive(list(common) + list(fixture.PAYLOADS[3:]), entries=entries))


def no_processes():
    stack = ExitStack()
    stack.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("host controls cannot start processes")))
    stack.enter_context(patch.object(os, "system", side_effect=AssertionError("host controls cannot execute commands")))
    return stack


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.directory = OUTPUT / self._testMethodName
        self.directory.mkdir(exist_ok=False)
        self.calls = 0

    def inspect(self, original=DEFAULT, replacement=DEFAULT, payloads=DEFAULT, common=COMMON,
                *, parse_archive=DEFAULT, checked_archive=DEFAULT, helper_label="frozen-parser-and-checker"):
        global CASE_COUNT
        CASE_COUNT += 1
        self.calls += 1
        old, new = pair()
        original = old.raw if original is DEFAULT else original
        replacement = new.raw if replacement is DEFAULT else replacement
        payloads = fixture.PAYLOADS if payloads is DEFAULT else payloads
        directory = self.directory / ("%03d" % self.calls)
        directory.mkdir()
        directory.joinpath("input.json").write_bytes(encoded(dict(
            Original=retained(original), Replacement=retained(replacement), OriginalPayloads=retained(payloads),
            ReplacementCommonPayloads=retained(common), Helpers=helper_label)))
        for name, raw in (("original.a", original), ("replacement.a", replacement)):
            if type(raw) is bytes:
                directory.joinpath(name).write_bytes(raw)
        parse = parser_api.archive_records if parse_archive is DEFAULT else parse_archive
        checked = checker._checked_archive if checked_archive is DEFAULT else checked_archive
        try:
            result = subject.inspect_replacement(original, replacement, payloads, common,
                                                 parse_archive=parse, checked_archive=checked)
        except Exception as error:
            directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RAISED", Type=type(error).__name__, Error=str(error))))
            raise
        directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RETURNED", Result=result)))
        return result

    def rejects(self, **kwargs):
        with self.assertRaises(ValueError):
            self.inspect(**kwargs)

    def test_complete_raw_facts_flags_and_zero_credit_without_parent_verdict(self):
        old, new = pair()
        for payloads in (fixture.PAYLOADS, list(fixture.PAYLOADS)):
            for common in (COMMON, list(COMMON)):
                result = self.inspect(payloads=payloads, common=common)
                self.assertEqual(result["Scope"], "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_COMMON_PAYLOAD_SUBSTITUTION_BYTES_ONLY")
                self.assertEqual(result["Linkage"], "archive")
                self.assertEqual(result["OriginalArchive"], parser_api.archive_records(old.raw))
                self.assertEqual(result["ReplacementArchive"], parser_api.archive_records(new.raw))
                self.assertEqual(result["OriginalArchive"]["Sha256"], sha(old.raw))
                self.assertEqual(result["ReplacementArchive"]["Sha256"], sha(new.raw))
                self.assertNotIn("ReplacementValidated", result)
                for flag in ("OriginalPayloadsBound", "CommonPayloadsBound", "RuntimePayloadsPreserved", "IndexRowsIdentical"):
                    self.assertIs(result[flag], True)
                self.assertEqual([row["Role"] for row in result["Members"]], ["common"] * 3 + ["runtime"] * 3)
                self.assertIs(type(result["RequiredCellsSatisfied"]), int)
                self.assertEqual(result["RequiredCellsSatisfied"], 0)
                for flag in subject.NONCLAIMS:
                    self.assertIs(result[flag], False, flag)

    def test_zero_one_two_or_three_common_payload_changes_are_all_valid(self):
        for mask in range(8):
            common = tuple(COMMON[index] if mask & (1 << index) else fixture.PAYLOADS[index] for index in range(3))
            old, new = pair(common)
            result = self.inspect(original=old.raw, replacement=new.raw, common=common)
            changed = [index for index in range(3) if mask & (1 << index)]
            self.assertEqual(result["ChangedMemberIndices"], changed)
            self.assertIs(type(result["ChangedMemberCount"]), int)
            self.assertEqual(result["ChangedMemberCount"], len(changed))
            self.assertEqual([row["PayloadChanged"] for row in result["Members"]],
                             [index in changed for index in range(6)])
            if not mask:
                self.assertEqual(old.raw, new.raw)

    def test_member_length_parity_and_fresh_index_offsets_do_not_assume_old_layout(self):
        for common in ((b"", b"", b""), (b"x", b"yz", b"abc"),
                       tuple(raw + b"\x00" for raw in fixture.PAYLOADS[:3]),
                       tuple(b"X" + raw[1:] for raw in fixture.PAYLOADS[:3])):
            old, new = pair(common)
            result = self.inspect(original=old.raw, replacement=new.raw, common=common)
            for index, row in enumerate(result["Members"]):
                self.assertEqual(row["OriginalSize"], len(fixture.PAYLOADS[index]))
                self.assertEqual(row["ReplacementSize"], len(common[index]) if index < 3 else len(fixture.PAYLOADS[index]))
            fresh = {row["Name"]: row["HeaderOffset"] for row in result["ReplacementArchive"]["Members"]}
            for row in result["ReplacementArchive"]["Index"]:
                self.assertEqual(row["HeaderOffset"], fresh[row["Member"]])
            delta = sum(len(raw) + (len(raw) & 1) for raw in common)
            delta -= sum(len(raw) + (len(raw) & 1) for raw in fixture.PAYLOADS[:3])
            self.assertEqual(new.offsets[3] - old.offsets[3], delta)

    def test_literal_raw_bytes_and_exact_six_three_payload_containers(self):
        old, _ = pair()
        for raw in (None, True, "!<arch>\n", bytearray(old.raw), memoryview(old.raw)):
            self.rejects(original=raw)
            self.rejects(replacement=raw)
        for payloads in (None, True, b"abcdef", {}, fixture.PAYLOADS[:-1], fixture.PAYLOADS + (b"extra",)):
            self.rejects(payloads=payloads)
        for common in (None, True, b"abc", {}, COMMON[:-1], COMMON + (b"extra",)):
            self.rejects(common=common)
        for index in range(6):
            payloads = list(fixture.PAYLOADS)
            payloads[index] = bytearray(payloads[index])
            self.rejects(payloads=payloads)
        for index in range(3):
            common = list(COMMON)
            common[index] = bytearray(common[index])
            self.rejects(common=common)
        for value in (None, False, "not-callable"):
            self.rejects(parse_archive=value, helper_label="noncallable-parser")
            self.rejects(checked_archive=value, helper_label="noncallable-checker")

    def test_every_original_payload_binds_to_original_raw_bytes(self):
        for index in range(6):
            payloads = list(fixture.PAYLOADS)
            payloads[index] += b"not-the-original"
            self.rejects(payloads=payloads)

    def test_common_bytes_are_exact_and_all_runtime_bytes_are_preserved(self):
        for index in range(3):
            common = list(COMMON)
            common[index] += b"different-claim"
            self.rejects(common=common)
        for index in range(6):
            payloads = list(COMMON) + list(fixture.PAYLOADS[3:])
            payloads[index] += b"unauthorized-raw-change"
            self.rejects(replacement=fixture.archive(payloads).raw)

    def test_exact_member_names_order_and_six_count_on_both_archives(self):
        for side in ("original", "replacement"):
            for kind in ("reordered", "wrong-name", "duplicate", "five", "seven"):
                names = list(NAMES)
                payloads = list(fixture.PAYLOADS if side == "original" else COMMON + fixture.PAYLOADS[3:])
                entries = fixture.symbols()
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
                self.rejects(**{side: fixture.archive(payloads, names=names, entries=entries).raw})

    def test_every_index_row_order_multiplicity_name_and_owner_is_unchanged(self):
        for kind in ("order", "missing", "added", "name", "owner", "anchor-rename", "anchor-move"):
            entries = fixture.symbols()
            if kind == "order":
                entries[0], entries[-1] = entries[-1], entries[0]
            elif kind == "missing":
                entries.pop()
            elif kind == "added":
                entries.append(entries[0])
            elif kind == "name":
                entries[0] = ("different_core", 0)
            elif kind == "owner":
                entries[0] = (entries[0][0], 1)
            elif kind == "anchor-rename":
                entries[2] = (fixture.V2, 1)
            else:
                entries.append(entries.pop(2))
            self.rejects(replacement=fixture.archive(list(COMMON) + list(fixture.PAYLOADS[3:]), entries=entries).raw)
        entries = fixture.symbols() + [(fixture.V2, 1), ("synthetic_duplicate", 3)] * 2
        old, new = pair(entries=entries)
        result = self.inspect(original=old.raw, replacement=new.raw)
        self.assertEqual(result["IndexRows"], [dict(Name=name, Member=NAMES[index]) for name, index in entries])

    def test_raw_header_length_determinism_padding_and_index_mutations_reject(self):
        old, new = pair()
        for side, raw_fixture in (("original", old), ("replacement", new)):
            raw, first = raw_fixture.raw, raw_fixture.offsets[0]
            odd = next(index for index, payload in enumerate(raw_fixture.payloads) if len(payload) & 1)
            pad = raw_fixture.offsets[odd] + 60 + len(raw_fixture.payloads[odd])
            mutants = (b"!<thin>\n" + raw[8:], raw[:8] + b"short", raw + b"\n", raw[:-1],
                fixture.replace(raw, first + 58, b"??"), fixture.replace(raw, first + 16, b"1".ljust(12)),
                fixture.replace(raw, first + 28, b"1".ljust(6)), fixture.replace(raw, first + 34, b"1".ljust(6)),
                fixture.replace(raw, first + 40, b"100648  "), fixture.replace(raw, first + 48, b"9999999999"),
                fixture.replace(raw, first + 48, b"01        "), fixture.replace(raw, pad, b"\0"),
                fixture.replace(raw, raw_fixture.index_data, struct.pack(">I", 0)),
                fixture.replace(raw, raw_fixture.index_data, struct.pack(">I", 999999)),
                fixture.replace(raw, raw_fixture.index_data + 4, struct.pack(">I", first + 1)),
                fixture.replace(raw, raw_fixture.index_data + 4, struct.pack(">I", raw_fixture.table_header)),
                fixture.replace(raw, raw_fixture.index_data + 4, struct.pack(">I", len(raw) + 2)))
            for index, mutant in enumerate(mutants):
                with self.subTest(side=side, mutant=index):
                    self.rejects(**{side: mutant})

    def test_stale_old_offsets_cannot_replace_fresh_header_targets(self):
        old, new = pair()
        self.assertNotEqual(old.offsets[3], new.offsets[3])
        for symbol_index, (_, member_index) in enumerate(new.entries):
            if old.offsets[member_index] == new.offsets[member_index]:
                continue
            stale = fixture.replace(new.raw, new.index_data + 4 + symbol_index * 4,
                                    struct.pack(">I", old.offsets[member_index]))
            self.rejects(replacement=stale)

    def test_frozen_checker_rejects_dishonest_parser_facts_on_each_side(self):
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
                    self.rejects(parse_archive=malformed, helper_label="dishonest-parser-%s-side%d" % (kind, side))

    def test_purity_exact_checker_calls_and_input_report_alias_independence(self):
        old, new = pair()
        payloads, common = list(fixture.PAYLOADS), list(COMMON)
        before = copy.deepcopy((payloads, common))
        calls, facts = [], []

        def admitted(raw, parse):
            calls.append((raw, parse))
            result = checker._checked_archive(raw, parse)
            facts.append(result[0])
            return result

        with patch("builtins.open", side_effect=AssertionError("pure inspector opened file")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("pure inspector read file")):
            result = self.inspect(original=old.raw, replacement=new.raw, payloads=payloads, common=common,
                                  checked_archive=admitted, helper_label="recorded-admitted-checker")
        self.assertEqual(calls, [(old.raw, parser_api.archive_records), (new.raw, parser_api.archive_records)])
        self.assertEqual((payloads, common), before)
        self.assertEqual(result["OriginalArchive"], facts[0])
        result["OriginalArchive"]["Index"][0]["Name"] = "mutated-return-only"
        self.assertNotEqual(result["OriginalArchive"], facts[0])
        tree = ast.parse(BUFFERS[SUBJECT])
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imports, {"copy"})
        self.assertFalse(any(isinstance(node, ast.ImportFrom) for node in ast.walk(tree)))
        self.assertNotIn(b"\r", BUFFERS[SUBJECT])
        self.assertTrue(BUFFERS[SUBJECT].isascii())


def load(name, path, raw):
    value = ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), value.__dict__)
    return value


def main(argv=None):
    args_parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    args_parser.add_argument("--output-dir", type=Path, required=True)
    args = args_parser.parse_args(argv)
    global OUTPUT, BUFFERS, subject, parser_api, checker, fixture, CASE_COUNT
    OUTPUT = args.output_dir.resolve()
    if OUTPUT.exists() or args.output_dir.is_symlink() or OUTPUT.is_relative_to(ROOT) or ROOT.is_relative_to(OUTPUT):
        args_parser.error("fresh external durable output required")
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        args_parser.error("fresh unoptimized isolated -I -S -B Python required")
    paths = (Path(__file__).resolve(), SUBJECT, *PINS)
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
        Scope="PURE_SYNTHETIC_CM3_ARCHIVE_COMMON_PAYLOAD_BYTE_CONTROLS_ONLY",
        SyntheticInputs=True, Admission=False, ActualCaptureRead=False, CompilerInvocations=0,
        ActualELFTested=False, CpuExecution=False, BoardExecution=False, Qualification=False,
        RequiredCellSatisfied=False, RequiredCellsSatisfied=0)
    CASE_COUNT = 0
    try:
        for path, expected in PINS.items():
            if sha(BUFFERS[path]) != expected:
                raise ValueError("frozen helper/fixture source pin mismatch: " + str(path))
        with no_processes():
            parser_api = load("_isolation_frozen_parser", PARSER, BUFFERS[PARSER])
            checker = load("_isolation_frozen_checker", CHECKER, BUFFERS[CHECKER])
            fixture = load("_isolation_frozen_fixture", FIXTURE, BUFFERS[FIXTURE])
            subject = load("_isolation_archive_subject", SUBJECT, BUFFERS[SUBJECT])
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
    manifest = encoded(dict(Scope="SYNTHETIC_ARCHIVE_BYTES_NOT_ISOLATION_ADMISSION", SourceBuffers=copies, Files=retained_files))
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
