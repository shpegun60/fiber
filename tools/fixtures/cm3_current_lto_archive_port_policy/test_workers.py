"""Retained host-only synthetic archive WPA input-boundary controls."""

import argparse
import ast
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import traceback
from types import ModuleType
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUBJECT = HERE / "workers.py"
PARSER = HERE.parent / "cm3_lto_archive/probe.py"
CHECKER = HERE.parent / "cm3_current_lto_archive_links/archive.py"
FIXTURE = CHECKER.with_name("test_archive.py")
PINS = {
    PARSER: "E2E068AEBEE77E344EA924B08CCE61E0B57D0B5B2F04652D9391680351655FF7",
    CHECKER: "ECE01072875564331A4AFB4BAE01B2F45D41EDE0C57E78E11E7C11355C30B0EC",
    FIXTURE: "380DC34E0D9707009E03843D60CCD3050F604BCFFC27CED6225C9D1D917A0539",
}
ARCHIVE = r"C:\synthetic-only\selected-policy.a"
EXPLICIT = [dict(Path=r"C:\synthetic-only\07-application.o", Sha256="A" * 64),
            dict(Path=r"C:\synthetic-only\06-expectation.o", Sha256="B" * 64)]
PREFIX = [r"C:\synthetic-tools\lto1.exe", "-quiet", "-fwpa", "-O2", "-dumpbase", "final.elf"]
DEFAULT = object()
subject = parser_api = checker = fixture = None
OUTPUT = None
BUFFERS = {}
CASE_COUNT = 0


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def physical_identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_nlink, info.st_size]


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("ascii")


def retained(value):
    if type(value) in (bytes, bytearray, memoryview):
        return dict(Type=type(value).__name__, Hex=bytes(value).hex())
    if type(value) in (tuple, list):
        return dict(Type=type(value).__name__, Items=[retained(item) for item in value])
    if type(value) is dict:
        return {key: retained(item) for key, item in value.items()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return dict(Type=type(value).__name__, Repr=str(value))


def entries(raw, archive_path=ARCHIVE, explicit=None):
    explicit = EXPLICIT if explicit is None else explicit
    facts = parser_api.archive_records(raw)
    return ([row["Path"] for row in explicit]
            + [archive_path + "@0x" + format(row["DataOffset"], "x") for row in facts["Members"]])


def no_processes():
    stack = ExitStack()
    for obj, name in ((subprocess, "Popen"), (os, "system"), (socket, "socket"), (socket, "create_connection")):
        stack.enter_context(patch.object(obj, name, side_effect=AssertionError("host suite cannot run tools/network")))
    return stack


def no_leaf_io():
    stack = ExitStack()
    for obj, names in ((Path, ("open", "read_bytes", "read_text", "write_bytes", "write_text", "stat",
                              "lstat", "resolve", "absolute", "exists", "is_file", "is_dir", "iterdir", "glob", "rglob")),
                       (os, ("open", "stat", "lstat", "listdir", "scandir", "readlink", "getcwd", "chdir")),
                       (os.path, ("abspath", "realpath", "exists", "isfile", "isdir", "getsize"))):
        for name in names:
            stack.enter_context(patch.object(obj, name, side_effect=AssertionError("pure leaf used filesystem")))
    stack.enter_context(patch("builtins.open", side_effect=AssertionError("pure leaf opened a file")))
    stack.enter_context(patch.object(io, "open", side_effect=AssertionError("pure leaf used I/O")))
    return stack


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.directory = OUTPUT / self._testMethodName
        self.directory.mkdir(exist_ok=False)
        self.calls = 0

    def inspect(self, wpa=DEFAULT, response=DEFAULT, archive_path=ARCHIVE, raw=DEFAULT, explicit=DEFAULT,
                *, parse_archive=DEFAULT, checked_archive=DEFAULT, helper_label="frozen-parser-and-checker"):
        global CASE_COUNT
        CASE_COUNT += 1
        self.calls += 1
        default_raw = fixture.archive().raw
        default_entries = entries(default_raw)
        wpa = PREFIX + default_entries if wpa is DEFAULT else wpa
        response = list(default_entries) if response is DEFAULT else response
        raw = default_raw if raw is DEFAULT else raw
        explicit = copy.deepcopy(EXPLICIT) if explicit is DEFAULT else explicit
        directory = self.directory / ("%03d" % self.calls)
        directory.mkdir()
        directory.joinpath("input.json").write_bytes(encoded(dict(
            WpaArguments=retained(wpa), ResponseArguments=retained(response), ArchivePath=retained(archive_path),
            ArchiveRaw=retained(raw), ExplicitIR=retained(explicit), Helpers=helper_label)))
        if type(raw) is bytes:
            directory.joinpath("archive.a").write_bytes(raw)
        parse = parser_api.archive_records if parse_archive is DEFAULT else parse_archive
        checked = checker._checked_archive if checked_archive is DEFAULT else checked_archive
        try:
            with no_leaf_io():
                result = subject.inspect(wpa, response, archive_path, raw, explicit,
                                         parse_archive=parse, checked_archive=checked)
        except Exception as error:
            directory.joinpath("outcome.json").write_bytes(encoded(dict(
                Outcome="RAISED", Type=type(error).__name__, Error=str(error))))
            raise
        directory.joinpath("outcome.json").write_bytes(encoded(dict(Outcome="RETURNED", Result=result)))
        return result

    def rejects(self, **kwargs):
        with self.assertRaises(ValueError):
            self.inspect(**kwargs)

    def test_complete_eight_inputs_own_offsets_and_full_ordered_index_facts(self):
        raw = fixture.archive().raw
        facts = parser_api.archive_records(raw)
        result = self.inspect()
        self.assertEqual(set(result), {"Scope", "ArchivePath", "ArchiveSha256", "ArchiveFacts",
                                       "ExpectedOrderedEntries", "Inputs"})
        self.assertEqual(result["Scope"], "NATIVE_CURRENT_CM3_O2_LTO_ARCHIVE_WPA_INPUT_BYTES_ONLY")
        self.assertEqual(result["ArchivePath"], ARCHIVE)
        self.assertEqual(result["ArchiveSha256"], sha(raw))
        self.assertEqual(result["ArchiveFacts"], facts)
        self.assertEqual(result["ExpectedOrderedEntries"], entries(raw))
        self.assertEqual([row["Kind"] for row in result["Inputs"]], ["ExplicitIR"] * 2 + ["ArchivePayload"] * 6)
        self.assertEqual([row["Ordinal"] for row in result["Inputs"]], list(range(8)))
        self.assertEqual([row["Path"] for row in result["Inputs"]], entries(raw))
        self.assertEqual([row["Sha256"] for row in result["Inputs"][:2]], [row["Sha256"] for row in EXPLICIT])
        for actual, member in zip(result["Inputs"][2:], facts["Members"]):
            self.assertEqual(actual["MemberOrdinal"], member["Ordinal"])
            self.assertEqual(actual["Name"], member["Name"])
            self.assertEqual(actual["DataOffset"], member["HeaderOffset"] + 60)
            self.assertEqual(actual["Sha256"], sha(raw[member["DataOffset"]:member["DataOffset"] + member["Size"]]))
        for row in result["Inputs"][:2]:
            self.assertIsNone(row["DataOffset"])
            self.assertIsNone(row["MemberOrdinal"])

    def test_response_and_full_wpa_are_independent_exact_ordered_boundaries(self):
        expected = entries(fixture.archive().raw)
        for key in ("wpa", "response"):
            for ordinal in range(8):
                variants = []
                missing = list(expected)
                missing.pop(ordinal)
                variants.append(missing)
                extra = list(expected)
                extra.insert(ordinal, expected[ordinal])
                variants.append(extra)
                changed = list(expected)
                changed[ordinal] += "-different"
                variants.append(changed)
                reordered = list(expected)
                neighbor = (ordinal + 1) % 8
                reordered[ordinal], reordered[neighbor] = reordered[neighbor], reordered[ordinal]
                variants.append(reordered)
                for value in variants:
                    with self.subTest(key=key, ordinal=ordinal, value=value):
                        self.rejects(**{key: PREFIX + value if key == "wpa" else value})

    def test_no_extra_or_discontiguous_tail_tokens(self):
        expected = entries(fixture.archive().raw)
        for ordinal in range(9):
            for extra in ("-quiet", r"C:\synthetic-only\rescue.o", ARCHIVE + "@0xff"):
                changed = list(expected)
                changed.insert(ordinal, extra)
                if ordinal == 0 and extra == "-quiet":
                    result = self.inspect(wpa=PREFIX + changed)
                    self.assertEqual(result["ExpectedOrderedEntries"], expected)
                else:
                    self.rejects(wpa=PREFIX + changed)
                self.rejects(response=changed)

    def test_earlier_object_archive_offset_response_and_alias_rescues_rejected(self):
        expected = entries(fixture.archive().raw)
        rescues = expected + [r"C:\other\rescue.o", r"C:\other\rescue.a", ARCHIVE,
            r"C:\other\rescue.a@0x20", r"C:\other\rescue.a@bogus", r"C:\other\member@0x20",
            "rescue.o", "rescue.a", "rescue.O", "rescue.A", "@saved-response", "@relative.a",
            expected[0].lower(), expected[1].replace("\\", "/"), expected[2].upper(),
            expected[3].replace("\\", "/"), ARCHIVE + "@0x20-not-an-o-suffix"]
        for rescue in rescues:
            self.rejects(wpa=PREFIX + [rescue] + expected)

    def test_exact_fwpa_stage_once_not_ltrans_or_attached_variant(self):
        expected = entries(fixture.archive().raw)
        for prefix in ([], ["-quiet"], ["-fltrans"], ["-fwpa=1"], ["-fwpa", "-fwpa"],
                       ["-fwpa=1", "-fltrans"]):
            self.rejects(wpa=prefix + expected)
        result = self.inspect(wpa=["-fwpa", "-dumpbase=not-a-positional.o", "-fopt=not-an-input.a@0x20"] + expected)
        self.assertEqual(result["ExpectedOrderedEntries"], expected)

    def test_archive_member_tokens_not_lost_by_endswith_object_filter(self):
        expected = entries(fixture.archive().raw)
        self.assertEqual([value for value in expected if value.endswith(".o")], expected[:2])
        self.rejects(response=expected[:2])
        self.rejects(wpa=PREFIX + expected[:2])
        self.rejects(wpa=PREFIX + expected[:2] + list(fixture.NAMES))

    def test_literal_normalized_argument_lists_and_encoding_required(self):
        expected = entries(fixture.archive().raw)

        class Text(str):
            pass

        for key, original in (("wpa", PREFIX + expected), ("response", expected)):
            for value in (None, True, [], tuple(original), "\n".join(original), b"bytes", iter(original)):
                self.rejects(**{key: value})
            for bad in (None, True, 1, b"-fwpa", Text(original[0]), "", " ", " -quiet", "-quiet ",
                        "a\nb", "a\rb", "a\tb", "a\0b", "a\x7fb", '"' + original[0] + '"',
                        "'" + original[0] + "'"):
                changed = list(original)
                changed[0] = bad
                self.rejects(**{key: changed})
        self.rejects(response=[value.replace("\\", "\\\\") for value in expected])
        self.rejects(wpa=[value.replace("\\", "\\\\") for value in PREFIX + expected])

    def test_windows_drive_absolute_lexical_paths_not_filesystem_normalization(self):
        bad_paths = [None, True, Path(ARCHIVE), "selected.a", "C:selected.a", r"\selected.a",
            r"\\host\share\selected.a", r"\\?\C:\selected.a", "/tmp/selected.a", "C:/x//selected.a",
            "C:/x/./selected.a", "C:/x/../selected.a", "C:/x./selected.a", "C:/x /selected.a",
            "C:/x/selected.a.", "C:/x/selected.a ", "C:/x/selected.a:stream", "C:/x@alias/selected.a",
            "C:/NUL/selected.a", "C:/com1.txt/selected.a", "C:/x?/selected.a", "C:/x*/selected.a",
            "C:/x/selected.o", "C:/x/selected.a/", 'C:/x/"selected.a"', "C:/x/selected.a\n"]
        for path in bad_paths:
            self.rejects(archive_path=path)
        for bad in ("application.o", "C:application.o", "C:/x/../application.o", "C:/x//application.o",
                    "C:/x/application.a", "C:/x/application.o:stream", "C:/x/application.o ",
                    "C:/x/COM2.o", "C:/x/./application.o", r"\\host\share\application.o"):
            explicit = copy.deepcopy(EXPLICIT)
            explicit[0]["Path"] = bad
            self.rejects(explicit=explicit)
        for archive_path, explicit in (("Z:/nonexistent with space/selected.a", [
                dict(Path="Z:/nonexistent with space/application.o", Sha256="1" * 64),
                dict(Path="Z:/nonexistent with space/expectation.o", Sha256="1" * 64)]),
                (r"Q:\not-present\selected.A", [dict(Path=r"Q:\not-present\application.O", Sha256="a" * 64),
                                              dict(Path=r"Q:\not-present\expectation.o", Sha256="b" * 64)])):
            expected = entries(fixture.archive().raw, archive_path, explicit)
            result = self.inspect(wpa=PREFIX + expected, response=expected, archive_path=archive_path, explicit=explicit)
            self.assertEqual(result["ExpectedOrderedEntries"], expected)

    def test_explicit_pair_order_hash_types_and_duplicates_fail_closed(self):
        for value in (None, True, {}, tuple(EXPLICIT), [], EXPLICIT[:1], EXPLICIT + EXPLICIT[:1]):
            self.rejects(explicit=value)
        for row in (None, [], True, {}, dict(Path=EXPLICIT[0]["Path"]), dict(Sha256="A" * 64),
                    dict(EXPLICIT[0], Extra=True)):
            self.rejects(explicit=[row, EXPLICIT[1]])
        for bad in (None, True, 123, b"A" * 64, "", "A" * 63, "A" * 65, "G" * 64, "A" * 63 + "\n"):
            explicit = copy.deepcopy(EXPLICIT)
            explicit[0]["Sha256"] = bad
            self.rejects(explicit=explicit)
        self.rejects(explicit=list(reversed(EXPLICIT)))
        for duplicate in (EXPLICIT[0]["Path"], EXPLICIT[0]["Path"].lower(), EXPLICIT[0]["Path"].replace("\\", "/")):
            explicit = copy.deepcopy(EXPLICIT)
            explicit[1]["Path"] = duplicate
            self.rejects(explicit=explicit)
        explicit = copy.deepcopy(EXPLICIT)
        explicit[0]["Path"] = r"C:\synthetic-only\different-application.o"
        self.rejects(explicit=explicit)

    def test_actual_response_spellings_offsets_lowerhex_no_aliases(self):
        expected = entries(fixture.archive().raw)
        for index, value in enumerate(expected):
            variants = [value.lower(), value.replace("\\", "/"), '"' + value + '"']
            if index >= 2:
                base, offset = value.rsplit("@0x", 1)
                variants += [base + "@0X" + offset, base + "@0x0" + offset,
                             base + "@0x" + offset.upper(), base + "@0x" + offset.upper() + "A",
                             base + "@" + str(int(offset, 16)),
                             base + "@0x" + format(int(offset, 16) - 60, "x")]
            for variant in variants:
                if variant == value:
                    continue
                changed = list(expected)
                changed[index] = variant
                self.rejects(response=changed)
                self.rejects(wpa=PREFIX + changed)

    def test_fresh_archive_member_sizes_offsets_hashes_not_stale_layout(self):
        old = fixture.archive().raw
        old_entries = entries(old)
        for ordinal in range(6):
            for payload in (b"", b"z", fixture.PAYLOADS[ordinal] + b"shift-by-four",
                            b"X" + fixture.PAYLOADS[ordinal][1:]):
                payloads = list(fixture.PAYLOADS)
                payloads[ordinal] = payload
                raw = fixture.archive(payloads).raw
                expected = entries(raw)
                result = self.inspect(wpa=PREFIX + expected, response=expected, raw=raw)
                self.assertEqual(result["ArchiveSha256"], sha(raw))
                self.assertEqual(result["Inputs"][ordinal + 2]["Sha256"], sha(payload))
                if expected != old_entries:
                    self.rejects(raw=raw)
                    self.rejects(wpa=PREFIX + expected, response=old_entries, raw=raw)
                    self.rejects(wpa=PREFIX + old_entries, response=expected, raw=raw)

    def test_exact_member_names_order_count_and_index_coverage(self):
        for kind in ("rename", "reorder", "missing", "extra", "unindexed"):
            names, payloads, symbols = list(fixture.NAMES), list(fixture.PAYLOADS), fixture.symbols()
            if kind == "rename":
                names[2] = "02-other.o"
            elif kind == "reorder":
                names[0], names[1] = names[1], names[0]
            elif kind == "missing":
                names.pop()
                payloads.pop()
                symbols = [(name, owner) for name, owner in symbols if owner < 5]
            elif kind == "extra":
                names.append("06-extra.o")
                payloads.append(b"extra")
                symbols.append(("synthetic_extra", 6))
            else:
                symbols = [(name, owner) for name, owner in symbols if owner != 5]
            self.rejects(raw=fixture.archive(payloads, names=names, entries=symbols).raw)

    def test_all_index_row_order_and_multiplicity_are_retained_not_fixed_census(self):
        for symbols in (list(reversed(fixture.symbols())), fixture.symbols() + [("same_symbol", 3)] * 3):
            raw = fixture.archive(entries=symbols).raw
            expected = entries(raw)
            result = self.inspect(wpa=PREFIX + expected, response=expected, raw=raw)
            actual = [(row["Name"], fixture.NAMES.index(row["Member"])) for row in result["ArchiveFacts"]["Index"]]
            self.assertEqual(actual, symbols)
        # This boundary preserves the supplied archive's index; comparison with
        # an original archive belongs to the separate replacement inspector.

    def test_raw_archive_header_grammar_offsets_and_padding_fail_closed(self):
        value = fixture.archive()
        raw, first = value.raw, value.offsets[0]
        odd = next(index for index, payload in enumerate(fixture.PAYLOADS) if len(payload) & 1)
        padding = value.offsets[odd] + 60 + len(fixture.PAYLOADS[odd])
        mutations = [b"", b"!<thin>\n" + raw[8:], raw[:8] + b"short", raw[:-1], raw + b"\n",
            fixture.replace(raw, first + 58, b"??"), fixture.replace(raw, first + 16, b"1".ljust(12)),
            fixture.replace(raw, first + 28, b"1".ljust(6)), fixture.replace(raw, first + 34, b"1".ljust(6)),
            fixture.replace(raw, first + 40, b"100648  "), fixture.replace(raw, first + 48, b"9999999999"),
            fixture.replace(raw, first + 48, b"01        "), fixture.replace(raw, padding, b"\0"),
            fixture.replace(raw, value.index_data, struct.pack(">I", 0)),
            fixture.replace(raw, value.index_data, struct.pack(">I", 999999)),
            fixture.replace(raw, value.index_data + 4, struct.pack(">I", first + 1)),
            fixture.replace(raw, value.index_data + 4, struct.pack(">I", value.table_header)),
            fixture.replace(raw, value.index_data + 4, struct.pack(">I", len(raw) + 2)),
            fixture.replace(raw, first, b"/99999999999".ljust(16))]
        for raw in mutations:
            self.rejects(raw=raw)

    def test_raw_archive_types_and_separate_injected_helpers_required(self):
        raw = fixture.archive().raw
        for value in (None, True, raw.decode("latin1"), bytearray(raw), memoryview(raw)):
            self.rejects(raw=value)
        for key in ("parse_archive", "checked_archive"):
            for value in (None, False, "callable", 1):
                self.rejects(**{key: value}, helper_label="noncallable-" + key)

    def test_admitted_checker_rejects_malformed_parser_types_and_raw_bindings(self):
        kinds = ("not-dict", "format", "deterministic", "raw-size", "raw-hash", "ordinal", "member-size",
                 "member-data", "header-size", "header-data", "header-hash", "payload-hash",
                 "missing-index", "empty-index", "index-bool", "index-target")
        for kind in kinds:
            def malformed(raw):
                facts = parser_api.archive_records(raw)
                if kind == "not-dict":
                    return []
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
                elif kind == "member-data":
                    facts["Members"][0]["DataOffset"] = True
                elif kind == "header-size":
                    facts["Records"][0]["Size"] = True
                elif kind == "header-data":
                    facts["Records"][0]["DataOffset"] = -1
                elif kind == "header-hash":
                    facts["Records"][0]["HeaderSha256"] = "F" * 64
                elif kind == "payload-hash":
                    facts["Members"][0]["Sha256"] = "F" * 64
                elif kind == "missing-index":
                    facts.pop("Index")
                elif kind == "empty-index":
                    facts["Index"] = []
                elif kind == "index-bool":
                    facts["Index"][0]["HeaderOffset"] = False
                else:
                    facts["Index"][0]["HeaderOffset"] += 2
                return facts
            self.rejects(parse_archive=malformed, helper_label="malformed-parser-" + kind)

    def test_type_and_offset_guards_survive_malformed_checked_return(self):
        for kind in ("shape", "facts", "payload-list", "payload-bytes", "member-bool", "member-negative",
                     "member-name", "payload-hash", "index-bool", "index-cover"):
            def malformed(raw, parse):
                facts, payloads = checker._checked_archive(raw, parse)
                if kind == "shape":
                    return []
                if kind == "facts":
                    return [], payloads
                if kind == "payload-list":
                    return facts, tuple(payloads)
                if kind == "payload-bytes":
                    payloads[0] = bytearray(payloads[0])
                elif kind == "member-bool":
                    facts["Members"][0]["DataOffset"] = True
                elif kind == "member-negative":
                    facts["Members"][0]["DataOffset"] = -1
                elif kind == "member-name":
                    facts["Members"][0]["Name"] = "wrong.o"
                elif kind == "payload-hash":
                    payloads[0] += b"wrong"
                elif kind == "index-bool":
                    facts["Index"][0]["HeaderOffset"] = True
                else:
                    facts["Index"] = facts["Index"][:-2]
                return facts, payloads
            self.rejects(checked_archive=malformed, helper_label="malformed-checker-" + kind)

    def test_pure_exact_helper_call_and_input_report_source_alias_independence(self):
        raw = fixture.archive().raw
        response = entries(raw)
        wpa, explicit = PREFIX + response, copy.deepcopy(EXPLICIT)
        before = copy.deepcopy((wpa, response, explicit))
        calls, facts = [], []

        def admitted(raw, parse):
            calls.append((raw, parse))
            checked = checker._checked_archive(raw, parse)
            facts.append(checked[0])
            return checked

        result = self.inspect(wpa=wpa, response=response, explicit=explicit, checked_archive=admitted,
                              helper_label="recorded-admitted-checker")
        self.assertEqual(calls, [(raw, parser_api.archive_records)])
        self.assertEqual((wpa, response, explicit), before)
        self.assertEqual(result["ArchiveFacts"], facts[0])
        result["ArchiveFacts"]["Index"][0]["Name"] = "report-only"
        result["ArchiveFacts"]["Members"][0]["Name"] = "report-only.o"
        result["Inputs"][0]["Path"] = "report-only"
        result["ExpectedOrderedEntries"][1] = "report-only"
        self.assertNotEqual(result["ArchiveFacts"], facts[0])
        self.assertEqual((wpa, response, explicit), before)
        facts[0]["Records"].clear()
        explicit[1]["Sha256"] = "0" * 64
        self.assertTrue(result["ArchiveFacts"]["Records"])
        self.assertEqual(result["Inputs"][1]["Sha256"], "B" * 64)
        tree = ast.parse(BUFFERS[SUBJECT])
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imports, {"copy", "hashlib", "re"})
        self.assertFalse(any(isinstance(node, (ast.ImportFrom, ast.AsyncFunctionDef)) for node in ast.walk(tree)))
        for path in (SUBJECT, Path(__file__).resolve()):
            self.assertTrue(BUFFERS[path].isascii())
            self.assertNotIn(b"\r", BUFFERS[path])
            self.assertTrue(BUFFERS[path].endswith(b"\n"))
            self.assertFalse(BUFFERS[path].endswith(b"\n\n"))


def load(name, path, raw):
    value = ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), value.__dict__)
    return value


def snapshot(path):
    before = physical_identity(path)
    raw = path.read_bytes()
    after = physical_identity(path)
    if before != after or len(raw) != after[3]:
        raise ValueError("file identity/size changed during snapshot: " + str(path))
    return dict(Size=len(raw), Sha256=sha(raw), PhysicalIdentity=after)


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
    opening_identities = {str(path): physical_identity(path) for path in paths}
    BUFFERS = {path: path.read_bytes() for path in paths}
    opening = {str(path): dict(Size=len(raw), Sha256=sha(raw), PhysicalIdentity=opening_identities[str(path)])
               for path, raw in BUFFERS.items()}
    if any(physical_identity(path) != opening_identities[str(path)] for path in paths):
        raise ValueError("source identity changed during opening capture")
    OUTPUT.mkdir(parents=True, exist_ok=False)
    OUTPUT.joinpath("source-buffers").mkdir()
    copies = []
    for index, (path, raw) in enumerate(BUFFERS.items()):
        relative = "source-buffers/%02d-%s" % (index, path.name)
        copy_path = OUTPUT / relative
        copy_path.write_bytes(raw)
        copies.append(dict(Original=str(path), Captured=relative, **snapshot(copy_path)))
    report = dict(Status="FAIL", Tests=0, FixtureCases=0, ExpectedTestMethods=0, Failures=0, Errors=0, Skipped=0,
        FailureDetails=[], OpeningSources=opening, SourceBuffers=copies,
        Scope="PURE_SYNTHETIC_CM3_ARCHIVE_WPA_INPUT_BOUNDARY_HOST_CONTROLS_ONLY",
        SyntheticInputs=True, Admission=False, ActualCaptureRead=False, CompilerInvocations=0,
        ActualELFTested=False, CpuExecution=False, BoardExecution=False, Qualification=False)
    CASE_COUNT = 0
    test_stream = io.StringIO()
    try:
        with redirect_stdout(test_stream), redirect_stderr(test_stream):
            for path, expected in PINS.items():
                if sha(BUFFERS[path]) != expected:
                    raise ValueError("frozen helper/fixture source pin mismatch: " + str(path))
            with no_processes():
                parser_api = load("_port_policy_workers_frozen_parser", PARSER, BUFFERS[PARSER])
                checker = load("_port_policy_workers_frozen_checker", CHECKER, BUFFERS[CHECKER])
                fixture = load("_port_policy_workers_frozen_fixture", FIXTURE, BUFFERS[FIXTURE])
                subject = load("_port_policy_workers_subject", SUBJECT, BUFFERS[SUBJECT])
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(WorkerTests)
                report["ExpectedTestMethods"] = suite.countTestCases()
                if not report["ExpectedTestMethods"]:
                    raise ValueError("nonempty host test suite required")
                result = unittest.TextTestRunner(stream=test_stream, verbosity=2).run(suite)
        report.update(Status="PASS" if result.wasSuccessful() and not result.skipped else "FAIL",
            Tests=result.testsRun, Failures=len(result.failures), Errors=len(result.errors), Skipped=len(result.skipped),
            FailureDetails=[dict(Test=str(case), Detail=detail) for case, detail in result.failures + result.errors])
    except Exception:
        detail = traceback.format_exc()
        test_stream.write(detail)
        report.update(Status="FAIL", Errors=report["Errors"] + 1, Error=detail)
    test_log = test_stream.getvalue().encode("utf-8")
    OUTPUT.joinpath("tests.log").write_bytes(test_log)
    report.update(TestLog="tests.log", TestLogSha256=sha(test_log), TestLogBytes=len(test_log))

    def inventory():
        return {path.relative_to(OUTPUT).as_posix(): snapshot(path)
                for path in sorted(OUTPUT.rglob("*")) if path.is_file()
                and path.relative_to(OUTPUT).as_posix() not in ("fixture-manifest.json", "results.json")}

    retained_files = inventory()
    manifest = encoded(dict(Scope="SYNTHETIC_ARCHIVE_WPA_BYTES_NOT_ADMISSION", SourceBuffers=copies,
                            OpeningSources=opening, Files=retained_files))
    manifest_path = OUTPUT / "fixture-manifest.json"
    manifest_path.write_bytes(manifest)
    manifest_fact = snapshot(manifest_path)
    first = inventory()
    closing = {str(path): snapshot(path) for path in paths}
    copies_match = all(first.get(row["Captured"]) == {key: row[key] for key in ("Size", "Sha256", "PhysicalIdentity")}
                       and row["Sha256"] == opening[row["Original"]]["Sha256"] for row in copies)
    complete = (report["Status"] == "PASS" and report["Tests"] == report["ExpectedTestMethods"]
        and retained_files == first and opening == closing and copies_match
        and manifest_path.read_bytes() == manifest and snapshot(manifest_path) == manifest_fact)
    report.update(Status="PASS" if complete else "FAIL", FixtureCases=CASE_COUNT, RetainedFiles=len(retained_files),
        FixtureManifest="fixture-manifest.json", FixtureManifestFacts=manifest_fact,
        FixtureManifestSha256=sha(manifest), FixtureInventorySha256=sha(encoded(retained_files)),
        ClosingFixtureInventorySha256=sha(encoded(first)), ClosingSources=closing,
        SourceClosureVerified=opening == closing, FixtureClosingChecks=2, AccountingVerified=complete)
    receipt_path = OUTPUT / "results.json"
    intended = encoded(report)
    receipt_path.write_bytes(intended)
    second = inventory()
    second_sources = {str(path): snapshot(path) for path in paths}
    complete = (complete and first == second and second_sources == opening
                and receipt_path.read_bytes() == intended and manifest_path.read_bytes() == manifest
                and snapshot(manifest_path) == manifest_fact)
    report.update(Status="PASS" if complete else "FAIL", AccountingVerified=complete,
        SecondClosingSources=second_sources, SourceDrift=not (opening == closing == second_sources),
        SourceClosureVerified=opening == closing == second_sources,
        SecondClosingFixtureInventorySha256=sha(encoded(second)),
        FixturePhysicalClosureVerified=retained_files == first == second)
    final = encoded(report)
    receipt_path.write_bytes(final)
    if receipt_path.read_bytes() != final:
        raise ValueError("intended durable host receipt bytes")
    print(json.dumps(dict(Status=report["Status"], Receipt=str(receipt_path), Sha256=sha(final))), flush=True)
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
