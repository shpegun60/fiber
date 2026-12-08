"""Bounded offline M33 audit gate. Every command and failed attempt is retained."""
import argparse
import datetime
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import traceback

PIN = "a50edad08b29052631aa469d4df6e6ec7ff68878"
BASE = "310d2bac5b39fc3fecc738ff650cc502df70a2fc"
SCALAR = "fiber/port/ARM_CM33_MPU/non_secure/fiber_port.c"
FP = "fiber/port/ARM_CM33F_MPU/non_secure/fiber_port_svc.c"
ATTACH = "fiber/port/ARM_CM33/non_secure/fiber_port_secure_context.c"
COMMON = ["context/context_core.c", "context/context_runtime_state.c",
          "context/context_panic.c"]
PORTS = {
    "scalar": ["fiber_port_boot.c", "fiber_port.c"],
    "fp": ["fiber_port_boot.c", "fiber_port_svc.c", "fiber_port_pendsv.c"],
    "attach": ["fiber_port_boot.c", "fiber_port.c", "fiber_port_svc.c",
               "fiber_port_secure_context.c"],
}


def require(value, message):
    if not value:
        raise AssertionError(message)


def asm_body(text, name):
    return text.split(name + ":", 1)[1].split(".size", 1)[0]


def normalized_asm(text):
    text = re.sub(r"@[^\n]*", "", text)
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line and
             (not line.startswith(".") or line.endswith(":") or line.startswith(".word"))]
    labels = {}
    text = "\n".join(lines)
    text = re.sub(r"\.L\d+", lambda m: labels.setdefault(m[0], f".local{len(labels)}"), text)
    return re.sub(r"[ \t]+", " ", text)


class Gate:
    def __init__(self, args):
        self.a = args
        self.repo = Path(args.repo).resolve()
        self.fixture = Path(__file__).resolve().parent
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        self.out = Path(args.out).resolve() / (stamp + "-" + args.phase)
        self.out.mkdir(parents=True, exist_ok=False)
        self.scratch = self.out / "compiler-scratch"
        self.scratch.mkdir()
        self.commands = []
        self.cells = []
        self.baseline = {}
        self.gcc = Path(args.gcc).resolve()
        self.ar = self.gcc.with_name("arm-none-eabi-gcc-ar.exe")
        self.nm = self.gcc.with_name("arm-none-eabi-gcc-nm.exe")
        self.objdump = self.gcc.with_name("arm-none-eabi-objdump.exe")
        self.cache = {}
        self.images = {}

    def run(self, argv, label, expected_failure=False, timeout=90):
        argv = [str(x) for x in argv]
        log = self.out / (f"{len(self.commands):04d}-" + label + ".log")
        record = {"argv": argv, "cwd": str(self.repo), "log": str(log),
                  "expected_failure": expected_failure}
        self.commands.append(record)
        try:
            result = subprocess.run(argv, cwd=self.repo, capture_output=True,
                                    text=True, errors="replace", timeout=timeout,
                                    env={**os.environ, "TMP": str(self.scratch), "TEMP": str(self.scratch)})
            record["exit"] = result.returncode
            record["stdout"] = result.stdout
            record["stderr"] = result.stderr
            log.write_text("COMMAND " + subprocess.list2cmdline(argv) + "\n" +
                           result.stdout + result.stderr, encoding="utf-8")
            if not expected_failure:
                require(result.returncode == 0, f"Command failed ({result.returncode}): {log}")
            return result
        except subprocess.TimeoutExpired as error:
            record["exit"] = "timeout"
            log.write_text(str(error), encoding="utf-8")
            raise

    def prepare(self):
        version = self.run([self.gcc, "--version"], "compiler-version").stdout
        reference = Path(self.a.reference).resolve()
        sha = self.run(["git", "-C", reference, "rev-parse", "HEAD"], "reference-head").stdout.strip()
        require(sha == PIN, "Reference is not the pinned commit")
        dirty = self.run(["git", "-C", reference, "status", "--porcelain"], "reference-status").stdout
        require(not dirty.strip(), "Pinned reference has local changes")
        self.run(["git", "rev-parse", "HEAD"], "repo-head")
        for source in (SCALAR, FP, ATTACH):
            name = source.replace("/", "__")
            if self.a.baseline:
                old = Path(self.a.baseline) / name
                content = old.read_bytes()
            else:
                # Audit-only negative control, never restored into the worktree.
                content = self.run(["git", "show", BASE + ":" + source],
                                   "baseline-" + name).stdout.encode("utf-8")
            dest = self.out / name
            dest.write_bytes(content)
            self.baseline[source] = dest
        hashes = {}
        inputs = ([self.repo / s for s in (SCALAR, FP, ATTACH)] + list(self.baseline.values()) +
                  [p for p in self.fixture.iterdir() if p.is_file()] +
                  [self.repo / "tools/test_m33_audit_regressions.ps1"])
        for source in inputs:
            hashes[str(source)] = hashlib.sha256(source.read_bytes()).hexdigest()
        self.metadata = {"reference": sha, "compiler": version, "source_sha256": hashes,
                         "baseline_commit": BASE if not self.a.baseline else None,
                         "boundary": "Offline AN505 Secure-bank C execution with ordinary gateway stand-ins; "
                         "no Secure companion, CMSE transition, full scheduler, board or runtime activation claim"}
        self.run(["wsl.exe", "-e", "sh", "-lc",
                  'LD_LIBRARY_PATH="$1/usr/lib/x86_64-linux-gnu" "$1/usr/bin/qemu-system-arm" --version',
                  "audit", self.a.qemu_root], "qemu-version")

    def leaf(self, kind):
        profile = {"scalar": "ARM_CM33_MPU", "fp": "ARM_CM33F_MPU", "attach": "ARM_CM33"}[kind]
        return self.repo / "fiber/port" / profile / "non_secure"

    def flags(self, kind, mode):
        result = ["-mcpu=cortex-m33", "-mthumb", "-std=gnu11", "-ffreestanding",
                  "-fno-builtin", "-fno-common", "-ffunction-sections", "-fdata-sections",
                  "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                  "-fno-instrument-functions", "-fno-stack-protector", "-fno-profile-arcs",
                  "-fno-test-coverage", "-fno-profile", "-fno-stack-check", "-fno-sanitize=all",
                  "-DFIBER_PORT_BUILD_SELECTED=1", "-DFIBER_PORT_ARMV8M_MAINLINE=1",
                  "-I" + str(self.fixture), "-I" + str(self.leaf(kind)),
                  "-I" + str(self.repo), "-I" + str(self.repo / "fiber"),
                  "-I" + str(self.repo / "fiber/port"), "-I" + self.a.cmsis,
                  "-" + mode.split("-")[0]]
        if "lto" in mode:
            result += ["-flto"]
        if kind == "fp":
            result += ["-mfpu=fpv5-sp-d16", "-mfloat-abi=hard",
                       "-DFIBER_PORT_CM33F_MPU_TOTAL_REGIONS=8"]
        else:
            result += ["-mfloat-abi=soft"]
            if kind == "scalar":
                result += ["-DFIBER_PORT_CM33_MPU_TOTAL_REGIONS=8"]
        return result

    def compile(self, source, kind, mode, dest, extra=()):
        flags = self.flags(kind, mode)
        self.run([self.gcc, *flags, *extra, "-c", source, "-o", dest], dest.stem)
        return dest

    def objects(self, kind, mode, baseline=False, vector=False):
        key = (kind, mode, baseline, vector)
        if key in self.cache:
            return self.cache[key]
        prefix = "-".join(str(k) for k in key)
        folder = self.out / prefix
        folder.mkdir()
        sources = [(self.repo / s) for s in COMMON]
        if kind == "attach":
            sources += [self.repo / "context/context_configuration.c"]
        sources += [self.leaf(kind) / s for s in PORTS[kind]
                    if not (vector and s == "fiber_port.c")]
        objects = []
        for i, source in enumerate(sources):
            relative = source.relative_to(self.repo).as_posix()
            if baseline and relative in self.baseline:
                source = self.baseline[relative]
            obj = self.compile(source, kind, mode, folder / f"{i}-{source.stem}.o")
            objects.append(obj)
            if not baseline and relative in (SCALAR, FP):
                imports = self.run([self.nm, "-u", obj], prefix + "-port-imports").stdout
                require(all(s in imports for s in ("ctxrt_v1_current", "ctxrt_v1_yield")),
                        "Port object must import both canonical Thread entries")
                require(not re.search(r"\b(fiber_current|fiber_schedule)\b", imports),
                        "Port object must not import legacy adapters")
        self.cache[key] = objects
        return objects

    def image(self, kind, mode, fixture, case, baseline=False, archive=False):
        name = f"{kind}-{mode}-{fixture}-{case}-{'old' if baseline else 'fixed'}-{'archive' if archive else 'direct'}"
        if name in self.images:
            return self.images[name]
        folder = self.out / name
        folder.mkdir()
        objects = self.objects(kind, mode, baseline, vector=fixture == "vectors")
        extra = [f"-DAUDIT_CASE={case}"]
        if fixture == "vectors":
            source = self.baseline[SCALAR] if baseline else self.repo / SCALAR
            extra += ['-DAUDIT_SCALAR_SOURCE="' + source.as_posix() + '"']
            if baseline:
                extra += ["-DAUDIT_LEGACY_CONTROL=1"]
        consumer = self.compile(self.fixture / (fixture + ".c"), kind, mode, folder / "consumer.o", extra)
        startup = self.compile(self.fixture / "startup.S", kind, mode, folder / "startup.o")
        inputs = objects
        if archive:
            library = folder / "libcontext-port.a"
            # No whole-archive, legacy adapter, forced undefined or rescan group.
            self.run([self.ar, "rcs", library, *objects], name + "-archive")
            inputs = [library]
        elf = folder / "image.elf"
        command = [self.gcc, *self.flags(kind, mode), "-nostdlib", "-Wl,--fatal-warnings",
                   "-Wl,-Map=" + str(folder / "image.map"), "-T", self.fixture / "audit.ld"]
        if kind != "attach":
            command += ["-T", self.leaf(kind) / "fiber_port_linker_contract.ld"]
        result = self.run([*command, startup, consumer, *inputs, "-lgcc", "-o", elf], name + "-link",
                          expected_failure=baseline and fixture == "context_only")
        if result.returncode:
            require(baseline and fixture == "context_only", "Unexpected link failure")
            require("fiber_current" in result.stderr and "fiber_schedule" in result.stderr,
                    "Baseline must fail on both legacy imports")
            self.cells.append({"name": name, "result": "expected legacy undefined link failure"})
            return None
        require(not (baseline and fixture == "context_only"), "Negative control unexpectedly linked")
        undefined = self.run([self.nm, "-u", elf], name + "-undefined").stdout
        require(not undefined.strip(), "Final image contains undefined symbols")
        symbols = self.run([self.nm, "-n", elf], name + "-symbols").stdout
        if fixture == "context_only":
            for symbol in ("fiber_current", "fiber_schedule", "fiber_init", "fiber_start"):
                require(not re.search(r"\b" + symbol + r"$", symbols, re.M), "Legacy surface leaked: " + symbol)
            for symbol in ("ctxrt_v1_current", "ctxrt_v1_yield"):
                match = re.search(r"^([0-9a-f]+)\s+\w\s+" + symbol + r"$", symbols, re.M)
                require(match and 0x10010000 <= int(match[1], 16) < 0x10020000,
                        "Canonical Thread entry is not in unprivileged executable flash: " + symbol)
            self.cells.append({"name": name, "result": "canonical-only link, no undefined/legacy surface"})
        self.run([self.objdump, "-d", elf], name + "-disassembly")
        self.images[name] = elf
        return elf

    def qemu(self, elf, expected, name, allow_fault=False):
        path = self.run(["wsl.exe", "-e", "wslpath", "-u", elf], name + "-wslpath").stdout.strip()
        root = self.a.qemu_root
        command = [root + "/usr/bin/qemu-system-arm", "-machine", "mps2-an505",
                   "-accel", "tcg", "-display", "none", "-serial", "none", "-monitor", "none",
                   "-no-reboot", "-semihosting-config", "enable=on,target=native",
                   "-L", root + "/usr/share/qemu", "-kernel", path]
        shell = 'ulimit -c 0\nexport LD_LIBRARY_PATH=' + shlex.quote(root + "/usr/lib/x86_64-linux-gnu")
        shell += "\nexec timeout --signal=TERM --kill-after=2s 12s " + shlex.join(command)
        result = self.run(["wsl.exe", "-e", "sh", "-lc", shell], name + "-qemu", expected_failure=allow_fault)
        text = result.stdout + result.stderr
        if allow_fault:
            require(result.returncode != 0 and "Lockup" in text, "Old overflow must demonstrate unsafe vector read")
        else:
            require(expected in text, f"Missing {expected}: {name}")
            require("FAULT:" not in text and "FAIL:" not in text, "Unexpected fault/postcondition failure")
            if name.startswith("attachment-baseline"):
                require("QUERIES:1" in text, "Old PSP rejection must occur after the first nested query")
        self.cells.append({"name": name, "result": "expected unsafe-read lockup" if allow_fault else expected})

    def vectors(self):
        for mode in ("O2", "Os"):
            for case in range(4):
                elf = self.image("scalar", mode, "vectors", case)
                self.qemu(elf, "RESULT:ACCEPT" if case == 0 else "PANIC:V", f"vector-{mode}-{case}")
            for case in (1, 2):
                elf = self.image("scalar", mode, "vectors", case, baseline=True)
                self.qemu(elf, "RESULT:ACCEPT", f"vector-baseline-{mode}-{case}")

    def links(self):
        for kind in ("scalar", "fp"):
            for mode in ("O2", "Os", "O2-lto", "Os-lto"):
                for archive in (False, True):
                    self.image(kind, mode, "context_only", 0, archive=archive)
            for archive in (False, True):
                self.image(kind, "O2", "context_only", 0, baseline=True, archive=archive)

    def attachment(self):
        for mode in ("O2", "Os", "O2-lto", "Os-lto"):
            for case, expected in ((0, "RESULT:ATTACHED"), (1, "RESULT:ATTACHED"),
                                   (2, "PANIC:p"), (3, "PANIC:L"), (4, "PANIC:P")):
                elf = self.image("attach", mode, "attachment", case)
                self.qemu(elf, expected, f"attachment-{mode}-{case}")
        for mode in ("O2", "Os"):
            elf = self.image("attach", mode, "attachment", 1, baseline=True)
            self.qemu(elf, "PANIC:P", f"attachment-baseline-{mode}")

    def asm(self, source, kind, mode, label):
        dest = self.out / (label + ".s")
        self.run([self.gcc, *self.flags(kind, mode), "-S", source, "-o", dest], label)
        return dest.read_text(encoding="utf-8")

    def codegen(self):
        summary = {}
        for mode in ("O2", "Os"):
            for source, kind in ((SCALAR, "scalar"), (FP, "fp"), (ATTACH, "attach")):
                before = self.asm(self.baseline[source], kind, mode, f"before-{kind}-{mode}")
                after = self.asm(self.repo / source, kind, mode, f"after-{kind}-{mode}")
                (self.out / f"{kind}-{mode}.diff").write_text("".join(difflib.unified_diff(
                    before.splitlines(True), after.splitlines(True), fromfile="before", tofile="after")), encoding="utf-8")
                if kind == "attach":
                    names = ("fiber_port_capture_attachment_cpu_state", "fiber_port_validate_attachment_cpu_state",
                             "fiber_port_validate_secure_gateway")
                    require(all(n + ":" in before for n in names), "Baseline helper-frame evidence missing")
                    require(all(n not in after for n in names), "PSP helpers were not fully inlined")
                    body = after.split("fiber_port_secure_context_attach:", 1)[1].split(".size", 1)[0]
                    require(len(re.findall(r"\bmrs\s+\w+,\s*psp\b", body, re.I)) >= 10,
                            "Outer attachment PSP checks missing")
                    summary[kind + "-" + mode] = {"helper_frames_removed": list(names),
                        "outer_psp_reads": len(re.findall(r"\bmrs\s+\w+,\s*psp\b", body, re.I))}
                else:
                    require("fiber_current" in before and "fiber_schedule" in before, "Old legacy relocations missing")
                    require("fiber_current" not in after and "fiber_schedule" not in after,
                            "Legacy placement relocations remain")
                    require("ctxrt_v1_current" in after and "ctxrt_v1_yield" in after, "Canonical relocations missing")
                    summary[kind + "-" + mode] = {"placement_imports": ["ctxrt_v1_current", "ctxrt_v1_yield"]}
                    unchanged = ["SVC_Handler"]
                    if kind == "scalar":
                        unchanged += ["PendSV_Handler"]
                    for name in unchanged:
                        require(normalized_asm(asm_body(before, name)) == normalized_asm(asm_body(after, name)),
                                "Unexpected transfer-body change: " + name)
                    summary[kind + "-" + mode]["unchanged_transfer_bodies"] = unchanged
            for kind, port, mpu, fp, tz in (("scalar", "ARM_CM33_NTZ", 1, 0, 0),
                                           ("fp", "ARM_CM33_NTZ", 1, 1, 0),
                                           ("attach", "ARM_CM33", 0, 0, 1)):
                leaf = Path(self.a.reference) / "portable/GCC" / port / "non_secure"
                for name in ("port.c", "portasm.c"):
                    dest = self.out / f"reference-{kind}-{mode}-{name}.s"
                    flags = [f for f in self.flags(kind, mode) if not f.startswith("-DFIBER_")]
                    flags += ["-I" + str(leaf), "-I" + str(Path(self.a.reference) / "include"),
                              "-I" + str(Path(self.a.reference) / "portable/GCC/ARM_CM33/secure"),
                              f"-DFIBER_FREERTOS_PARITY_ENABLE_MPU={mpu}",
                              f"-DFIBER_FREERTOS_PARITY_ENABLE_FPU={fp}",
                              f"-DFIBER_FREERTOS_PARITY_ENABLE_TRUSTZONE={tz}"]
                    self.run([self.gcc, *flags, "-S", leaf / name, "-o", dest], dest.stem)
                    if name == "portasm.c":
                        reference_asm = dest.read_text(encoding="utf-8")
                        start = normalized_asm(asm_body(reference_asm, "vStartFirstTask"))
                        require(re.search(r"ldr r0,\s*=0xe000ed08\s+ldr r0,\s*\[r0\]\s+"
                                          r"ldr r0,\s*\[r0\]\s+msr msp,\s*r0", start),
                                "Pinned VTOR-to-MSP sequence unexpectedly changed")
                        comparison = {"reference_start": start,
                                      "delta": "Fiber preflights the full immutable vector extent; "
                                      "canonical placement imports replace legacy wrappers. "
                                      "The pinned start sequence itself trusts integration-owned VTOR storage."}
                        if kind == "attach":
                            comparison["reference_allocate"] = normalized_asm(
                                asm_body(reference_asm, "vPortAllocateSecureContext"))
                            comparison["delta"] = "Fiber's pre-start query/seal API has no upstream twin. "
                            comparison["delta"] += "Pinned allocation uses an SVC veneer; Fiber's "
                            comparison["delta"] += "extra C guards now sample PSP at one outer-frame depth."
                        summary["reference-" + kind + "-" + mode] = comparison
        (self.out / "codegen-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        self.cells.append({"name": "O2/Os-codegen", "result": "before/after assertions and pinned reference compiled"})

    def guards(self):
        hostile = ["-finstrument-functions", "-fstack-protector-all", "-fsanitize=undefined",
                   "-fsanitize-coverage=trace-pc", "-fprofile-arcs", "-ftest-coverage"]
        forbidden = {"instrumentation": "__cyg_profile_func_enter",
                     "stack_protector": "__stack_chk_fail", "sanitizer": "__ubsan_handle_",
                     "coverage": "__sanitizer_cov_trace_pc", "profile": "__gcov"}
        helpers = ("fiber_port_capture_attachment_cpu_state", "fiber_port_validate_attachment_cpu_state",
                   "fiber_port_validate_secure_gateway")
        boundaries = ("fiber_port_secure_context_attach", "fiber_port_secure_context_prepare_first_start",
                      "fiber_port_secure_context_save_current_from_pendsv",
                      "fiber_port_secure_context_prepare_next_from_pendsv",
                      "fiber_port_secure_context_load_next_from_pendsv")
        checks = {}
        for mode in ("O0", "Og", "O2", "Os", "O3"):
            contents = {}
            for label, source in (("control", self.fixture / "hostile_control.c"),
                                  ("attachment", self.repo / ATTACH)):
                dest = self.out / f"hostile-{label}-{mode}.s"
                self.run([self.gcc, *self.flags("attach", mode), *hostile, "-S", source, "-o", dest], dest.stem)
                contents[label] = dest.read_text(encoding="utf-8")
            for category, token in forbidden.items():
                require(token in contents["control"], f"Hostile {category} control inactive at {mode}")
                require(token not in contents["attachment"], f"Protected source acquired {category} at {mode}")
            require(all(name not in contents["attachment"] for name in helpers),
                    "A helper acquired its own hostile-flags frame")
            psp_reads = {}
            for name in boundaries:
                body = asm_body(contents["attachment"], name)
                psp_reads[name] = len(re.findall(r"\bmrs\s+\w+,\s*psp\b", body, re.I))
                require(psp_reads[name] >= 2, "Same-boundary PSP capture/check missing: " + name)
            checks[mode] = {"all_hostile_controls_live": True, "protected_hooks_absent": True,
                            "all_helpers_inlined": True, "outer_psp_reads": psp_reads}
            # O2/Os ordinary/LTO positives also belong to the attachment phase;
            # repeat only this one positive here so guards is independently runnable.
            elf = self.image("attach", mode, "attachment", 1)
            self.qemu(elf, "RESULT:ATTACHED", "same-frame-" + mode)
            self.cells.append({"name": "hostile-" + mode,
                               "result": "five live hostile controls; no hooks/helpers in protected assembly"})
        (self.out / "hostile-summary.json").write_text(json.dumps(checks, indent=2), encoding="utf-8")

    def save(self, error=None):
        report = {"metadata": getattr(self, "metadata", {}), "cells": self.cells,
                  "error": error, "commands": self.commands}
        (self.out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    for name in ("repo", "gcc", "cmsis", "reference", "out", "qemu-root"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--baseline")
    parser.add_argument("--phase", choices=("all", "vectors", "links", "attachment", "codegen", "guards"), default="all")
    args = parser.parse_args()
    gate = Gate(args)
    print("EVIDENCE=" + str(gate.out), flush=True)
    try:
        gate.prepare()
        for phase in ("links", "vectors", "attachment", "codegen", "guards"):
            if args.phase in ("all", phase):
                print("PHASE=" + phase, flush=True)
                getattr(gate, phase)()
                print("PASS=" + phase, flush=True)
        gate.save()
        print(f"PASS: {len(gate.cells)} focused cells; {gate.out}", flush=True)
        return 0
    except Exception:
        error = traceback.format_exc()
        gate.save(error)
        print(error, file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
