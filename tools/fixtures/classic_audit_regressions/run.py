"""Focused compiled-guard regressions, not exception/MPU hardware qualification."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import itertools
import json
from pathlib import Path
import re
import struct
import subprocess
import sys


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


HERE = Path(__file__).resolve().parent
PORT0 = Path("fiber/port/ARM_CM0_MPU/fiber_port.c")
PORT4 = Path("fiber/port/ARM_CM4_MPU/fiber_port.c")
IPR0, FPCCR, CPACR = 0xE000E400, 0xE000EF34, 0xE000ED88
ASPEN, LSPEN, LSPACT = 0x80000000, 0x40000000, 1
HISTORY_BITS = (1, 3, 4, 5, 6, 8)
BOUNDARIES = (
    "fiber_internal_runtime_publish_current_context",
    "fiber_internal_runtime_require_current_context",
    "fiber_internal_runtime_select_scheduler_candidate",
    "fiber_internal_task_return", "fiber_panic",
    "fiber_port_context_validate_initial_restore",
    "fiber_port_context_validate_restore",
    "fiber_port_context_validate_running_svc",
    "fiber_port_context_validate_save_current",
    "fiber_port_mpu_build_global_regions", "fiber_port_mpu_linker_layout_check",
    "fiber_port_mpu_load_linker_layout",
)


class Build:
    def __init__(self, args, root):
        self.args, self.root = args, root
        self.commands = []
        self.bin = Path(args.gcc).parent

    def command(self, argv, output=None):
        result = subprocess.run([str(a) for a in argv], cwd=self.args.repo,
                                capture_output=True, text=True, timeout=90)
        self.commands.append(dict(Argv=[str(a) for a in argv], Exit=result.returncode,
                                  Stdout=result.stdout, Stderr=result.stderr))
        save(self.root / "commands.json", self.commands)
        need(result.returncode == 0, f"Command failed: {argv}\n{result.stdout}{result.stderr}")
        if output:
            Path(output).write_text(result.stdout, encoding="utf-8")
        return result.stdout

    def tool(self, suffix):
        extension = ".exe" if Path(self.args.gcc).suffix.lower() == ".exe" else ""
        return self.bin / ("arm-none-eabi-" + suffix + extension)

    def variant(self, core, regions, lazy, vtor, opt, mutant=None):
        key = f"cm{core}-r{regions}-lazy{lazy}-vtor{vtor}-{opt}"
        if mutant:
            key += "-" + mutant
        directory = self.root / key
        directory.mkdir()
        port = PORT0 if core == 1 else PORT4
        cpu = [f"-mcpu=cortex-m{'0plus' if core == 1 else core}", "-mthumb"]
        cpu += (["-mfloat-abi=soft"] if core == 1 else
                ["-mfpu=" + ("fpv4-sp-d16" if core == 4 else "fpv5-d16"),
                 "-mfloat-abi=hard", "-mgeneral-regs-only"])
        flags = cpu + ["-std=gnu11", "-" + opt, "-Werror", "-ffreestanding",
                       "-fno-builtin", "-ffunction-sections", "-fdata-sections",
                       "-fverbose-asm", "-DFIBER_PORT_BUILD_SELECTED=1",
                       f"-DAUDIT_CORE={core}", f"-DAUDIT_VTOR={vtor}",
                       f"-DAUDIT_FP={int(core != 1)}",
                       "-DFIBER_PORT_ARMV6M=1" if core == 1 else "-DFIBER_PORT_ARMV7EM=1"]
        if core != 1:
            flags += [f"-DFIBER_PORT_CM4_MPU_TOTAL_REGIONS={regions}",
                      "-DFIBER_SCHEDULER_BASEPRI=0x80u", f"-DFIBER_FPU_LAZY={lazy}"]
        flags += ["-I" + str(p) for p in
                  (HERE, self.args.repo, self.args.repo / "fiber",
                   self.args.repo / port.parent, self.args.cmsis)]
        if mutant:
            source = (self.args.repo / port).read_text(encoding="utf-8")
            if mutant == "subword-control":
                for old, new in (("volatile uint32_t *const ipr0", "volatile uint8_t *const ipr0"),
                                 ("(volatile uint32_t *)(uintptr_t)0xE000E400u",
                                  "(volatile uint8_t *)(uintptr_t)0xE000E400u")):
                    need(source.count(old) == 1, "CM0 mutation anchor changed")
                    source = source.replace(old, new)
            else:
                old = ("state->fpccr_contract = fiber_portFPU_FPCCR_REG &\n"
                       "\t\t\t(fiber_portFPCCR_ASPEN_BIT | fiber_portFPCCR_LSPEN_BIT |\n"
                       "\t\t\t fiber_portFPCCR_LSPACT_BIT);")
                need(source.count(old) == 1, "FP capture mutation anchor changed")
                source = source.replace(old, "state->fpccr_contract = fiber_portFPU_FPCCR_REG;")
                start = source.index("\tconst uint32_t fpccr = fiber_portFPU_FPCCR_REG;",
                                     source.index("void fiber_port_validate_scheduler_cpu_state("))
                end = source.index("\tfiber_portCOMPILER_BARRIER();", start)
                source = source[:start] + (
                    "\tFIBER_REQUIRE(fiber_portFPU_FPCCR_REG == before->fpccr_contract, 'E');\n"
                ) + source[end:]
            mutant_source = directory / "mutant_port.c"
            mutant_source.write_text(source, encoding="utf-8")
            flags += ["-DAUDIT_PORT_SOURCE=" + json.dumps(mutant_source.as_posix())]
        obj = directory / "probe.o"
        self.command([self.args.gcc, *flags, "-save-temps=obj", "-MMD", "-MF",
                      directory / "probe.d", "-c", HERE / "probe.c", "-o", obj])
        self.command([self.args.gcc, *cpu, "-c", HERE / "stubs.S", "-o", directory / "stubs.o"])
        elf = directory / "probe.elf"
        self.command([self.args.gcc, *cpu, "-nostdlib", "-Wl,--fatal-warnings",
                      "-Wl,-e," + ("audit_priority_probe" if core == 1 else "audit_capture"),
                      "-T", HERE / "probe.ld", obj, directory / "stubs.o", "-o", elf])
        unresolved = self.command([self.tool("nm"), "-u", elf])
        need(not unresolved.strip(), "Probe link contains undefined symbols")
        disassembly = self.command([self.tool("objdump"), "-d", elf], directory / "probe.disasm")
        return dict(Key=key, Core=core, Regions=regions, Lazy=lazy, Vtor=vtor,
                    Optimization=opt, Elf=str(elf), Directory=str(directory),
                    Disassembly=disassembly)


def body(run, name):
    match = re.search(r"(?m)^[0-9a-f]+ <" + re.escape(name) + r">:\n(.*?)(?=\n\n|\Z)",
                      run["Disassembly"], re.S)
    need(match is not None, "Missing disassembled function: " + name)
    return match[1]


class Machine:
    stop, stack, frame, context = 0x0807FFF0, 0x2003F000, 0x20002000, 0x20001000

    def __init__(self, run):
        self.run = run
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.ctl_set_cpu_model({1: UC_CPU_ARM_CORTEX_M0, 4: UC_CPU_ARM_CORTEX_M4,
                                  7: UC_CPU_ARM_CORTEX_M7}[run["Core"]])
        for address, size in ((0x08000000, 0x80000), (0x20000000, 0x40000),
                              (0xE000E000, 0x2000)):
            self.uc.mem_map(address, size)
        self.symbols = {}
        with open(run["Elf"], "rb") as stream:
            elf = ELFFile(stream)
            for segment in elf.iter_segments():
                if segment["p_type"] == "PT_LOAD" and segment["p_filesz"]:
                    self.uc.mem_write(segment["p_vaddr"], segment.data())
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if symbol.name and symbol["st_shndx"] != "SHN_UNDEF":
                    self.symbols[symbol.name] = symbol["st_value"] & ~1
        self.stub_addresses = {self.symbols[name]: name for name in BOUNDARIES}
        self.uc.hook_add(UC_HOOK_CODE, self.code)
        self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.mmio,
                         begin=0xE000E000, end=0xE000FFFF)
        self.ipr_mask, self.corrupt_probe, self.corrupt_restore = 0xC0C0C0C0, False, False
        self.put(CPACR, 0x00F00000)
        self.put(0xE000ED00, 0x410FC240 if run["Core"] == 4 else 0x410FC271)
        self.put(0xE000ED90, run["Regions"] << 8)
        self.put(0xE000ED08, 0x08000000)

    def put(self, address, value):
        self.uc.mem_write(address, struct.pack("<I", value))

    def get(self, address):
        return struct.unpack("<I", self.uc.mem_read(address, 4))[0]

    def code(self, uc, address, size, unused):
        if address == self.stop:
            self.outcome = "return"
            uc.emu_stop()
        elif self.endpoint and address == self.symbols[self.endpoint]:
            self.outcome = self.endpoint
            uc.emu_stop()
        elif address in self.stub_addresses:
            name = self.stub_addresses[address]
            self.calls.append(name)
            if name == "fiber_panic":
                self.outcome = "panic:" + chr(uc.reg_read(UC_ARM_REG_R0) & 255)
                uc.emu_stop()
            elif name == "fiber_internal_runtime_select_scheduler_candidate" and self.allow_selector:
                if uc.reg_read(UC_ARM_REG_PRIMASK) != 0 or uc.reg_read(UC_ARM_REG_BASEPRI) != 0x80:
                    self.error = "Scheduler callback mask contract changed"
                    uc.emu_stop()
                    return
                self.put(FPCCR, self.get(FPCCR) ^ self.callback_xor)
                uc.reg_write(UC_ARM_REG_R0, self.context)
            else:
                self.error = "Unexpected link boundary: " + name
                uc.emu_stop()

    def mmio(self, uc, kind, address, size, value, unused):
        if IPR0 <= address < IPR0 + 32:
            if size != 4 or address != IPR0:
                self.error = f"Unsupported IPR access: {address:#x}/{size}"
                uc.emu_stop()
                return
            masked = value & self.ipr_mask
            self.accesses.append(dict(Kind="write" if kind == UC_MEM_WRITE else "read",
                                      Address=address, Size=size,
                                      Value=value if kind == UC_MEM_WRITE else self.get(address),
                                      Primask=uc.reg_read(UC_ARM_REG_PRIMASK)))
            if kind == UC_MEM_WRITE:
                self.writes += 1
                if self.corrupt_probe and self.writes == 1:
                    masked ^= 0x40000000
                if self.corrupt_restore and self.writes == 2:
                    masked ^= 0x40
                self.pending_ipr = masked
        else:
            allowed = {FPCCR, CPACR, 0xE000ED08, 0xE000ED00, 0xE000ED90,
                       0xE000ED94, 0xE000ED98, 0xE000ED24}
            if address not in allowed or size != 4:
                self.error = f"Unmodeled MMIO: {address:#x}/{size}"
                uc.emu_stop()

    def flush_ipr(self, uc, address, size, unused):
        if self.pending_ipr is not None:
            self.put(IPR0, self.pending_ipr)
            self.pending_ipr = None

    def call(self, name, args=(), expected="return", endpoint=None, handler=False,
             basepri=0, control=0, callback_xor=0, allow_selector=False,
             start=None, r3=0):
        self.outcome, self.error, self.calls, self.accesses = None, None, [], []
        self.writes, self.pending_ipr = 0, None
        self.endpoint, self.callback_xor, self.allow_selector = endpoint, callback_xor, allow_selector
        for register, value in ((UC_ARM_REG_CONTROL, control), (UC_ARM_REG_PRIMASK, 0),
                                (UC_ARM_REG_BASEPRI, basepri), (UC_ARM_REG_FAULTMASK, 0),
                                (UC_ARM_REG_XPSR, 0x01000000 | (14 if handler else 0)),
                                (UC_ARM_REG_MSP, self.stack), (UC_ARM_REG_SP, self.stack),
                                (UC_ARM_REG_PSP, self.frame), (UC_ARM_REG_LR, self.stop | 1)):
            self.uc.reg_write(register, value)
        for register, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2), args):
            self.uc.reg_write(register, value)
        self.uc.reg_write(UC_ARM_REG_R3, r3)
        hook = self.uc.hook_add(UC_HOOK_CODE, self.flush_ipr)
        try:
            self.uc.emu_start((self.symbols[name] if start is None else start) | 1,
                              self.stop + 2, count=200000)
        finally:
            self.uc.hook_del(hook)
        need(self.error is None, self.error)
        need(self.outcome == expected, f"{name}: expected {expected}, got {self.outcome}; {self.calls}")
        return dict(Function=name, Outcome=self.outcome, Calls=list(self.calls))


def cm0_tests(run):
    need(not re.search(r"\b(?:ldrb|strb|ldrh|strh|ldrsb|ldrsh)(?:\.w)?\b",
                       body(run, "fiber_port_validate_priority_contract")),
         "CM0 priority probe contains subword accesses")
    machine, rows = Machine(run), []
    for fields in itertools.product((0, 0x40, 0x80, 0xC0), repeat=4):
        original = sum(value << (8 * index) for index, value in enumerate(fields))
        machine.put(IPR0, original)
        row = machine.call("audit_priority_probe")
        need(machine.get(IPR0) == original, "IPR0 word was not restored")
        need(machine.uc.reg_read(UC_ARM_REG_PRIMASK) == 0, "PRIMASK not restored")
        writes = [a["Value"] for a in machine.accesses if a["Kind"] == "write"]
        need(writes == [(original & ~0xFF) | 0xFF, original], "Other priority fields overwritten")
        need(len(machine.accesses) == 5 and all(a["Size"] == 4 and a["Primask"] == 1
                                               for a in machine.accesses), "IPR width/mask/trace mismatch")
        rows.append(dict(Name=f"preserve-{original:08x}", Ipr0=original,
                         Accesses=list(machine.accesses), **row))
    for name in ("priority-mask", "probe-other-field", "restore-readback"):
        machine.ipr_mask = 0xE0E0E0E0 if name == "priority-mask" else 0xC0C0C0C0
        machine.corrupt_probe = name == "probe-other-field"
        machine.corrupt_restore = name == "restore-readback"
        machine.put(IPR0, 0x8040C080)
        rows.append(dict(Name=name, **machine.call("audit_priority_probe", expected="panic:Q")))
    return rows


def fp_tests(run):
    machine, rows = Machine(run), []
    policy = ASPEN | (LSPEN if run["Lazy"] else 0)
    for selection in range(64):
        history = sum(1 << bit for index, bit in enumerate(HISTORY_BITS) if selection & (1 << index))
        machine.put(FPCCR, policy | 0x17A)
        machine.call("audit_capture")
        machine.put(FPCCR, policy | history)
        rows.append(dict(Name=f"historical-{history:03x}", Before=policy | 0x17A,
                         After=policy | history, **machine.call("audit_validate")))
    for name, before, after, expected in (
            ("aspen-change", policy, policy ^ ASPEN, "panic:E"),
            ("lspen-change", policy, policy ^ LSPEN, "panic:E"),
            ("lspact-start", policy, policy | LSPACT, "panic:E"),
            ("lspact-finish", policy | LSPACT, policy, "panic:E"),
            ("lspact-stable", policy | LSPACT, policy | LSPACT | 0x17A, "return")):
        machine.put(FPCCR, before)
        machine.call("audit_capture")
        machine.put(FPCCR, after)
        rows.append(dict(Name=name, Before=before, After=after,
                         **machine.call("audit_validate", expected=expected)))
    machine.put(FPCCR, policy)
    machine.call("audit_capture")
    machine.put(CPACR, 0)
    rows.append(dict(Name="cpacr-change", **machine.call("audit_validate", expected="panic:e")))
    machine.put(CPACR, 0x00F00000)
    for extended, active in itertools.product((False, True), repeat=2):
        machine.put(FPCCR, policy | int(active))
        endpoint = "fiber_port_context_validate_save_current"
        expected = endpoint if not active or (extended and run["Lazy"]) else "panic:E"
        rows.append(dict(Name=f"preflight-ext{int(extended)}-active{int(active)}",
                         **machine.call("fiber_port_pendsv_validate_save_current",
                                        args=(machine.context, machine.frame,
                                              0xFFFFFFED if extended else 0xFFFFFFFD),
                                        expected=expected, endpoint=endpoint, handler=True, control=1)))
    for bit in (ASPEN, LSPEN):
        machine.put(FPCCR, policy ^ bit)
        rows.append(dict(Name=f"preflight-policy-{bit:08x}",
                         **machine.call("fiber_port_pendsv_validate_save_current",
                                        args=(machine.context, machine.frame, 0xFFFFFFED),
                                        expected="panic:E", handler=True, control=1)))
    for control in (1, 5):
        for name, initial, change, expected, calls in (
                ("history", policy | 0x17A, 0x17A, "fiber_port_context_validate_restore", 1),
                ("aspen", policy, ASPEN, "panic:E", 1),
                ("lspen", policy, LSPEN, "panic:E", 1),
                ("lspact-change", policy, LSPACT, "panic:E", 1),
                ("lspact-entry", policy | LSPACT, 0, "panic:E", 0)):
            machine.put(FPCCR, initial)
            row = machine.call("fiber_port_scheduler_pick_next_from_pendsv", args=(machine.context,),
                               expected=expected, endpoint="fiber_port_context_validate_restore",
                               handler=True, basepri=0x80, control=control,
                               callback_xor=change, allow_selector=True)
            need(row["Calls"].count("fiber_internal_runtime_select_scheduler_candidate") == calls,
                 "Scheduler-entry phase was not enforced")
            rows.append(dict(Name=f"scheduler-control{control}-{name}", **row))
    for name, initial, change, expected, calls in (
            ("history", policy | 0x17A, 0x17A, "fiber_port_context_validate_restore", 1),
            ("aspen-change", policy, ASPEN, "panic:E", 1),
            ("lspen-change", policy, LSPEN, "panic:E", 1),
            ("lspact-change", policy, LSPACT, "panic:E", 1),
            ("aspen-entry", policy ^ ASPEN, 0, "panic:E", 0),
            ("lspen-entry", policy ^ LSPEN, 0, "panic:E", 0)):
        machine.put(FPCCR, initial)
        row = machine.call("fiber_port_runtime_select_first", expected=expected,
                           endpoint="fiber_port_context_validate_restore", callback_xor=change,
                           allow_selector=True)
        need(row["Calls"].count("fiber_internal_runtime_select_scheduler_candidate") == calls,
             "First-selection policy phase was not enforced")
        rows.append(dict(Name="first-" + name, **row))
    disassembly = body(run, "PendSV_Handler")
    start = disassembly.index("vstmiaeq")
    gate = re.search(r"(?m)^\s*([0-9a-f]+):[^\n]*\btst(?:\.w)?\s+r3, #1\b",
                     disassembly[start:])
    need(gate is not None and start + gate.start() < disassembly.index(
        "<fiber_port_scheduler_pick_next_from_pendsv>"), "Post-copy LSPACT gate lost/moved")
    gate_address = int(gate[1], 16)
    for active in (0, 1):
        endpoint = "fiber_port_scheduler_pick_next_from_pendsv"
        row = machine.call("PendSV_Handler", args=(0, 0, machine.context),
                           expected="panic:E" if active else endpoint, endpoint=endpoint,
                           handler=True, control=5, start=gate_address, r3=active)
        if not active:
            need(machine.uc.reg_read(UC_ARM_REG_BASEPRI) == 0x80 and
                 machine.uc.reg_read(UC_ARM_REG_PRIMASK) == 0,
                 "Post-copy path did not enter the scheduler with the expected masks")
        rows.append(dict(Name=f"post-copy-lspact-{active}", GateAddress=gate_address, **row))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "gcc", "cmsis", "build-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.repo, args.gcc, args.cmsis = args.repo.resolve(), args.gcc.resolve(), args.cmsis.resolve()
    root = args.build_root.resolve()
    need(not root.exists(), "Use a fresh evidence directory: " + str(root))
    root.mkdir(parents=True)
    receipt = dict(Verdict="FAIL", Scope="Compiled guard/MMIO model only; no exception or MPU hardware qualification",
                   Hardware="NOT_RUN", NestedIrqExecution="NOT_RUN", Rows=[], MutationControls=[])
    try:
        need(not sys.flags.optimize, "Disable optimized Python for regression execution")
        versions = {name: importlib.metadata.version(name) for name in ("unicorn", "pyelftools")}
        need(versions == {"unicorn": "2.1.4", "pyelftools": "0.33"}, "Pinned offline dependencies required")
        receipt["Dependencies"] = versions
        inputs = [args.repo / PORT0, args.repo / PORT4,
                  args.repo / "tools/test_classic_audit_regressions.ps1", *sorted(HERE.glob("*"))]
        inputs = [p for p in inputs if p.is_file()]
        hashes = {str(p): digest(p) for p in inputs}
        receipt["Inputs"] = hashes
        build = Build(args, root)
        receipt["Compiler"] = build.command([args.gcc, "--version"])
        for opt, vtor in itertools.product(("O2", "Os"), (0, 1)):
            run = build.variant(1, 8, 0, vtor, opt)
            tests = cm0_tests(run)
            save(Path(run["Directory"]) / "cases.json", tests)
            receipt["Rows"].append({k: v for k, v in run.items() if k != "Disassembly"} |
                                   dict(Cases=len(tests), Status="PASS"))
        for core, regions, lazy, opt in itertools.product((4, 7), (8, 16), (0, 1), ("O2", "Os")):
            run = build.variant(core, regions, lazy, 1, opt)
            tests = fp_tests(run)
            save(Path(run["Directory"]) / "cases.json", tests)
            receipt["Rows"].append({k: v for k, v in run.items() if k != "Disassembly"} |
                                   dict(Cases=len(tests), Status="PASS"))
        run = build.variant(1, 8, 0, 0, "O2", "subword-control")
        need(re.search(r"\b(?:ldrb|strb)\b", body(run, "fiber_port_validate_priority_contract")),
             "Subword mutation was not emitted")
        machine = Machine(run)
        machine.put(IPR0, 0x8040C080)
        try:
            machine.call("audit_priority_probe")
        except RuntimeError as exc:
            need(str(exc).startswith("Unsupported IPR access:"), "Wrong subword-control rejection")
            receipt["MutationControls"].append(dict(Name="subword-control", Detected=True, Error=str(exc)))
        else:
            raise RuntimeError("Subword mutant escaped the width model")
        run = build.variant(4, 8, 1, 1, "O2", "full-fpccr-control")
        machine = Machine(run)
        machine.put(FPCCR, ASPEN | LSPEN)
        machine.call("audit_capture")
        machine.put(FPCCR, ASPEN | LSPEN | 8)
        machine.call("audit_validate", expected="panic:E")
        receipt["MutationControls"].append(dict(Name="full-fpccr-control", Detected=True, Outcome="panic:E"))
        need(len(receipt["Rows"]) == 20 and len(receipt["MutationControls"]) == 2, "Incomplete exact grid")
        need(hashes == {str(p): digest(p) for p in inputs}, "Inputs changed during regression execution")
        receipt["Artifacts"] = {str(p.relative_to(root)): digest(p)
                                for p in sorted(root.rglob("*")) if p.is_file()}
        receipt["TotalCases"] = sum(row["Cases"] for row in receipt["Rows"])
        receipt["Verdict"] = "FOCUSED-OFFLINE-PASS"
    except Exception as exc:
        receipt["Error"] = str(exc)
        raise
    finally:
        save(root / "results.json", receipt)
    print(f"{receipt['Verdict']}: {len(receipt['Rows'])} variants, {receipt['TotalCases']} cases, two mutation controls")
    print(root / "results.json")


if __name__ == "__main__":
    from elftools.elf.elffile import ELFFile
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE)
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
        UC_ARM_REG_R3, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_MSP, UC_ARM_REG_PSP, UC_ARM_REG_XPSR,
        UC_ARM_REG_CONTROL, UC_ARM_REG_PRIMASK, UC_ARM_REG_BASEPRI, UC_ARM_REG_FAULTMASK,
        UC_CPU_ARM_CORTEX_M0, UC_CPU_ARM_CORTEX_M4, UC_CPU_ARM_CORTEX_M7)
    main()
