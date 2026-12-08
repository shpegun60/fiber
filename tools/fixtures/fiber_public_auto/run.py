"""Public documented example: automatic classic selection, compile/link only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("REJECT:PYTHON_OPTIMIZATION")
sys.dont_write_bytecode = True

HERE = "tools/fixtures/fiber_public_auto"
HELPER = "tools/fixtures/fiber_lifecycle/run.py"
LIFECYCLE = "fiber/lifecycle/fiber_v1.c"
ROLES = ("engine", "state", "panic", "optional_configuration", "facade_bridge")
PROFILES = (
    ("F0", "cortex-m0", 0, 0, 0, 2, "ARM_CM0", "core_cm0.h"),
    ("G0-VTOR0", "cortex-m0plus", 1, 0, 0, 2, "ARM_CM0", "core_cm0plus.h"),
    ("G0-VTOR1", "cortex-m0plus", 1, 0, 1, 2, "ARM_CM0", "core_cm0plus.h"),
    ("G4", "cortex-m4", 4, 1, 1, 4, "ARM_CM4", "core_cm4.h"),
    ("H7", "cortex-m7", 7, 1, 1, 4, "ARM_CM7/r0p1", "core_cm7.h"),
    ("H7S", "cortex-m7", 7, 1, 1, 4, "ARM_CM7/r0p1", "core_cm7.h"),
)
MISSING_IDENTITY = "[fiber]: ARMv7E-M selection requires CMSIS __CORTEX_M"


def load_helper(root):
    spec = importlib.util.spec_from_file_location("public_auto_lifecycle_helpers", root / HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "arm", "cmsis", "build"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    repo = Path(args.repo).resolve(strict=True)
    helper = load_helper(repo)
    require, digest = helper.require, helper.digest

    class Runner(helper.Runner):
        def __init__(self):
            self.repo = repo
            self.build = Path(args.build).resolve()
            require(Path(args.build).is_absolute(), "Build path must be absolute")
            temporary = {Path(tempfile.gettempdir()).resolve()}
            temporary.update(Path(os.environ[k]).resolve() for k in ("TEMP", "TMP") if os.environ.get(k))
            require(not any(self.build.is_relative_to(p) for p in temporary), "Output must be outside TEMP")
            require(not self.build.is_relative_to(repo), "Output must be outside the repository")
            self.build.mkdir(parents=True, exist_ok=False)
            self.root = self.build / "source"
            self.cmsis_live = Path(args.cmsis).resolve(strict=True)
            self.cmsis = self.build / "cmsis"
            arm = Path(args.arm).resolve(strict=True)
            require(Path(args.arm).is_absolute() and Path(args.cmsis).is_absolute(), "Explicit absolute inputs required")
            self.tools = {"arm": arm}
            for name, suffix in (("cxx", "g++"), ("nm", "nm"), ("dump", "objdump"),
                                 ("readelf", "readelf"), ("copy", "objcopy")):
                self.tools[name] = arm.with_name("arm-none-eabi-" + suffix + ".exe")
            require(all(p.is_file() for p in self.tools.values()), "Incomplete explicit ARM toolchain")
            self.inputs, self.dependencies, self.index = {}, set(), 0
            self.result = {"Status": "INCOMPLETE", "Scope": "automatic CPU selection; actual objects/final ELF links only",
                           "Execution": "NOT_RUN", "Board": "NOT_RUN", "ObjectMaps": [], "Cells": [], "Negatives": []}

        def snapshot(self):
            reader = helper.runtime_reader(self.repo)
            roles = helper.runtime_source_roles(self.repo, False)
            require(tuple(roles.values()) == ROLES[:4], "Expected current Context providers without facade bridge")
            require(all(p.startswith("context/") for p in roles), "Context-owned providers required")
            # The reader validates all manifest entries, including unlinked compatibility sources.
            paths = set(reader.get_runtime_source_inputs(self.repo, ROLES + ("legacy_compat",)))
            for directory in ("context", "fiber", "fiber/port"):
                paths.update((self.repo / directory).glob("*.h"))
            paths.update((self.repo / "fiber/lifecycle").glob("*.h"))
            paths.update(self.repo / p for p in (LIFECYCLE, HELPER, "fiber/lifecycle/README.md",
                         "fiber/port/fiber_port_context_cohort_expectation.c", "tools/test_fiber_public_auto.ps1"))
            for directory in {p[6] for p in PROFILES}:
                paths.update(p for p in (self.repo / "fiber/port" / directory).glob("*") if p.suffix in (".c", ".h"))
            paths.update(p for p in (self.repo / HERE).glob("*") if p.is_file())
            for path in sorted(paths):
                self.remember(path, self.root / path.relative_to(self.repo))
            for path in sorted(self.cmsis_live.rglob("*.h")):
                self.remember(path, self.cmsis / path.relative_to(self.cmsis_live))
            self.fixture = self.root / HERE
            require(helper.runtime_source_roles(self.root, False) == roles, "Captured source selection differs")
            self.result["RuntimeSourceSelection"] = roles
            self.result["Profiles"] = [dict(zip(("Name", "CPU", "Core", "FPU", "VTOR", "PriorityBits", "Backend", "CMSIS"), p)) for p in PROFILES]
            for path in self.tools.values():
                self.remember(path)
            self.result["Tools"] = {k: self.run(k, ["--version"]).stdout for k in self.tools}
            for component in ("cc1", "cc1plus", "as", "ld", "collect2"):
                path = Path(self.run("arm", ["-print-prog-name=" + component]).stdout.strip())
                self.remember(path if path.is_absolute() else self.tools["arm"].parent / path)
            python = Path(sys.executable)
            if not python.is_file() or not python.stat().st_size:
                python = Path(sys.base_prefix) / "python.exe"
            self.remember(python)
            self.result["Python"] = {"Executable": str(python), "Version": sys.version}
            doc = (self.root / "fiber/lifecycle/README.md").read_text(encoding="utf-8")
            section = doc.split("## Static Round Robin\n", 1)[1].split("## Build\n", 1)[0]
            examples = re.findall(r"```c\n(.*?)```", section, re.S)
            require(len(examples) == 1 and examples[0] == (self.fixture / "public_round_robin.c").read_text(encoding="utf-8"),
                    "Public example no longer exactly matches the documented round robin")
            self.result["DocumentedExampleExact"] = True

        def flags(self, profile, optimization, identity=True):
            _, cpu, core, fpu, vtor, bits, _, _ = profile
            flags = ["-mthumb", "-mcpu=" + cpu, "-" + optimization, "-Wall", "-Wextra", "-Wundef",
                     "-fdiagnostics-color=never", "-ffunction-sections", "-fdata-sections", "-fno-common",
                     "-ffreestanding", "-fno-builtin", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                     "-I" + str(self.fixture), "-I" + str(self.root), "-I" + str(self.cmsis),
                     "-DPUBLIC_AUTO_CORE=" + str(core), "-DPUBLIC_AUTO_FPU=" + str(fpu),
                     "-DPUBLIC_AUTO_VTOR=" + str(vtor), "-DPUBLIC_AUTO_PRIORITY_BITS=" + str(bits)]
            if vtor:
                flags.append("-Werror")
            if fpu:
                flags += ["-mfpu=" + ("fpv4-sp-d16" if core == 4 else "fpv5-d16"), "-mfloat-abi=hard"]
            else:
                flags += ["-mfloat-abi=soft"]
            if identity:
                flags += ["-include", str(self.fixture / "mcu_core.h")]
            require(not any("-DFIBER_PORT_" in f or "-D__CORTEX_M" in f for f in flags), "Automatic selection bypassed")
            return flags

        def object_identity(self, obj, profile, public=False):
            text = obj.with_suffix(".d").read_text(encoding="utf-8").replace("\\\n", " ")
            require("mcu_core.h" in text and profile[7] in text, "Missing per-TU CMSIS identity: " + str(obj))
            if public:
                require(not re.search(r"fiber_v1_privileged|fiber_port_private|context_runtime|fiber_runtime", text),
                        "Documented consumer imported private integration headers")

        def macro_facts(self, profile, flags, directory):
            output = self.run("arm", flags + ["-std=c11", "-dM", "-E", self.fixture / "public_round_robin.c"]).stdout
            macros = dict(re.findall(r"^#define (\w+) (.+)$", output, re.M))
            core = int(macros["__CORTEX_M"].strip("()ULul"), 0)
            require(core == (0 if profile[2] == 1 else profile[2]), "Unexpected actual CMSIS core")
            require(macros["FIBER_PORT_BUILD_SELECTED"] == "0" and
                    macros["FIBER_PORT_PROFILE"] == "FIBER_PORT_PROFILE_AUTO", "Not automatic selection")
            require(macros["FIBER_PORT_NAME"] == '"' + profile[6] + '"', "Wrong automatically selected backend")
            require(int(macros["__FPU_USED"].strip("()ULul"), 0) == profile[3], "Wrong CMSIS/compiler FP facts")
            (directory / "macros.txt").write_text(output, encoding="utf-8")
            return {"Core": core, "BuildSelected": macros["FIBER_PORT_BUILD_SELECTED"],
                    "Profile": macros["FIBER_PORT_PROFILE"], "FPUUsed": macros["__FPU_USED"]}

        def negatives(self, profile):
            if profile[2] not in (4, 7):
                return
            directory = self.build / profile[0] / "missing-identity"
            directory.mkdir(parents=True)
            for relative, cxx in ((HERE + "/public_round_robin.c", False),
                                  (HERE + "/public_round_robin.c", True), (LIFECYCLE, False)):
                label = ("production-fiber" if relative == LIFECYCLE else "public-example") + ("-cxx" if cxx else "-c")
                obj = directory / (label + ".o")
                flags = self.flags(profile, "O2", identity=False)
                result = self.run("cxx" if cxx else "arm", flags + ["-std=c++17" if cxx else "-std=c11",
                                  "-x", "c++" if cxx else "c", "-fmax-errors=1", "-c", self.root / relative, "-o", obj], failure=True)
                diagnostics = [line for line in result.stderr.splitlines() if "error:" in line]
                require(result.returncode != 0 and not obj.exists() and len(diagnostics) == 1 and
                        re.fullmatch(r'.+:\d+:\d+: (?:fatal )?error: #error "' + re.escape(MISSING_IDENTITY) + '"', diagnostics[0]),
                        "Wrong missing-identity rejection: " + result.stderr)
                self.result["Negatives"].append({"Profile": profile[0], "Case": label,
                                                  "Diagnostic": MISSING_IDENTITY, "Command": self.index})

        def audit_elf(self, binary, expectation):
            rows = self.nm(binary).splitlines()
            symbols = {}
            for row in rows:
                fields = row.split()
                require(len(fields) in (3, 4), "Unexpected nm row")
                name = fields[-1]
                require(name not in symbols or fields[-2].islower(), "Duplicate global ELF symbol: " + name)
                symbols[name] = (int(fields[0], 16), fields[-2])
            for name in helper.API + helper.CONTEXT_API + ["fiber_internal_runtime_current_context_slot"]:
                require(name in symbols, "Missing public/Context engine symbol: " + name)
            require(not set(helper.LEGACY_API).intersection(symbols), "Legacy shim entered public-only image")
            require(not self.nm(binary, options=["-u"]).strip(), "Unresolved final ELF symbols")
            vector = binary.with_suffix(".vectors.bin")
            self.run("copy", ["-O", "binary", "--only-section=.isr_vector", binary, vector])
            words = struct.unpack("<16I", vector.read_bytes())
            for slot, name in ((11, "SVC_Handler"), (14, "PendSV_Handler")):
                require(symbols[name][1] == "T" and words[slot] == (symbols[name][0] | 1), "Incorrect strong vector: " + name)
            expected = re.findall(r"\bU\s+(fiber_port_context_cohort_\w+)", self.nm(expectation, options=["-u"]))
            storage = [name for name in symbols if name.startswith("fiber_port_storage_cohort_") and symbols[name][1].isupper()]
            require(len(expected) == len(storage) == 1, "Ambiguous exact/storage cohort")
            pointers = binary.with_suffix(".cohorts.bin")
            self.run("copy", ["-O", "binary", "--only-section=.fiber_port_context_cohort_expectation", binary, pointers])
            data = pointers.read_bytes()
            require(len(data) == 12 and sorted(struct.unpack("<3I", data)) ==
                    sorted([symbols[expected[0]][0], symbols[storage[0]][0], symbols[storage[0]][0]]), "Lost retained cohort pointers")
            binary.with_suffix(".disasm").write_text(self.run("dump", ["-drwC", binary]).stdout, encoding="utf-8")
            self.run("readelf", ["-A", "-S", "-s", binary])
            return {"BackendCohort": expected[0], "StorageCohort": storage[0], "StrongVectors": True,
                    "CohortPointers": 3, "LegacyFiveAbsent": True}

        def targets(self):
            for profile in PROFILES:
                self.negatives(profile)
                for optimization in ("O2", "Os"):
                    directory = self.build / profile[0] / optimization
                    directory.mkdir(parents=True)
                    flags = self.flags(profile, optimization)
                    facts = self.macro_facts(profile, flags, directory)
                    common = helper.runtime_source_roles(self.root, False)
                    common[LIFECYCLE] = "fiber-lifecycle"
                    objects = self.compile_sources(self.root, directory / "common", common, flags)
                    backend = {"fiber/port/" + profile[6] + "/fiber_port" + suffix + ".c": "actual-selected-port"
                               for suffix in ("", "_boot", "_exception")}
                    expectation = "fiber/port/fiber_port_context_cohort_expectation.c"
                    backend[expectation] = "build-owned-expectation"
                    port_flags = flags + ["-I" + str(self.root / "fiber/port" / profile[6])]
                    port_objects = self.compile_sources(self.root, directory / "backend", backend, port_flags)
                    for obj in (*objects.values(), *port_objects.values()):
                        self.object_identity(obj, profile)
                    libgcc = Path(self.run("arm", flags + ["-print-libgcc-file-name"]).stdout.strip())
                    self.remember(libgcc)
                    for cxx in (False, True):
                        language = "C++17" if cxx else "C11"
                        cell = directory / ("cxx17" if cxx else "c11")
                        cell.mkdir()
                        application = {}
                        records = []
                        for name in ("public_round_robin.c", "integration.c"):
                            source, obj = self.fixture / name, cell / (name + ".o")
                            application[name] = self.compile(source, obj, flags, cxx=cxx)
                            self.object_identity(obj, profile, public=name == "public_round_robin.c")
                            records.append({"RelativeSource": HERE + "/" + name, "Role": "documented-public-example" if name.startswith("public") else "link-only-integration",
                                            "Language": language, "SourceSHA256": digest(source), "Object": str(obj), "ObjectSHA256": digest(obj)})
                        mapping = cell / "objects.json"
                        mapping.write_text(json.dumps(records, indent=2), encoding="utf-8")
                        self.result["ObjectMaps"].append(str(mapping))
                        binary = cell / "round_robin.elf"
                        self.run("cxx" if cxx else "arm", flags + ["-nostdlib", "-Wl,--gc-sections", "-Wl,--fatal-warnings",
                                 "-Wl,-Map=" + str(binary.with_suffix(".map")), "-T", self.fixture / "image.ld"] +
                                 list(objects.values()) + list(port_objects.values()) + list(application.values()) + [libgcc, "-o", binary])
                        audit = self.audit_elf(binary, port_objects[expectation])
                        self.result["Cells"].append({"Profile": profile[0], "Optimization": optimization, "Language": language,
                                                     "Facts": facts, "ELF": str(binary), "SHA256": digest(binary), **audit})
                    print("PASS public automatic selection " + profile[0] + " " + optimization + " C11/C++17 (link only)", flush=True)

        def finish(self):
            for path, row in self.inputs.items():
                require(digest(path) == row["SHA256"], "Live input drift: " + path)
                if "Copy" in row:
                    require(digest(row["Copy"]) == row["SHA256"], "Captured input drift: " + row["Copy"])
            require(len(self.result["Cells"]) == 24 and len(self.result["Negatives"]) == 9, "Incomplete bounded inventory")
            self.result.update(Status="PASS", InputDrift=0, CommandCount=self.index, FinalELFs=24,
                               MissingIdentityRejections=9, ProductionModified=False)

    runner = Runner()
    try:
        runner.snapshot()
        runner.targets()
        runner.finish()
    except Exception as error:
        runner.result.update(Status="FAIL", Error=str(error), CommandCount=runner.index)
        raise
    finally:
        artifacts = []
        for path in sorted(runner.build.rglob("*")):
            if path.is_file() and path.name not in ("results.json", "artifacts.json"):
                artifacts.append({"Path": path.relative_to(runner.build).as_posix(), "SHA256": digest(path)})
        (runner.build / "artifacts.json").write_text(json.dumps(artifacts, indent=2), encoding="utf-8")
        runner.result["ArtifactManifest"] = str(runner.build / "artifacts.json")
        (runner.build / "results.json").write_text(json.dumps(runner.result, indent=2), encoding="utf-8")
    print("PASS: 24 final ELF links; 9 exact missing-identity negatives; " + str(runner.build / "results.json"))


if __name__ == "__main__":
    main()
