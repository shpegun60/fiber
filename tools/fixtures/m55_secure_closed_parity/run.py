"""Captured actual C55S objects. A partial capture can never report parity PASS."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('REJECT:PYTHON:optimization is unsupported')

HERE = Path(__file__).resolve().parent
PIN = 'a50edad08b29052631aa469d4df6e6ec7ff68878'


class Rejected(Exception):
    pass


def need(ok, detail):
    if not ok:
        raise Rejected('REJECT:C55S:' + str(detail).replace('\n', ' '))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest().upper()


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + '\n', encoding='ascii')


class Proof:
    def __init__(self, args):
        self.a = args
        self.live_repo = Path(args.repo).resolve()
        self.live_ref = Path(args.reference).resolve()
        self.build = Path(args.build).resolve()
        need(self.build.is_dir() and not any(self.build.iterdir()), 'evidence root must be empty')
        self.commands = []
        self.live = []
        self.cells = []
        self.failures = []
        self.pin_files = []
        self.repo = self.build / 'snapshot/repo'
        self.ref = self.build / 'snapshot/reference'
        self.cmsis = self.build / 'snapshot/cmsis'
        self.fixture = self.repo / 'tools/fixtures/m55_secure_closed_parity'
        self.bin = Path(args.arm_gcc).resolve().parent
        self.tools = {n: self.bin / ('arm-none-eabi-' + n + '.exe')
                      for n in ('objdump', 'readelf', 'gcc-nm', 'gcc-ar', 'ld')}

    def command(self, args, label, allow=False, binary=False):
        args = list(map(str, args))
        p = subprocess.run(args, cwd=self.build, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
        row = dict(Command=args, Label=label, ExitCode=p.returncode,
                   Stdout=p.stdout.decode('utf-8', errors='replace'),
                   Stderr=p.stderr.decode('utf-8', errors='replace'))
        write(self.build / ('command-%04d.json' % len(self.commands)), row)
        self.commands.append(row)
        need(allow or p.returncode == 0, label + ': ' + row['Stderr'][-4000:])
        return p.stdout if binary else row

    def capture(self, source, destination, role):
        source, destination = source.resolve(), destination.resolve()
        need(source.is_file(), 'missing input ' + str(source))
        destination.parent.mkdir(parents=True, exist_ok=True)
        before = digest(source)
        shutil.copyfile(source, destination)
        need(digest(destination) == before == digest(source), 'capture drift ' + str(source))
        self.live.append(dict(SourcePath=str(source), Path=str(destination), Sha256=before, Role=role))

    def snapshot(self):
        head = self.command(['git', '-C', self.live_ref, 'rev-parse', 'HEAD'], 'reference HEAD')['Stdout'].strip()
        need(head == PIN, 'wrong reference pin')
        roots = [(self.live_repo, self.repo, False), (self.live_repo / 'fiber', self.repo / 'fiber', False),
                 (self.live_repo / 'fiber/port', self.repo / 'fiber/port', False),
                 (self.live_repo / 'fiber/port/ARM_CM55', self.repo / 'fiber/port/ARM_CM55', True),
                 (HERE, self.fixture, True),
                 (HERE.parent / 'cm55_tfm_parity', self.repo / 'tools/fixtures/cm55_tfm_parity', True),
                 (HERE.parent / 'cm33_secure_parity', self.repo / 'tools/fixtures/cm33_secure_parity', True),
                 (HERE.parent / 'freertos_asm_parity', self.repo / 'tools/fixtures/freertos_asm_parity', True),
                 (Path(self.a.cmsis), self.cmsis, True)]
        for source, target, recursive in roots:
            for p in sorted(source.rglob('*') if recursive else source.iterdir()):
                if p.is_file() and p.suffix in ('.c', '.h', '.ld', '.py', '.json', '.md'):
                    if source == self.live_repo and p.name not in ('mcu_core.h', 'basic_types.h'):
                        continue
                    self.capture(p, target / p.relative_to(source), 'Source')
        self.capture(self.live_repo / 'tools/test_m55_secure_closed_parity.ps1',
                     self.repo / 'tools/test_m55_secure_closed_parity.ps1', 'Runner')
        for directory in ('include', 'portable/GCC/ARM_CM55/non_secure', 'portable/GCC/ARM_CM55/secure'):
            for p in sorted((self.live_ref / directory).rglob('*')):
                if not p.is_file() or p.suffix not in ('.h', '.c'):
                    continue
                relative = p.relative_to(self.live_ref).as_posix()
                pinned = self.command(['git', '-C', self.live_ref, 'show', PIN + ':' + relative],
                                      'verify pinned ' + relative, binary=True)
                checkout = p.read_bytes()
                need(pinned.replace(b'\r\n', b'\n') == checkout.replace(b'\r\n', b'\n'),
                     'reference content differs beyond CRLF checkout ' + relative)
                self.pin_files.append(dict(Path=relative, GitBlobSha256=hashlib.sha256(pinned).hexdigest().upper(),
                    CheckoutSha256=digest(p), CrLfCheckoutOnly=pinned != checkout))
                self.capture(p, self.ref / relative, 'PinnedReference')
        write(self.build / 'reference-pin.json', dict(Commit=PIN, Files=self.pin_files,
            Policy='Only LF/CRLF checkout conversion is normalized; compiler consumes captured checkout bytes'))
        python = Path(sys.executable).resolve()
        if os.name == 'nt':
            buffer = ctypes.create_unicode_buffer(32768)
            need(ctypes.windll.kernel32.GetModuleFileNameW(None, buffer, len(buffer)) > 0, 'Python module location')
            python = Path(buffer.value)
        binaries = {Path(self.a.arm_gcc).resolve(), python, *self.tools.values()}
        for name in ('cc1', 'as', 'collect2', 'lto1', 'lto-wrapper', 'liblto_plugin.dll'):
            option = '-print-file-name=' if name.endswith('.dll') else '-print-prog-name='
            located = self.command([self.a.arm_gcc, option + name], 'locate ' + name)['Stdout'].strip()
            path = Path(located).resolve()
            need(path.is_file(), 'missing compiler/plugin provenance ' + name + '/' + located)
            binaries.add(path)
        include = Path(self.command([self.a.arm_gcc, '-print-file-name=include'], 'compiler headers')['Stdout'].strip())
        for path in sorted(include.rglob('*.h')):
            self.live.append(dict(Path=str(path.resolve()), SourcePath=str(path.resolve()), Sha256=digest(path), Role='CompilerHeader'))
        for path in sorted((self.bin.parent / 'arm-none-eabi/include').rglob('*.h')):
            self.live.append(dict(Path=str(path.resolve()), SourcePath=str(path.resolve()), Sha256=digest(path), Role='LibraryHeader'))
        for path in sorted(binaries):
            need(path.is_file(), 'missing tool ' + str(path))
            self.live.append(dict(Path=str(path), SourcePath=str(path), Sha256=digest(path), Role='Tool'))
        write(self.build / 'inputs.before.json', self.live)
        self.command([self.a.arm_gcc, '--version'], 'compiler identity')
        write(self.build / 'python.json', dict(Executable=sys.executable, Version=sys.version))

    def compile(self, source, directory, flags):
        directory.mkdir(parents=True, exist_ok=True)
        obj = directory / (source.stem + '.o')
        self.command([self.a.arm_gcc, *flags, '-save-temps=obj', '-MD', '-c', source, '-o', obj], 'compile ' + str(obj))
        for tool, options, suffix in (('objdump', ['-drwC'], '.dis'), ('readelf', ['-hASsrW'], '.elf.txt')):
            row = self.command([self.tools[tool], *options, obj], tool + ' ' + str(obj))
            Path(str(obj) + suffix).write_text(row['Stdout'], encoding='ascii')
        return obj

    def objects(self):
        sys.path.insert(0, str(self.fixture))
        from inventory import NS, SECURE
        decoder = self.fixture / 'decoder.py'
        spec = importlib.util.spec_from_file_location('c55s_decoder', decoder)
        elf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(elf)
        self.decoder = elf
        ns = self.repo / 'fiber/port/ARM_CM55/non_secure'
        secure = self.repo / 'fiber/port/ARM_CM55/secure'
        refns = self.ref / 'portable/GCC/ARM_CM55/non_secure'
        refs = self.ref / 'portable/GCC/ARM_CM55/secure'
        for optimization in ('O2', 'Os'):
            common = ['-mcpu=cortex-m55', '-mthumb', '-mfloat-abi=soft', '-std=gnu11', '-' + optimization,
                      '-g0', '-ffreestanding', '-fno-builtin', '-fno-common', '-ffunction-sections', '-fdata-sections']
            ref_flags = common + ['-DFIBER_FREERTOS_PARITY_ENABLE_TRUSTZONE=1',
                '-DFIBER_FREERTOS_PARITY_SECURE_ONLY=0', '-I' + str(self.repo / 'tools/fixtures/freertos_asm_parity'),
                '-I' + str(self.ref / 'include'), '-I' + str(refns), '-I' + str(refs), '-DsecureconfigMAX_SECURE_CONTEXTS=3']
            for h, m in ((0, 0), (0, 1), (1, 0), (1, 1)):
                name = optimization + '-h%d-m%d' % (h, m)
                flags = common + ['-Wall', '-Wextra', '-Werror', '-Wundef', '-DFIBER_PORT_BUILD_SELECTED=1',
                    '-DFIBER_PORT_ARMV81M_MAINLINE=1', '-DFIBER_VALIDATE_BOOT_RECORD_HASH_ON_SWITCH=' + str(h),
                    '-DFIBER_VALIDATE_ADDRESS_MAP_ON_SWITCH=' + str(m)] + [
                    '-I' + str(p) for p in (self.fixture, self.repo, self.cmsis)]
                cell = dict(Name=name, Optimization=optimization, Hash=h, Map=m, NS={}, Secure={}, Reference={},
                            CompleteSuite=False, WholeProviderClosed=False)
                for leg, root, inventory in (('NS', ns, NS), ('Secure', secure, SECURE)):
                    selected = flags + ['-I' + str(root)]
                    if leg == 'Secure':
                        selected += ['-mcmse', '-DFIBER_ARM_CM55_SECURE_CONTEXT_MAX_COUNT=3u',
                                     '-DFIBER_ARM_CM55_SECURE_CONTEXT_MAX_STACK_BYTES=256u']
                    for source in inventory:
                        obj = self.compile(root / source, self.build / name / leg, selected)
                        cell[leg][source] = self.collect(obj, inventory[source], leg)
                for root, sources, secure_build in ((refns, ('portasm.c', 'port.c'), False),
                    (refs, ('secure_context.c', 'secure_context_port.c', 'secure_init.c'), True)):
                    for source in sources:
                        obj = self.compile(root / source, self.build / name / 'Reference', ref_flags + (['-mcmse'] if secure_build else []))
                        cell['Reference'][source] = self.collect(obj, None, 'Reference')
                geometry = self.compile(self.fixture / 'geometry.c', self.build / name / 'Geometry', flags + ['-I' + str(ns)])
                cell['Geometry'] = str(geometry)
                self.cells.append(cell)
                write(self.build / name / 'capture.json', cell)
                from oracles import secure_checks
                cell['SecureBehavior'] = secure_checks(cell)
                write(self.build / name / 'capture.json', cell)

    def collect(self, path, expected, leg):
        obj = self.decoder.Object(path, str(path) + '.dis')
        functions = {s['name']: s for s in obj.symbols if s['section'] and s['info'] & 15 == 2}
        need(functions, 'empty function inventory ' + str(path))
        if expected is not None:
            names = set(functions)
            aliases = {n for n in names if n.startswith('__acle_se_')}
            need(names - aliases == expected, 'function inventory ' + path.name + '/' + str((names - aliases) ^ expected))
            need(aliases == ({'__acle_se_' + n for n in expected if '_gateway_c55s_v1_' in n} if leg == 'Secure' else set()),
                 'CMSE alias inventory ' + path.name)
        records = {}
        alias_records = {}
        excluded = {}
        if leg == 'Reference' and path.stem == 'port':
            from inventory import REFERENCE_C
            need(REFERENCE_C <= functions.keys(), 'selected reference C body missing')
            excluded = {n: s for n, s in functions.items() if n not in REFERENCE_C}
        for name in sorted(functions):
            if name in excluded:
                continue
            if name.startswith('__acle_se_'):
                target = functions.get(name[len('__acle_se_'):])
                alias = functions[name]
                need(target is not None and alias['section'] == target['section'] and alias['value'] == target['value']
                     and alias['size'] in (0, target['size']), 'CMSE alias does not bind complete public body ' + name)
                alias_records[name] = dict(Target=target['name'], Section=alias['section'], Value=alias['value'],
                                          Size=alias['size'])
                continue
            body = obj.function(name)
            need(body, 'empty body ' + name)
            symbol = functions[name]
            raw = obj.read(symbol['section'], symbol['value'] & ~1, symbol['size'])
            records[name] = dict(Instructions=len(body), Canonical=body,
                CanonicalSha256=hashlib.sha256(json.dumps(body, separators=(',', ':')).encode()).hexdigest().upper(),
                RawSha256=hashlib.sha256(raw).hexdigest().upper(), Size=symbol['size'],
                Section=obj.names[symbol['section']], Value=symbol['value'])
        return dict(Path=str(path), Functions=records, Aliases=alias_records,
                    ExcludedReferenceFunctions=excluded,
                    Undefined=sorted({s['name'] for s in obj.symbols if not s['section'] and s['name']}),
                    DefinedSymbols=[s for s in obj.symbols if s['section'] and s['name']],
                    ObjectSha256=digest(path))

    def finish(self, error):
        drift = [r for r in self.live if not Path(r['Path']).is_file() or digest(r['Path']) != r['Sha256']
                 or not Path(r['SourcePath']).is_file() or digest(r['SourcePath']) != r['Sha256']]
        write(self.build / 'inputs.after.json', self.live)
        receipt = dict(Status='FAIL' if error or drift else 'PARTIAL', ReferenceCommit=PIN,
            CompleteSuite=False, WholeProviderClosed=False,
            NS=dict(InventoryCaptured=bool(self.cells), Closed=False),
            Secure=dict(InventoryCaptured=bool(self.cells), Closed=False),
            Cells=[c['Name'] for c in self.cells], Failure=str(error) if error else None,
            SourceDrift=drift, Pending=['independent behavioral oracles and compiled controls',
                                      'reviewed per-policy exact body/dependency baselines'],
            CpuExecution=False, ReferenceExecuted=False, NativeLtoQualified=False)
        write(self.build / 'receipt.json', receipt)
        artifacts = [dict(Path=str(p.resolve()), Sha256=digest(p)) for p in sorted(self.build.rglob('*'))
                     if p.is_file() and p.name != 'artifacts.json']
        write(self.build / 'artifacts.json', artifacts)
        need(not drift, 'input drift')

    def run(self):
        error = None
        try:
            self.snapshot()
            self.objects()
            if not self.a.development_inventory_only:
                need(False, 'whole-provider parity pending; receipt is deliberately PARTIAL, not PASS')
        except Exception as caught:
            error = caught
        finally:
            self.finish(error)
        if error:
            raise error
        print('PARTIAL C55S exact inventory capture; no parity qualification: ' + str(self.build))


def main():
    parser = argparse.ArgumentParser()
    for key in ('repo', 'arm-gcc', 'cmsis', 'reference', 'build'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--development-inventory-only', action='store_true')
    Proof(parser.parse_args()).run()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit(str(error)) from None
