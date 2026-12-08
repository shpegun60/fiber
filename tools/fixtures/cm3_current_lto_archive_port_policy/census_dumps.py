"""Collect two zero-inclusive original CM3 archive dumps, without compiling."""
import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import stat
import subprocess
import sys
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
STATUS = 'CURRENT-CM3-ORIGINAL-ZERO-INCLUSIVE-DUMPS-CAPTURED-NOT-QUALIFIED'
SCOPE = 'CM3_O2_LTO_ARCHIVE_ORIGINAL_EMITTED_PAIR_DUMP_COLLECTION_ONLY'
ROLES = (('Machine', 'emit-relocs/image.elf.ltrans0.ltrans.o'),
         ('Final', 'emit-relocs/image.elf'))
TOOL = 'toolchain/bin/arm-none-eabi-objdump.exe'
OPTIONS = ('-drwC', '-z', '-Mreg-names-std')
NONCLAIMS = ('Qualification', 'NativeCaptureFullyAdmitted', 'CompleteInputGraphClosed',
    'CompilerExecuted', 'CpuExecution', 'BoardExecution', 'HostedCIQualified',
    'GlobalFreezeQualified', 'CompleteExecutableCensus', 'OriginalTranslationUnitOwnership',
    'SelectedPolicyTwinProven', 'SourceToMachineSemanticProof', 'FullInstructionSemantics')


def need(value, message):
    if not value:
        raise ValueError('cm3-original-census-dumps: ' + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def parsed(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def floating(value):
        result = float(value)
        need(math.isfinite(result), 'nonfinite JSON number')
        return result
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_float=floating,
        parse_constant=lambda value: need(False, 'nonfinite JSON/' + value))


def digest(value):
    need(type(value) is str and re.fullmatch('[A-F0-9]{64}', value), 'uppercase SHA256')
    return value


def checked(path, *, directory=False):
    path = Path(path)
    need(path.is_absolute() and '..' not in path.parts, 'absolute canonical path')
    for item in (path, *path.parents):
        need(not item.is_symlink() and not item.is_junction(), 'no symlink/junction input or parent')
    need(path.resolve(strict=True) == path, 'resolved input identity')
    need(path.is_dir() if directory else stat.S_ISREG(path.stat().st_mode), 'regular input kind')
    return path


def stamp(path):
    value = path.stat()
    return [value.st_dev, value.st_ino, value.st_nlink, value.st_size]


class Watch:
    def __init__(self):
        self.data = {}
        self.identities = {}

    def read(self, path, expected=None):
        path = checked(path)
        before = stamp(path)
        raw = path.read_bytes()
        need(stamp(path) == before, 'input physical drift while reading')
        need(expected is None or sha(raw) == digest(expected), 'input hash/' + str(path))
        need(path not in self.data or (self.data[path] == raw and self.identities[path] == before),
             'input content or physical drift/' + str(path))
        self.data[path], self.identities[path] = raw, before
        return raw

    def close(self):
        for path, raw in tuple(self.data.items()):
            self.read(path, sha(raw))


def plan(root, receipt, manifest):
    need(type(receipt) is dict and type(manifest) is dict and set(manifest) == {'Artifacts'},
         'literal receipt/manifest')
    for key, expected in (('Status', 'PASS'), ('Profile', 'CM3'), ('Mode', 'O2-lto'),
                          ('Linkage', 'archive'), ('LTO', True)):
        need(type(receipt.get(key)) is type(expected) and receipt[key] == expected,
             'fixed original Native route/' + key)
    artifacts = manifest['Artifacts']
    need(type(artifacts) is dict and artifacts, 'nonempty artifact catalog')
    folded = set()
    for name, value in artifacts.items():
        need(type(name) is str and name and '\\' not in name and ':' not in name
             and not any(ord(char) < 32 or ord(char) == 127 for char in name)
             and all(part not in ('', '.', '..') for part in name.split('/')), 'safe manifest member')
        need(name.casefold() not in folded, 'no case-aliased manifest members')
        folded.add(name.casefold())
        digest(value)
    links = receipt.get('Links')
    need(type(links) is list and len(links) == 2
         and [item.get('Kind') for item in links] == ['ordinary', 'emit-relocs'], 'two fixed original links')
    link = links[1]
    tool = root / TOOL
    need(receipt['InputHashes'].get(str(tool)) == artifacts.get(TOOL), 'tool receipt/manifest join')
    result = []
    for role, name in ROLES:
        path = root / name
        key = 'Machine' if role == 'Machine' else 'Path'
        hash_key = 'MachineSha256' if role == 'Machine' else 'Sha256'
        need(link.get(key) == str(path) and link.get(hash_key) == artifacts.get(name), 'owned original ELF role')
        result.append(dict(Role=role, Input=str(path), InputSha256=digest(artifacts[name]),
            Argv=[str(tool), *OPTIONS, str(path)]))
    return dict(Tool=dict(Path=str(tool), Sha256=digest(artifacts[TOOL])), Commands=result)


def require_dump(result, argv):
    need(type(result.returncode) is int and result.returncode == 0
         and getattr(result, 'timed_out', False) is False
         and type(result.stdout) is bytes and result.stdout
         and type(result.stderr) is bytes and result.stderr == b'', 'clean terminal inspection')
    text = result.stdout.decode('ascii')
    need(not re.search(r'^\s*\.\.\.\s*$', text, re.MULTILINE), 'no zero-elision lines')
    headers = [line for line in text.splitlines() if 'file format' in line]
    need(headers == [str(Path(argv[-1])) + ':     file format elf32-littlearm'],
         'exact inspected input header')
    need('Disassembly of section ' in text, 'nonempty disassembly block')


def execute(argv, cwd):
    try:
        result = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=120, check=False, shell=False)
        result.timed_out = False
        return result
    except subprocess.TimeoutExpired as error:
        return SimpleNamespace(returncode=None, stdout=error.stdout or b'',
            stderr=error.stderr or b'', timed_out=True)


def run(args):
    root = checked(args.native_build, directory=True)
    output = Path(args.output_dir)
    need(output.is_absolute() and '..' not in output.parts and not output.exists()
         and not output.is_symlink() and not output.is_junction(), 'fresh absolute output')
    parent = checked(output.parent, directory=True)
    need(not output.is_relative_to(root) and not root.is_relative_to(output), 'disjoint input/output trees')
    watch = Watch()
    receipt_raw = watch.read(root / 'results.json', args.native_receipt_sha256)
    manifest_raw = watch.read(root / 'artifacts.json', args.native_artifacts_sha256)
    receipt, manifest = parsed(receipt_raw), parsed(manifest_raw)
    need(manifest['Artifacts'].get('results.json') == sha(receipt_raw), 'receipt belongs to manifest')
    recipe = plan(root, receipt, manifest)
    sources = (Path(__file__).resolve(), HERE / 'CENSUS_DUMPS_CONTRACT.md')
    own = globals().get('__executed_source_bytes__')
    need(type(own) is bytes and watch.read(sources[0]) == own, 'exact executed collector bytes')
    watch.read(sources[1])
    watch.read(Path(recipe['Tool']['Path']), recipe['Tool']['Sha256'])
    for item in recipe['Commands']:
        watch.read(Path(item['Input']), item['InputSha256'])
    need(len(watch.data) == 7 and len({tuple(value[:2]) for value in watch.identities.values()}) == 7,
         'seven distinct physical inputs')
    watch.close()
    parent_identity = stamp(parent)[:2]
    output.mkdir()
    identity = stamp(output)[:2]
    files, output_ids, commands, copies = {}, {}, [], []

    def put(name, raw):
        path = output / name
        need(type(raw) is bytes and name not in files and not path.exists(), 'fresh owned output')
        need(checked(output, directory=True) == output and stamp(output)[:2] == identity,
             'original output before write')
        path.parent.mkdir(parents=True, exist_ok=True)
        checked(path.parent, directory=True)
        with path.open('xb') as stream:
            stream.write(raw)
        files[name] = sha(raw)
        output_ids[name] = stamp(path)
        need(output_ids[name][2] == 1, 'single-link output')

    def verify():
        need(checked(output, directory=True) == output and stamp(output)[:2] == identity
             and stamp(parent)[:2] == parent_identity, 'output/parent identity')
        actual, directories, expected_directories = set(), set(), set()
        for name in files:
            parent_path = Path(name).parent
            while parent_path != Path('.'):
                expected_directories.add(parent_path.as_posix())
                parent_path = parent_path.parent
        for path in output.rglob('*'):
            need(not path.is_symlink() and not path.is_junction(), 'no output aliases')
            name = path.relative_to(output).as_posix()
            if path.is_dir():
                checked(path, directory=True)
                directories.add(name)
            else:
                checked(path)
                actual.add(name)
        need(actual == set(files) and directories == expected_directories, 'exact output membership')
        for name, value in files.items():
            path = checked(output / name)
            need(stamp(path) == output_ids[name] and sha(path.read_bytes()) == value,
                 'output identity/hash/' + name)

    report = dict(Status='FAIL', Scope=SCOPE, RequiredCellsSatisfied=0, InspectionCommandsExecuted=0,
        Error=None, InputClosureVerified=False, OutputSealVerified=False,
        **dict.fromkeys(NONCLAIMS, False))
    try:
        for index, (path, raw) in enumerate(sorted(watch.data.items())):
            if str(path) == recipe['Tool']['Path']:
                continue
            name = 'inputs/%02d-%s' % (index, path.name)
            put(name, raw)
            copies.append(dict(Original=str(path), Captured=str(output / name), Sha256=sha(raw)))
        for index, item in enumerate(recipe['Commands']):
            watch.close()
            result = execute(item['Argv'], str(output))
            prefix = 'commands/%03d' % index
            for key, raw in (('stdout', result.stdout), ('stderr', result.stderr)):
                need(type(raw) is bytes, 'complete captured stream')
                put(prefix + '.' + key, raw)
            row = dict(copy.deepcopy(item), Cwd=str(output), Exit=result.returncode,
                TimedOut=getattr(result, 'timed_out', False),
                Stdout=prefix + '.stdout', StdoutSha256=sha(result.stdout),
                Stderr=prefix + '.stderr', StderrSha256=sha(result.stderr))
            put(prefix + '.json', encoded(row))
            commands.append(row)
            require_dump(result, item['Argv'])
            watch.close()
        verify()
        watch.close()
        report.update(Status=STATUS, InspectionCommandsExecuted=2, Commands=commands, InputCopies=copies,
            Tool=copy.deepcopy(recipe['Tool']), Profile='CM3', Mode='O2-lto', Linkage='archive', LTO=True,
            Invocation=dict(Interpreter=sys.executable, Argv=list(sys.argv), Arguments=vars(args)),
            InputHashes={str(path): sha(raw) for path, raw in sorted(watch.data.items())},
            InputPhysicalIdentities={str(path): value for path, value in sorted(watch.identities.items())},
            InputClosureVerified=True, OutputSealVerified=True)
        put('results.json', encoded(report))
        put('artifacts.json', encoded(dict(Artifacts=dict(files))))
        verify()
        watch.close()
    except BaseException as error:
        report.update(Status='FAIL', Error=type(error).__name__ + ': ' + str(error),
            InspectionCommandsExecuted=len(commands), InputClosureVerified=False,
            OutputSealVerified=False, Commands=commands, InputCopies=copies)
        need(checked(output, directory=True) == output and stamp(output)[:2] == identity
             and stamp(parent)[:2] == parent_identity, 'cannot recover through changed output identity')
        def writable_metadata(name):
            path = output / name
            if path.exists():
                need(name in output_ids and checked(path) == path and stamp(path) == output_ids[name]
                     and stamp(path)[2] == 1, 'no foreign failure-output replacement')
            files.pop(name, None)
            return path

        path = writable_metadata('results.json')
        with path.open('wb' if path.exists() else 'xb') as stream:
            stream.write(encoded(report))
        files['results.json'] = sha(encoded(report))
        # Revoke the still-owned receipt before inspecting a possibly foreign manifest.
        path = writable_metadata('artifacts.json')
        with path.open('wb' if path.exists() else 'xb') as stream:
            stream.write(encoded(dict(Artifacts=dict(files))))
        raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('native-build', 'native-receipt-sha256', 'native-artifacts-sha256', 'output-dir'):
        parser.add_argument('--' + name, required=True)
    try:
        need(sys.flags.isolated and sys.flags.no_site and not sys.flags.optimize and sys.dont_write_bytecode,
             'fresh unoptimized -I -S -B interpreter')
        result = run(parser.parse_args(argv))
        print(json.dumps({key: result[key] for key in ('Status', 'InspectionCommandsExecuted', 'RequiredCellsSatisfied')}, sort_keys=True))
    except BaseException as error:
        print(type(error).__name__ + ': ' + str(error), file=sys.stderr)
        return 1
    return 0


def bootstrap():
    path = Path(__file__).resolve()
    raw = path.read_bytes()
    namespace = dict(__name__='census_dump_exact_buffer', __file__=str(path),
                     __executed_source_bytes__=raw)
    exec(compile(raw, str(path), 'exec'), namespace)
    return namespace['main']()


if __name__ == '__main__':
    raise SystemExit(bootstrap())
