"""Pure closed GCC14 archive-LTO handler diagnostics, not archive provenance.

The caller authenticates tools, commands, archive/member/object/source bytes and
absent output. The observed plugin message names a member basename, not its archive.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / 'tools/fixtures/cm3_lto_abi_controls/diagnostics.py'
HELPER_SHA256 = '0A1CD4EB14172C3E3FF1E5B05A733C7837404E7DD95C8D6953323EB26FEA250C'
_raw = HELPER.read_bytes()
if hashlib.sha256(_raw).hexdigest().upper() != HELPER_SHA256:
    raise ValueError('archive-lto-diagnostics: fixed diagnostic helper hash')
_spec = importlib.util.spec_from_file_location('_current_archive_link_diagnostic_helper', HELPER)
_helper = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _helper
exec(compile(_raw, str(HELPER), 'exec'), _helper.__dict__)
del _raw, _spec

Rejected = _helper.Rejected
_text, _path, _match_path, _evidence = _helper._text, _helper._path, _helper._match_path, _helper._evidence
classify_undefined = _helper.classify_undefined
MEMBER = '03-fiber_port.o'


def need(condition, message):
    if not condition:
        raise Rejected('archive-lto-diagnostics: ' + message)


def classify_duplicate(result, symbol, ld, added, archive, member, source):
    """Require two plugin lines and collect2, bound to one member basename.

    Neither the declared archive nor source occurs in this diagnostic. Archive
    ownership and the source/object relationship remain outer obligations.
    """
    need(type(symbol) is str and symbol in ('SVC_Handler', 'PendSV_Handler'), 'one fixed strong handler')
    need(type(member) is str and member == MEMBER, 'exact admitted handler member name')
    _path(ld)
    added_id, archive_id, source_id = _path(added), _path(archive), _path(source)
    need(added_id != archive_id and added_id[1].endswith('.o') and archive_id[1].endswith('.a')
         and source_id[1].endswith('.c'), 'distinct added IR object, archive and declared C source paths')
    text, lines = _text(result)
    need(len(lines) == 2, 'exactly one archive duplicate heading and definition record')
    heading = re.fullmatch(r'(?P<ld>' + _helper.PATH + r'): (?P<added>' + _helper.PATH
        + r") \(symbol from plugin\): in function `" + re.escape(symbol) + r"':", lines[0])
    need(heading is not None, 'exact added-object plugin duplicate heading')
    _match_path(heading['ld'], ld, 'linker')
    _match_path(heading['added'], added, 'added object')
    definition = re.fullmatch(r"\(\.text\+0x0\): multiple definition of `" + re.escape(symbol)
        + r"'; " + re.escape(member)
        + r' \(symbol from plugin\):\(\.text\+0x0\): first defined here', lines[1])
    need(definition is not None, 'exact sole member-basename plugin multiple-definition cause')
    return dict(_evidence(result, text), Classification='INTENDED-ARCHIVE-LTO-DUPLICATE',
        DuplicateSymbols=[symbol], Linker=str(ld), AddedObject=str(added), DeclaredArchive=str(archive),
        OriginalMember=member, DeclaredAddedSource=str(source), PluginObjectDiagnostic=True,
        OriginalMemberBasenameDiagnostic=True, ArchivePathPresent=False, ArchiveOwnershipProven=False,
        SourcePathPresent=False, SourceOwnershipProven=False, LinkerExitRecords=1)
