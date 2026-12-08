"""Strict shared decoder plus explicit in-function M55 LE target resolution."""
import importlib.util
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('REJECT:PYTHON:optimization is unsupported')

spec = importlib.util.spec_from_file_location('c55s_shared_elf',
    Path(__file__).resolve().parent.parent / 'cm55_tfm_parity/elf.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
require, Rejected = shared.require, shared.Rejected


class Object(shared.Object):
    def function(self, name):
        body = super().function(name)
        symbol, = [s for s in self.symbols if s['name'] == name and s['section']]
        start = symbol['value'] & ~1
        addresses = sorted(a for section, a in self.instructions
                           if section == symbol['section'] and start <= a < start + symbol['size'])
        result = []
        for op, arg in body:
            if op == 'le':
                match = re.fullmatch(r'lr,([0-9a-f]+)<[^>]+>', arg)
                require(match is not None and int(match[1], 16) in addresses,
                        'DECODE', 'LE target outside its function')
                arg = 'lr,@' + str(addresses.index(int(match[1], 16)))
            result.append((op, arg))
        return result
