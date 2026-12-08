"""Bounded integer oracle, not an ARM CPU or TrustZone implementation.

The shared A30 semantics are reused without edits. Added integer/loop forms are
explicit. CMSE hygiene is represented only by its stack effect; no FP security
or register-bank transition is inferred from this model.
"""
from pathlib import Path
import importlib.util
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('REJECT:PYTHON:optimization is unsupported')

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'cm55_tfm_parity'))
spec = importlib.util.spec_from_file_location('c55s_a30_machine',
    Path(__file__).resolve().parent.parent / 'cm33_secure_parity/machine.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from elf import require
Panic = base.Panic
MASK = 0xFFFFFFFF


class Trap(Exception):
    pass


class Machine(base.Machine):
    def __init__(self, functions):
        super().__init__(functions)
        self.cpu_events = []
        self.max_steps = 200000
        self.events = []

    def address(self, arg):
        match = re.fullmatch(r'\[(r\d+|sp),(#-?\d+|r\d+)(?:,lsl#(\d+))?\](!?)(?:,#(-?\d+))?', arg)
        require(match is not None, 'SYMBOLIC', 'address form ' + arg)
        offset = int(match[2][1:]) if match[2].startswith('#') else self.r[match[2]]
        address = (self.r[match[1]] + (offset << int(match[3] or 0))) & MASK
        if match[4]:
            self.r[match[1]] = address
        if match[5] is not None:
            self.r[match[1]] = (self.r[match[1]] + int(match[5])) & MASK
        return address

    def execute(self, body):
        ip = 0
        while ip < len(body):
            self.steps += 1
            require(self.steps < self.max_steps, 'SYMBOLIC', 'bounded instruction budget exhausted')
            op, arg = body[ip]
            ip += 1
            if self.instruction_observer:
                self.instruction_observer(self, op, arg)
            a = arg.split(',')
            if op in ('it', 'ite', 'nop', 'dsb', 'isb', 'dmb'):
                continue
            if op in ('b', 'beq', 'bne', 'bcc', 'bcs', 'bhi', 'bls', 'bmi', 'bpl', 'bge', 'blt', 'bgt', 'ble', 'cbz', 'cbnz'):
                take = op == 'b' or (op not in ('cbz', 'cbnz') and self.condition(op[1:]))
                target = arg
                if op in ('cbz', 'cbnz'):
                    target = a[1]
                    take = (self.value(a[0]) == 0) == (op == 'cbz')
                if take:
                    if target.startswith('@'):
                        ip = int(target[1:])
                    else:
                        self.call(target)
                        return
                continue
            if op == 'bl':
                self.r['lr'] = 0x101
                self.call(arg)
                continue
            if op in ('bx', 'bxns'):
                self.return_target = self.value(arg)
                return
            if op in ('udf', 'wfe'):
                raise Trap(op)
            if op == 'dls':
                require(a[0] == 'lr' and self.value(a[1]) > 0, 'SYMBOLIC', 'DLS admitted nonzero loop count')
                self.r['lr'] = self.value(a[1])
                continue
            if op == 'le':
                require(a[0] == 'lr' and a[1].startswith('@'), 'SYMBOLIC', 'LE target')
                self.r['lr'] = (self.r['lr'] - 1) & MASK
                if self.r['lr']:
                    ip = int(a[1][1:])
                continue
            if op in ('vstr', 'vldr'):
                require(a[0] == 'fpcxtns', 'SYMBOLIC', 'not CMSE FPCXTNS hygiene')
                address = self.address(','.join(a[1:]))
                if op == 'vstr':
                    self.store(address, 0xC55)
                else:
                    require(self.load(address) == 0xC55, 'SYMBOLIC', 'CMSE hygiene stack extent')
                continue
            if op == 'vscclrm':
                require(arg == '{' + ','.join('s%d' % i for i in range(16)) + ',vpr}', 'SYMBOLIC', 'CMSE cleanup register list')
                continue
            if op == 'clrm':
                require(arg.startswith('{') and arg.endswith('}'), 'SYMBOLIC', 'CLRM list')
                for reg in arg[1:-1].split(','):
                    if reg == 'apsr':
                        self.z = self.n = self.c = self.v = False
                    else:
                        require(reg in ('r0', 'r1', 'r2', 'r3', 'r12'), 'SYMBOLIC', 'CLRM preserved register')
                        self.r[reg] = 0
                continue
            if op in ('moveq', 'movne', 'movcc', 'movcs', 'orreq', 'mrsne', 'mrseq'):
                if not self.condition(op[-2:]):
                    continue
                op = op[:-2]
            if op in ('add', 'adds', 'sub', 'subs', 'orr', 'orrs', 'and', 'ands', 'bic', 'eor', 'eors') and len(a) == 4:
                shift = re.fullmatch(r'(lsl|lsr)#(\d+)', a[3])
                require(shift is not None, 'SYMBOLIC', 'shifted arithmetic')
                operand = self.value(a[2])
                operand = (operand << int(shift[2])) & MASK if shift[1] == 'lsl' else operand >> int(shift[2])
                arg = ','.join(a[:2] + ['#' + str(operand)])
                a = arg.split(',')
            if op in ('uxth', 'movw', 'mul', 'rsb', 'ands'):
                if op == 'uxth':
                    self.r[a[0]] = self.value(a[1]) & 65535
                elif op == 'movw':
                    self.r[a[0]] = self.value(a[1])
                elif op == 'mul':
                    self.r[a[0]] = (self.value(a[1]) * self.value(a[2])) & MASK
                elif op == 'rsb':
                    self.r[a[0]] = (self.value(a[2]) - self.value(a[1])) & MASK
                else:
                    value = self.r[a[0]] & self.value(a[1]) if len(a) == 2 else self.value(a[1]) & self.value(a[2])
                    self.r[a[0]] = value
                    self.flags(value)
                continue
            if op in ('ldrh', 'strh'):
                address = self.address(','.join(a[1:]))
                if op == 'ldrh':
                    self.r[a[0]] = self.load(address, 2)
                else:
                    self.store(address, self.r[a[0]], 2)
                continue
            if op == 'msr':
                self.cpu_events.append((a[0], self.value(a[1])))
            observer = self.instruction_observer
            steps = self.steps
            self.instruction_observer = None
            self.steps = 0
            try:
                # Execute one shared instruction, then a synthetic oracle return.
                # The return is not part of, and never changes, the closed body.
                base.Machine.execute(self, [(op, arg), ('bx', 'lr')])
            finally:
                self.instruction_observer = observer
                self.steps = steps
            if op == 'ldmia' and 'pc}' in arg:
                return
        require(False, 'SYMBOLIC', 'function fell through')
