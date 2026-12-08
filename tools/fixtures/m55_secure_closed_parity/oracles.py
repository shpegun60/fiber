"""Independent numeric outcomes over complete decoded, actual object bodies."""
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('REJECT:PYTHON:optimization is unsupported')

from machine import Machine, Trap
from elf import require

POOL = 0x21001000
MARKER = 0x21002000
GATE = 0x21002010
POOL_BYTES = 864
READY = 0x53435052
GATE_READY = 0x53434752
GATE_INITIALIZING = 0x53434742
ALLOCATED = 0x53435458
SEAL = 0xFEF5EDA5
P = 'fiber_secure_context_pool_'
G = 'fiber_secure_context_gateway_c55s_v1_'


def functions(objects):
    result = {}
    for obj in objects.values():
        for name, record in obj['Functions'].items():
            require(name not in result, 'BEHAVIOR', 'ambiguous internal function ' + name)
            result[name] = record['Canonical']
    return result


def state(objects):
    machine = Machine(functions(objects))
    literal_names = {arg.split('=')[1].rsplit('+', 1)[0] for body in machine.functions.values()
                     for op, arg in body if op == 'ldr' and ',=' in arg and not arg.split('=')[1].split('+')[0].isdecimal()}
    fixed = {'.fiber_secure_context_pool': POOL,
             '.bss.fiber_secure_context_pool_state': MARKER,
             '.bss.fiber_secure_context_gateway_state': GATE}
    next_address = 0x21010000
    for name in sorted(literal_names):
        if name in machine.symbols:
            continue
        address = fixed.get(name, next_address)
        next_address += 0x1000
        machine.symbols[name] = address
        for offset in range(0x1000):
            machine.mem[address + offset] = 0
    for offset in range(POOL_BYTES):
        machine.mem[POOL + offset] = 0xA5
    for address in (MARKER, GATE, 0xE000ED0C):
        machine.store(address, 0)
    machine.cpu.update(ipsr=11, control=0, psp=0, psplim=0)
    machine.writes.clear()
    return machine


def nsc(machine, name, *args, secure_caller=False):
    saved = {r: machine.r[r] for r in ('sp', *('r%d' % i for i in range(4, 12)))}
    machine.r['lr'] = 0x101 if secure_caller else 0x100
    for i, value in enumerate(args):
        machine.r['r%d' % i] = value
    machine.steps = 0
    machine.call(name)
    require(all(machine.r[r] == value for r, value in saved.items()), 'BEHAVIOR', 'NSC callee-save/stack ' + name)
    return machine.r['r0']


def observable_memory(memory):
    # An ordinary C prologue may use the admitted fixture MSP/C-stack. Only
    # that exact scratch interval is excluded; pool, markers and MMIO remain.
    return {address: value for address, value in memory.items()
            if not 0x2000EC00 <= address < 0x2000F000}


def initialized(objects, gateway=False):
    machine = state(objects)
    if gateway:
        require(nsc(machine, G + 'initialize') == 1, 'BEHAVIOR', 'gateway initialization result')
        require(machine.load(GATE) == GATE_READY and machine.cpu['control'] == 2,
                'BEHAVIOR', 'gateway commit/CONTROL')
    else:
        require(machine.run(P + 'boot_initialize') == 1, 'BEHAVIOR', 'pool initialization result')
    require(machine.load(MARKER) == READY, 'BEHAVIOR', 'pool ready marker')
    require(all(machine.mem[POOL + i] == 0 for i in range(POOL_BYTES)), 'BEHAVIOR', 'complete NOLOAD zeroing')
    return machine


def secure_checks(cell):
    objects = cell['Secure']
    results = []
    def passed(name):
        results.append(name)
    machine = initialized(objects)
    before = dict(machine.mem)
    require(machine.run(P + 'boot_initialize') == 0 and machine.mem == before,
            'BEHAVIOR', 'repeat pool initialize erased state')
    passed('complete pool zero + one shot')
    for size, owner in ((0, 1), (7, 1), (264, 1), (8, 0), (0xFFFFFFFF, 1)):
        before = dict(machine.mem)
        require(machine.run(P + 'allocate', size, owner) == 0, 'BEHAVIOR', 'invalid allocation admitted')
        require(all(machine.mem[k] == v for k, v in before.items() if not 0x2000EC00 <= k < 0x2000F000),
                'BEHAVIOR', 'invalid allocation changed pool')
        passed('invalid allocation %d/%d' % (size, owner))
    for index, size in enumerate((8, 64, 256)):
        owner = 0x22000000 + 0x100 * index
        handle = machine.run(P + 'allocate', size, owner)
        record, limit = POOL + index * 24, POOL + 72 + index * 264
        require(handle == index + 1, 'BEHAVIOR', 'allocation handle index')
        require([machine.load(record + 4 * n) for n in range(6)] ==
                [limit + size, limit, limit + size, owner, size, ALLOCATED],
                'BEHAVIOR', 'allocation record geometry/publication')
        require(machine.load(limit + size) == machine.load(limit + size + 4) == SEAL,
                'BEHAVIOR', 'both numeric stack seals')
        require(machine.run(P + 'lookup_owned', handle, owner) == record, 'BEHAVIOR', 'owned lookup')
        require(machine.run(P + 'lookup_owned', handle, owner + 4) == 0, 'BEHAVIOR', 'wrong owner accepted')
        require(machine.run(P + 'allocate', size, owner) == 0, 'BEHAVIOR', 'duplicate owner allocated')
        passed('record %d geometry/seal/owner/duplicate' % index)
    require(machine.run(P + 'allocate', 8, 0x22001000) == 0, 'BEHAVIOR', 'pool exhaustion')
    passed('exhaustion')
    for handle in (0, 4, 0xFFFFFFFF):
        require(machine.run(P + 'lookup_owned', handle, 0x22000000) == 0, 'BEHAVIOR', 'out-of-range lookup')
        passed('lookup bounds ' + str(handle))
    for field in ('owner', 'seal', 'limit', 'top', 'pointer'):
        m = initialized(objects)
        require(m.run(P + 'allocate', 64, 0x22000000) == 1, 'BEHAVIOR', 'corruption setup')
        if field == 'owner':
            m.store(POOL + 12, 0)
        elif field == 'seal':
            m.store(POOL + 72 + 64, SEAL ^ 1)
        else:
            offset = {'limit': 4, 'top': 8, 'pointer': 0}[field]
            m.store(POOL + offset, POOL - 8)
        try:
            m.run(P + 'lookup_owned', 1, 0x22000000)
        except Trap:
            pass
        else:
            require(False, 'BEHAVIOR', 'pool corruption escaped ' + field)
        passed('corruption ' + field)
    for origin, ipsr, aircr in ((True, 11, 0), (False, 0, 0), (False, 14, 0), (False, 11, 0x2000)):
        m = state(objects)
        m.cpu['ipsr'] = ipsr
        m.store(0xE000ED0C, aircr)
        before = dict(m.mem)
        cpu = dict(m.cpu)
        require(nsc(m, G + 'initialize', secure_caller=origin) == 0 and
                observable_memory(m.mem) == observable_memory(before) and m.cpu == cpu,
                'BEHAVIOR', 'initializer precommit side effect')
        passed('initializer untouched %s/%d/%d' % (origin, ipsr, aircr))
    m = initialized(objects, True)
    require(nsc(m, G + 'initialize') == 0, 'BEHAVIOR', 'repeated gateway initialization')
    passed('gateway initialized via actual pool')
    for owner in (0, 0x22000000):
        require(nsc(m, G + 'load', 0, owner) == int(owner != 0), 'BEHAVIOR', 'zero-handle owner contract')
    passed('zero load owner admission')
    owner = 0x22000000
    require(nsc(m, G + 'allocate', 64, owner) == 1, 'BEHAVIOR', 'gateway actual allocation')
    require(nsc(m, G + 'load', 1, owner + 4) == 0, 'BEHAVIOR', 'load owner')
    m.cpu_events.clear()
    require(nsc(m, G + 'load', 1, owner) == 1, 'BEHAVIOR', 'load result')
    limit = POOL + 72
    require(m.cpu_events == [('psplim', limit), ('psp', limit + 64)], 'BEHAVIOR', 'load limit-before-pointer')
    passed('actual owned load ordering')
    require(nsc(m, G + 'allocate', 8, owner + 4) == 0, 'BEHAVIOR', 'allocate while loaded')
    m.cpu['ipsr'] = 14
    m.cpu['psp'] = limit + 32
    m.cpu_events.clear()
    require(nsc(m, G + 'save', 1, owner) == 1, 'BEHAVIOR', 'save result')
    require(m.load(POOL) == limit + 32 and m.cpu_events == [('psplim', 0), ('psp', 0)],
            'BEHAVIOR', 'save pointer publication/unload ordering')
    require(nsc(m, G + 'save', 0, owner) == 1 and nsc(m, G + 'save', 0, 0) == 0,
            'BEHAVIOR', 'zero save owner contract')
    passed('actual save publication/unload')
    for operation, args in (('allocate', (8, owner + 4)), ('load', (1, owner)), ('save', (0, owner))):
        for bad in ('origin', 'control', 'ipsr'):
            cpu, memory = dict(m.cpu), dict(m.mem)
            if bad == 'control':
                m.cpu['control'] = 3
            elif bad == 'ipsr':
                m.cpu['ipsr'] = 0
            require(nsc(m, G + operation, *args, secure_caller=bad == 'origin') == 0,
                    'BEHAVIOR', operation + '/' + bad)
            require(observable_memory(m.mem) == observable_memory(memory), 'BEHAVIOR', 'rejected gateway memory effect')
            m.cpu = cpu
            passed(operation + ' rejects ' + bad)
    return dict(Status='PASS', Cases=results, RealPoolExecuted=True,
                Evidence='decoded integer data flow; modeled registers/CMSE stack hygiene, not CPU execution')
