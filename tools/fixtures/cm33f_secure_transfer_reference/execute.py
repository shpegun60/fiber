"""Observe actual pinned CM33 paired FP paths, never a register/MMIO model."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

spec=importlib.util.spec_from_file_location('a26_rsp',Path(__file__).parents[1]/'cm33_secure_guards'/'aircr_rsp.py')
transport=importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)
Rsp,require=transport.Rsp,transport.require


def fault_valid(record,trap):
    return (record['pc']==trap['pc'] and record['cfsr']==0x80000 and record['hfsr']==0 and
            record['ipsr']==6 and record['frame']==trap['sp']-32 and
            record['xpsr']&0x1ff==0 and record['xpsr']&(1<<24)!=0 and
            record['exc_return']==0xfffffffd)


class Probe:
    def __init__(self,root,secure,ns,manifest,seconds):
        self.root,self.secure,self.ns=root,secure,ns
        self.m=json.loads(Path(manifest).read_text(encoding='utf-8-sig'))
        self.directory=Path(manifest).parent
        self.s=self.m['secure']['symbols'];self.n=self.m['nonsecure']['symbols']
        self.deadline=time.monotonic()+int(seconds)
        self.events=[];self.process=self.connection=None
        self.breakpoints=set();self.pending=None;self.save=None
        self.switches=0;self.origins={'Secure':0,'NS-basic':0,'NS-extended':0}
        self.lazy={'Secure':0,'NS':0};self.allocations={};self.returns=[]
        self.secure_rounds={0:0,1:0};self.ns_rounds={0:0,1:0}
        self.control=self.m['control'];self.trap=self.fault=None;self.fault_injected=False
        self.receipt={'Verdict':'FAIL','ProbeOnly':True,'Mode':self.m['mode'],'Policy':self.m['policy'],'Control':self.control,
                      'Machine':'mps2-an505','Transport':'private AF_UNIX RSP','FixtureTCBs':2}
    def sa(self,name):return self.s[name]['address']
    def na(self,name):return self.n[name]['address']
    def event(self,kind,**values):self.events.append({'event':kind,**values})
    def bp(self,address,on=True):
        if (address in self.breakpoints)==on:return
        self.rsp.breakpoint(address,on)
        if on:self.breakpoints.add(address)
        else:self.breakpoints.remove(address)
    def put(self,name,value):
        number,bits=self.rsp.registers[name]
        require(bits==32,'HELPER_REGISTER_WIDTH')
        require(self.rsp.packet(f'P{number:x}={value.to_bytes(4,"little").hex()}')=='OK','HELPER_REGISTER_WRITE')
    def helper(self,name,r1=0):
        saved={x:self.rsp.register(x) for x in ('pc','r0','r1','xpsr')}
        pc=self.sa(name);self.put('r1',r1);self.put('pc',pc)
        reply=self.rsp.packet('s')
        require(reply.startswith(('T05','S05')) and self.rsp.register('pc')==pc+(2 if name=='fixture_word_load' else 4),'READ_HELPER_EXECUTION')
        result=self.rsp.register('r0')
        require(self.rsp.register('xpsr')==saved['xpsr'],'READ_HELPER_FLAGS')
        for key,value in saved.items():self.put(key,value)
        return result
    def fp(self):
        result=[]
        for index in range(16):
            value=self.rsp.register('d'+str(index));result += [value&0xffffffff,value>>32]
        return {'words':result,'fpscr':self.rsp.register('fpscr')}
    def state(self):
        return {'control_s':self.helper('fixture_control_load'),
                'control_ns':self.helper('fixture_control_ns_load'),
                'psp_s':self.rsp.register('psp_s'),'psplim_s':self.rsp.register('psplim_s'),
                'fpccr_s':self.helper('fixture_word_load',0xE000EF34),
                'fpccr_ns':self.helper('fixture_word_load',0xE002EF34),
                'fpcar_s':self.helper('fixture_word_load',0xE000EF38),
                'fpcar_ns':self.helper('fixture_word_load',0xE002EF38)}
    def deny_fp(self):
        saved={x:self.rsp.register(x) for x in ('pc','r0','r1','xpsr')}
        require(self.helper('fixture_control_load')==2,'NOCP_PROBE_REQUIRES_BASIC_FP_INACTIVE_THREAD')
        pc=self.sa('fixture_word_store');self.put('pc',pc);self.put('r0',0);self.put('r1',0xE000ED88)
        for offset in (2,6,10):
            reply=self.rsp.packet('s')
            require(reply.startswith(('T05','S05')) and self.rsp.register('pc')==pc+offset,'ACTUAL_CPACR_DENIAL')
        for key,value in saved.items():self.put(key,value)
        require(self.helper('fixture_word_load',0xE000ED88)==0,'CPACR_DENIAL_READBACK')
        self.fault_injected=True
        self.trap={'pc':saved['pc'],'sp':self.rsp.register('sp')}
        self.event('test_owned_cpu_CPACR_denial',**self.trap)
    def record(self,address):
        return dict(zip(('psp','limit','top','owner'),(self.rsp.word(address+4*i) for i in range(4))))
    def run(self):
        error=None;outcome=None;classifier={}
        try:
            for p,key in ((self.secure,'secure_sha256'),(self.ns,'nonsecure_sha256')):
                require(hashlib.sha256(Path(p).read_bytes()).hexdigest().upper()==self.m[key],'IMAGE_DRIFT')
            entries={e['entry']:name for name,e in self.m['entries'].items()}
            returns={a:name for name,e in self.m['entries'].items() for a in e['returns']}
            veneers={e['veneer']:name for name,e in self.m['entries'].items()}
            targets={self.na('PendSV_Handler'):'pend',self.na('vTaskSwitchContext'):'select',
                     self.na('fixture_ns_capture_done'):'captured',self.sa('SecureContext_SaveContextAsm'):'save',
                     self.m['save_clear_limit']:'clear',
                     self.sa('fixture_fault'):'S-fault',self.na('fixture_fault'):'NS-fault'}
            if self.m['trigger_store'] is not None:targets[self.m['trigger_store']]='store'
            if self.m['trigger_load'] is not None:targets[self.m['trigger_load']]='load'
            if self.control=='no-cpacr':
                first=next(x for x in self.m['secure']['bodies']['fp_round']['instructions'] if x['op'].startswith('v'))
                targets[first['pc']]='deny-fp'
            with tempfile.TemporaryDirectory(prefix='fiber-c3fs-transfer-') as temporary:
                socket_path=str(Path(temporary)/'gdb.sock')
                command=[str(Path(self.root)/'usr/bin/qemu-system-arm'),'-machine','mps2-an505','-accel','tcg',
                         '-display','none','-serial','none','-monitor','none','-no-reboot',
                         '-semihosting-config','enable=on,target=native','-L',str(Path(self.root)/'usr/share/qemu'),
                         '-kernel',self.secure,'-device','loader,file='+self.ns,'-S','-chardev',
                         'socket,id=proof,path='+socket_path+',server=on,wait=off','-gdb','chardev:proof']
                self.receipt['Command']=command
                with (self.directory/'qemu.log').open('wb') as log:
                    self.process=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
                    self.connection=socket.socket(socket.AF_UNIX)
                    while True:
                        require(self.process.poll() is None,'QEMU_STARTUP_EXIT')
                        try:self.connection.connect(socket_path);break
                        except (FileNotFoundError,ConnectionRefusedError):
                            require(time.monotonic()<self.deadline,'QEMU_STARTUP_TIMEOUT');time.sleep(.01)
                    self.rsp=Rsp(self.connection,self.deadline);self.rsp.discover_registers()
                    self.receipt['Registers']=self.rsp.registers
                    self.rsp.packet('?')
                    for a in set(targets)|set(entries)|set(returns)|set(veneers):self.bp(a)
                    reply=self.rsp.packet('c')
                    while not reply.startswith('W'):
                        require(reply.startswith(('T05','S05')),'UNEXPECTED_STOP:'+reply)
                        pc=self.rsp.register('pc')&~1
                        require(pc in self.breakpoints,'UNOWNED_BREAKPOINT:'+hex(pc))
                        if pc in veneers:
                            before=self.rsp.register('control_s');self.bp(pc,False)
                            reply=self.rsp.packet('s')
                            require(reply.startswith(('T05','S05')) and self.rsp.register('pc')==pc+4,'ACTUAL_SG')
                            after=self.rsp.register('control_s')
                            require(after&8==0,'SG_SFPA')
                            self.event('SG',name=veneers[pc],control_before=before,control_after=after)
                            self.bp(pc);reply=self.rsp.packet('c');continue
                        if pc in entries:
                            name=entries[pc]
                            state=self.state()
                            self.event('entry',name=name,state=state,ipsr=self.rsp.register('xpsr')&0x1ff,
                                       r0=self.rsp.register('r0'),r1=self.rsp.register('r1'))
                            if name=='SecureContext_AllocateContext':
                                self.allocate_owner=self.rsp.register('r1')
                                require(self.rsp.register('r0')==2048,'REAL_ALLOCATION_SIZE')
                        if pc in returns:
                            name=returns[pc];state=self.state();fp=self.fp()
                            self.event('before_BXNS',name=name,state=state,fp=fp)
                            if name=='SecureContext_AllocateContext':
                                handle=self.rsp.register('r0')
                                require(handle in (1,2) and handle not in self.allocations,'REAL_ALLOCATION_HANDLE')
                                record=self.record(self.sa('xSecureContexts')+(handle-1)*16)
                                require(record['owner']==self.allocate_owner and record['top']-record['limit']==2048 and
                                        record['psp']==record['top'],'REAL_HEAP_ALLOCATION_RECORD')
                                require(self.rsp.word(record['top'])==0xFEF5EDA5 and self.rsp.word(record['top']+4)==0xFEF5EDA5,'REAL_ALLOCATION_SEALS')
                                self.allocations[handle]=record
                            if name in ('SecureContext_SaveContext','SecureContext_LoadContext'):
                                if self.m['mode']=='reference':
                                    require(fp['words'][:16]==[0x3f800000]*16,'REFERENCE_CMSE_LOW_FP_CLEANUP')
                                    require(fp['fpscr']&~0x0fffff60==0,'REFERENCE_CMSE_FPSCR_CLEANUP')
                            self.bp(pc,False);reply=self.rsp.packet('s')
                            require(reply.startswith(('T05','S05')) and self.rsp.register('pc')<0x10000000,'ACTUAL_BXNS')
                            after=self.fp();self.returns.append({'name':name,'before':fp,'after':after})
                            self.event('after_BXNS',name=name,fp=after)
                            self.bp(pc);reply=self.rsp.packet('c');continue
                        kind=targets.get(pc)
                        if kind in ('S-fault','NS-fault'):
                            require(self.control=='no-cpacr' and kind=='S-fault' and self.trap is not None,'UNEXPECTED_ACTUAL_FAULT:'+kind)
                            frame=self.rsp.register('psp_s')
                            self.fault={'pc':self.rsp.word(frame+24),'xpsr':self.rsp.word(frame+28),'frame':frame,
                                        'ipsr':self.rsp.register('xpsr')&0x1ff,'exc_return':self.rsp.register('lr'),
                                        'cfsr':self.helper('fixture_word_load',0xE000ED28),
                                        'hfsr':self.helper('fixture_word_load',0xE000ED2C)}
                            require(fault_valid(self.fault,self.trap),'EXACT_NOCP_FRAME')
                            self.event('actual_NOCP_fault',**self.fault)
                        if kind=='deny-fp':
                            require(not self.fault_injected,'REPEATED_CPACR_DENIAL');self.deny_fp()
                        if kind=='pend':
                            tcb=self.rsp.word(self.na('pxCurrentTCB'))
                            self.pending={'tcb':tcb,'owner':self.rsp.word(tcb+4),'psp':self.rsp.register('psp_ns'),
                                          'psplim':self.rsp.register('psplim_ns'),'exc_return':self.rsp.register('lr'),
                                          'handle':self.rsp.word(self.na('xSecureContext'))}
                            self.event('PendSV',**self.pending)
                        elif kind=='save':
                            address=self.rsp.register('r0');record=self.record(address);state=self.state()
                            require(self.pending is not None and record['owner']==self.pending['tcb'],'SAVE_OWNER')
                            psp=state['psp_s'];require(psp%8==0 and record['limit']<=psp-4<psp<=record['top'],'TRIGGER_SCRATCH_BOUND')
                            owner=self.pending['owner'];secure=bool(self.pending['exc_return']&0x40)
                            round_index=self.secure_rounds[owner] if secure else self.ns_rounds[owner]
                            self.save={'address':address,'record':record,'before':state,'live_psp':psp,
                                       'owner':owner,'secure_origin':secure,'round':round_index}
                            if secure:self.secure_rounds[owner]+=1
                            elif not (self.pending['exc_return']&0x10):self.ns_rounds[owner]+=1
                            require(bool(state['fpccr_s']&(1<<30))==(self.m['policy']=='lazy'),'ACTUAL_LSPEN_POLICY')
                            if state['fpccr_s']&1:
                                self.lazy['Secure']+=1
                                require(record['limit']<=state['fpcar_s']<record['top'],'SECURE_DEFERRED_FRAME_OWNERSHIP')
                            if state['fpccr_ns']&1:
                                self.lazy['NS']+=1
                                begin=self.na('stacks')+self.pending['owner']*768*4
                                require(begin<=state['fpcar_ns']<begin+768*4,'NS_DEFERRED_FRAME_OWNERSHIP')
                            self.event('SaveAsm',**self.save)
                        elif kind=='store':
                            require(self.save is not None and self.rsp.register('r1')==self.save['live_psp'],'TRIGGER_INPUT_PSP')
                            self.save['fp_before']=self.fp()
                            self.event('before_S0_store',state=self.state(),fp=self.save['fp_before'])
                        elif kind=='load':
                            require(self.save is not None and self.rsp.register('r1')==self.save['live_psp']-4,'ACTUAL_FOUR_BYTE_SCRATCH')
                            scratch=self.rsp.word(self.save['live_psp']-4)
                            require(scratch==self.fp()['words'][0],'ACTUAL_S0_STORE')
                            state=self.state();before=self.save['before']
                            require((state['fpccr_s']|state['fpccr_ns'])&1==0,'ACTUAL_TRIGGER_COMPLETES_LAZY_STACKING')
                            if before['fpccr_s']&1:
                                expected=[0x3f100000+(self.save['owner']<<20)+(self.save['round']<<8)+i for i in range(16)]
                                actual=[self.rsp.word(before['fpcar_s']+i*4) for i in range(16)]
                                require(actual==expected,'ACTUAL_SECURE_LAZY_FP_DATA')
                            if before['fpccr_ns']&1:
                                actual=[self.rsp.word(before['fpcar_ns']+i*4) for i in range(16)]
                                require(actual==self.save['fp_before']['words'][:16],'ACTUAL_NS_LAZY_FP_DATA')
                            self.event('before_S0_load',state=self.state(),fp=self.fp(),scratch=scratch)
                        elif kind=='clear':
                            require(self.save is not None and self.rsp.word(self.save['address'])==self.save['live_psp'] and
                                    self.rsp.register('r1')==0,'PERSISTED_ACTUAL_PSP_BEFORE_CLEAR')
                            state=self.state()
                            require((state['fpccr_s']|state['fpccr_ns'])&1==0,'PENDING_LAZY_BEFORE_CLEAR')
                            self.event('before_PSPLIM_clear',state=self.state(),fp=self.fp())
                        elif kind=='select':
                            require(self.pending is not None,'MISSING_PENDSV')
                            p=self.pending;top=self.rsp.word(p['tcb']);lr=p['exc_return']
                            origin='Secure' if lr&0x40 else 'NS-basic' if lr&0x10 else 'NS-extended'
                            words=3 if origin=='Secure' else 11 if origin=='NS-basic' else 27
                            require(top==p['psp']-words*4,'REFERENCE_PREFIX_GEOMETRY:'+origin)
                            require([self.rsp.word(top+4*i) for i in range(3)]==[p['handle'],p['psplim'],lr],'ACTUAL_OPAQUE_HEADER')
                            self.origins[origin]+=1;self.switches+=1
                            self.event('selected_outgoing',origin=origin,words=words,top=top)
                            self.pending=None;self.save=None
                        elif kind=='captured':
                            words=[self.rsp.word(self.na('fixture_ns_return_fp')+i*4) for i in range(32)]
                            fpscr=self.rsp.word(self.na('fixture_ns_return_fpscr'))
                            self.event('actual_NS_cpu_FP_store',words=words,fpscr=fpscr)
                            require(0x3e800000 not in words,'SECRET_REACHED_NS_CPU_STORE')
                            require(not any(0x3f100000<=w<=0x3f10021f or 0x3f200000<=w<=0x3f20021f for w in words),
                                    'SECURE_PATTERN_REACHED_NS_CPU_STORE')
                        self.bp(pc,False);reply=self.rsp.packet('s');self.bp(pc)
                        if not reply.startswith('W') and (self.rsp.register('pc')&~1) not in self.breakpoints:
                            reply=self.rsp.packet('c')
                    self.receipt['QemuExit']=self.process.wait(timeout=max(.01,self.deadline-time.monotonic()))
            log=(self.directory/'qemu.log').read_text(errors='replace')
            if self.control=='no-cpacr':
                matches=re.findall(r'FAULT:C3FS-TRANSFER:S PC=0x([0-9a-f]{8}) CFSR=0x([0-9a-f]{8}) HFSR=0x([0-9a-f]{8}) IPSR=0x([0-9a-f]{8}) EXC_RETURN=0x([0-9a-f]{8}) FRAME=0x([0-9a-f]{8}) XPSR=0x([0-9a-f]{8})',log)
                require(self.receipt['QemuExit']==42 and len(matches)==1 and self.fault is not None,'ONE_EXACT_NOCP_REPORT')
                reported=dict(zip(('pc','cfsr','hfsr','ipsr','exc_return','frame','xpsr'),(int(x,16) for x in matches[0])))
                require(reported==self.fault and log.count('FAULT-EXIT:C3FS-TRANSFER:S\n')==1,'EXACT_CPU_NOCP_REPORT')
                for key,bit in (('pc',2),('cfsr',0x10000),('hfsr',0x40000000),('ipsr',1),('frame',4),('xpsr',1),('exc_return',4)):
                    changed=dict(reported);changed[key]^=bit;classifier[key]=not fault_valid(changed,self.trap)
                require(all(classifier.values()),'NOCP_CLASSIFIER_CONTROLS')
                outcome='EXACT_NOCP'
            else:
                require(self.receipt['QemuExit']==0 and len(re.findall(r'PASS:C3FS-TRANSFER:reference-two-owner switches=0x[0-9a-f]{8}\n',log))==1 and
                        'FAIL:' not in log and 'FAULT:' not in log and 'ASSERT:' not in log,'MISSING_EXACT_DATA_SUCCESS')
                require(self.switches>=14 and len(self.allocations)==2,'INCOMPLETE_TWO_OWNER_EXECUTION')
                require(self.origins['Secure']==6 and self.origins['NS-extended']>=6 and self.origins['NS-basic']>=2,'MISSING_REAL_ORIGIN_BRANCH')
                require((self.lazy['Secure']==6 and self.lazy['NS']>=6) if self.m['policy']=='lazy' else
                        self.lazy['Secure']==self.lazy['NS']==0,'MISSING_REAL_LAZY_OR_EAGER_STATE')
                outcome='TWO_OWNER_PASS'
        except Exception as exc:
            error=str(exc)
        finally:
            if self.process and self.process.poll() is None:
                os.killpg(self.process.pid,signal.SIGKILL)
                self.receipt['TerminationExit']=self.process.wait(timeout=2)
            if self.connection:self.connection.close()
            expected={'nop-trigger':'PENDING_LAZY_BEFORE_CLEAR','stored-psp':'PERSISTED_ACTUAL_PSP_BEFORE_CLEAR',
                      'NS-high':'REFERENCE_PREFIX_GEOMETRY:NS-extended'}.get(self.control)
            if self.control=='secret' and self.m['mode']=='GRO-outer':expected='SECRET_REACHED_NS_CPU_STORE'
            passed=(error==expected) if expected else error is None
            if passed and expected:outcome='EXACT_CONTROL_REJECTION'
            self.receipt.update(Verdict='PASS' if passed else 'FAIL',Outcome=outcome,Error=error,ExpectedError=expected,Switches=self.switches,
                                Origins=self.origins,LazyEntries=self.lazy,Allocations=self.allocations,Returns=self.returns,
                                Fault=self.fault,FaultClassifierControls=classifier)
            (self.directory/'events.json').write_text(json.dumps(self.events,indent=2)+'\n')
            (self.directory/'execution.json').write_text(json.dumps(self.receipt,indent=2)+'\n')
        require(passed,'REFERENCE_PROBE_FAILED:'+str(error))
        return self.receipt


if __name__=='__main__':
    try:
        root,secure,ns,manifest,seconds=sys.argv[1:]
        result=Probe(root,secure,ns,manifest,seconds).run()
        print(json.dumps({'Verdict':result['Verdict'],'Switches':result['Switches'],
                          'Origins':result['Origins'],'LazyEntries':result['LazyEntries']}))
    except Exception as error:
        print('REJECT:'+str(error))
        sys.exit(1)
