"""Complete real reference bodies and independent frame/trigger coordinates."""
import hashlib
import json
from pathlib import Path
import re
import sys
from elftools.elf.elffile import ELFFile


def require(value,message):
    if not value:
        raise RuntimeError(message)


def image(path):
    with open(path,'rb') as stream:
        elf=ELFFile(stream)
        symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
        facts={s.name:{'address':s['st_value'] & (~1 if s['st_info']['type']=='STT_FUNC' else 0xffffffff),
                       'size':s['st_size']} for s in symbols if s.name}
        funcs=sorted(set(s['st_value'] & ~1 for s in symbols if s['st_info']['type']=='STT_FUNC' and
                         isinstance(s['st_shndx'],int)))
        decoded={}
        for line in Path(path+'.dis').read_text().splitlines():
            m=re.match(r'\s*([0-9a-f]+):\s+((?:[0-9a-f]{4,8}\s+)+)([a-z][a-z0-9.]*)\s*(.*)',line)
            if m:
                a=int(m[1],16)
                decoded[a]={'pc':a,'size':sum(len(x)//2 for x in m[2].split()),
                            'op':m[3],'args':m[4].split('@')[0].strip(),'text':line}
        bodies={}
        for s in symbols:
            if s['st_info']['type']!='STT_FUNC' or not isinstance(s['st_shndx'],int):
                continue
            section=elf.get_section(s['st_shndx'])
            start=s['st_value'] & ~1
            end=min([x for x in funcs if x>start]+[section['sh_addr']+section['sh_size']])
            end=min(end,section['sh_addr']+section['sh_size'])
            marks=sorted(set((x['st_value'],x.name[:2]) for x in symbols if
                         x['st_shndx']==s['st_shndx'] and x.name[:2] in ('$t','$d')))
            prior=[x for x in marks if x[0]<=start]
            require(prior and prior[-1][1]=='$t','MAPPING_START:'+s.name)
            bounds=[(start,'$t')]+[x for x in marks if start<x[0]<end]+[(end,'$end')]
            own=[]; literals=0
            for (a,kind),(b,_) in zip(bounds,bounds[1:]):
                if kind=='$d':
                    literals+=b-a
                    continue
                require(kind=='$t','MAPPING_KIND')
                while a<b:
                    require(a in decoded,'DECODE_COVERAGE:'+s.name+':'+hex(a))
                    item=decoded[a]
                    require(a+item['size']<=b,'DECODE_EXTENT')
                    own.append(item)
                    a+=item['size']
            raw=section.data()[start-section['sh_addr']:end-section['sh_addr']]
            bodies[s.name]={'start':start,'end':end,'sha256':hashlib.sha256(raw).hexdigest().upper(),
                            'instructions':own,'instruction_bytes':sum(x['size'] for x in own),'literal_bytes':literals}
        return {'symbols':facts,'bodies':bodies}


def main():
    secure,ns,output,mode,policy,control=sys.argv[1:]
    require(mode in ('reference','GRO-outer') and policy in ('lazy','eager') and
            control in ('none','nop-trigger','stored-psp','NS-high','secret','no-cpacr'),'PROBE_CONFIGURATION')
    s,n=image(secure),image(ns)
    entries={}
    for name,body in s['bodies'].items():
        if not name.startswith('__acle_se_'):
            continue
        public=name[len('__acle_se_'):]
        require(public in s['symbols'] and s['symbols'][public]['size']==8,'ACTUAL_VENEER')
        veneer=s['bodies'][public]['instructions']
        require(len(veneer)>=2 and veneer[0]['op']=='sg' and veneer[1]['op']=='b.w' and
                int(veneer[1]['args'].split()[0],16)==body['start'],'ACTUAL_SG_BRANCH')
        entries[public]={'entry':body['start'],'veneer':s['symbols'][public]['address'],
                         'returns':[x['pc'] for x in body['instructions'] if x['op']=='bxns']}
    expected={'SecureContext_Init','SecureContext_AllocateContext','SecureContext_FreeContext',
              'SecureContext_LoadContext','SecureContext_SaveContext','SecureInit_EnableNSFPUAccess',
              'SecureInit_DePrioritizeNSExceptions','fixture_secure_work'}
    require(set(entries)==expected,'REFERENCE_EIGHT_ENTRIES')
    save=s['bodies']['SecureContext_SaveContextAsm']['instructions']
    stores=[x for x in save if x['op'].startswith('vstm')]
    loads=[x for x in save if x['op'].startswith('vldm')]
    if control=='nop-trigger':
        require(not stores and not loads and len([x for x in save if x['op']=='nop.w'])==2,'EXACT_REMOVED_TRIGGER_CONTROL')
    else:
        require(len(stores)==len(loads)==1 and stores[0]['args']=='r1!, {s0}' and
                loads[0]['args']=='r1!, {s0}','REFERENCE_TRIGGER_PAIR')
    fp=[x for x in save if x['op'].startswith('v')]
    require(len(fp)==(0 if control=='nop-trigger' else 3 if control=='secret' else 2),'EXACT_BACKEND_FP_FOOTPRINT')
    limits=[x for x in save if x['op']=='msr' and x['args'].startswith('PSPLIM,')]
    require(len(limits)==1,'ONE_PSPLIM_CLEAR')
    if control!='nop-trigger':
        require(stores[0]['pc']<loads[0]['pc']<limits[0]['pc'],'TRIGGER_BEFORE_CLEAR')
    for name in ('SecureContext_Init','SecureContext_AllocateContext','SecureContext_LoadContext','SecureContext_SaveContext'):
        body=s['bodies']['__acle_se_'+name]
        fp=[x for x in body['instructions'] if x['op'].startswith('v')]
        require(bool(fp)==(mode=='reference'),'OUTER_FP_ENVELOPE:'+name)
    ns_pend=n['bodies']['PendSV_Handler']['instructions']
    high=[x for x in ns_pend if x['op'].startswith('vstm') and '{s16-s31}' in x['args']]
    require(len(high)==(0 if control=='NS-high' else 1),'NS_HIGH_SAVE_BRANCH')
    manifest={'secure':s,'nonsecure':n,'mode':mode,'policy':policy,'control':control,
              'secure_sha256':hashlib.sha256(Path(secure).read_bytes()).hexdigest().upper(),
              'nonsecure_sha256':hashlib.sha256(Path(ns).read_bytes()).hexdigest().upper(),
              'entries':entries,'trigger_store':stores[0]['pc'] if stores else None,
              'trigger_load':loads[0]['pc'] if loads else None,
              'save_clear_limit':limits[0]['pc']}
    Path(output).write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'Verdict':'PASS','Entries':len(entries),'Mode':mode,
                      'SecureBodies':len(s['bodies']),'NSBodies':len(n['bodies'])}))


if __name__=='__main__':
    try:
        main()
    except Exception as error:
        print('REJECT:'+str(error))
        sys.exit(1)
