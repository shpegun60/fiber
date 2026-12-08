param(
    [string]$ArmGcc=$env:ARM_NONE_EABI_GCC,
    [string]$CmsisCore=$env:CMSIS_CORE_INCLUDE,
    [string]$FreeRtosRoot=$env:FREERTOS_KERNEL_REFERENCE,
    [string]$BuildRoot,
    [Parameter(Mandatory=$true)][string]$QemuRoot,
    [string]$WslDistro='Ubuntu-24.04',
    [string]$Python='python',
    [string]$PythonModules=$env:FIBER_CLASSIC_AUDIT_PYTHONPATH,
    [ValidateRange(10,120)][int]$TimeoutSeconds=45,
    [switch]$Smoke
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fixture=Join-Path $PSScriptRoot 'fixtures\cm33f_secure_transfer_reference'
$previous=Join-Path $PSScriptRoot 'fixtures\cm33f_secure_initialize'
if(!$ArmGcc){throw 'Supply existing ARM GCC; no provisioning or skip'}
$ArmGcc=(Resolve-Path -LiteralPath $ArmGcc).Path
if(!$CmsisCore){$CmsisCore=Join-Path $repo '..\..\..\Drivers\CMSIS\Include'}
if(!$FreeRtosRoot){$FreeRtosRoot=Join-Path $repo '..\..\..\..\_reference\FreeRTOS-Kernel'}
$CmsisCore=(Resolve-Path -LiteralPath $CmsisCore).Path
$FreeRtosRoot=(Resolve-Path -LiteralPath $FreeRtosRoot).Path
$reference=Join-Path $FreeRtosRoot 'portable\GCC\ARM_CM33'
$bin=Split-Path $ArmGcc
$nm=Join-Path $bin 'arm-none-eabi-gcc-nm.exe'
$objdump=Join-Path $bin 'arm-none-eabi-objdump.exe'
$readelf=Join-Path $bin 'arm-none-eabi-readelf.exe'
$wsl=(Get-Command wsl.exe -ErrorAction Stop).Source
if(!$QemuRoot.StartsWith('/')){throw 'QemuRoot must name an existing absolute WSL path'}
if(!$BuildRoot){$BuildRoot=[IO.Path]::GetTempPath()}
$out=Join-Path $BuildRoot ('cm33f-secure-transfer-reference-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $out
$commands=Join-Path $out 'commands.jsonl'
$checks=New-Object System.Collections.Generic.List[object]
$runs=New-Object System.Collections.Generic.List[object]
$generic=Join-Path $PSScriptRoot 'test_cm33f_secure_manifest.ps1'
$tokens=$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($generic,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Generic evidence helpers do not parse'}
foreach($name in @('Json','Run','Check','Compile','Elf')){
    $definitions=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object {$_.Name -eq $name})
    if($definitions.Count -ne 1){throw "Missing unique generic evidence function $name"}
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}
function WslPath([string]$Path){
    $r=Run $wsl @('-d',$WslDistro,'--exec','wslpath','-u',$Path) (Join-Path $out ('wslpath-'+[guid]::NewGuid().ToString('N')+'.txt'))
    return $r.Text.Trim()
}
function ProbePair([string]$Directory,[string[]]$SecureObjects,[string[]]$NsObjects,[string]$Mode,[string]$Policy,[string]$Control='none'){
    $null=New-Item -ItemType Directory -Path $Directory
    $se=Join-Path $Directory 'secure.elf';$ne=Join-Path $Directory 'nonsecure.elf';$imports=Join-Path $Directory 'imports.a'
    $null=Run $ArmGcc ($flags+@('-mcmse','-save-temps=obj','-nostdlib','-Wl,--gc-sections','-Wl,--no-undefined','-Wl,--fatal-warnings',
        '-Wl,--cmse-implib',"-Wl,--out-implib=$imports",'-Wl,--section-start=.gnu.sgstubs=0x10008000',
        '-Wl,-u,fixture_word_store','-Wl,-u,fixture_word_load','-Wl,-u,fixture_control_load','-Wl,-u,fixture_control_ns_load',
        '-T',(Join-Path $fixture 'secure.ld'))+$SecureObjects+$sf+@("-Wl,-Map,$se.map",'-o',$se)) ($se+'.log')
    Elf $se
    $null=Run $ArmGcc ($flags+@('-save-temps=obj','-nostdlib','-Wl,--gc-sections','-Wl,--no-undefined','-Wl,--fatal-warnings',
        '-T',(Join-Path $fixture 'nonsecure.ld'))+$NsObjects+$nf+@($imports,"-Wl,-Map,$ne.map",'-o',$ne)) ($ne+'.log')
    Elf $ne
    $manifest=Join-Path $Directory 'inspection.json'
    $null=Run $Python @('-B',(Join-Path $fixture 'inspect_image.py'),$se,$ne,$manifest,$Mode,$Policy,$Control) (Join-Path $Directory 'inspection.log')
    $r=Run $wsl @('-d',$WslDistro,'--exec','env',"LD_LIBRARY_PATH=$QemuRoot/usr/lib/x86_64-linux-gnu",'python3','-B',
        ($fixtureWsl+'/execute.py'),$QemuRoot,(WslPath $se),(WslPath $ne),(WslPath $manifest),"$TimeoutSeconds") (Join-Path $Directory 'execution.log') -Fail
    Check ($tuple+'/'+$Mode+'/'+$Control+'/completed-probe') ($r.ExitCode -eq 0)
    $receipt=Get-Content -LiteralPath (Join-Path $Directory 'execution.json') -Raw|ConvertFrom-Json
    Check ($tuple+'/'+$Mode+'/'+$Control+'/probe-receipt') ($receipt.Verdict -ceq 'PASS')
    $expected=if($Control -eq 'no-cpacr'){'EXACT_NOCP'}elseif($Control -in @('nop-trigger','stored-psp','NS-high') -or ($Control -eq 'secret' -and $Mode -eq 'GRO-outer')){'EXACT_CONTROL_REJECTION'}else{'TWO_OWNER_PASS'}
    Check ($tuple+'/'+$Mode+'/'+$Control+'/exact-outcome') ($receipt.Outcome -ceq $expected)
    $runs.Add(@{Tuple=$tuple;Mode=$Mode;Policy=$Policy;Control=$Control;Directory=$Directory;Receipt=$receipt})
    Write-Host "PASS actual reference probe $tuple $Mode $Control"
}
function Mutation([string]$Unit,[string]$Name,[object[]]$Changes){
    $directory=Join-Path $script:directory ('mutation-'+$Name);$null=New-Item -ItemType Directory -Path $directory
    $original=Join-Path $reference $Unit;$text=Get-Content -LiteralPath $original -Raw
    foreach($change in $Changes){
        Check ($Name+'/one-source-match/'+$change.From) ([regex]::Matches($text,[regex]::Escape($change.From)).Count -eq 1)
        $text=$text.Replace($change.From,$change.To)
    }
    $source=Join-Path $directory ([IO.Path]::GetFileName($original));$text|Set-Content -LiteralPath $source -Encoding ASCII
    Json (Join-Path $directory 'mutation.json') @{Original=$original;OriginalSHA256=(Get-FileHash -LiteralPath $original).Hash;
        Mutant=$source;MutantSHA256=(Get-FileHash -LiteralPath $source).Hash;Changes=$Changes;LogicalOperation=$Name}
    $object=Join-Path $directory 'mutant.o'
    $compile=$flags+@('-Wno-error=unused-parameter');if($Unit.StartsWith('secure\')){$compile+=@('-mcmse')}
    Compile $source $object $compile
    return $object
}
$oldPath=$env:PYTHONPATH
if(!$PythonModules){$PythonModules=Join-Path $env:TEMP 'fiber-classic-audit-python'}
$env:PYTHONPATH=$PythonModules+[IO.Path]::PathSeparator+$oldPath
$before=@();$success=$false
Write-Host "C3FS actual reference transfer investigation: $out"
try{
    $r=Run $Python @('-B','-c','import ctypes,sys; p=ctypes.create_unicode_buffer(32768); assert ctypes.windll.kernel32.GetModuleFileNameW(None,p,len(p)); print(p.value)') (Join-Path $out 'python.txt')
    $inputs=@($PSCommandPath,$generic,$ArmGcc,$nm,$objdump,$readelf,$wsl,$r.Text.Trim(),
        (Join-Path $previous 'support.c'),(Join-Path $previous 'environment.py'),
        (Join-Path $PSScriptRoot 'fixtures\cm33f_secure_manifest\FreeRTOSConfig.h'),
        (Join-Path $PSScriptRoot 'fixtures\cm33_secure_guards\aircr_rsp.py'))
    foreach($tool in @('cc1','lto1','lto-wrapper','as','ld','collect2')){
        $r=Run $ArmGcc @("-print-prog-name=$tool") (Join-Path $out ("tool-$tool.txt"))
        $inputs+=(Resolve-Path -LiteralPath $r.Text.Trim()).Path
    }
    $r=Run $ArmGcc @('-print-file-name=include') (Join-Path $out 'compiler-include.txt')
    foreach($dir in @($fixture,$reference,$CmsisCore,$PythonModules,$r.Text.Trim(),(Join-Path $FreeRtosRoot 'include'),
        (Join-Path (Split-Path $bin) 'arm-none-eabi\include'),(Join-Path $repo 'fiber\port\ARM_CM33F'))){
        $inputs+=@(Get-ChildItem -LiteralPath $dir -Recurse -File|Where-Object {$_.FullName -notmatch '[\\/]__pycache__[\\/]'}|Select-Object -ExpandProperty FullName)
    }
    $inputs+=@(Get-ChildItem -LiteralPath $repo,(Join-Path $repo 'fiber'),(Join-Path $repo 'fiber\port') -File|Where-Object {$_.Extension -in @('.c','.h')}|Select-Object -ExpandProperty FullName)
    $before=@($inputs|Sort-Object -Unique|ForEach-Object {[pscustomobject]@{Path=$_;SHA256=(Get-FileHash -LiteralPath $_).Hash}})
    Json (Join-Path $out 'inputs.before.json') $before
    $snapshot=Join-Path $out 'source-snapshot';$null=New-Item -ItemType Directory -Path $snapshot
    $copies=@();$serial=0
    foreach($x in $before){
        if([IO.Path]::GetExtension($x.Path) -in @('.c','.h','.S','.ld','.py','.ps1')){
            $serial++;$target=Join-Path $snapshot ('{0:D4}-{1}' -f $serial,[IO.Path]::GetFileName($x.Path))
            Copy-Item -LiteralPath $x.Path -Destination $target
            $copies+=@{Input=$x.Path;Snapshot=$target;SHA256=$x.SHA256}
        }
    }
    Json (Join-Path $out 'source-snapshot.json') $copies
    $r=Run git @('-C',$FreeRtosRoot,'rev-parse','HEAD') (Join-Path $out 'reference-head.txt')
    Check 'reference-pin' ($r.Text.Trim() -ceq 'a50edad08b29052631aa469d4df6e6ec7ff68878')
    $r=Run git @('-C',$FreeRtosRoot,'status','--porcelain','--untracked-files=all') (Join-Path $out 'reference-status.txt')
    Check 'reference-clean' ([string]::IsNullOrWhiteSpace($r.Text))
    $fixtureWsl=WslPath $fixture;$outWsl=WslPath $out
    $environment=@('-d',$WslDistro,'--exec','env',"LD_LIBRARY_PATH=$QemuRoot/usr/lib/x86_64-linux-gnu",'python3','-B',(WslPath (Join-Path $previous 'environment.py')),$QemuRoot)
    $null=Run $wsl ($environment+@($outWsl+'/environment.before.json')) (Join-Path $out 'environment.before.log')
    $base=@('-mcpu=cortex-m33','-mthumb','-mfpu=fpv5-sp-d16','-std=gnu11','-ffreestanding','-fno-builtin','-fno-common',
        '-ffunction-sections','-fdata-sections','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-Wall','-Wextra','-Werror',"-I$fixture","-I$(Join-Path $repo 'fiber')","-I$repo","-I$CmsisCore",
        "-I$(Join-Path $reference 'secure')","-I$(Join-Path $reference 'non_secure')","-I$(Join-Path $FreeRtosRoot 'include')")
    foreach($abi in @('hard','softfp')){foreach($opt in @('-O2','-Os')){foreach($lazy in @(1,0)){
        if($Smoke -and ($abi -ne 'hard' -or $opt -ne '-O2')){continue}
        $flags=$base+@("-mfloat-abi=$abi",$opt,"-DFIXTURE_LAZY=$lazy")
        $policy=if($lazy){'lazy'}else{'eager'}
        $tuple=$abi+'-'+$opt.Substring(1)+'-'+$policy
        $directory=Join-Path $out $tuple;$null=New-Item -ItemType Directory -Path $directory
        $sf=@();$nf=@();$sr=@();$nr=@()
        foreach($unit in @('startup.S','secure.c')){
            $o=Join-Path $directory ('fixture-S-'+$unit+'.o');Compile (Join-Path $fixture $unit) $o ($flags+@('-mcmse','-DFIXTURE_SECURE=1'));$sf+=$o
        }
        $o=Join-Path $directory 'support-S.o';Compile (Join-Path $previous 'support.c') $o ($flags+@('-mcmse'));$sf+=$o
        foreach($unit in @('startup.S','nonsecure.c')){
            $o=Join-Path $directory ('fixture-NS-'+$unit+'.o');Compile (Join-Path $fixture $unit) $o $flags;$nf+=$o
        }
        $o=Join-Path $directory 'support-NS.o';Compile (Join-Path $previous 'support.c') $o $flags;$nf+=$o
        foreach($unit in @('secure_context','secure_context_port','secure_init','secure_heap')){
            $o=Join-Path $directory ($unit+'.o');Compile (Join-Path $reference ('secure\'+$unit+'.c')) $o ($flags+@('-mcmse','-Wno-error=unused-parameter'));$sr+=$o
        }
        foreach($unit in @('port','portasm')){
            $o=Join-Path $directory ($unit+'.o');Compile (Join-Path $reference ('non_secure\'+$unit+'.c')) $o ($flags+@('-Wno-error=unused-parameter'));$nr+=$o
        }
        $gro=Join-Path $directory 'gro-outer.o'
        Compile (Join-Path $reference 'secure\secure_context.c') $gro ($flags+@('-mcmse','-mgeneral-regs-only','-Wno-error=unused-parameter'))
        $groObjects=@($sr|ForEach-Object {if([IO.Path]::GetFileName($_) -eq 'secure_context.o'){$gro}else{$_}})
        ProbePair (Join-Path $directory 'reference') $sr $nr reference $policy
        ProbePair (Join-Path $directory 'GRO-outer') $groObjects $nr GRO-outer $policy
        if($lazy){
            $o=Mutation 'secure\secure_context_port.c' 'nop-trigger' @(
                @{From='vstmdb r1!, {s0}';To='nop.w'},@{From='vldmia r1!, {s0}';To='nop.w'})
            $objects=@($sr|ForEach-Object {if([IO.Path]::GetFileName($_) -eq 'secure_context_port.o'){$o}else{$_}})
            ProbePair (Join-Path $directory 'control-nop-trigger') $objects $nr reference $policy nop-trigger
            $o=Mutation 'secure\secure_context_port.c' 'stored-psp' @(@{From='str r1, [r0]';To='str r0, [r0]'})
            $objects=@($sr|ForEach-Object {if([IO.Path]::GetFileName($_) -eq 'secure_context_port.o'){$o}else{$_}})
            ProbePair (Join-Path $directory 'control-stored-psp') $objects $nr reference $policy stored-psp
            $o=Mutation 'non_secure\portasm.c' 'NS-high' @(@{From='vstmdbeq r2!, {s16-s31}';To='nopeq.w'})
            $objects=@($nr|ForEach-Object {if([IO.Path]::GetFileName($_) -eq 'portasm.o'){$o}else{$_}})
            ProbePair (Join-Path $directory 'control-NS-high') $sr $objects reference $policy NS-high
            $o=Mutation 'secure\secure_context_port.c' 'secret' @(@{From='vldmia r1!, {s0}';To='vldmia r1!, {s0}\n vmov.f32 s0,#0.25'})
            $objects=@($sr|ForEach-Object {if([IO.Path]::GetFileName($_) -eq 'secure_context_port.o'){$o}else{$_}})
            ProbePair (Join-Path $directory 'control-secret-shielded') $objects $nr reference $policy secret
            $objects=@($groObjects|ForEach-Object {if([IO.Path]::GetFileName($_) -eq 'secure_context_port.o'){$o}else{$_}})
            ProbePair (Join-Path $directory 'control-secret-leak') $objects $nr GRO-outer $policy secret
            ProbePair (Join-Path $directory 'control-no-cpacr') $sr $nr reference $policy no-cpacr
        }
    }}}
    $null=Run $wsl ($environment+@($outWsl+'/environment.after.json')) (Join-Path $out 'environment.after.log')
    Check 'WSL-environment-unchanged' ((Get-FileHash -LiteralPath (Join-Path $out 'environment.before.json')).Hash -ceq (Get-FileHash -LiteralPath (Join-Path $out 'environment.after.json')).Hash)
    $success=$true
}finally{
    $env:PYTHONPATH=$oldPath
    $after=@($before|ForEach-Object {[pscustomobject]@{Path=$_.Path;SHA256=(Get-FileHash -LiteralPath $_.Path).Hash}})
    Json (Join-Path $out 'inputs.after.json') $after
    $lookup=@{};foreach($x in $before){$lookup[$x.Path]=$x.SHA256}
    $drift=@($after|Where-Object {$_.SHA256 -cne $lookup[$_.Path]})
    Json (Join-Path $out 'checks.json') $checks.ToArray()
    Json (Join-Path $out 'runs.json') $runs.ToArray()
    Json (Join-Path $out 'receipt.json') @{Verdict=$(if($success -and !$drift.Count){'PASS'}else{'FAIL'});DevelopmentOnly=[bool]$Smoke;
        ProbeOnly=$true;Runs=$runs.Count;Inputs=$before.Count;InputDrift=$drift;Evidence=$out;
        Limits='Reference-only two-owner CPU evidence; no C3FS allocation/load/save implementation or runtime activation.'}
    $artifacts=@(Get-ChildItem -LiteralPath $out -Recurse -File|ForEach-Object {[pscustomobject]@{Path=$_.FullName.Substring($out.Length+1);SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}})
    Json (Join-Path $out 'artifacts.json') $artifacts
    if($drift.Count){throw "Reference transfer input drift: $out"}
}
Write-Host "PASS C3FS reference transfer investigation: $out"
