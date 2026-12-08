param(
    [string]$ArmGcc = $env:ARM_NONE_EABI_GCC,
    [string]$CmsisCore = $env:CMSIS_CORE_INCLUDE,
    [string]$HostGcc,
    [string]$ReferenceRoot,
    [string]$BuildRoot,
    [string]$GuardGapBaseline,
    [switch]$HostOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Workspace = (Resolve-Path (Join-Path $Repo '../../../..')).Path
$Fixture = Join-Path $PSScriptRoot 'fixtures/ntz_fpccr_regressions'
$Pin = 'a50edad08b29052631aa469d4df6e6ec7ff68878'
if (!$ReferenceRoot) { $ReferenceRoot = Join-Path $Workspace '_reference/FreeRTOS-Kernel' }
if (!$BuildRoot) { $BuildRoot = Join-Path $Workspace '_artifacts/fiber/ntz-fpccr-e1' }
if (Test-Path -LiteralPath $BuildRoot) { throw "Fresh BuildRoot required, refusing overwrite: $BuildRoot" }
if (!$HostGcc) {
    $found = Get-Command gcc.exe -ErrorAction SilentlyContinue
    if ($found) { $HostGcc = $found.Source }
    elseif (Test-Path -LiteralPath 'C:/msys64/ucrt64/bin/gcc.exe') { $HostGcc = 'C:/msys64/ucrt64/bin/gcc.exe' }
}
if (!$HostOnly -and !$ArmGcc) {
    $found = Get-Command arm-none-eabi-gcc.exe -ErrorAction SilentlyContinue
    if (!$found) { $found = Get-ChildItem -LiteralPath C:/ST -Filter arm-none-eabi-gcc.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($found) {
        if ($found.PSObject.Properties['Source']) { $ArmGcc = $found.Source }
        else { $ArmGcc = $found.FullName }
    }
}
if (!$CmsisCore) { $CmsisCore = Join-Path $Repo '../../../Drivers/CMSIS/Include' }
foreach ($path in @($HostGcc, $ReferenceRoot, $Fixture)) {
    if (!$path -or !(Test-Path -LiteralPath $path)) { throw "Required input missing: $path" }
}
if (!$HostOnly) {
    foreach ($path in @($ArmGcc, (Join-Path $CmsisCore 'core_cm33.h'), (Join-Path $CmsisCore 'core_cm55.h'))) {
        if (!$path -or !(Test-Path -LiteralPath $path)) { throw "Required ARM input missing: $path" }
    }
}
$null = New-Item -ItemType Directory -Path $BuildRoot
$BuildRoot = (Resolve-Path $BuildRoot).Path
$Commands = New-Object 'System.Collections.Generic.List[object]'
$HostResults = New-Object 'System.Collections.Generic.List[object]'
$ArmResults = New-Object 'System.Collections.Generic.List[object]'
$NegativeControls = New-Object 'System.Collections.Generic.List[object]'
$SourcePhases = New-Object 'System.Collections.Generic.List[object]'
$InputFiles = New-Object 'System.Collections.Generic.List[string]'
$Profiles = @(
    @{ Name='ARM_CM33F_NTZ'; Header='cm33'; Arch='ARMV8M_MAINLINE'; Cpu=@('-mcpu=cortex-m33','-mfpu=fpv5-sp-d16') },
    @{ Name='ARM_CM55F_NTZ'; Header='cm55'; Arch='ARMV81M_MAINLINE'; Cpu=@('-march=armv8.1-m.main+fp') },
    @{ Name='ARM_CM55_MVEF_NTZ'; Header='cm55'; Arch='ARMV81M_MAINLINE'; Cpu=@('-march=armv8.1-m.main+mve.fp') }
)

function Write-Json($Value, [string]$Name) {
    ConvertTo-Json -InputObject $Value -Depth 10 | Set-Content -LiteralPath (Join-Path $BuildRoot $Name) -Encoding ASCII
}
function Run-Tool([string]$Tool, [string[]]$Arguments, [string]$Label) {
    $log = '{0:d3}-{1}.txt' -f $Commands.Count, $Label
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $Tool @Arguments 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    [IO.File]::WriteAllText((Join-Path $BuildRoot $log), ($output -join "`n"), [Text.Encoding]::ASCII)
    $Commands.Add([pscustomobject]@{ Tool=$Tool; Arguments=$Arguments; ExitCode=$code; Log=$log })
    return [pscustomobject]@{ Code=$code; Text=($output -join "`n") }
}
function Actual-Function([string]$Text, [string]$Name) {
    # These extracted void functions have no nested signatures or column-zero inner braces.
    $pattern = '(?ms)^void ' + [regex]::Escape($Name) + '\([^)]*\)\s*\{.*?^\}'
    $matches = [regex]::Matches($Text, $pattern)
    if ($matches.Count -ne 1) { throw "Expected exactly one production function: $Name" }
    return $matches[0].Value
}
function Actual-State([string]$Text, [string]$Name) {
    $pattern = '(?ms)^typedef struct ' + [regex]::Escape($Name) + ' \{.*?^\} ' + [regex]::Escape($Name) + ';'
    $matches = [regex]::Matches($Text, $pattern)
    if ($matches.Count -ne 1) { throw "Expected exactly one production state: $Name" }
    return $matches[0].Value
}
function Assembly-Function([string]$Text, [string]$Name) {
    $match = [regex]::Match($Text, '(?ms)^' + [regex]::Escape($Name) + ':.*?^\s*\.size\s+' + [regex]::Escape($Name) + '\b[^\r\n]*')
    if (!$match.Success) { throw "Generated assembly function missing: $Name" }
    return $match.Value
}
function Assert-Policy-Assembly([string]$Body) {
    $upperMask = '(?:-1073741824|3221225472|0x[cC]0000000)'
    $maskTest = '\b(?:tst|and|ands)(?:\.w)?[^\r\n]*#' + $upperMask + '\b|\blsrs?(?:\.w)?[^\r\n]*#30\b'
    # GCC also lowers (xor & 0xC0000000) != 0 to unsigned xor >= 0x40000000.
    $rangeTest = '(?m)^\s*eors?(?:\.w)?\s+(?<xor>r\d+),[^\r\n]+\r?\n\s*cmp(?:\.w)?\s+\k<xor>,\s*#(?:1073741824|0x40000000)\s*\r?\n\s*b(?:cs|hs|cc|lo)(?:\.n|\.w)?\s+'
    if ($Body -notmatch '\beors?(?:\.w)?\s' -or ($Body -notmatch $maskTest -and $Body -notmatch $rangeTest)) {
        throw 'Missing generated XOR and owned-policy-only mask/range test'
    }
    if ($Body -notmatch '\bb(?:l|\.w)?\s+fiber_port_fpu_require_configured\b' -or
        $Body -notmatch '\bmovs?(?:\.w)?\s+r0,\s*#69\b' -or
        $Body -notmatch '\bbl\s+fiber_panic\b') {
        throw 'Generated policy corruption/configuration rejection path missing'
    }
}
function Assert-Ready-Assembly([string]$Body) {
    if ($Body -notmatch '\b(?:tst|ands?)(?:\.w)?[^\r\n]*#1\b|\blsls?(?:\.w)?[^\r\n]*#31\b') {
        throw 'Generated first-start LSPACT check missing'
    }
}
function Assert-Scheduler-Phase-Assembly([string]$Body) {
    Assert-Ready-Assembly $Body
    if ($Body -notmatch '\bmovs?(?:\.w)?\s+r0,\s*#69\b' -or $Body -notmatch '\bbl\s+fiber_panic\b') {
        throw 'Generated scheduler LSPACT rejection path missing'
    }
}
function Phase-Order([string]$Body) {
    $patterns = @('\bbl\s+fiber_port_context_validate_save_current\b', '\bvstmdb\s+r0!,\s*\{s16-s31\}', '\bbl\s+fiber_port_scheduler_pick_next_from_pendsv\b', '\bvldmia\s+r0!,\s*\{s16-s31\}', '\bmsr\s+psp,\s*r0\b')
    $positions = @($patterns | ForEach-Object {
        $match = [regex]::Match($Body, $_)
        if (!$match.Success) { throw "PendSV phase marker missing: $_" }
        $match.Index
    })
    for ($i=1; $i -lt $positions.Count; ++$i) {
        if ($positions[$i] -le $positions[$i-1]) { throw 'PendSV preflight/save/scheduler/restore/PSP order changed' }
    }
    return $positions
}
function Hash-Inputs {
    return @($InputFiles | Sort-Object -Unique | ForEach-Object {
        [pscustomobject]@{ Path=$_; SHA256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash }
    })
}

$failure = $null
$inputsBefore = @()
try {
    $referenceHead = Run-Tool git @('-C',$ReferenceRoot,'rev-parse','HEAD') 'reference-head'
    if ($referenceHead.Code -ne 0 -or $referenceHead.Text.Trim() -cne $Pin) { throw "Reference must be pinned at $Pin" }
    $referencePaths = @()
    foreach ($profile in @('ARM_CM33_NTZ','ARM_CM55_NTZ')) {
        foreach ($file in @('port.c','portasm.c')) { $referencePaths += "portable/GCC/$profile/non_secure/$file" }
    }
    $status = Run-Tool git (@('-C',$ReferenceRoot,'status','--porcelain','--') + $referencePaths) 'reference-status'
    if ($status.Code -ne 0 -or $status.Text.Trim()) { throw 'Selected pinned reference files must be clean' }
    $referenceInputs = @($referencePaths | ForEach-Object { Join-Path $ReferenceRoot $_ })
    foreach ($path in $referenceInputs) { $InputFiles.Add($path) }
    $refC = [IO.File]::ReadAllText($referenceInputs[0])
    $refAsm = [IO.File]::ReadAllText($referenceInputs[1])
    if ($refC -notmatch 'portFPCCR_ASPEN_MASK \| portFPCCR_LSPEN_MASK' -or
        $refAsm -notmatch 'vstmdbeq r0!, \{s16-s31\}' -or $refAsm -notmatch 'vldmiaeq r0!, \{s16-s31\}') {
        throw 'Pinned local FP policy/save/restore rationale no longer matches'
    }
    if ((Get-FileHash -LiteralPath $referenceInputs[1]).Hash -cne (Get-FileHash -LiteralPath $referenceInputs[3]).Hash) {
        throw 'Expected pinned CM33/CM55 portasm equivalence changed'
    }
    $refHandler = $refAsm.LastIndexOf('void PendSV_Handler')
    $refSave = $refAsm.IndexOf('vstmdbeq r0!', $refHandler)
    $refScheduler = $refAsm.IndexOf('bl vTaskSwitchContext', $refHandler)
    $refRestore = $refAsm.IndexOf('vldmiaeq r0!', $refHandler)
    if ($refHandler -lt 0 -or $refSave -le $refHandler -or $refScheduler -le $refSave -or $refRestore -le $refScheduler) {
        throw 'Pinned non-MPU FP save/scheduler/restore phase order changed'
    }
    $rationale = [pscustomobject]@{
        Pin=$Pin; ReferenceRoot=$ReferenceRoot
        Policy='CM33_NTZ/CM55_NTZ port.c:1015-1035 configures CPACR and ASPEN/LSPEN; no whole-status callback invariant.'
        Frame='CM33_NTZ/CM55_NTZ portasm.c:418-503 conditionally VSTMs high registers before scheduler selection, then restores them.'
        Adaptation='Compare ASPEN/LSPEN policy and exclude hardware history. Pre-save lazy completion is valid; post-save scheduler entry and exit require LSPACT=0. FreeRTOS absence of a callback equality guard does not waive this phase invariant.'
        Boundary='This validates local pinned source rationale, not an executed hardware interrupt trace.'
        NonMpuPhaseOrderVerified=$true
    }
    Write-Json $rationale 'reference-rationale.json'
    $repoHead = Run-Tool git @('-C',$Repo,'rev-parse','HEAD') 'repo-head'
    $InputFiles.Add($PSCommandPath)
    $InputFiles.Add($HostGcc)
    foreach ($file in @(Get-ChildItem -LiteralPath $Fixture -File -Recurse)) { $InputFiles.Add($file.FullName) }
    foreach ($profile in $Profiles) {
        foreach ($file in @('fiber_port.c','fiber_port_boot.c','fiber_portmacro.h')) {
            $InputFiles.Add((Join-Path $Repo "fiber/port/$($profile.Name)/non_secure/$file"))
        }
    }
    if (!$HostOnly) { $InputFiles.Add($ArmGcc) }
    if ($GuardGapBaseline) {
        foreach ($profile in $Profiles) {
            $InputFiles.Add((Join-Path $GuardGapBaseline "$($profile.Name)-O2-lazy1/extracted.h"))
        }
        $InputFiles.Add((Join-Path $GuardGapBaseline 'artifacts.json'))
    }
    $inputsBefore = Hash-Inputs
    Write-Json $inputsBefore 'inputs-before.json'
    $null = Run-Tool $HostGcc @('--version') 'host-version'
    if (!$HostOnly) { $null = Run-Tool $ArmGcc @('--version') 'arm-version' }
    foreach ($profile in $Profiles) {
        $leaf = Join-Path $Repo "fiber/port/$($profile.Name)/non_secure"
        $runtime = [IO.File]::ReadAllText((Join-Path $leaf 'fiber_port.c')).Replace("`r`n", "`n")
        $boot = [IO.File]::ReadAllText((Join-Path $leaf 'fiber_port_boot.c')).Replace("`r`n", "`n")
        $macro = [IO.File]::ReadAllText((Join-Path $leaf 'fiber_portmacro.h'))
        $fpu = if ($profile.Name -eq 'ARM_CM33F_NTZ') { $runtime } else { $boot }
        $parts = @()
        foreach ($name in @('fiber_portCPACR_CP10_CP11_FULL','fiber_portFPCCR_LSPACT_BIT','fiber_portFPCCR_LSPEN_BIT','fiber_portFPCCR_ASPEN_BIT')) {
            $match = [regex]::Match($macro, '(?m)^#define ' + [regex]::Escape($name) + '[^\r\n]*')
            if (!$match.Success) { throw "Production macro missing: $name" }
            $parts += $match.Value
        }
        $parts += Actual-Function $fpu 'fiber_port_fpu_require_configured'
        $parts += Actual-Function $fpu 'fiber_port_fpu_require_ready'
        $parts += Actual-State $runtime 'FiberPortSchedulerCpuState'
        $parts += Actual-State $boot 'FiberPortValidationCpuState'
        foreach ($role in @('scheduler','validation')) {
            $text = if ($role -eq 'scheduler') { $runtime } else { $boot }
            $parts += Actual-Function $text "fiber_port_capture_${role}_cpu_state"
            $parts += Actual-Function $text "fiber_port_validate_${role}_cpu_state"
        }
        $hasPsplim = if ((Actual-State $boot 'FiberPortValidationCpuState') -match '\bpsplim;') { 1 } else { 0 }
        $sourceOrder = Phase-Order (Actual-Function $runtime 'PendSV_Handler')
        $SourcePhases.Add([pscustomobject]@{ Profile=$profile.Name; Source=(Join-Path $leaf 'fiber_port.c'); Positions=$sourceOrder; Verified=$true })
        foreach ($opt in @('O2','Os')) {
            foreach ($lazy in @(0,1)) {
                $cell = "$($profile.Name)-$opt-lazy$lazy"
                $dir = Join-Path $BuildRoot $cell
                $null = New-Item -ItemType Directory -Path $dir
                [IO.File]::WriteAllText((Join-Path $dir 'extracted.h'), ($parts -join "`n`n"), [Text.Encoding]::ASCII)
                $exe = Join-Path $dir 'host.exe'
                $compile = Run-Tool $HostGcc @('-std=c11',"-$opt",'-Wall','-Wextra','-Werror',"-DFIBER_FPU_LAZY=$lazy", "-DVALIDATION_HAS_PSPLIM=$hasPsplim", "-I$dir",(Join-Path $Fixture 'fpccr_host.c'),'-o',$exe) "$cell-host-compile"
                if ($compile.Code -ne 0) { throw "Host compilation failed: $cell" }
                $run = Run-Tool $exe @() "$cell-host-run"
                $counts = [regex]::Match($run.Text, '(?m)^RESULT cases=(\d+) failures=(\d+) lazy=(\d+) positives=(\d+) rejections=(\d+)\s*$')
                if (!$counts.Success -or [int]$counts.Groups[3].Value -ne $lazy) { throw "Host result missing: $cell" }
                if ([int]$counts.Groups[1].Value -ne ([int]$counts.Groups[4].Value + [int]$counts.Groups[5].Value)) { throw "Host case accounting mismatch: $cell" }
                $HostResults.Add([pscustomobject]@{
                    Cell=$cell; ExitCode=$run.Code; Cases=[int]$counts.Groups[1].Value; Failures=[int]$counts.Groups[2].Value
                    Positives=[int]$counts.Groups[4].Value; Rejections=[int]$counts.Groups[5].Value
                })
                if ($HostOnly) { continue }
                foreach ($source in @('fiber_port.c','fiber_port_boot.c')) {
                    $object = Join-Path $dir ($source -replace '\.c$','.o')
                    $arguments = @($profile.Cpu) + @('-mthumb','-mfloat-abi=hard','-std=c11','-ffreestanding','-fno-builtin','-fno-common','-Wall','-Wextra','-Werror',"-$opt",'-save-temps=obj','-DFIBER_PORT_BUILD_SELECTED=1',"-DFIBER_PORT_$($profile.Arch)=1", "-DFIBER_FPU_LAZY=$lazy",'-DFIBER_VALIDATE_ADDRESS_MAP_ON_SWITCH=1','-DFIBER_ALLOW_PERMISSIVE_ADDRESS_MAP_HOOKS=0',"-I$(Join-Path $Fixture $profile.Header)","-I$leaf","-I$Repo/fiber/port","-I$Repo/fiber","-I$Repo","-I$CmsisCore",'-c',(Join-Path $leaf $source),'-o',$object)
                    $compile = Run-Tool $ArmGcc $arguments "$cell-$source-arm"
                    if ($compile.Code -ne 0) { throw "ARM compilation failed: $cell/$source" }
                    $assembly = [IO.File]::ReadAllText(($object -replace '\.o$','.s'))
                    $checker = if ($source -eq 'fiber_port.c') { 'fiber_port_validate_scheduler_cpu_state' } else { 'fiber_port_validate_validation_cpu_state' }
                    $body = Assembly-Function $assembly $checker
                    Assert-Policy-Assembly $body
                    $isFpuOwner = ($source -eq 'fiber_port.c' -and $profile.Name -eq 'ARM_CM33F_NTZ') -or ($source -eq 'fiber_port_boot.c' -and $profile.Name -ne 'ARM_CM33F_NTZ')
                    if ($isFpuOwner) { Assert-Ready-Assembly (Assembly-Function $assembly 'fiber_port_fpu_require_ready') }
                    if ($source -eq 'fiber_port.c') {
                        Assert-Scheduler-Phase-Assembly $body
                        Assert-Scheduler-Phase-Assembly (Assembly-Function $assembly 'fiber_port_capture_scheduler_cpu_state')
                        $pendSv = Assembly-Function $assembly 'PendSV_Handler'
                        $null = Phase-Order $pendSv
                    }
                    [IO.File]::WriteAllText((Join-Path $dir "$source.policy-guard.s"), $body, [Text.Encoding]::ASCII)
                    $ArmResults.Add([pscustomobject]@{ Cell=$cell; Source=$source; ExitCode=$compile.Code; OwnedPolicyMaskVerified=$true; StartupLspactVerified=$isFpuOwner; SchedulerLspactVerified=($source -eq 'fiber_port.c'); PhaseOrderVerified=($source -eq 'fiber_port.c'); Object=$object })
                }
            }
        }
        if ($GuardGapBaseline) {
            $oldHeader = Join-Path $GuardGapBaseline "$($profile.Name)-O2-lazy1/extracted.h"
            $baselineArtifacts = Get-Content -Raw -LiteralPath (Join-Path $GuardGapBaseline 'artifacts.json') | ConvertFrom-Json
            $relative = "$($profile.Name)-O2-lazy1/extracted.h"
            $binding = @($baselineArtifacts | Where-Object { $_.Path.Replace('\','/') -ceq $relative })
            if ($binding.Count -ne 1 -or $binding[0].SHA256 -cne (Get-FileHash -LiteralPath $oldHeader -Algorithm SHA256).Hash) {
                throw 'Historical guard-gap extraction does not match its retained artifact hash'
            }
            $cell = "guardgap-$($profile.Name)-O2-lazy1"
            $dir = Join-Path $BuildRoot $cell
            $null = New-Item -ItemType Directory -Path $dir
            [IO.File]::WriteAllBytes((Join-Path $dir 'extracted.h'), [IO.File]::ReadAllBytes($oldHeader))
            $exe = Join-Path $dir 'host.exe'
            $compile = Run-Tool $HostGcc @('-std=c11','-O2','-Wall','-Wextra','-Werror','-DFIBER_FPU_LAZY=1',"-DVALIDATION_HAS_PSPLIM=$hasPsplim", "-I$dir",(Join-Path $Fixture 'fpccr_host.c'),'-o',$exe) "$cell-compile"
            if ($compile.Code -ne 0) { throw "Negative control compilation failed: $cell" }
            $run = Run-Tool $exe @() "$cell-run"
            $failedCases = @([regex]::Matches($run.Text, '(?m)^FAIL role=scheduler case=(\S+) observed=0 expected=69\s*$') | ForEach-Object { $_.Groups[1].Value })
            $expected = @('scheduler-entry-LSPACT-active','scheduler-exit-LSPACT-0-to-1','scheduler-captured-LSPACT-1-live-0','scheduler-captured-and-live-LSPACT-active','scheduler-history-does-not-excuse-LSPACT')
            $counts = [regex]::Match($run.Text, '(?m)^RESULT cases=(\d+) failures=(\d+) lazy=1 positives=(\d+) rejections=(\d+)\s*$')
            $detected = $run.Code -eq 1 -and $counts.Success -and [int]$counts.Groups[2].Value -eq 5 -and $failedCases.Count -eq 5 -and !(Compare-Object ($expected | Sort-Object) ($failedCases | Sort-Object))
            $NegativeControls.Add([pscustomobject]@{Cell=$cell;HistoricalHeader=$oldHeader;ExitCode=$run.Code;ExpectedFailures=5;ObservedFailures=if($counts.Success){[int]$counts.Groups[2].Value}else{$null};FailedCases=$failedCases;Detected=$detected})
            if (!$detected) { throw "Historical guard-gap negative control not detected exactly: $cell" }
        }
    }
    if (@($HostResults | Where-Object { $_.ExitCode -ne 0 -or $_.Failures -ne 0 }).Count -ne 0) { throw 'Host status/policy regressions failed; see per-cell logs' }
} catch { $failure = $_.Exception.Message }
finally {
    $inputsAfter = Hash-Inputs
    $drift = @($inputsBefore | Where-Object {
        $entry = $_
        $other = @($inputsAfter | Where-Object { $_.Path -eq $entry.Path })
        $other.Count -ne 1 -or $other[0].SHA256 -cne $entry.SHA256
    } | Select-Object -ExpandProperty Path)
    if ($drift.Count -ne 0) { $failure = "Input drift: $($drift -join ', ')" }
    Write-Json $inputsAfter 'inputs-after.json'
    Write-Json @($Commands.ToArray()) 'commands.json'
    Write-Json @($HostResults.ToArray()) 'host-results.json'
    Write-Json @($ArmResults.ToArray()) 'arm-results.json'
    Write-Json @($NegativeControls.ToArray()) 'negative-controls.json'
    Write-Json @($SourcePhases.ToArray()) 'source-phases.json'
    $summary = [pscustomobject]@{
        Passed=($null -eq $failure); Failure=$failure; HostOnly=[bool]$HostOnly
        Repo=$Repo; RepoHead=if (Get-Variable repoHead -ErrorAction SilentlyContinue) { $repoHead.Text.Trim() } else { $null }
        ReferencePin=$Pin; HostPrograms=$HostResults.Count
        HostCases=($HostResults | Measure-Object -Property Cases -Sum).Sum
        HostFailures=($HostResults | Measure-Object -Property Failures -Sum).Sum
        ControlledPositiveChecks=($HostResults | Measure-Object -Property Positives -Sum).Sum
        ControlledRejectionChecks=($HostResults | Measure-Object -Property Rejections -Sum).Sum
        HistoricalNegativeControls=$NegativeControls.Count
        HistoricalNegativeControlsDetected=@($NegativeControls | Where-Object Detected).Count
        SourceProfilesWithVerifiedPhaseOrder=$SourcePhases.Count
        ArmObjects=$ArmResults.Count; InputDrift=$drift
        Qualification='Host register models and current-source object/assembly probes only; no link, LTO closure, emulator or hardware qualification.'
    }
    Write-Json $summary 'summary.json'
    $hashes = @(Get-ChildItem -LiteralPath $BuildRoot -Recurse -File | ForEach-Object {
        [pscustomobject]@{ Path=$_.FullName.Substring($BuildRoot.Length + 1); SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
    })
    Write-Json $hashes 'artifacts.json'
}
Write-Output "Host programs=$($HostResults.Count), cases=$($summary.HostCases), failures=$($summary.HostFailures), positives=$($summary.ControlledPositiveChecks), rejections=$($summary.ControlledRejectionChecks); historical controls=$($summary.HistoricalNegativeControlsDetected)/$($NegativeControls.Count); ARM objects=$($ArmResults.Count); input drift=$($drift.Count)."
if ($failure) { throw $failure }
