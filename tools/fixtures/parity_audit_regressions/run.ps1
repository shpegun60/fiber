param(
    [Parameter(Mandatory=$true)][string]$RepositoryRoot,
    [Parameter(Mandatory=$true)][string]$ArmGcc,
    [Parameter(Mandatory=$true)][string]$CmsisCore,
    [Parameter(Mandatory=$true)][string]$FreeRtosKernel,
    [Parameter(Mandatory=$true)][string]$BuildRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$RepoRoot = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$ArmGcc = (Resolve-Path -LiteralPath $ArmGcc).Path
$cmsis = (Resolve-Path -LiteralPath $CmsisCore).Path
$kernel = (Resolve-Path -LiteralPath $FreeRtosKernel).Path
if (-not [IO.Path]::IsPathRooted($BuildRoot) -or (Test-Path -LiteralPath $BuildRoot)) {
    throw 'BuildRoot must be an absent absolute directory'
}
$null = New-Item -ItemType Directory -Path $BuildRoot
$BuildRoot = (Resolve-Path -LiteralPath $BuildRoot).Path
$result = [ordered]@{Status='INCOMPLETE'; Scope='Classic object/codegen and input-admission regressions only';
    Execution='NOT_RUN'; GlobalMatrix='NOT_RUN'; Cases=@(); Commands=@()}
$inputs = [ordered]@{}
$commandIndex = 0
$bin = Split-Path -Parent $ArmGcc
$objdump = Join-Path $bin 'arm-none-eabi-objdump.exe'
$ExpectedFreeRtosCommit = 'a50edad08b29052631aa469d4df6e6ec7ff68878'
$parityPath = Join-Path $RepoRoot 'tools/freertos_asm_parity.ps1'
$matrixPath = Join-Path $RepoRoot 'tools/compile_matrix.ps1'

function Remember-Input {
    param([string]$Path)
    $path = (Resolve-Path -LiteralPath $Path).Path
    if (-not $inputs.Contains($path)) {
        $inputs[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    }
}

function Invoke-AuditTool {
    param([string]$Tool, [string[]]$Arguments)
    ++$script:commandIndex
    $log = Join-Path $BuildRoot ('command-{0:D4}.log' -f $script:commandIndex)
    $before = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $Tool @Arguments 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $before }
    [IO.File]::WriteAllLines($log, [string[]]$output)
    $result.Commands += [ordered]@{Index=$script:commandIndex;Tool=$Tool;Arguments=$Arguments;ExitCode=$code;Log=$log}
    if ($code -ne 0) { throw "Audit command $script:commandIndex failed ($code): $($output -join "`n")" }
    return ($output -join "`n")
}

function Read-AuditAst {
    param([string]$Path)
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw ($errors | Out-String) }
    return $ast
}

function Import-AuditFunctions {
    param([object]$Ast, [string[]]$Names)
    foreach ($name in $Names) {
        $definitions = @($Ast.EndBlock.Statements | Where-Object {
            $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
        })
        if ($definitions.Count -ne 1) { throw "Nonunique measured helper: $name" }
        # Define in the caller's script scope; never execute either main driver.
        Set-Item -Path "function:script:$name" -Value ([scriptblock]::Create($definitions[0].Body.Extent.Text.Trim('{}')))
    }
}

function Expect-AuditReject {
    param([string]$Name, [scriptblock]$Action, [string]$Prefix)
    $message = $null
    try { & $Action } catch { $message = $_.Exception.Message }
    if ($null -eq $message -or -not $message.StartsWith($Prefix, [StringComparison]::Ordinal)) {
        throw "Wrong rejection for ${Name}: $message"
    }
    $result.Cases += [ordered]@{Name=$Name;Outcome='REJECT';Diagnostic=$message}
}

try {
    foreach ($path in @($PSCommandPath, $ArmGcc, $objdump, $parityPath, $matrixPath,
            (Join-Path $RepoRoot 'tools/test_parity_audit_regressions.ps1'),
            (Join-Path $PSScriptRoot 'transfer.S'),
            (Join-Path $RepoRoot 'FREERTOS_ASM_PARITY.md'),
            (Join-Path $RepoRoot 'tools/fixtures/freertos_asm_parity/FreeRTOSConfig.h'))) {
        Remember-Input $path
    }
    foreach ($relative in @('tools/freertos_asm_parity.ps1', 'tools/compile_matrix.ps1',
            'tools/test_parity_audit_regressions.ps1', 'tools/fixtures/parity_audit_regressions/run.ps1',
            'tools/fixtures/parity_audit_regressions/transfer.S')) {
        $destination = Join-Path $BuildRoot ('source/' + $relative)
        $null = New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force
        Copy-Item -LiteralPath (Join-Path $RepoRoot $relative) -Destination $destination
    }
    $result.CompilerVersion = Invoke-AuditTool $ArmGcc @('--version')
    $result.GitVersion = Invoke-AuditTool git @('--version')
    $ast = Read-AuditAst $parityPath
    Import-AuditFunctions $ast @('Get-ExactGprTransferPattern', 'Get-DisassemblyFunctionBody',
        'Assert-OrderedPatterns', 'Assert-AbsentPatterns', 'Assert-MechanismParity',
        'Assert-Cm3Mechanisms', 'Assert-ReferenceIdentity', 'Write-CmsisMainHeader',
        'Add-BoundCallRelocationTargets')
    $pins = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$expectedReferenceFiles'
    })
    if ($pins.Count -ne 1) { throw 'Nonunique reference hash table' }
    . ([scriptblock]::Create($pins[0].Extent.Text))
    Assert-ReferenceIdentity -KernelRoot $kernel -ExpectedFiles $expectedReferenceFiles
    $result.Cases += [ordered]@{Name='live-reference-read-only';Outcome='PASS'}

    # Test exactly the real admission functions, with no compiler/main-driver dispatch.
    foreach ($scriptPath in @($matrixPath, $parityPath)) {
        $scriptAst = Read-AuditAst $scriptPath
        $test = if ($scriptPath -eq $matrixPath) { 'Test-CmsisCorePath' } else { 'Test-CmsisPath' }
        Import-AuditFunctions $scriptAst @($test, 'Find-CmsisCore')
        foreach ($case in @('missing', 'incomplete')) {
            $CmsisCore = Join-Path $BuildRoot "cmsis-$case"
            if ($case -eq 'incomplete' -and -not (Test-Path -LiteralPath $CmsisCore)) {
                $null = New-Item -ItemType Directory -Path $CmsisCore
            }
            Expect-AuditReject "$([IO.Path]::GetFileName($scriptPath))-$case" { Find-CmsisCore } `
                'Explicit CMSIS core path is missing required headers:'
        }
        $CmsisCore = $cmsis
        if ((Find-CmsisCore) -cne $cmsis) { throw 'Explicit valid CMSIS path changed' }
        $CmsisCore = '   '
        $discovered = Find-CmsisCore
        if (-not (& $test $discovered)) { throw 'Unspecified CMSIS discovery returned invalid headers' }
        $result.Cases += [ordered]@{Name="$([IO.Path]::GetFileName($scriptPath))-cmsis-valid-and-unspecified";
            Outcome='PASS';Explicit=$cmsis;Discovered=$discovered}
    }

    # One isolated checkout; retain every mutated version and never clean it up.
    $copy = Join-Path $BuildRoot 'reference-copy'
    $null = Invoke-AuditTool git @('-c', 'core.autocrlf=false', 'clone', '--no-hardlinks', '--', $kernel, $copy)
    $null = Invoke-AuditTool git @('-C', $copy, 'config', 'core.autocrlf', 'false')
    Assert-ReferenceIdentity -KernelRoot $copy -ExpectedFiles $expectedReferenceFiles
    $headerRelative = 'include/FreeRTOS.h'
    $headerPath = Join-Path $copy $headerRelative
    $original = [IO.File]::ReadAllBytes($headerPath)
    $changed = [byte[]]($original + [Text.Encoding]::ASCII.GetBytes("`n#error PARITY_AUDIT_CHANGED_HEADER`n"))
    [IO.File]::WriteAllBytes((Join-Path $BuildRoot 'changed-FreeRTOS.h'), $changed)
    [IO.File]::WriteAllText((Join-Path $copy '.git/info/attributes'), "$headerRelative filter=parity-audit`n", [Text.Encoding]::ASCII)
    $null = Invoke-AuditTool git @('-C', $copy, 'config', 'filter.parity-audit.clean', "git show HEAD:$headerRelative")
    foreach ($flag in @('assume-unchanged', 'skip-worktree')) {
        [IO.File]::WriteAllBytes($headerPath, $changed)
        $null = Invoke-AuditTool git @('-C', $copy, 'update-index', "--$flag", '--', $headerRelative)
        $status = Invoke-AuditTool git @('--no-optional-locks', '-C', $copy, 'status', '--porcelain=v1', '--untracked-files=all', '--ignored=matching')
        $filtered = Invoke-AuditTool git @('-C', $copy, 'hash-object', '--', $headerRelative)
        $pinned = Invoke-AuditTool git @('-C', $copy, 'rev-parse', "HEAD:$headerRelative")
        if ($status.Trim() -or $filtered.Trim() -cne $pinned.Trim()) { throw 'Filter/index control did not reproduce the old acceptance conditions' }
        Expect-AuditReject "clean-filter-$flag" { Assert-ReferenceIdentity $copy $expectedReferenceFiles } `
            "Pinned FreeRTOS tracked content drifted: $headerRelative"
        [IO.File]::WriteAllBytes($headerPath, $original)
        $null = Invoke-AuditTool git @('-C', $copy, 'update-index', "--no-$flag", '--', $headerRelative)
    }
    $null = Invoke-AuditTool git @('-C', $copy, 'config', '--unset', 'filter.parity-audit.clean')
    [IO.File]::WriteAllBytes((Join-Path $copy '.git/info/attributes'), [byte[]]@())
    $null = Invoke-AuditTool git @('-C', $copy, 'update-index', '--assume-unchanged', '--', $headerRelative)
    # The pinned .gitattributes may request CRLF even with core.autocrlf=false.
    # Start from the already admitted header, then generate each exact form.
    $lfText = [Text.Encoding]::UTF8.GetString($original).Replace("`r`n", "`n")
    if ($lfText.Contains("`r")) { throw 'Header fixture has non-CRLF CR bytes' }
    [IO.File]::WriteAllBytes($headerPath, [Text.Encoding]::UTF8.GetBytes($lfText))
    Assert-ReferenceIdentity -KernelRoot $copy -ExpectedFiles $expectedReferenceFiles
    $result.Cases += [ordered]@{Name='LF-header';Outcome='PASS'}
    $crlf = [Text.Encoding]::UTF8.GetBytes($lfText.Replace("`n", "`r`n"))
    [IO.File]::WriteAllBytes($headerPath, $crlf)
    Assert-ReferenceIdentity -KernelRoot $copy -ExpectedFiles $expectedReferenceFiles
    $result.Cases += [ordered]@{Name='whole-file-CRLF-header';Outcome='PASS'}
    $mixed = [Text.Encoding]::UTF8.GetBytes($lfText.Insert($lfText.IndexOf("`n"), "`r"))
    [IO.File]::WriteAllBytes($headerPath, $mixed)
    Expect-AuditReject 'mixed-newline-header' { Assert-ReferenceIdentity $copy $expectedReferenceFiles } `
        "Pinned FreeRTOS tracked content drifted: $headerRelative"
    [IO.File]::WriteAllBytes($headerPath, $original)
    $null = Invoke-AuditTool git @('-C', $copy, 'update-index', '--no-assume-unchanged', '--', $headerRelative)
    $binaryPaths = @((Invoke-AuditTool git @('-C', $copy, 'ls-tree', '-r', '--name-only', 'HEAD')) -split "`n" |
        Where-Object { $_.EndsWith('.png', [StringComparison]::Ordinal) })
    if ($binaryPaths.Count -ne 1) { throw 'Expected the pin to contain exactly one PNG binary control' }
    $binaryRelative = $binaryPaths[0].Trim()
    $binaryPath = Join-Path $copy $binaryRelative
    $binaryOriginal = [IO.File]::ReadAllBytes($binaryPath)
    $binaryChanged = New-Object IO.MemoryStream
    foreach ($value in $binaryOriginal) {
        if ($value -eq 10) { $binaryChanged.WriteByte(13) }
        $binaryChanged.WriteByte($value)
    }
    [IO.File]::WriteAllBytes($binaryPath, $binaryChanged.ToArray())
    $binaryChanged.Dispose()
    $null = Invoke-AuditTool git @('-C', $copy, 'update-index', '--assume-unchanged', '--', $binaryRelative)
    Expect-AuditReject 'binary-newline-bytes-preserved' { Assert-ReferenceIdentity $copy $expectedReferenceFiles } `
        "Pinned FreeRTOS tracked content drifted: $binaryRelative"
    [IO.File]::WriteAllBytes($binaryPath, $binaryOriginal)
    $null = Invoke-AuditTool git @('-C', $copy, 'update-index', '--no-assume-unchanged', '--', $binaryRelative)
    Assert-ReferenceIdentity -KernelRoot $copy -ExpectedFiles $expectedReferenceFiles

    # Git replacement headers retain the requested OID, not the payload's OID.
    # Exercise that real protocol only in this isolated checkout.
    $replacementLf = [Text.Encoding]::UTF8.GetBytes($lfText + "`n#error PARITY_AUDIT_REPLACEMENT_HEADER`n")
    $replacementPath = Join-Path $BuildRoot 'replacement-FreeRTOS-LF.h'
    [IO.File]::WriteAllBytes($replacementPath, $replacementLf)
    $originalId = (Invoke-AuditTool git @('--no-replace-objects', '-C', $copy,
        'rev-parse', "HEAD:$headerRelative")).Trim()
    $replacementId = (Invoke-AuditTool git @('-C', $copy, 'hash-object', '-w', '--no-filters', '--', $replacementPath)).Trim()
    if ($originalId -ceq $replacementId) { throw 'Replacement fixture did not change the blob' }
    $null = Invoke-AuditTool git @('-C', $copy, 'replace', $originalId, $replacementId)
    $replacementCrLf = [Text.Encoding]::UTF8.GetBytes(
        [Text.Encoding]::UTF8.GetString($replacementLf).Replace("`n", "`r`n"))
    [IO.File]::WriteAllBytes((Join-Path $BuildRoot 'replacement-FreeRTOS-CRLF.h'), $replacementCrLf)
    foreach ($flag in @('assume-unchanged', 'skip-worktree')) {
        [IO.File]::WriteAllBytes($headerPath, $replacementCrLf)
        $null = Invoke-AuditTool git @('-C', $copy, 'update-index', "--$flag", '--', $headerRelative)
        $status = Invoke-AuditTool git @('--no-optional-locks', '-C', $copy,
            'status', '--porcelain=v1', '--untracked-files=all', '--ignored=matching')
        if ($status.Trim()) { throw 'Replacement/index control did not hide the changed worktree' }
        Expect-AuditReject "replacement-object-$flag" { Assert-ReferenceIdentity $copy $expectedReferenceFiles } `
            "Pinned FreeRTOS tracked content drifted: $headerRelative"
        [IO.File]::WriteAllBytes($headerPath, $original)
        $null = Invoke-AuditTool git @('-C', $copy, 'update-index', "--no-$flag", '--', $headerRelative)
    }
    Assert-ReferenceIdentity -KernelRoot $copy -ExpectedFiles $expectedReferenceFiles
    $result.Cases += [ordered]@{Name='replacement-object-original-worktree';Outcome='PASS'}

    $readers = @($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Read-ParityPinnedBlob'
    }, $true))
    if ($readers.Count -ne 1) { throw 'Nonunique measured pinned blob reader' }
    [IO.File]::WriteAllText((Join-Path $BuildRoot 'Read-ParityPinnedBlob.measured.ps1'), $readers[0].Extent.Text)
    . ([scriptblock]::Create($readers[0].Extent.Text))
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = (Get-Command git -CommandType Application -ErrorAction Stop).Source
    $start.WorkingDirectory = $copy
    # Deliberately enable replacements here to test byte authentication separately
    # from the production reader process's --no-replace-objects protection.
    $start.Arguments = '--no-optional-locks cat-file --batch'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $blobProcess = New-Object Diagnostics.Process
    $blobProcess.StartInfo = $start
    $blobStarted = $false
    ++$script:commandIndex
    $batchRecord = [ordered]@{Index=$script:commandIndex;Tool=$start.FileName;
        Arguments=@('--no-optional-locks','cat-file','--batch');Input=@($originalId);
        WorkingDirectory=$copy;RequestedOid=$originalId;ReplacementOid=$replacementId;ExitCode=$null}
    try {
        $null = $blobProcess.Start()
        $blobStarted = $true
        $blobError = $blobProcess.StandardError.ReadToEndAsync()
        $blobStream = $blobProcess.StandardOutput.BaseStream
        $diagnostic = $null
        $payload = $null
        try { $payload = Read-ParityPinnedBlob $originalId } catch { $diagnostic = $_.Exception.Message }
        $expectedDiagnostic = "Pinned FreeRTOS blob identity mismatch: expected $originalId, got $replacementId"
        if ($null -eq $diagnostic) {
            if ([Convert]::ToBase64String($payload) -cne [Convert]::ToBase64String($replacementLf)) {
                throw 'Replacement batch control did not return the known changed bytes'
            }
            $result.Cases += [ordered]@{Name='replacement-batch-payload-authentication';Outcome='FAIL';
                RequestedOid=$originalId;ReturnedPayloadOid=$replacementId;Diagnostic='Unverified replacement payload accepted'}
            throw 'Pinned blob reader accepted a replacement payload under the original OID'
        }
        if ($diagnostic -cne $expectedDiagnostic) { throw "Wrong replacement payload rejection: $diagnostic" }
        $result.Cases += [ordered]@{Name='replacement-batch-payload-authentication';Outcome='REJECT';Diagnostic=$diagnostic}
        $batchRecord.Input += $replacementId
        $payload = Read-ParityPinnedBlob $replacementId
        if ([Convert]::ToBase64String($payload) -cne [Convert]::ToBase64String($replacementLf)) {
            throw 'Matching replacement OID did not return its exact payload'
        }
        $result.Cases += [ordered]@{Name='replacement-batch-matching-oid';Outcome='PASS'}
    } finally {
        try {
            if ($blobStarted) {
                $blobProcess.StandardInput.Close()
                if (-not $blobProcess.WaitForExit(10000)) { $blobProcess.Kill(); $blobProcess.WaitForExit() }
                $batchRecord.ExitCode = $blobProcess.ExitCode
                $batchRecord.StandardError = $blobError.Result
            }
        } finally { $blobProcess.Dispose() }
        $result.Commands += $batchRecord
    }
    if ($batchRecord.ExitCode -ne 0 -or $batchRecord.StandardError) { throw 'Replacement batch command failed' }

    # Each tuple is an existing classic transfer contract, not a relaxed oracle.
    $contracts = @(
        @('ldmia',0,0x0ff0,$true), @('ldmia',0,0x4ff0,$true),
        @('stmdb',0,0x0ff0,$true), @('stmdb',0,0x4ff0,$true),
        @('ldmia',0,0x00f0,$true),
        @('ldmia',0,0x00f8,$true), @('stmia',0,0x00f0,$true),
        @('stmia',0,0x00f8,$true), @('ldmia',2,0x0ff0,$true),
        @('stmia',0,0x0ff0,$false), @('ldmdb',1,0x0ff1,$true),
        @('ldmdb',1,0x4ff8,$true), @('stmia',1,0x4ff8,$true),
        @('ldmia',0,0x0ff0,$false), @('stmia',1,0x0ff1,$true),
        @('stmia',0,0x0ff0,$true), @('stmia',3,0x4ff4,$true),
        @('stmia',3,0x0ff1,$true))
    $controls = Join-Path $BuildRoot 'assembled-controls'
    $null = New-Item -ItemType Directory -Path $controls
    $controlCount = 0
    foreach ($optimization in @('-O2', '-Os')) {
        for ($index = 0; $index -lt $contracts.Count; ++$index) {
            $contract = $contracts[$index]
            $pattern = Get-ExactGprTransferPattern @contract
            foreach ($kind in @('valid', 'missing-register', 'wrong-base', 'wrong-writeback', 'wrong-opcode')) {
                $opcode, $base, $mask, $writeback = $contract
                switch ($kind) {
                    'missing-register' {
                        $lowest = $mask -band (-$mask)
                        $mask = $mask -bxor $lowest
                        if ($mask -eq 0) { $mask = $lowest -shl 1 }
                    }
                    'wrong-base' { $base = @(0..3 | Where-Object { $_ -ne $base -and ($mask -band (1 -shl $_)) -eq 0 })[0] }
                    'wrong-writeback' { $writeback = -not $writeback }
                    'wrong-opcode' { $opcode = if ($opcode.StartsWith('ldm')) { $opcode.Replace('ldm','stm') } else { $opcode.Replace('stm','ldm') } }
                }
                $list = @(0..15 | Where-Object { ($mask -band (1 -shl $_)) -ne 0 } | ForEach-Object { "r$_" }) -join ', '
                $bang = if ($writeback) { '!' } else { '' }
                $instruction = "$opcode.w r$base$bang, {$list}"
                $object = Join-Path $controls ("{0}-{1:D2}-{2}.o" -f $optimization.Substring(1), $index, $kind)
                $null = Invoke-AuditTool $ArmGcc @('-mcpu=cortex-m4', '-mthumb', $optimization,
                    "-DAUDIT_TRANSFER=$instruction", '-c', (Join-Path $PSScriptRoot 'transfer.S'), '-o', $object)
                $disassembly = Invoke-AuditTool $objdump @('-dr', $object)
                [IO.File]::WriteAllText(($object + '.dis'), $disassembly)
                $actualPattern = Get-ExactGprTransferPattern $opcode $base $mask $writeback
                Assert-OrderedPatterns $disassembly @($actualPattern) 'assembled-control-shape'
                if ($kind -eq 'valid') {
                    Assert-OrderedPatterns $disassembly @($pattern) 'assembled-valid'
                    $result.Cases += [ordered]@{Name="$optimization-$index-$kind";Outcome='PASS';Instruction=$instruction;Pattern=$pattern}
                } else {
                    Expect-AuditReject "$optimization-$index-$kind" { Assert-OrderedPatterns $disassembly @($pattern) 'assembled-invalid' } `
                        'assembled-invalid lost ordered generated instruction:'
                }
                ++$controlCount
            }
        }
    }
    $result.AssembledObjects = $controlCount
    $result.SingleRegisterThumb1 = 'Real CM0 first-restore positive below; forcing wide LDM with one register canonicalizes to LDR and is not an LDM control'

    # Compile real native/reference owners, then execute the unchanged measured
    # classic mechanism statements (not the global driver's other profiles).
    $manifests = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$ports' -and
            $_.Operator -eq [Management.Automation.Language.TokenKind]::Equals
    })
    if ($manifests.Count -ne 1) { throw 'Nonunique production port manifest' }
    . ([scriptblock]::Create($manifests[0].Extent.Text))
    $names = @('ARM_CM0','ARM_CM0PLUS','ARM_CM0_MPU','ARM_CM3','ARM_CM4','ARM_CM7_R0P1','ARM_CM3_MPU','ARM_CM4_MPU')
    $selected = @($ports | Where-Object { $names -ccontains $_.Name })
    if ($selected.Count -ne $names.Count) { throw 'Incomplete classic owner selection' }
    $ledger = Get-Content -LiteralPath (Join-Path $RepoRoot 'FREERTOS_ASM_PARITY.md') -Raw
    $configDir = Join-Path $RepoRoot 'tools/fixtures/freertos_asm_parity'
    foreach ($optimization in @('-O2', '-Os')) {
        $compiled = @{}
        foreach ($port in $selected) {
            $directory = Join-Path $BuildRoot ($optimization.Substring(1) + '/' + $port.Name)
            $null = New-Item -ItemType Directory -Path $directory -Force
            Write-CmsisMainHeader $directory $port.CoreHeader $port.Vtor $port.Mpu $port.Fpu $port.Fpu $port.Dsp
            $profile = Join-Path $RepoRoot $port.ProfileDir
            $referenceDir = Join-Path $kernel $port.ReferenceDir
            $fiberSource = Join-Path $profile $port.FiberSource
            $referenceSource = Join-Path $referenceDir $port.ReferenceSource
            Remember-Input $fiberSource
            Remember-Input $referenceSource
            foreach ($root in @($profile, $referenceDir, $cmsis, (Join-Path $kernel 'include'),
                    (Join-Path $RepoRoot 'fiber/port'), (Join-Path $RepoRoot 'fiber'), (Join-Path $RepoRoot 'context'))) {
                foreach ($header in @(Get-ChildItem -LiteralPath $root -File -Filter '*.h')) { Remember-Input $header.FullName }
            }
            Remember-Input (Join-Path $RepoRoot 'mcu_core.h')
            Remember-Input (Join-Path $RepoRoot 'basic_types.h')
            $fiberObject = Join-Path $directory 'fiber-port.o'
            $referenceObject = Join-Path $directory 'freertos-port.o'
            $baseFlags = @($port.CpuArgs) + @('-mthumb','-std=gnu11',$optimization,'-g0',
                '-ffreestanding','-fno-builtin','-fno-common','-ffunction-sections','-fdata-sections')
            $fiberFlags = $baseFlags + @('-Wall','-Wextra','-Wundef','-Werror=undef',
                '-Werror=implicit-function-declaration','-Werror=return-type') + @($port.FiberDefines) +
                @("-I$directory","-I$profile","-I$(Join-Path $RepoRoot 'fiber/port')", "-I$(Join-Path $RepoRoot 'fiber')",
                    "-I$RepoRoot", "-I$cmsis", '-MMD','-MF', ($fiberObject+'.d'), '-c',$fiberSource,'-o',$fiberObject)
            $referenceFlags = $baseFlags + @($port.ReferenceDefines) + @("-I$configDir", "-I$(Join-Path $kernel 'include')",
                "-I$referenceDir", '-MMD','-MF', ($referenceObject+'.d'), '-c',$referenceSource,'-o',$referenceObject)
            $null = Invoke-AuditTool $ArmGcc $fiberFlags
            $null = Invoke-AuditTool $ArmGcc $referenceFlags
            $fiberDisassembly = Invoke-AuditTool $objdump @('-dr', $fiberObject)
            $fiberDisassembly = Add-BoundCallRelocationTargets $fiberDisassembly
            $referenceDisassembly = Invoke-AuditTool $objdump @('-dr', $referenceObject)
            $referenceDisassembly = Add-BoundCallRelocationTargets $referenceDisassembly
            [IO.File]::WriteAllText(($fiberObject+'.dis'), $fiberDisassembly)
            [IO.File]::WriteAllText(($referenceObject+'.dis'), $referenceDisassembly)
            $compiled[$port.Name] = [pscustomobject]@{FiberPath=$fiberObject;Fiber=$fiberDisassembly;
                ReferencePath=$referenceObject;Reference=$referenceDisassembly}
        }
        Assert-Cm3Mechanisms -Pair $compiled['ARM_CM3'] -Ledger $ledger
        foreach ($variable in @('$armv6Port', '$floatingPort', '$mpuPort')) {
            $loops = @($ast.FindAll({param($node)
                $node -is [Management.Automation.Language.ForEachStatementAst] -and $node.Variable.Extent.Text -ceq $variable
            }, $true))
            if ($loops.Count -ne 1) { throw "Nonunique measured classic loop: $variable" }
            [IO.File]::WriteAllText((Join-Path $BuildRoot ($optimization.Substring(1)+'-'+$variable.Substring(1)+'.measured.ps1')), $loops[0].Extent.Text)
            . ([scriptblock]::Create($loops[0].Extent.Text))
        }
        $pair = $compiled['ARM_CM0_MPU']
        $cm0MpuChecks = @($ast.FindAll({param($node)
            $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Assert-MechanismParity' -and
                @($node.CommandElements | Where-Object { $_.Extent.Text -ceq '"ARM_CM0_MPU"' }).Count -ne 0
        }, $true))
        if ($cm0MpuChecks.Count -ne 12) { throw 'CM0 MPU mechanism inventory changed' }
        foreach ($check in $cm0MpuChecks) { . ([scriptblock]::Create($check.Extent.Text)) }
        $result.Cases += [ordered]@{Name="$optimization-real-classic-owner-mechanisms";Outcome='PASS';Profiles=$names;Objects=16;Mechanisms=33}
    }
    foreach ($path in $inputs.Keys) {
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $inputs[$path]) { throw "Audit input drifted: $path" }
    }
    $result.Status = 'PASS'
    $result.RealOwnerObjects = 32
    $result.RealOwnerMechanisms = 66
} catch {
    $result.Status = 'FAIL'
    $result.Error = $_.Exception.Message
    throw
} finally {
    $result.Inputs = $inputs
    $result.CommandCount = $script:commandIndex
    $result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $BuildRoot 'results.json') -Encoding UTF8
    Get-ChildItem -LiteralPath $BuildRoot -Recurse -File | Where-Object { $_.FullName -notlike "$BuildRoot\reference-copy\*" -and $_.Name -ne 'sha256.csv' } |
        Get-FileHash -Algorithm SHA256 | Select-Object Path, Hash |
        Export-Csv -LiteralPath (Join-Path $BuildRoot 'sha256.csv') -NoTypeInformation -Encoding ASCII
}
Write-Host "PASS parity audit regressions: $BuildRoot/results.json"
