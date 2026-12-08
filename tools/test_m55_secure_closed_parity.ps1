param(
    [string]$ArmGcc = $env:ARM_NONE_EABI_GCC,
    [string]$CmsisCore = $env:CMSIS_CORE_INCLUDE,
    [string]$FreeRtosRoot = $env:FREERTOS_KERNEL_REFERENCE,
    [string]$BuildRoot,
    [string]$Python = 'python',
    [switch]$DevelopmentInventoryOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (!$ArmGcc -or !(Test-Path -LiteralPath $ArmGcc -PathType Leaf)) { throw 'Supply existing -ArmGcc' }
if (!$CmsisCore) { $CmsisCore = Join-Path $repo '../../../Drivers/CMSIS/Include' }
if (!$FreeRtosRoot) { $FreeRtosRoot = Join-Path $repo '../../../../_reference/FreeRTOS-Kernel' }
$ArmGcc = (Resolve-Path -LiteralPath $ArmGcc).Path
$CmsisCore = (Resolve-Path -LiteralPath $CmsisCore).Path
$FreeRtosRoot = (Resolve-Path -LiteralPath $FreeRtosRoot).Path
if (!$BuildRoot) { $BuildRoot = [IO.Path]::GetTempPath() }
$out = Join-Path $BuildRoot ('c55s-closed-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $out
Write-Host "C55S closed-provider evidence: $out"
$arguments = @('-B', (Join-Path $PSScriptRoot 'fixtures/m55_secure_closed_parity/run.py'),
    '--repo', $repo, '--arm-gcc', $ArmGcc, '--cmsis', $CmsisCore,
    '--reference', $FreeRtosRoot, '--build', $out)
if ($DevelopmentInventoryOnly) { $arguments += '--development-inventory-only' }
& $Python @arguments
if ($LASTEXITCODE -ne 0) { throw "C55S closed-provider proof failed: $out" }
if ($DevelopmentInventoryOnly) {
    Write-Host "PARTIAL C55S inventory capture only; not closed parity: $out"
} else {
    Write-Host "PASS C55S whole-provider closed parity: $out"
}
