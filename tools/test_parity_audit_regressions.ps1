param(
    [Parameter(Mandatory=$true)][string]$ArmGcc,
    [Parameter(Mandatory=$true)][string]$CmsisCore,
    [string]$FreeRtosKernel = $env:FREERTOS_KERNEL_REFERENCE,
    [Parameter(Mandatory=$true)][string]$BuildRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($FreeRtosKernel)) {
    $FreeRtosKernel = Join-Path $repo '../../../../_reference/FreeRTOS-Kernel'
}
& (Join-Path $PSScriptRoot 'fixtures/parity_audit_regressions/run.ps1') `
    -RepositoryRoot $repo -ArmGcc $ArmGcc -CmsisCore $CmsisCore `
    -FreeRtosKernel $FreeRtosKernel -BuildRoot $BuildRoot
