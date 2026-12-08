param(
    [Parameter(Mandatory=$true)][string]$ArmGcc,
    [string]$CmsisCore,
    [string]$BuildRoot,
    [string]$Python = 'python',
    [string]$PythonModules = $env:FIBER_CLASSIC_AUDIT_PYTHONPATH
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (!$CmsisCore) { $CmsisCore = Join-Path $repo '../../../Drivers/CMSIS/Include' }
if (!$BuildRoot) { $BuildRoot = Join-Path $repo '_artifacts/fiber/classic-fixes-e1' }
if (Test-Path -LiteralPath $BuildRoot) { throw 'Use a fresh evidence directory' }
$oldPythonPath = $env:PYTHONPATH
try {
    if ($PythonModules) {
        $modules = (Resolve-Path -LiteralPath $PythonModules).Path
        $env:PYTHONPATH = $modules + [IO.Path]::PathSeparator + $oldPythonPath
    }
    & $Python -B (Join-Path $PSScriptRoot 'fixtures/classic_audit_regressions/run.py') `
        --repo $repo --gcc (Resolve-Path -LiteralPath $ArmGcc).Path `
        --cmsis (Resolve-Path -LiteralPath $CmsisCore).Path --build-root $BuildRoot
    if ($LASTEXITCODE -ne 0) { throw "Focused regressions failed; preserve $BuildRoot" }
    $receipt = Get-Content -LiteralPath (Join-Path $BuildRoot 'results.json') -Raw | ConvertFrom-Json
    if ($receipt.Verdict -cne 'FOCUSED-OFFLINE-PASS' -or $receipt.Rows.Count -ne 20 -or
            $receipt.MutationControls.Count -ne 2 -or $receipt.Hardware -cne 'NOT_RUN' -or
            $receipt.NestedIrqExecution -cne 'NOT_RUN') { throw 'Incomplete focused regression receipt' }
} finally {
    $env:PYTHONPATH = $oldPythonPath
}
