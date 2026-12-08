param(
    [Parameter(Mandatory=$true)][string]$ArmGcc,
    [Parameter(Mandatory=$true)][string]$CmsisCore,
    [Parameter(Mandatory=$true)][string]$Python,
    [Parameter(Mandatory=$true)][string]$BuildRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = Split-Path $PSScriptRoot -Parent
foreach ($path in @($ArmGcc, $Python)) {
    if (-not [IO.Path]::IsPathRooted($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Supply an explicit existing absolute tool path: $path"
    }
}
if (-not [IO.Path]::IsPathRooted($CmsisCore) -or -not (Test-Path -LiteralPath $CmsisCore -PathType Container)) {
    throw 'Supply an explicit existing absolute CMSIS include directory.'
}
if (-not [IO.Path]::IsPathRooted($BuildRoot) -or (Test-Path -LiteralPath $BuildRoot)) {
    throw 'BuildRoot must be an absent absolute durable output directory.'
}
& $Python -B (Join-Path $PSScriptRoot 'fixtures/fiber_public_auto/run.py') `
    --repo $repo --arm $ArmGcc --cmsis $CmsisCore --build $BuildRoot
if ($LASTEXITCODE -ne 0) { throw "Fiber public automatic-selection gate failed: $BuildRoot" }
Write-Output "PASS fiber public automatic selection: $BuildRoot/results.json"
