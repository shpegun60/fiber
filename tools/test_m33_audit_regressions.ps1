param(
    [string]$ArmGcc = 'C:/ST/STM32CubeIDE_2.0.0/STM32CubeIDE/plugins/com.st.stm32cube.ide.mcu.externaltools.gnu-tools-for-stm32.14.3.rel1.win32_1.0.100.202602081740/tools/bin/arm-none-eabi-gcc.exe',
    [string]$CmsisCore,
    [string]$FreeRtosRoot,
    [string]$BuildRoot,
    [string]$QemuRoot = '/home/ruslan/.cache/fiber-qemu-control-owner-20261101',
    [string]$Python = 'python',
    [string]$BaselineRoot,
    [ValidateSet('all', 'vectors', 'links', 'attachment', 'codegen', 'guards')]
    [string]$Phase = 'all'
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$workspace = (Resolve-Path (Join-Path $repo '../../../..')).Path
if (!$CmsisCore) { $CmsisCore = (Resolve-Path (Join-Path $repo '../../../Drivers/CMSIS/Include')).Path }
if (!$FreeRtosRoot) { $FreeRtosRoot = Join-Path $workspace '_reference/FreeRTOS-Kernel' }
if (!$BuildRoot) { $BuildRoot = Join-Path $workspace '_artifacts/fiber/m33-audit-e1' }
$arguments = @('-B', (Join-Path $PSScriptRoot 'fixtures/m33_audit_regressions/audit.py'),
    '--repo', $repo, '--gcc', $ArmGcc, '--cmsis', $CmsisCore,
    '--reference', $FreeRtosRoot, '--out', $BuildRoot, '--qemu-root', $QemuRoot,
    '--phase', $Phase)
if ($BaselineRoot) { $arguments += @('--baseline', $BaselineRoot) }
& $Python @arguments
if ($LASTEXITCODE -ne 0) { throw "M33 audit regression gate failed ($LASTEXITCODE); retained under $BuildRoot" }
