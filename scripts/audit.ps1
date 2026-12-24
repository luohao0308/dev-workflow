[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetPath,

    [switch]$Strict,

    [switch]$Json,

    [string[]]$SharedPath,

    [string]$ReviewedGuardSha256,

    [switch]$Overview
)

$ErrorActionPreference = 'Stop'
$sourceRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$srcPath = Join-Path $sourceRoot 'src'

$pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
if (-not $pyCmd) { $pyCmd = Get-Command python -ErrorAction SilentlyContinue }
if (-not $pyCmd) { throw 'dev-workflow audit requires Python 3.10+.' }

$cliArgs = @('--target', $TargetPath)
if ($Strict) { $cliArgs += '--strict' }
if ($Overview) { $cliArgs += '--overview' }
if ($Json) { $cliArgs += '--json' }
foreach ($path in $SharedPath) { $cliArgs += @('--shared-path', $path) }
if ($PSBoundParameters.ContainsKey('ReviewedGuardSha256')) {
    $cliArgs += @('--reviewed-guard-sha256', $ReviewedGuardSha256)
}

$oldPyPath = $env:PYTHONPATH
$oldPyUtf8 = $env:PYTHONUTF8
$oldPyIoEnc = $env:PYTHONIOENCODING
$oldOutEnc = [Console]::OutputEncoding
$env:PYTHONPATH = if ($oldPyPath) { "$srcPath$([IO.Path]::PathSeparator)$oldPyPath" } else { $srcPath }
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$errFile = [IO.Path]::GetTempFileName()
try {
    & $pyCmd.Source -B -c "import sys; from pathlib import Path; from dev_workflow.installer import main_audit; raise SystemExit(main_audit(sys.argv[2:], dist_root=Path(sys.argv[1])))" $sourceRoot @cliArgs 2>$errFile
    $code = $LASTEXITCODE
    $errLines = @(Get-Content -LiteralPath $errFile -Encoding UTF8 -ErrorAction SilentlyContinue)
    if ($code -ne 0 -and $errLines.Count -gt 0) {
        throw ($errLines -join [Environment]::NewLine)
    }
    exit $code
} finally {
    $env:PYTHONPATH = $oldPyPath
    $env:PYTHONUTF8 = $oldPyUtf8
    $env:PYTHONIOENCODING = $oldPyIoEnc
    [Console]::OutputEncoding = $oldOutEnc
    if (Test-Path -LiteralPath $errFile) { Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue }
}
