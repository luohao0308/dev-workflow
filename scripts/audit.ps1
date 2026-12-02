[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetPath,

    [switch]$Strict,

    [switch]$Json
)

$ErrorActionPreference = 'Stop'
$sourceRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$srcPath = Join-Path $sourceRoot 'src'

$pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
if (-not $pyCmd) { $pyCmd = Get-Command python -ErrorAction SilentlyContinue }
if (-not $pyCmd) { throw 'dev-workflow audit requires Python 3.10+.' }

$cliArgs = @('--target', $TargetPath)
if ($Strict) { $cliArgs += '--strict' }
if ($Json) { $cliArgs += '--json' }

$oldPyPath = $env:PYTHONPATH
$env:PYTHONPATH = if ($oldPyPath) { "$srcPath$([IO.Path]::PathSeparator)$oldPyPath" } else { $srcPath }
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
    if (Test-Path -LiteralPath $errFile) { Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue }
}
