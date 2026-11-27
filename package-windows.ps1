param(
    [Parameter()]
    [ValidatePattern('^https://')]
    [string] $DownloadUrl = 'https://github.com/myk02/LottsLab/releases/latest'
)

$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
$cargoToml = Get-Content -Raw -LiteralPath (Join-Path $projectRoot 'Cargo.toml')
$versionMatch = [regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"')
if (-not $versionMatch.Success) { throw 'Could not read the app version from Cargo.toml.' }
$version = $versionMatch.Groups[1].Value

$vsDevCmd = $null
foreach ($candidate in @(
    (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'),
    (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\Installer\vswhere.exe')
)) {
    if (Test-Path -LiteralPath $candidate) {
        $installPath = & $candidate -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($LASTEXITCODE -eq 0 -and $installPath) {
            $probe = Join-Path $installPath 'Common7\Tools\VsDevCmd.bat'
            if (Test-Path -LiteralPath $probe) { $vsDevCmd = $probe; break }
        }
    }
}
if (-not $vsDevCmd) {
    foreach ($root in @('C:\VSBuildTools', 'C:\BuildTools')) {
        $probe = Join-Path $root 'Common7\Tools\VsDevCmd.bat'
        if (Test-Path -LiteralPath $probe) { $vsDevCmd = $probe; break }
    }
}
if (-not $vsDevCmd) { throw 'Visual Studio Build Tools with the Desktop development with C++ workload are required.' }

$iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    foreach ($candidate in @(
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')
    )) {
        if (Test-Path -LiteralPath $candidate) { $iscc = $candidate; break }
    }
}
if (-not $iscc) { throw 'Inno Setup 6 is required to build the Windows installer.' }

$env:LOTTS_LABS_DOWNLOAD_URL = $DownloadUrl
$staticCrtFlag = '-C target-feature=+crt-static'
$env:RUSTFLAGS = if ([string]::IsNullOrWhiteSpace($env:RUSTFLAGS)) { $staticCrtFlag } else { "$($env:RUSTFLAGS) $staticCrtFlag" }
$cmdPath = Join-Path $env:TEMP ("lotts-labs-package-{0}.cmd" -f $PID)
$cmdLines = @(
    '@echo off',
    "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 -no_logo",
    'if errorlevel 1 exit /b %errorlevel%',
    "cd /d `"$projectRoot`"",
    'cargo build --locked --release',
    'exit /b %errorlevel%'
)
Set-Content -LiteralPath $cmdPath -Value $cmdLines -Encoding ASCII
try {
    & $env:ComSpec /d /c $cmdPath
    if ($LASTEXITCODE -ne 0) { throw "Release build failed with exit code $LASTEXITCODE." }
} finally {
    Remove-Item -LiteralPath $cmdPath -Force -ErrorAction SilentlyContinue
}

$iss = Join-Path $projectRoot 'LottsLabsSetup.iss'
& $iscc "/DAppVersion=$version" "/DDownloadUrl=$DownloadUrl" $iss
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE." }
Write-Output (Join-Path $projectRoot "dist\LottsLabsSetup-$version-x64.exe")
