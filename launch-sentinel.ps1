param([switch] $Compact)

$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
$buildRoot = Join-Path $projectRoot 'target'
$releaseExe = Join-Path $buildRoot 'release\lotts-labs.exe'
$logRoot = Join-Path $env:LOCALAPPDATA 'Sentinel'
$logPath = Join-Path $logRoot 'launcher-build.log'

function Show-LauncherError([string] $message) {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        [System.Windows.Forms.MessageBox]::Show($message, 'Lotts Labs could not update', 'OK', 'Warning') | Out-Null
    } catch {
        Write-Error $message
    }
}

function Find-VsDevCmd {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $vsInstall = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($LASTEXITCODE -eq 0 -and $vsInstall) {
            $candidate = Join-Path $vsInstall 'Common7\Tools\VsDevCmd.bat'
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    foreach ($rootDir in @('C:\Program', 'C:\VSBuildTools', 'C:\BuildTools')) {
        $candidate = Join-Path $rootDir 'Common7\Tools\VsDevCmd.bat'
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

try {
    New-Item -ItemType Directory -Path $logRoot -Force | Out-Null

    $needsBuild = -not (Test-Path -LiteralPath $releaseExe)
    if (-not $needsBuild) {
        $exeTime = (Get-Item -LiteralPath $releaseExe).LastWriteTimeUtc
        $inputs = @(
            (Join-Path $projectRoot 'Cargo.toml'),
            (Join-Path $projectRoot 'Cargo.lock')
        ) + @(Get-ChildItem -Path (Join-Path $projectRoot 'src') -File -Recurse | Select-Object -ExpandProperty FullName)
        foreach ($inputPath in $inputs) {
            if ((Test-Path -LiteralPath $inputPath) -and ((Get-Item -LiteralPath $inputPath).LastWriteTimeUtc -gt $exeTime)) {
                $needsBuild = $true
                break
            }
        }
    }

    if ($needsBuild) {
        if (-not (Test-Path -LiteralPath $cargo)) {
            $cargoCommand = Get-Command cargo.exe -ErrorAction SilentlyContinue
            if ($null -eq $cargoCommand) { throw 'Cargo was not found. Install the Rust toolchain, then click the Lotts Labs shortcut again.' }
            $cargo = $cargoCommand.Source
        }

        $devCmd = Find-VsDevCmd
        $cmdFile = Join-Path $env:TEMP ("sentinel-build-{0}.cmd" -f $PID)
        $cargoQuoted = '"' + $cargo + '"'
        $lines = @('@echo off', "cd /d `"$projectRoot`"")
        if ($devCmd) {
            $lines += "call `"$devCmd`" -arch=x64 -host_arch=x64 >nul"
            $lines += 'if errorlevel 1 exit /b %errorlevel%'
        }
        $lines += "$cargoQuoted build --offline --release"
        $lines += 'exit /b %errorlevel%'
        Set-Content -LiteralPath $cmdFile -Value $lines -Encoding ASCII
        "[$(Get-Date -Format o)] Building latest Lotts Labs source from $projectRoot" | Set-Content -LiteralPath $logPath -Encoding utf8
        $buildOutput = & $env:ComSpec /d /c $cmdFile 2>&1
        $buildExitCode = $LASTEXITCODE
        $buildOutput | Add-Content -LiteralPath $logPath -Encoding utf8
        Remove-Item -LiteralPath $cmdFile -Force -ErrorAction SilentlyContinue
        if ($buildExitCode -ne 0) {
            $tail = ($buildOutput | Select-Object -Last 30) -join [Environment]::NewLine
            if ($tail -match 'link\.exe.*not found|MSVC linker') {
                $tail += "`r`n`r`nInstall Visual Studio Build Tools with the Desktop development with C++ workload, then retry. Lotts Labs will not silently open the outdated executable."
            }
            Show-LauncherError $tail
            exit $buildExitCode
        }
    } else {
        "[$(Get-Date -Format o)] Release binary is up to date; skipping rebuild" | Set-Content -LiteralPath $logPath -Encoding utf8
    }

    if (-not (Test-Path -LiteralPath $releaseExe)) { throw "Cargo completed without creating $releaseExe" }
    $cargoToml = Get-Content -Raw -LiteralPath (Join-Path $projectRoot 'Cargo.toml')
    $versionMatch = [regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"')
    $version = if ($versionMatch.Success) { $versionMatch.Groups[1].Value } else { 'unknown' }
    $hash = (Get-FileHash -LiteralPath $releaseExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $runFolder = Join-Path (Join-Path $projectRoot 'target\sentinel-runs') ("v{0}-{1}" -f $version, $hash.Substring(0, 16))
    New-Item -ItemType Directory -Path $runFolder -Force | Out-Null
    $runExe = Join-Path $runFolder 'lotts-labs.exe'
    if (-not (Test-Path -LiteralPath $runExe)) { Copy-Item -LiteralPath $releaseExe -Destination $runExe }

    $sameBuild = Get-Process -Name lotts-labs -ErrorAction SilentlyContinue | Where-Object {
        try { $_.Path -and ([IO.Path]::GetFullPath($_.Path) -ieq [IO.Path]::GetFullPath($runExe)) } catch { $false }
    } | Select-Object -First 1
    if ($sameBuild) {
        $shell = New-Object -ComObject WScript.Shell
        [void]$shell.AppActivate('Lotts Labs')
        exit 0
    }

    Get-Process -Name lotts-labs -ErrorAction SilentlyContinue | ForEach-Object {
        try { Stop-Process -Id $_.Id -Force -ErrorAction Stop } catch { }
    }
    Start-Sleep -Milliseconds 250
    if ($Compact) {
        Start-Process -FilePath $runExe -ArgumentList '--compact' -WorkingDirectory $projectRoot
    } else {
        Start-Process -FilePath $runExe -WorkingDirectory $projectRoot
    }
    "[$(Get-Date -Format o)] Started Lotts Labs v$version ($hash)" | Add-Content -LiteralPath $logPath -Encoding utf8
} catch {
    $message = "Lotts Labs could not start the latest source build.`r`n`r`n$($_.Exception.Message)`r`n`r`nDetails: $logPath"
    Show-LauncherError $message
    exit 1
}
