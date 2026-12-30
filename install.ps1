# Windows installer. Downloads the ready-made program and sets up iitg-connect / iitg-stop /
# iitg-update / iitg-status. Run it again to update.
#
#   irm https://raw.githubusercontent.com/ABHILESH1412/iitg-connect/main/install.ps1 | iex
#
# $env:BIN_DIR   where to install (default %LOCALAPPDATA%\Programs\iitg-connect)
# $env:IITG_URL  where to download from (default: the latest GitHub release)

# In a script block, so that running it with iex leaves the settings of the terminal alone.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue' # the progress bar makes downloads very slow
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $binDir = if ($env:BIN_DIR) { $env:BIN_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\iitg-connect' }
    $url = if ($env:IITG_URL) { $env:IITG_URL } else { 'https://github.com/ABHILESH1412/iitg-connect/releases/latest/download' }
    $exe = Join-Path $binDir 'iitg-connect.exe'
    $new = Join-Path $binDir 'iitg-connect.new.exe'

    Write-Host 'Downloading iitg-connect for Windows...'
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    Invoke-WebRequest "$url/iitg-connect-windows-x86_64.exe" -OutFile $new -UseBasicParsing
    $version = & $new --version
    if ($LASTEXITCODE -ne 0) { throw 'The downloaded program does not run on this computer.' }

    # Updating: Windows cannot replace a program while it is running.
    $wasRunning = (Test-Path $exe) -and [bool]((& $exe status) -match '^Running')
    if ($wasRunning) { & $exe stop }
    Move-Item $new $exe -Force

    # Small launchers so the other commands work from cmd and PowerShell alike.
    foreach ($cmd in 'stop', 'update', 'status') {
        Set-Content -Path (Join-Path $binDir "iitg-$cmd.cmd") -Value "@`"%~dp0iitg-connect.exe`" $cmd %*" -Encoding Ascii
    }

    # For new terminals, and for this one.
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $binDir) {
        $newPath = if ($userPath) { "$($userPath.TrimEnd(';'));$binDir" } else { $binDir }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    }
    if (($env:Path -split ';') -notcontains $binDir) { $env:Path += ";$binDir" }

    Write-Host "Installed $version in $binDir" -ForegroundColor Green
    if ($wasRunning) { & $exe connect } else { Write-Host 'Done! Type iitg-connect to get online.' }
}
