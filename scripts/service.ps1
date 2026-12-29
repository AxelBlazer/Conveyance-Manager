<#
.SYNOPSIS
  Conveyance Manager Windows admin tasks — single entry point.

.PARAMETER Action
  Start     Foreground run. Decrypts DPAPI passphrases (certs\*.dpapi.xml,
            only this Windows user on this PC can decrypt them) into
            TLS_PASSPHRASE / CONVEYANCE_BACKUP_PASSPHRASE and runs node.
            HOST defaults to 0.0.0.0 (LAN, HTTPS); override with $env:HOST.
            Keep a paper copy of the backup passphrase: DPAPI secrets do not
            survive loss of this user profile/PC.
  Cert      Create a self-signed cert (New-SelfSignedCertificate, no OpenSSL):
            certs\conveyance.pfx + certs\conveyance-selfsigned.cer (import on
            clients into Trusted Root Certification Authorities, via GPO).
            SANs: localhost, computer name, preferred IPv4 addresses.
            -Password prompts if omitted; -ValidityDays default 825;
            -Force replaces an existing cert (clients need the new .cer).
            Elevated PowerShell preferred (LocalMachine store).
  Install   Install as an auto-start Windows Service via NSSM (elevated).
            NSSM wraps node.exe (a bare node.exe cannot be a service).
            Decrypts the PFX passphrase from DPAPI into the service
            environment (never logged), HOST=0.0.0.0 PORT=8765 HTTPS,
            restart-on-failure, stdout/stderr to logs\service-*.log,
            progress to logs\service-install.log.
  Uninstall Remove the ConveyanceManager service (elevated).
  HardenDb  Restrict DB ACLs (conveyance.sqlite3 + -wal/-shm) to SYSTEM /
            Administrators / -ServiceUser. Run elevated, service stopped.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Cert
  powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Start
  powershell -ExecutionPolicy Bypass -File .\scripts\service.ps1 -Action Install
#>
[CmdletBinding()]
param(
  [ValidateSet('Start', 'Cert', 'Install', 'Uninstall', 'HardenDb')]
  [string]$Action = 'Start',
  [securestring]$Password,
  [int]$ValidityDays = 825,
  [switch]$Force,
  [string]$ServiceUser = $env:USERNAME,
  [string]$DbPath
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$svc = 'ConveyanceManager'

function Assert-Admin {
  $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) { throw "Run -Action $Action from an elevated PowerShell." }
}

function Unprotect-Dpapi([string]$Path) {
  if (-not (Test-Path $Path)) { return $null }
  $secure = Import-Clixml $Path
  return (New-Object PSCredential('x', $secure)).GetNetworkCredential().Password
}

function Find-Nssm {
  $found = (Get-Command nssm.exe -ErrorAction SilentlyContinue).Source
  if (-not $found) {
    foreach ($candidate in @('C:\nssm-2.24\win64\nssm.exe', 'C:\Tools\nssm\win64\nssm.exe', (Join-Path $root 'nssm.exe'))) {
      if (Test-Path $candidate) { $found = $candidate; break }
    }
  }
  return $found
}

function Invoke-Cert {
  $certDir = Join-Path $root 'certs'
  $pfxPath = Join-Path $certDir 'conveyance.pfx'
  $cerPath = Join-Path $certDir 'conveyance-selfsigned.cer'

  if ((Test-Path $pfxPath) -and -not $Force) {
    throw "Certificate already exists at $pfxPath. Re-run with -Force to replace it (the old private key will no longer be trusted)."
  }
  if (-not $Password) {
    $Password = Read-Host -AsSecureString 'Enter a password to protect the PFX private key'
  }
  $plain = [System.Net.NetworkCredential]::new('', $Password).Password
  if ($plain.Length -lt 12) { throw 'PFX password must be at least 12 characters.' }

  New-Item -ItemType Directory -Force -Path $certDir | Out-Null

  $dnsNames = @('localhost', $env:COMPUTERNAME) | Where-Object { $_ }
  try {
    $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
      Where-Object { $_.IPAddress -notlike '127.*' -and $_.AddressState -eq 'Preferred' } |
      Select-Object -ExpandProperty IPAddress
    $dnsNames += $ips
  } catch { Write-Warning "Could not enumerate IPv4 addresses: $_" }
  $dnsNames = @($dnsNames | Select-Object -Unique)
  Write-Host "Certificate names (SAN): $($dnsNames -join ', ')"

  $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  $store = if ($isAdmin) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }
  if (-not $isAdmin) { Write-Warning 'Not elevated: using the CurrentUser certificate store. The exported PFX/CER files are unaffected.' }

  $cert = New-SelfSignedCertificate `
    -Subject "CN=$($dnsNames[0])" `
    -DnsName $dnsNames `
    -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -Type Custom `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1', '2.5.29.19={text}CA:FALSE') `
    -CertStoreLocation $store `
    -NotAfter (Get-Date).AddDays($ValidityDays) `
    -FriendlyName 'Conveyance Manager (self-signed)'

  Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $Password | Out-Null
  Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null

  # Restrict the private-key folder (and the exported files) to SYSTEM +
  # Administrators + current user. Files must be granted explicitly: removing
  # folder inheritance alone leaves newly-created files with no usable ACEs.
  try {
    & icacls.exe $certDir /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' "$($env:USERNAME):F" | Out-Null
    foreach ($f in @($pfxPath, $cerPath)) {
      & icacls.exe $f /grant:r 'SYSTEM:F' 'Administrators:F' "$($env:USERNAME):F" | Out-Null
    }
    Write-Host 'ACLs restricted on the certs folder and files (SYSTEM / Administrators / current user).'
  } catch { Write-Warning "Could not tighten ACLs on $certDir : $_" }

  Write-Host ''
  Write-Host "Created: $pfxPath"
  Write-Host "Created: $cerPath"
  Write-Host "Thumbprint: $($cert.Thumbprint)"
  Write-Host "Valid until: $($cert.NotAfter)"
  Write-Host ''
  Write-Host 'Server (Node, direct HTTPS):'
  Write-Host "  `$env:TLS_PFX = '$pfxPath'"
  Write-Host "  `$env:TLS_PASSPHRASE = '<the PFX password>'   # or store it in the service environment / vault"
  Write-Host '  Then start the server; verify:  curl.exe -k https://localhost:8765/api/me'
  Write-Host ''
  Write-Host 'IIS: import the PFX into the LocalMachine\Personal store (IIS Manager > Server Certificates > Import),'
  Write-Host 'bind the site to https/443 with that certificate, and keep Node on 127.0.0.1 behind it.'
  Write-Host ''
  Write-Host 'Clients must trust certs\conveyance-selfsigned.cer (import into "Trusted Root Certification Authorities",'
  Write-Host 'ideally via Group Policy) or browsers will warn about the self-signed certificate.'
  Write-Host 'Protect conveyance.pfx like a password - anyone holding it can impersonate this server.'
}

function Invoke-Start {
  $certDir = Join-Path $root 'certs'
  $env:TLS_PASSPHRASE = Unprotect-Dpapi (Join-Path $certDir 'conveyance-pfx.dpapi.xml')
  $backupPw = Unprotect-Dpapi (Join-Path $certDir 'conveyance-backup.dpapi.xml')
  if ($backupPw) { $env:CONVEYANCE_BACKUP_PASSPHRASE = $backupPw }
  if (-not $env:HOST) { $env:HOST = '0.0.0.0' }
  if (-not $env:TLS_PASSPHRASE) {
    throw 'Could not decrypt the TLS passphrase (certs\conveyance-pfx.dpapi.xml). DPAPI secrets only decrypt for the same Windows user on this PC that created them.'
  }
  Set-Location $root
  & node server.cjs
}

function Invoke-Install {
  # Native tools (nssm/sc/icacls) write benign messages to stderr; under
  # $ErrorActionPreference=Stop PowerShell 5.1 would turn those into terminating
  # NativeCommandErrors. Run them quietly and log failures instead of dying.
  function Run-Native {
    param([string]$Exe, [string[]]$ArgList)
    try { & $Exe @ArgList 2>$null | Out-Null }
    catch { Log "WARN: $Exe $($ArgList -join ' ') reported: $($_.Exception.Message)" }
  }
  $logsDir = Join-Path $root 'logs'
  New-Item -ItemType Directory -Force -Path $logsDir | Out-Null
  $log = Join-Path $logsDir 'service-install.log'
  function Log($msg) { $line = "$(Get-Date -Format s) $msg"; Write-Host $line; Add-Content -Path $log -Value $line }
  '' | Out-File -FilePath $log -Encoding utf8
  Log '=== Conveyance Manager service install (NSSM) ==='

  $nssm = Find-Nssm
  if (-not $nssm) { throw 'nssm.exe not found. Extract NSSM 2.24 (https://nssm.cc/download) e.g. to C:\nssm-2.24\win64\nssm.exe and re-run.' }
  Log "NSSM: $nssm"

  # TLS passphrase from DPAPI file (same user; never logged)
  $pw = Unprotect-Dpapi (Join-Path $root 'certs\conveyance-pfx.dpapi.xml')
  if (-not $pw) { throw 'DPAPI passphrase decryption returned empty.' }

  $node = (Get-Command node -ErrorAction SilentlyContinue).Source
  if (-not $node) { $node = 'C:\Program Files\nodejs\node.exe' }
  $server = Join-Path $root 'server.cjs'

  # Free 8765 and remove any previous service (including a broken direct-node one)
  $owners = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
  foreach ($pid8765 in $owners) {
    if ($pid8765) { Log "Stopping previous listener PID $pid8765 on 8765"; Stop-Process -Id $pid8765 -Force -ErrorAction SilentlyContinue }
  }
  Start-Sleep -Seconds 1
  if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
    Log 'Existing ConveyanceManager service found - removing it first'
    Run-Native $nssm @('stop', $svc)
    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    Run-Native $nssm @('remove', $svc, 'confirm')
    Run-Native 'sc.exe' @('delete', $svc)
    for ($i = 0; $i -lt 20 -and (Get-Service -Name $svc -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
      throw 'Old service is still pending deletion. Close this window, wait a few seconds (or reboot), then re-run this installer.'
    }
  }

  Run-Native $nssm @('install', $svc, $node)
  if (-not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) { throw 'NSSM install failed - see log.' }
  Run-Native $nssm @('set', $svc, 'AppParameters', "`"$server`"")
  Run-Native $nssm @('set', $svc, 'AppDirectory', $root)
  Run-Native $nssm @('set', $svc, 'DisplayName', 'Conveyance Manager (HTTPS :8765)')
  Run-Native $nssm @('set', $svc, 'Description', 'Conveyance Manager monthly expense portal (Node.js/SQLite, HTTPS on 8765)')
  Run-Native $nssm @('set', $svc, 'Start', 'SERVICE_AUTO_START')
  Run-Native $nssm @('set', $svc, 'AppEnvironmentExtra', 'HOST=0.0.0.0', 'PORT=8765', "TLS_PASSPHRASE=$pw")
  Run-Native $nssm @('set', $svc, 'AppStdout', (Join-Path $logsDir 'service-stdout.log'))
  Run-Native $nssm @('set', $svc, 'AppStderr', (Join-Path $logsDir 'service-stderr.log'))
  Run-Native $nssm @('set', $svc, 'AppRotateFiles', '1')
  Run-Native $nssm @('set', $svc, 'AppRotateBytes', '1048576')
  Run-Native 'icacls.exe' @($root, '/grant:r', 'SYSTEM:M')
  Run-Native 'sc.exe' @('failure', $svc, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/60000')
  Log 'NSSM service registered (Automatic, env HOST=0.0.0.0 PORT=8765, logs in logs\)'

  Start-Service -Name $svc
  $listening = $null
  for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Seconds 1
    $listening = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue
    if ($listening) { break }
  }
  $state = (Get-Service -Name $svc).Status
  Log "Service status: $state; port 8765 listening: $([bool]$listening)"
  if ($state -ne 'Running' -or -not $listening) {
    throw "Service did not come up - check logs\service-stderr.log and Windows Event Viewer (Application log, source ConveyanceManager/NSSM)."
  }
  Log 'SUCCESS: portal running as Windows Service at https://<this-host>:8765 (auto-start, no terminal needed)'
}

function Invoke-Uninstall {
  if (-not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) {
    Write-Host 'ConveyanceManager service not found - nothing to remove.'
    return
  }
  $nssm = Find-Nssm
  if ($nssm) {
    try { & $nssm stop $svc 2>$null | Out-Null } catch { }
    try { & $nssm remove $svc confirm 2>$null | Out-Null } catch { }
  }
  Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
  try { & sc.exe delete $svc | Out-Null } catch { }
  Write-Host 'ConveyanceManager service removed.'
}

function Invoke-HardenDb {
  if (-not $DbPath) { $DbPath = Join-Path $root 'conveyance.sqlite3' }
  $files = @($DbPath, "$DbPath-wal", "$DbPath-shm") | Where-Object { Test-Path $_ }
  if (-not $files) { throw "Database not found: $DbPath" }
  foreach ($file in $files) {
    Write-Host "Hardening $file"
    & icacls.exe $file /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' "${ServiceUser}:F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $file" }
    & icacls.exe $file
  }
  Write-Host ''
  Write-Host 'Database ACLs restricted. Keep the server folder access-controlled and take encrypted backups:'
  Write-Host '  $env:CONVEYANCE_BACKUP_PASSPHRASE=''...''; node scripts\tools.cjs backup'
}

switch ($Action) {
  'Cert'      { Invoke-Cert }
  'Start'     { Invoke-Start }
  'Install'   { Assert-Admin; Invoke-Install }
  'Uninstall' { Assert-Admin; Invoke-Uninstall }
  'HardenDb'  { Invoke-HardenDb }
}
