<#
.SYNOPSIS
  BaitGuard - fake "password" files that trap malware.

.DESCRIPTION
  Plants bait folders full of fake passwords, logins, a crypto seed phrase and a fake
  KeePass database around the PC. Windows file auditing reports every process that opens
  one. When a process that is not on the allow list touches a bait file, BaitGuard:
    1. freezes it (suspends every thread) at once,
    2. kills it together with any child processes,
    3. moves its program file to quarantine (unless it is a Windows file or validly signed)
       and has Microsoft Defender scan it,
    4. shows a warning and writes the details to the log.

  Easiest: double-click Install.cmd, Status.cmd or Uninstall.cmd. Or from PowerShell:
    .\BaitGuard.ps1 Install     plant baits, turn on auditing, start the monitor at every logon, self-test
    .\BaitGuard.ps1 Status      show baits, monitor state and the latest log lines
    .\BaitGuard.ps1 Test        open a bait with a harmless process and check it gets killed
    .\BaitGuard.ps1 Uninstall   remove baits and the logon task, restore the audit setting
    .\BaitGuard.ps1 Monitor     run the watcher in this window (the logon task does this for you)
  Install and Uninstall ask Windows for admin rights by themselves.

  Do not open the bait files yourself: whatever program opens them is killed.
  Files live in C:\ProgramData\BaitGuard (log, config, Quarantine folder).
#>
param(
    [ValidateSet('Install', 'Monitor', 'Uninstall', 'Status', 'Test')]
    [string]$Action = 'Status'
)

$ErrorActionPreference = 'Stop'

$AppDir        = Join-Path $env:ProgramData 'BaitGuard'
$ConfigPath    = Join-Path $AppDir 'config.json'
$LogPath       = Join-Path $AppDir 'BaitGuard.log'
$QuarantineDir = Join-Path $AppDir 'Quarantine'
$InstalledCopy = Join-Path $AppDir 'BaitGuard.ps1'
$TaskName      = 'BaitGuard Monitor'
# "File System" audit subcategory; the GUID works on every Windows language.
$FileSystemAuditGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'

# Programs that legitimately open files without being asked (search index, antivirus,
# Explorer previews, OneDrive sync). They are ignored.
$AllowedProcesses = @(
    'explorer.exe', 'searchindexer.exe', 'searchprotocolhost.exe', 'searchfilterhost.exe',
    'msmpeng.exe', 'mpdefendercoreservice.exe', 'mpcmdrun.exe', 'nissrv.exe', 'onedrive.exe'
)
# Core Windows processes: killing them crashes the PC, so they only raise an alert.
$CriticalProcesses = @(
    'system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe',
    'services.exe', 'lsass.exe', 'svchost.exe'
)

# ---------------------------------------------------------------- helpers

function Test-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-Admin)) {
        throw "Run this from an administrator PowerShell window (right-click PowerShell > Run as administrator)."
    }
}

function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    Write-Host $line
    if (Test-Path -LiteralPath $AppDir) { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 }
}

function Read-Config {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "BaitGuard is not installed. Run: .\BaitGuard.ps1 Install" }
    Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
}

function Show-Alert([string]$Text) {
    # Separate process, so the monitor keeps watching while the box is open.
    $safe = $Text -replace "'", "''"
    $cmd = "Add-Type -AssemblyName PresentationFramework; [void][System.Windows.MessageBox]::Show('$safe', 'BaitGuard - threat stopped', 'OK', 'Warning')"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-EncodedCommand', $encoded
}

function Add-ProcessApi {
    if ('BaitGuardProcess' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class BaitGuardProcess {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr handle);
    [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr handle);
    const uint PROCESS_SUSPEND_RESUME = 0x0800;
    static bool Call(int pid, Func<IntPtr, int> op) {
        IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return op(h) == 0; } finally { CloseHandle(h); }
    }
    public static bool Suspend(int pid) { return Call(pid, NtSuspendProcess); }
    public static bool Resume(int pid) { return Call(pid, NtResumeProcess); }
}
'@
}

# ---------------------------------------------------------------- bait content

function New-FakePassword {
    $chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*?'
    -join (1..(Get-Random -Minimum 10 -Maximum 17) | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
}

function New-FakeUser {
    $names = 'alex', 'sam', 'jordan', 'chris', 'taylor', 'morgan', 'jamie', 'casey', 'riley', 'drew'
    '{0}{1}' -f (Get-Random -InputObject $names), (Get-Random -Minimum 10 -Maximum 999)
}

function Write-BaitFiles([string]$Dir) {
    $sites = [ordered]@{
        'Email'             = 'https://mail.google.com'
        'Bank'              = 'https://online.mybank.com'
        'PayPal'            = 'https://www.paypal.com'
        'Amazon'            = 'https://www.amazon.com'
        'Steam'             = 'https://store.steampowered.com'
        'Discord'           = 'https://discord.com'
        'Roblox'            = 'https://www.roblox.com'
        'Microsoft account' = 'https://login.live.com'
        'Crypto exchange'   = 'https://www.coinbase.com'
        'Router admin'      = 'http://192.168.0.1'
    }

    $txt = @('MY PASSWORDS - DO NOT SHARE', '')
    $csv = @('name,url,username,password')
    foreach ($site in $sites.Keys) {
        $user = New-FakeUser; $pass = New-FakePassword
        $txt += "$site`r`n  user: $user`r`n  pass: $pass`r`n"
        $csv += '{0},{1},{2},{3}' -f $site, $sites[$site], $user, $pass
    }
    Set-Content -LiteralPath (Join-Path $Dir 'passwords.txt') -Value $txt -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $Dir 'Chrome Passwords.csv') -Value $csv -Encoding ASCII

    $words = 'apple', 'river', 'orbit', 'velvet', 'canyon', 'ladder', 'pistol', 'marble', 'frost', 'hollow',
             'tiger', 'anchor', 'meadow', 'cobalt', 'lantern', 'ribbon', 'summit', 'walnut', 'ember', 'harbor',
             'quartz', 'falcon', 'saddle', 'trophy', 'violin', 'glacier', 'copper', 'thunder', 'island', 'shadow'
    $seed = (1..12 | ForEach-Object { Get-Random -InputObject $words }) -join ' '
    Set-Content -LiteralPath (Join-Path $Dir 'wallet recovery phrase.txt') -Encoding ASCII -Value @(
        'Crypto wallet recovery phrase (12 words):', $seed, '', ('Wallet PIN: {0}' -f (Get-Random -Minimum 100000 -Maximum 999999))
    )

    $acct = -join (1..8 | ForEach-Object { Get-Random -Maximum 10 })
    $sort = '{0:00}-{1:00}-{2:00}' -f (Get-Random -Max 100), (Get-Random -Max 100), (Get-Random -Max 100)
    Set-Content -LiteralPath (Join-Path $Dir 'bank details.txt') -Encoding ASCII -Value @(
        'Main account', "  Account number: $acct", "  Sort code: $sort", "  Online banking password: $(New-FakePassword)",
        "  Card PIN: $(Get-Random -Minimum 1000 -Maximum 9999)"
    )

    # Fake KeePass database: real KeePass header, random body.
    $bytes = New-Object byte[] 4096
    (New-Object Random).NextBytes($bytes)
    [byte[]]$header = 0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x01, 0x00, 0x04, 0x00
    [Array]::Copy($header, $bytes, $header.Length)
    [IO.File]::WriteAllBytes((Join-Path $Dir 'Passwords.kdbx'), $bytes)

    # Keep the search indexer from reading them.
    Get-ChildItem -LiteralPath $Dir -File | ForEach-Object {
        $_.Attributes = $_.Attributes -bor [IO.FileAttributes]::NotContentIndexed
    }
}

function Get-BaitDirs {
    # Names start with "!" so they sort first and file-encrypting malware reaches them early.
    $dirs = @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) '!Passwords'),
        (Join-Path ([Environment]::GetFolderPath('MyDocuments')) '!!Private Backup'),
        (Join-Path (Join-Path $env:USERPROFILE 'Downloads') '!Accounts'),
        (Join-Path ([Environment]::GetFolderPath('MyPictures')) '!Scans'),
        (Join-Path $env:APPDATA '!Wallets'),
        (Join-Path $env:LOCALAPPDATA '!Saved Logins'),
        (Join-Path $env:PUBLIC 'Documents\!Passwords'),
        (Join-Path $env:SystemDrive '\!Backup')
    )
    # Root of every other fixed drive.
    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.DeviceID -ne $env:SystemDrive } |
        ForEach-Object { $dirs += "$($_.DeviceID)\!Backup" }
    $dirs | Select-Object -Unique
}

function Set-BaitAudit([string]$Dir) {
    # Audit every open of the files inside (not the folder itself, so browsing it is quiet).
    $everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
    $rights = [Security.AccessControl.FileSystemRights]'ReadData, WriteData, AppendData, Delete'
    $rule = New-Object Security.AccessControl.FileSystemAuditRule($everyone, $rights, 'ObjectInherit', 'InheritOnly', 'Success')
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.AddAuditRule($rule)
    (Get-Item -LiteralPath $Dir).SetAccessControl($security)   # writes only the audit part
}

# ---------------------------------------------------------------- audit policy

function Get-FileAuditSetting {
    # 0 none, 1 success, 2 failure, 3 both.
    $tmp = Join-Path $env:TEMP ("auditpol_{0}.csv" -f [guid]::NewGuid())
    try {
        auditpol.exe /backup /file:"$tmp" | Out-Null
        $row = Import-Csv -LiteralPath $tmp | Where-Object { $_.'Subcategory GUID' -eq $FileSystemAuditGuid } | Select-Object -First 1
        if ($row -and $row.'Setting Value') { [int]$row.'Setting Value' } else { 0 }
    } finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
}

function Set-FileAuditSuccess([bool]$Enable) {
    $state = if ($Enable) { 'enable' } else { 'disable' }
    auditpol.exe /set /subcategory:"$FileSystemAuditGuid" /success:$state | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol could not change the File System audit setting." }
}

# ---------------------------------------------------------------- task

function Stop-MonitorTask {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue }
    $task
}

function Register-MonitorTask {
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$InstalledCopy`" Monitor"
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description 'Watches BaitGuard bait files and stops processes that touch them.' -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
}

# ---------------------------------------------------------------- actions

function Invoke-Install {
    Assert-Admin
    $previous = $null
    if (Test-Path -LiteralPath $ConfigPath) { $previous = (Read-Config).PreviousAuditSetting }
    [void](Stop-MonitorTask)

    New-Item -ItemType Directory -Force -Path $AppDir, $QuarantineDir | Out-Null
    # The logon task runs this copy elevated, so only admins may change it.
    icacls.exe $AppDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($PSCommandPath -ne $InstalledCopy) { Copy-Item -LiteralPath $PSCommandPath -Destination $InstalledCopy -Force }

    if ($null -eq $previous) { $previous = Get-FileAuditSetting }
    Set-FileAuditSuccess $true

    $dirs = @()
    foreach ($dir in Get-BaitDirs) {
        try {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            Set-BaitAudit $dir          # before the files, so they inherit it on creation
            Write-BaitFiles $dir
            (Get-Item -LiteralPath $dir).Attributes += 'NotContentIndexed'
            $dirs += $dir
            Write-Host "  bait planted: $dir"
        } catch { Write-Warning "Skipped $dir : $($_.Exception.Message)" }
    }

    [pscustomobject]@{ BaitDirs = $dirs; PreviousAuditSetting = $previous; InstalledAt = (Get-Date).ToString('s') } |
        ConvertTo-Json | Set-Content -LiteralPath $ConfigPath -Encoding UTF8

    Register-MonitorTask
    Write-Log "Installed: $($dirs.Count) bait folders, monitor starting."

    # Wait for the monitor to come up, then prove it works.
    for ($i = 0; $i -lt 30 -and -not ((Get-Content -LiteralPath $LogPath -Tail 1) -match 'Monitor started'); $i++) { Start-Sleep -Seconds 1 }
    Write-Host "`nSelf-test:"
    Invoke-Test
    Write-Host "`nDone. Don't open the files in the bait folders yourself: whatever opens them gets closed." -ForegroundColor Green
}

function Invoke-Uninstall {
    Assert-Admin
    if (Stop-MonitorTask) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
    if (Test-Path -LiteralPath $ConfigPath) {
        $cfg = Read-Config
        foreach ($dir in $cfg.BaitDirs) {
            if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force; Write-Host "  removed: $dir" }
        }
        Set-FileAuditSuccess ([bool]([int]$cfg.PreviousAuditSetting -band 1))
        Remove-Item -LiteralPath $ConfigPath, $InstalledCopy -Force -ErrorAction SilentlyContinue
    }
    Write-Log 'Uninstalled. Log and Quarantine folder kept.'
    Write-Host "Log and quarantined files are still in $AppDir" -ForegroundColor Green
}

function Invoke-Status {
    $cfg = Read-Config
    Write-Host 'Bait folders:'
    foreach ($dir in $cfg.BaitDirs) {
        $state = if (Test-Path -LiteralPath $dir) { 'ok' } else { 'MISSING' }
        Write-Host ("  [{0}] {1}" -f $state, $dir)
    }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Host ("Monitor: {0}" -f $(if ($task) { $task.State } else { 'not registered' }))
    $quarantined = @(Get-ChildItem -LiteralPath $QuarantineDir -File -ErrorAction SilentlyContinue)
    Write-Host "Quarantined files: $($quarantined.Count)"
    if (Test-Path -LiteralPath $LogPath) { Write-Host "`nLatest log:"; Get-Content -LiteralPath $LogPath -Tail 15 }
}

function Invoke-Test {
    $cfg = Read-Config
    $bait = Join-Path @($cfg.BaitDirs)[0] 'passwords.txt'
    # A harmless stand-in for malware: reads a bait, then waits.
    $cmd = "Get-Content -LiteralPath '$($bait -replace "'", "''")' | Out-Null; Start-Sleep -Seconds 30"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $p = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-EncodedCommand', $encoded
    Write-Host "Started test process $($p.Id), which reads $bait ..."
    if ($p.WaitForExit(10000)) {
        Write-Host 'PASS: the test process was stopped.' -ForegroundColor Green
    } else {
        $p.Kill()
        Write-Host 'FAIL: the test process was not stopped. Is the monitor running? (.\BaitGuard.ps1 Status)' -ForegroundColor Red
    }
}

function Get-BaitHit($Record, [string[]]$BaitPrefixes) {
    $data = @{}
    foreach ($d in ([xml]$Record.ToXml()).Event.EventData.Data) { $data[$d.Name] = [string]$d.'#text' }
    $file = $data['ObjectName']
    if (-not $file -or -not ($BaitPrefixes | Where-Object { $file.StartsWith($_, 'OrdinalIgnoreCase') })) { return }
    $mask = [Convert]::ToInt32($data['AccessMask'], 16)
    $access = @(); if ($mask -band 0x1) { $access += 'read' }; if ($mask -band 0x6) { $access += 'write' }; if ($mask -band 0x10000) { $access += 'delete/rename' }
    [pscustomobject]@{
        ProcessId = [Convert]::ToInt32($data['ProcessId'], 16)
        Path      = $data['ProcessName']
        Name      = ([IO.Path]::GetFileName($data['ProcessName'])).ToLowerInvariant()
        File      = $file
        Access    = $access -join '+'
        User      = '{0}\{1}' -f $data['SubjectDomainName'], $data['SubjectUserName']
    }
}

function Remove-Threat($Hit, [bool]$Frozen) {
    # Kills the process and its children; run as its own process so a "not found" can't throw.
    Start-Process taskkill.exe -ArgumentList '/PID', $Hit.ProcessId, '/T', '/F' -WindowStyle Hidden -Wait
    Wait-Process -Id $Hit.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
    $killed = -not (Get-Process -Id $Hit.ProcessId -ErrorAction SilentlyContinue)
    $result = "frozen=$Frozen killed=$killed"

    $path = $Hit.Path
    if ($path -and (Test-Path -LiteralPath $path)) {
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        $inWindows = $path.StartsWith("$env:windir\", 'OrdinalIgnoreCase')
        if ($inWindows -or $sig.Status -eq 'Valid') {
            $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { 'Windows' }
            $result += " | program kept (trusted file, signed by $signer)"
        } else {
            $dest = Join-Path $QuarantineDir ('{0:yyyyMMdd-HHmmss}_{1}.quarantine' -f (Get-Date), [IO.Path]::GetFileName($path))
            try {
                Move-Item -LiteralPath $path -Destination $dest -Force
                $result += " | program quarantined: $dest"
                $mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
                if (Test-Path -LiteralPath $mp) {
                    Start-Process $mp -WindowStyle Hidden -ArgumentList '-Scan', '-ScanType', '3', '-File', "`"$dest`""
                    $result += ' (Defender scan started)'
                }
            } catch { $result += " | could not quarantine program: $($_.Exception.Message)" }
        }
    }
    $result
}

function Invoke-Monitor {
    Assert-Admin
    Add-ProcessApi
    $cfg = Read-Config
    $prefixes = @($cfg.BaitDirs | ForEach-Object { $_.TrimEnd('\') + '\' })
    $recent = @{}

    $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security', [Diagnostics.Eventing.Reader.PathType]::LogName, '*[System[(EventID=4663)]]')
    $watcher = New-Object Diagnostics.Eventing.Reader.EventLogWatcher($query)
    Register-ObjectEvent -InputObject $watcher -EventName EventRecordWritten -SourceIdentifier BaitGuard | Out-Null
    $watcher.Enabled = $true
    Write-Log "Monitor started (watching $($prefixes.Count) bait folders)."

    try {
        while ($true) {
            [void](Wait-Event -SourceIdentifier BaitGuard)
            $batch = @(Get-Event -SourceIdentifier BaitGuard)
            $batch | Remove-Event

            $hits = @()
            foreach ($e in $batch) {
                $record = $e.SourceEventArgs.EventRecord
                if (-not $record) { continue }
                try { $hit = Get-BaitHit $record $prefixes } catch { Write-Log "Could not read event: $($_.Exception.Message)"; continue }
                if (-not $hit -or $hit.ProcessId -le 4 -or $hit.ProcessId -eq $PID -or $AllowedProcesses -contains $hit.Name) { continue }
                $key = "$($hit.ProcessId)|$($hit.Path)"
                if ($recent[$key] -and ((Get-Date) - $recent[$key]).TotalSeconds -lt 60) { continue }
                $recent[$key] = Get-Date
                $hits += $hit
            }

            # Freeze everything in this batch first, then deal with each one.
            $frozen = @{}
            foreach ($hit in $hits) {
                if ($CriticalProcesses -notcontains $hit.Name) { $frozen[$hit.ProcessId] = [BaitGuardProcess]::Suspend($hit.ProcessId) }
            }
            foreach ($hit in $hits) {
                $what = "$($hit.Path) (PID $($hit.ProcessId), user $($hit.User)) tried to $($hit.Access) $($hit.File)"
                try {
                    if ($CriticalProcesses -contains $hit.Name) {
                        Write-Log "ALERT (core Windows process, left running): $what"
                        Show-Alert "A core Windows process touched a bait file. Run a full antivirus scan.`n`n$what"
                        continue
                    }
                    $result = Remove-Threat $hit ([bool]$frozen[$hit.ProcessId])
                    Write-Log "BLOCKED: $what | $result"
                    Show-Alert "Stopped a program that went for your bait files.`n`n$what`n`n$result"
                } catch { Write-Log "ERROR handling $what : $($_.Exception.Message)" }
            }
        }
    } finally {
        $watcher.Enabled = $false
        Unregister-Event -SourceIdentifier BaitGuard -ErrorAction SilentlyContinue
        $watcher.Dispose()
    }
}

# Install and Uninstall need admin rights: ask Windows for them and rerun in a new window.
if ($Action -in 'Install', 'Uninstall' -and -not (Test-Admin)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" $Action"
    return
}

switch ($Action) {
    'Install'   { Invoke-Install }
    'Uninstall' { Invoke-Uninstall }
    'Status'    { Invoke-Status }
    'Test'      { Invoke-Test }
    'Monitor'   { Invoke-Monitor }
}
