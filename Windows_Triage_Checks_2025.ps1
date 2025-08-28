<# 
Windows Compromise Triage Runner (75 checks)
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'

# Avoid truncated enumerations in list formatting
$FormatEnumerationLimit = -1

# Basic admin check
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
            ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) {
    Write-Warning "Not running as Administrator; some checks may return partial results."
  }
} catch {}

function New-TriageOutputFolder {
    try {
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $base = Get-Location
        $folder = Join-Path -Path $base -ChildPath ("WindowsTriage_{0}" -f $stamp)
        New-Item -Path $folder -ItemType Directory -Force | Out-Null
        return $folder
    } catch {
        throw "Failed to create output folder: $($_.Exception.Message)"
    }
}

function Run-Check {
    param(
        [int]$Number,
        [string]$Title,
        [string]$Code,
        [string]$OutDir
    )

    $outfile = Join-Path -Path $OutDir -ChildPath ("{0}.txt" -f $Number)
    Write-Host ("[{0}/75] {1}" -f $Number, $Title) -ForegroundColor Cyan

    $header = @"
=== Check ${Number}: ${Title} ===
--- Command ---
$Code
--- Output ---
"@
    try {
        $raw = Invoke-Expression $Code 2>&1
        if ($null -eq $raw) { $raw = @() }
        # If objects: force list formatting to avoid table truncation; strings flow through unchanged
        if ($raw -is [string]) {
            $result = $raw | Out-String -Width 10000
        } else {
            $result = $raw | Format-List -Property * -Force | Out-String -Width 10000
        }
    } catch {
        $result = "ERROR: $($_.Exception.Message)`n$($_ | Out-String)"
    }
    try {
        $full = $header + $result
        $full | Out-File -FilePath $outfile -Encoding UTF8 -Force -Width 10000
    } catch {
        Write-Warning ("Failed to write output for check {0}: {1}" -f $Number, $_.Exception.Message)
    }
}

$outDir = New-TriageOutputFolder
Write-Host "Output folder: $outDir" -ForegroundColor Green

# Define all 75 checks (same as FIXED version)
$checks = @(
@{N=1; Title="Running processes with paths & hashes"; Code=@'
Get-Process | Where-Object {$_.Path} | ForEach-Object {
  $h = (Get-FileHash -Algorithm SHA256 -Path $_.Path -ErrorAction SilentlyContinue).Hash
  [pscustomobject]@{Name=$_.Name; Id=$_.Id; Path=$_.Path; StartTime=$_.StartTime; SHA256=$h}
} | Sort-Object Name
'@},
@{N=2; Title="Services (state, start mode, binary)"; Code=@'
Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,StartName,PathName | Sort-Object StartMode, State, Name
'@},
@{N=3; Title="Drivers / kernel services"; Code=@'
Get-CimInstance Win32_SystemDriver | Select-Object Name,State,StartMode,PathName | Sort-Object State, Name
'@},
@{N=4; Title="Scheduled tasks (overview)"; Code=@'
Get-ScheduledTask | ForEach-Object {
  $info = $_ | Get-ScheduledTaskInfo
  [pscustomobject]@{
    TaskName=$_.TaskName
    TaskPath=$_.TaskPath
    Author=$_.Author
    Hidden=$_.Settings.Hidden
    LastRunTime=$info.LastRunTime
    NextRunTime=$info.NextRunTime
    Actions=($_.Actions|ForEach-Object {$_.Execute + " " + $_.Arguments})
  }
} | Sort-Object Hidden, TaskPath, TaskName
'@},
@{N=5; Title="Scheduled tasks (registration timestamp)"; Code=@'
Get-ScheduledTask | ForEach-Object {
  $xml = [xml]$_.Xml
  [pscustomobject]@{TaskName=$_.TaskName; Path=$_.TaskPath; Author=$xml.Task.RegistrationInfo.Author; Registered=$xml.Task.RegistrationInfo.Date}
} | Sort-Object Registered -Descending
'@},
@{N=6; Title="HKLM Run / RunOnce autoruns"; Code=@'
$paths = @(
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
 "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
)
foreach ($p in $paths){ if (Test-Path $p){ Get-ItemProperty $p | Select-Object PSPath,* | Format-List } }
'@},
@{N=7; Title="HKCU Run / RunOnce autoruns"; Code=@'
$paths = @(
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
)
foreach ($p in $paths){ if (Test-Path $p){ Get-ItemProperty $p | Select-Object PSPath,* | Format-List } }
'@},
@{N=8; Title="Startup folders (system & user)"; Code=@'
$folders = @(
 "$Env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
 "$Env:AppData\Microsoft\Windows\Start Menu\Programs\Startup"
)
$folders | ForEach-Object { if (Test-Path $_){ Get-ChildItem -Force $_ | Select-Object FullName, LastWriteTime } }
'@},
@{N=9; Title="StartupApproved (Windows 10/11)"; Code=@'
$paths = @(
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
)
foreach ($p in $paths){ if (Test-Path $p){ Get-Item $p | Get-ItemProperty | Format-List } }
'@},
@{N=10; Title="WMI permanent event subscriptions"; Code=@'
$ns="root\subscription"
Get-CimInstance -Namespace $ns -Class __EventFilter | Select-Object Name,Query,EventNamespace
Get-CimInstance -Namespace $ns -Class CommandLineEventConsumer | Select-Object Name,CommandLineTemplate
Get-CimInstance -Namespace $ns -Class ActiveScriptEventConsumer | Select-Object Name,ScriptingEngine,ScriptText
Get-CimInstance -Namespace $ns -Class __FilterToConsumerBinding | Select-Object Filter,Consumer
'@},
@{N=11; Title="Winlogon Shell & Userinit"; Code=@'
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" | Select-Object Shell,Userinit
'@},
@{N=12; Title="LSA Authentication/Security Packages & SSPs"; Code=@'
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" | Select-Object "Authentication Packages","Security Packages","Notification Packages"
'@},
@{N=13; Title="AppInit_DLLs & LoadAppInit_DLLs"; Code=@'
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" | Select-Object AppInit_DLLs,LoadAppInit_DLLs
'@},
@{N=14; Title="Image File Execution Options (Debugger)"; Code=@'
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" | ForEach-Object {
  $d = Get-ItemProperty $_.PsPath -ErrorAction SilentlyContinue
  if ($d.Debugger){ [pscustomobject]@{Exe=$_.PSChildName; Debugger=$d.Debugger} }
}
'@},
@{N=15; Title="IFEO SilentProcessExit / GlobalFlag"; Code=@'
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" | ForEach-Object {
  $sp = Join-Path $_.PsPath "SilentProcessExit"
  if (Test-Path $sp) { Get-ItemProperty $sp | Select-Object PSParentPath,ReportingMode,MonitorProcess,DumpType,DumpFolder }
}
'@},
@{N=16; Title="AppCertDlls (process creation hook)"; Code=@'
Get-Item "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls" -ErrorAction SilentlyContinue | Get-ItemProperty | Format-List
'@},
@{N=17; Title="KnownDLLs integrity"; Code=@'
Get-Item "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs" | Get-ItemProperty | Format-List
'@},
@{N=18; Title="BootExecute (Session Manager)"; Code=@'
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" | Select-Object BootExecute
'@},
@{N=19; Title="Netsh portproxy rules"; Code=@'
netsh interface portproxy show all
'@},
@{N=20; Title="Winsock catalog (LSPs)"; Code=@'
netsh winsock show catalog
'@},
@{N=21; Title="Hosts file overrides"; Code=@'
Get-Content -Path "$env:WINDIR\System32\drivers\etc\hosts" | Where-Object {$_ -notmatch "^(#|\s*$)"}
'@},
@{N=22; Title="DNS server settings per interface"; Code=@'
Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,ServerAddresses
'@},
@{N=23; Title="WinHTTP proxy (system)"; Code=@'
netsh winhttp show proxy
'@},
@{N=24; Title="WinINET proxy (user)"; Code=@'
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" | Select-Object ProxyEnable,ProxyServer,AutoConfigURL
'@},
@{N=25; Title="Firewall rules (allow rules & program/service mapping)"; Code=@'
Get-NetFirewallRule -Enabled True | ForEach-Object {
  $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue
  $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue
  $sf = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue
  [pscustomobject]@{Name=$_.DisplayName; Direction=$_.Direction; Action=$_.Action; Program=$af.Program; Service=$sf.Service; LocalPort=$pf.LocalPort}
} | Sort-Object Direction, Name
'@},
@{N=26; Title="Listening ports with owning process"; Code=@'
$list = Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess
$list | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [pscustomobject]@{LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; PID=$_.OwningProcess; Process=$p.Name; Path=$p.Path}
} | Sort-Object LocalPort
'@},
@{N=27; Title="Established outbound connections by process"; Code=@'
Get-NetTCPConnection -State Established | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [pscustomobject]@{Process=$p.Name; PID=$_.OwningProcess; Remote=("$($_.RemoteAddress):$($_.RemotePort)"); Local=("$($_.LocalAddress):$($_.LocalPort)"); Path=$p.Path}
} | Sort-Object Process, Remote
'@},
@{N=28; Title="Local users (enabled)"; Code=@'
Get-LocalUser | Select-Object Name,Enabled,LastLogon | Sort-Object Name
'@},
@{N=29; Title="Administrators group membership"; Code=@'
Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass, PrincipalSource
'@},
@{N=30; Title="RDP enablement & NLA state"; Code=@'
$ts = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
$tcp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue
[pscustomobject]@{RDPEnabled=($ts.fDenyTSConnections -eq 0); NLAEnabled=($tcp.UserAuthentication -eq 1)}
'@},
@{N=31; Title="Remote Assistance & RDP shadowing"; Code=@'
$ra = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -ErrorAction SilentlyContinue
$pol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
$shadow = (Get-ItemProperty $pol -ErrorAction SilentlyContinue).Shadow
[pscustomobject]@{AllowRA=$ra.fAllowToGetHelp; ShadowPolicy=$shadow}
'@},
@{N=32; Title="Auto-start services not running"; Code=@'
Get-Service | Where-Object {$_.StartType -eq "Automatic" -and $_.Status -ne "Running"} | Select-Object Name,DisplayName,Status,StartType
'@},
@{N=33; Title="Installed programs (all architectures)"; Code=@'
$roots = @(
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
 "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
Get-ItemProperty $roots -ErrorAction SilentlyContinue |
  Where-Object {$_.DisplayName} |
  Select-Object DisplayName,DisplayVersion,Publisher,InstallDate |
  Sort-Object DisplayName
'@},
@{N=34; Title="Chrome extensions inventory"; Code=@'
$base = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions"
if (Test-Path $base){
  Get-ChildItem $base -Directory | ForEach-Object {
    Get-ChildItem $_.FullName -Directory | Sort-Object Name -Descending | Select-Object -First 1 | ForEach-Object {
      $mf = Join-Path $_.FullName "manifest.json"
      if (Test-Path $mf){
        $j = Get-Content $mf -Raw | ConvertFrom-Json
        [pscustomobject]@{ExtensionId=$_.Parent.Name; Name=$j.name; Version=$j.version; Permissions=($j.permissions -join ", ")}
      }
    }
  }
}
'@},
@{N=35; Title="Edge extensions inventory"; Code=@'
$base = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions"
if (Test-Path $base){
  Get-ChildItem $base -Directory | ForEach-Object {
    Get-ChildItem $_.FullName -Directory | Sort-Object Name -Descending | Select-Object -First 1 | ForEach-Object {
      $mf = Join-Path $_.FullName "manifest.json"
      if (Test-Path $mf){
        $j = Get-Content $mf -Raw | ConvertFrom-Json
        [pscustomobject]@{ExtensionId=$_.Parent.Name; Name=$j.name; Version=$j.version; Permissions=($j.permissions -join ", ")}
      }
    }
  }
}
'@},
@{N=36; Title="Trusted Root CAs (newest first)"; Code=@'
Get-ChildItem Cert:\LocalMachine\Root | Select-Object Subject,Issuer,NotBefore,NotAfter,Thumbprint | Sort-Object NotBefore -Descending | Select-Object -First 50
'@},
@{N=37; Title="Untrusted certificates"; Code=@'
Get-ChildItem Cert:\LocalMachine\Disallowed | Select-Object Subject,Issuer,NotBefore,NotAfter,Thumbprint
'@},
@{N=38; Title="Event Log: service installs (7045)"; Code=@'
Get-WinEvent -FilterHashtable @{LogName="System"; Id=7045; StartTime=(Get-Date).AddDays(-30)} |
  Select-Object TimeCreated, Id, ProviderName, Message | Select-Object -First 50
'@},
@{N=39; Title="Event Log: new user / group changes"; Code=@'
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=@(4720,4722,4723,4724,4728,4732,4756); StartTime=(Get-Date).AddDays(-30)} |
  Select-Object TimeCreated, Id, Message | Select-Object -First 100
'@},
@{N=40; Title="Event Log: logon activity & admin logons"; Code=@'
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=@(4624,4625,4672); StartTime=(Get-Date).AddDays(-7)} |
  Select-Object TimeCreated, Id, Message | Select-Object -First 200
'@},
@{N=41; Title="Event Log: Security log cleared (1102)"; Code=@'
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=1102; StartTime=(Get-Date).AddDays(-90)} |
  Select-Object TimeCreated, Id, Message
'@},
@{N=42; Title="PowerShell Script Block Logging (4104)"; Code=@'
Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-PowerShell/Operational"; Id=4104; StartTime=(Get-Date).AddDays(-14)} |
  Select-Object TimeCreated, Message | Select-Object -First 200
'@},
@{N=43; Title="Process creation (4688) (if audited)"; Code=@'
Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4688; StartTime=(Get-Date).AddDays(-7)} |
  Select-Object TimeCreated, Message | Select-Object -First 200
'@},
@{N=44; Title="Microsoft Defender status"; Code=@'
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue){
  Get-MpComputerStatus | Select-Object AMServiceEnabled,AntispywareEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureLastUpdated
}
'@},
@{N=45; Title="Microsoft Defender exclusions"; Code=@'
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue){
  Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension,DisableRealtimeMonitoring
}
'@},
@{N=46; Title="PowerShell execution policy (all scopes)"; Code=@'
Get-ExecutionPolicy -List
'@},
@{N=47; Title="PowerShell profiles (startup code)"; Code=@'
$profiles = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)
$profiles | Where-Object {$_} | ForEach-Object {
  if (Test-Path $_){
    [pscustomobject]@{Profile=$_; Size=(Get-Item $_).Length; LastWrite=(Get-Item $_).LastWriteTime}
  }
}
'@},
@{N=48; Title="Alternate Data Streams (ADS) in user dirs"; Code=@'
$paths = @("$env:USERPROFILE\Downloads", "$env:LOCALAPPDATA", "$env:TEMP")
$paths | ForEach-Object {
  $p = $_
  if (Test-Path $p){
    Get-ChildItem -Recurse -Force -File -ErrorAction SilentlyContinue $p | ForEach-Object {
      Get-Item -Path $_.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object {$_.Stream -ne "::$DATA"}
    }
  }
}
'@},
@{N=49; Title="Recently created executables in user-writable paths"; Code=@'
Get-ChildItem -Recurse -ErrorAction SilentlyContinue -Include *.exe,*.dll,*.ps1,*.vbs,*.js -Path $env:APPDATA,$env:LOCALAPPDATA,$env:TEMP |
  Where-Object {$_.CreationTime -gt (Get-Date).AddDays(-14)} |
  Select-Object FullName, Length, CreationTime | Sort-Object CreationTime -Descending
'@},
@{N=50; Title="Office COM Add-ins (per-user)"; Code=@'
$apps=@("Word","Excel","Outlook","PowerPoint")
foreach ($a in $apps){
  $key="HKCU:\Software\Microsoft\Office\$a\Addins"
  if (Test-Path $key){ Get-ChildItem $key | ForEach-Object { Get-ItemProperty $_.PsPath | Select-Object PSChildName, FriendlyName, LoadBehavior, Manifest } }
}
'@},
@{N=51; Title="Office Startup folders (auto-load)"; Code=@'
$paths=@(
 "$env:APPDATA\Microsoft\Word\STARTUP",
 "$env:APPDATA\Microsoft\Excel\XLSTART",
 "$env:ProgramFiles\Microsoft Office\root\Office16\XLSTART",
 "$env:ProgramFiles(x86)\Microsoft Office\root\Office16\XLSTART"
)
$paths | ForEach-Object { if (Test-Path $_){ Get-ChildItem $_ | Select-Object FullName, LastWriteTime } }
'@},
@{N=52; Title="WDigest UseLogonCredential"; Code=@'
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -ErrorAction SilentlyContinue | Select-Object UseLogonCredential
'@},
@{N=53; Title="LSASS Protected Process Light (PPL)"; Code=@'
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).RunAsPPL
'@},
@{N=54; Title="Stored credentials (cmdkey)"; Code=@'
cmdkey /list
'@},
@{N=55; Title="SMB shares (non-default)"; Code=@'
Get-SmbShare | Where-Object {$_.Special -eq $false} | Select-Object Name, Path, Description, FolderEnumerationMode
'@},
@{N=56; Title="Interactive sessions & RDP users"; Code=@'
quser 2>$null
qwinsta 2>$null
'@},
@{N=57; Title="Prefetch recent executions"; Code=@'
$pf = "$env:WINDIR\Prefetch"
if (Test-Path $pf){ Get-ChildItem $pf -Filter *.pf | Sort-Object LastWriteTime -Descending | Select-Object -First 50 Name, LastWriteTime }
'@},
@{N=58; Title="Application Compatibility (Shim) persistence"; Code=@'
$k1="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom"
$k2="HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
foreach ($k in @($k1,$k2)){ if (Test-Path $k){ Get-ItemProperty $k | Format-List } }
Get-ChildItem "C:\Windows\AppPatch\Custom" -ErrorAction SilentlyContinue
'@},
@{N=59; Title="Environment variables (system & user)"; Code=@'
Get-ChildItem Env: | Sort-Object Name
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -ErrorAction SilentlyContinue | Format-List
Get-ItemProperty "HKCU:\Environment" -ErrorAction SilentlyContinue | Format-List
'@},
@{N=60; Title="Policies: UAC settings"; Code=@'
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop
'@},
@{N=61; Title="Hidden scheduled tasks"; Code=@'
Get-ScheduledTask | Where-Object {$_.Settings.Hidden} | Select-Object TaskName, TaskPath, Actions, Author
'@},
@{N=62; Title="ASEPs - Shell open hijack (exefile)"; Code=@'
Get-ItemProperty "HKCR:\exefile\shell\open\command" -ErrorAction SilentlyContinue
'@},
@{N=63; Title="Proxy Auto-Config (PAC) script usage"; Code=@'
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" | Select-Object AutoConfigURL
'@},
@{N=64; Title="Common remote-access software presence"; Code=@'
$names = "AnyDesk","ScreenConnect","ConnectWise Control","TeamViewer","VNC","UltraVNC","TightVNC","Radmin","Splashtop","GoToMyPC","DWService"
$roots = @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*","HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*")
Get-ItemProperty $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and ($names -contains $_.DisplayName) } | Select-Object DisplayName,DisplayVersion,Publisher
'@},
@{N=65; Title="NetRoute / default gateway sanity"; Code=@'
Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Select-Object InterfaceAlias,NextHop,RouteMetric,Publish
'@},
@{N=66; Title="ARP cache anomalies"; Code=@'
Get-NetNeighbor | Where-Object {$_.State -eq "Reachable" -and $_.AddressFamily -eq "IPv4"} | Select-Object ifIndex,IPAddress,LinkLayerAddress
'@},
@{N=67; Title="WinRM / PSRemoting listeners"; Code=@'
Get-Service WinRM | Select-Object Status,StartType
(Get-ChildItem WSMan:\localhost\Listener 2>$null) | ForEach-Object { Get-Item $_.PSPath | Select-Object Name, @{N="Port";E={$_.GetValue("Port")}} }
'@},
@{N=68; Title="BitLocker status (sanity)"; Code=@'
Get-BitLockerVolume -ErrorAction SilentlyContinue | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod
'@},
@{N=69; Title="Recent downloads audit"; Code=@'
Get-ChildItem "$env:USERPROFILE\Downloads" -File | Sort-Object LastWriteTime -Descending | Select-Object -First 50 Name, Length, LastWriteTime
'@},
@{N=70; Title="Temp directories sweep (top offenders)"; Code=@'
$dirs=@($env:TEMP, "$env:LOCALAPPDATA\Temp")
foreach ($d in $dirs){ if (Test-Path $d){ Get-ChildItem $d -File -Recurse -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 50 FullName, Length, LastWriteTime } }
'@},
@{N=71; Title="AMSI provider status (basic)"; Code=@'
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\AMSI\Providers" -ErrorAction SilentlyContinue
'@},
@{N=72; Title="Tasks launching script hosts (quick filter)"; Code=@'
Get-ScheduledTask | Where-Object { $_.Actions.Execute -match "(?i)powershell|wscript|cscript|mshta" } | Select-Object TaskName, TaskPath, Actions, Author
'@},
@{N=73; Title="Processes without valid signatures"; Code=@'
Get-Process | Where-Object {$_.Path} | ForEach-Object {
  $sig = Get-AuthenticodeSignature -FilePath $_.Path -ErrorAction SilentlyContinue
  [pscustomobject]@{Name=$_.Name; Path=$_.Path; Status=$sig.Status; Signer=$sig.SignerCertificate.Subject}
} | Where-Object {$_.Status -ne "Valid"} | Sort-Object Name
'@},
@{N=74; Title="Logon scripts (GPP/local)"; Code=@'
Get-ItemProperty "HKCU:\Environment" -Name UserInitMprLogonScript -ErrorAction SilentlyContinue
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System" -Name UserInitMprLogonScript -ErrorAction SilentlyContinue
'@},
@{N=75; Title="autorun.inf remnants on drives"; Code=@'
Get-ChildItem -Path (Get-PSDrive -PSProvider FileSystem).Root -Filter "autorun.inf" -Recurse -ErrorAction SilentlyContinue | Select-Object FullName, LastWriteTime
'@}
)

# Execute all checks
foreach ($c in $checks){
    Run-Check -Number $c.N -Title $c.Title -Code $c.Code -OutDir $outDir
}

Write-Host "All checks complete. Results saved in: $outDir" -ForegroundColor Green
