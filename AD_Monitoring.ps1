#requires -Version 5.1
<#
.SYNOPSIS
    Active Directory Monitoring - Open Source Guided Tool

.DESCRIPTION
    A portable, defensive, menu-driven Active Directory monitoring script intended for
    common Active Directory environments and open source use.

    Guided flow:
      1. Main menu
      2. Display module coverage
      3. Choose scan window
      4. Choose schedule option
      5. If scheduled, collect date and time there

    Features:
      - Polished startup banner
      - Numbered main menu
      - Numbered module coverage screens
      - Guided scan window selection
      - Guided scheduling selection
      - On-screen executive report
      - On-screen detailed findings
      - TXT and CSV reports saved to C:\AD_Monitoring_Report
      - Resilient handling for missing logs, missing modules, missing event coverage,
        single-object event results, and partial remote access failures

    Modules:
      - Kerberos / Authentication
      - Privileged Group Changes
      - DCSync
      - Kerberoasting
      - LDAP
      - GPO / SYSVOL
      - Run All Modules

.NOTES
    Target runtime: PowerShell 5.1
    Output folder : C:\AD_Monitoring_Report
    Project use   : GitHub / open source distribution

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\AD_Monitoring_Guided_GitHub.ps1
#>

[CmdletBinding()]
param(
    [string]$OutputRoot = "C:\AD_Monitoring_Report",
    [switch]$NonInteractive,
    [ValidateSet('Kerberos','PrivilegedGroups','DCSync','Kerberoasting','LDAP','GPO','All')]
    [string]$SelectedModule = 'All',
    [ValidateSet('Daily','Weekly','Monthly','OneTime','None')]
    [string]$ScheduleType = 'None',
    [int]$HoursBack = 24,
    [string]$TaskName = "AD-Monitoring-OpenSource"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Show-Banner {
    Clear-Host
    Write-Host ""
    Write-Host "  #########################################################################" -ForegroundColor DarkCyan
    Write-Host "  #                                                                       #" -ForegroundColor DarkCyan
    Write-Host "  #          ACTIVE DIRECTORY MONITORING - OPEN SOURCE GUIDED TOOL        #" -ForegroundColor Cyan
    Write-Host "  #                                                                       #" -ForegroundColor DarkCyan
    Write-Host "  #    Security Monitoring  |  Threat Hunting  |  Reporting  |  Portable  #" -ForegroundColor White
    Write-Host "  #                                                                       #" -ForegroundColor DarkCyan
    Write-Host "  #########################################################################" -ForegroundColor DarkCyan
    Write-Host ""
}
function Write-Section { param([string]$Text,[ConsoleColor]$Color = [ConsoleColor]::Cyan) Write-Host ""; Write-Host ("=" * 96) -ForegroundColor DarkGray; Write-Host ("  {0}" -f $Text) -ForegroundColor $Color; Write-Host ("=" * 96) -ForegroundColor DarkGray }
function Write-Info { param([string]$Text) Write-Host "[*] $Text" -ForegroundColor Gray }
function Write-Good { param([string]$Text) Write-Host "[+] $Text" -ForegroundColor Green }
function Write-WarnMsg { param([string]$Text) Write-Host "[!] $Text" -ForegroundColor Yellow }
function Write-Bad { param([string]$Text) Write-Host "[X] $Text" -ForegroundColor Red }
function Wait-ForEnter { Write-Host ""; [void](Read-Host "Press Enter to continue") }

function Get-NumberedChoice {
    param([string]$Title,[string[]]$Options)
    Write-Host ""; Write-Host $Title -ForegroundColor Cyan
    for ($i=0; $i -lt $Options.Count; $i++) { Write-Host ("  [{0}] {1}" -f ($i+1), $Options[$i]) -ForegroundColor White }
    do {
        $choice = Read-Host "Enter option number"
        $parsed = 0
        if ([int]::TryParse($choice, [ref]$parsed)) { if ($parsed -ge 1 -and $parsed -le $Options.Count) { return $parsed } }
        Write-WarnMsg "Invalid choice. Please enter a valid number."
    } while ($true)
}

function Ensure-OutputRoot { param([string]$BasePath) if (-not (Test-Path -Path $BasePath)) { New-Item -Path $BasePath -ItemType Directory -Force | Out-Null }; return $BasePath }
function ConvertTo-Array { param([object]$InputObject) if ($null -eq $InputObject) { return @() }; return @($InputObject) }
function Get-SafeCount { param([object]$InputObject) if ($null -eq $InputObject) { return 0 }; return @($InputObject).Count }

function Import-OptionalModule {
    param([string]$Name)
    try {
        if (Get-Module -ListAvailable -Name $Name) { Import-Module $Name -ErrorAction Stop; Write-Good "Loaded module: $Name"; return $true }
        Write-WarnMsg "Module '$Name' is not installed. Related features may be limited."; return $false
    } catch { Write-WarnMsg "Module '$Name' failed to load. Related features may be limited. $($_.Exception.Message)"; return $false }
}

function Get-SafeEvent {
    param([string]$ComputerName,[hashtable]$FilterHashtable)
    try { return @(Get-WinEvent -ComputerName $ComputerName -FilterHashtable $FilterHashtable -ErrorAction Stop) }
    catch { Write-WarnMsg "Unable to read events from $ComputerName. $($_.Exception.Message)"; return @() }
}
function Get-SafeEventByLog {
    param([string]$ComputerName,[string]$LogName,[int]$MaxEvents = 5000)
    try { return @(Get-WinEvent -ComputerName $ComputerName -LogName $LogName -MaxEvents $MaxEvents -ErrorAction Stop) }
    catch { Write-WarnMsg "Unable to read log '$LogName' from $ComputerName. $($_.Exception.Message)"; return @() }
}

function Add-Finding {
    param([ref]$Collection,[string]$Category,[string]$Severity,[string]$Module,[string]$DomainController,[string]$Summary,[string]$Recommendation,[object]$Data = $null)
    $Collection.Value += [pscustomobject]@{ Time=Get-Date; Module=$Module; Category=$Category; Severity=$Severity; DomainController=$DomainController; Summary=$Summary; Recommendation=$Recommendation; Data=$Data }
}
function ConvertTo-SeverityRank { param([string]$Severity) switch ($Severity.ToUpper()) { 'CRITICAL' {4}; 'HIGH' {3}; 'MEDIUM' {2}; 'LOW' {1}; default {0} } }

function Try-GetEventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    $map = @{}
    try {
        $xml = [xml]$Event.ToXml()
        foreach ($node in @($xml.Event.EventData.Data)) { if ($null -ne $node.Name -and $node.Name -ne '') { $map[$node.Name] = $node.'#text' } }
    } catch {}
    return $map
}

function Get-DomainControllersPortable {
    param([bool]$HasADModule)
    if ($HasADModule) {
        try {
            $dcs = @(Get-ADDomainController -Filter * | Sort-Object HostName)
            if ($dcs.Count -gt 0) { return $dcs }
        } catch { Write-WarnMsg "AD DC enumeration failed. $($_.Exception.Message)" }
    }
    Write-WarnMsg "Falling back to local computer as scan target."
    return @([pscustomobject]@{ HostName=$env:COMPUTERNAME; Name=$env:COMPUTERNAME })
}
function Get-DomainNamePortable {
    param([bool]$HasADModule)
    if ($HasADModule) { try { return (Get-ADDomain).DNSRoot } catch { Write-WarnMsg "Could not query AD domain name. $($_.Exception.Message)" } }
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($cs.PartOfDomain -and $cs.Domain) { return $cs.Domain }
    } catch {}
    return $env:USERDNSDOMAIN
}
function Get-CapabilityReport {
    param([bool]$HasADModule,[bool]$HasGPModule,[array]$DomainControllers,[string]$DomainName)
    @(
        [pscustomobject]@{ Check='ActiveDirectory module'; Status=if($HasADModule){'OK'}else{'WARN'}; Detail=if($HasADModule){'Loaded or available'}else{'Missing or unavailable'} }
        [pscustomobject]@{ Check='GroupPolicy module'; Status=if($HasGPModule){'OK'}else{'WARN'}; Detail=if($HasGPModule){'Loaded or available'}else{'Missing or unavailable'} }
        [pscustomobject]@{ Check='Domain name'; Status=if([string]::IsNullOrWhiteSpace($DomainName)){'WARN'}else{'OK'}; Detail=if([string]::IsNullOrWhiteSpace($DomainName)){'Not detected'}else{$DomainName} }
        [pscustomobject]@{ Check='Domain controllers'; Status=if((Get-SafeCount $DomainControllers)-gt 0){'OK'}else{'WARN'}; Detail=("{0} target(s)" -f (Get-SafeCount $DomainControllers)) }
    )
}
function Show-CapabilityReport {
    param([array]$Rows)
    Write-Section "Environment Capability Check" Yellow
    foreach ($row in $Rows) { $color = if ($row.Status -eq 'OK') { 'Green' } else { 'Yellow' }; Write-Host ("[{0}] {1} - {2}" -f $row.Status, $row.Check, $row.Detail) -ForegroundColor $color }
}

function Show-ModuleSubmenu {
    param([string]$ModuleName)
    Write-Section "$ModuleName Module Coverage" Yellow
    switch ($ModuleName) {
        'Kerberos' { "Kerberos TGT activity","Service ticket activity","RC4 encryption indicators","Failed pre-authentication","Password spray indicators" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
        'PrivilegedGroups' { "Domain Admins changes","Enterprise Admins changes","Administrators and operator groups","Privileged membership activity review" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
        'DCSync' { "Replication rights usage","Replication permission changes","DCSync-related indicators" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
        'Kerberoasting' { "Excessive service ticket requests","Service account exposure","Encryption weakness indicators" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
        'LDAP' { "Large LDAP queries","Sensitive attribute queries","Unsigned LDAP bind activity","LDAP performance issues" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
        'GPO' { "GPO create, modify, and delete events","SYSVOL changes","Suspicious file patterns in SYSVOL" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
        'All' { "Run all monitoring modules in sequence","Display executive report on screen","Save TXT and CSV reports to C:\AD_Monitoring_Report" | ForEach-Object -Begin {$i=1} -Process { Write-Host ("  {0}. {1}" -f $i++, $_) -ForegroundColor White } }
    }
    Write-Host ""; Write-Host "This submenu is informational and shows what the selected module covers." -ForegroundColor Gray; Wait-ForEnter
}

function Get-ScanWindowSelection { switch (Get-NumberedChoice -Title "Choose scan window:" -Options @("Last 4 hours","Last 24 hours","Last 7 days")) { 1 {4}; 2 {24}; 3 {168} } }
function Get-ScheduleSelection {
    $choice = Get-NumberedChoice -Title "Choose schedule option:" -Options @("No schedule","Daily","Weekly","Monthly")

    switch ($choice) {
        1 {
            return [pscustomobject]@{
                Type = 'None'
                RunTime = $null
                StartDate = $null
                DayOfWeek = $null
                DayOfMonth = $null
            }
        }
        2 {
            $dateInput = Read-Host "Enter the start date in yyyy-MM-dd format"
            $timeInput = Read-Host "Enter the daily run time in 24-hour format (example: 02:00)"
            try {
                $startDate = [datetime]::ParseExact($dateInput, 'yyyy-MM-dd', $null)
                $timeOnly = [datetime]::ParseExact($timeInput, 'HH:mm', $null)
            }
            catch {
                Write-WarnMsg "Invalid date or time entered. No schedule will be applied."
                return [pscustomobject]@{
                    Type = 'None'
                    RunTime = $null
                    StartDate = $null
                    DayOfWeek = $null
                    DayOfMonth = $null
                }
            }

            return [pscustomobject]@{
                Type = 'Daily'
                RunTime = $timeOnly
                StartDate = $startDate
                DayOfWeek = $null
                DayOfMonth = $null
            }
        }
        3 {
            $day = Read-Host "Enter the weekday for the run (Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, Sunday)"
            $dateInput = Read-Host "Enter the start date in yyyy-MM-dd format"
            $timeInput = Read-Host "Enter the weekly run time in 24-hour format (example: 02:00)"
            try {
                $startDate = [datetime]::ParseExact($dateInput, 'yyyy-MM-dd', $null)
                $timeOnly = [datetime]::ParseExact($timeInput, 'HH:mm', $null)
            }
            catch {
                Write-WarnMsg "Invalid date or time entered. No schedule will be applied."
                return [pscustomobject]@{
                    Type = 'None'
                    RunTime = $null
                    StartDate = $null
                    DayOfWeek = $null
                    DayOfMonth = $null
                }
            }

            return [pscustomobject]@{
                Type = 'Weekly'
                RunTime = $timeOnly
                StartDate = $startDate
                DayOfWeek = $day
                DayOfMonth = $null
            }
        }
        4 {
            $dayOfMonth = Read-Host "Enter the day of month to run (1-28 recommended)"
            $dateInput = Read-Host "Enter the start date in yyyy-MM-dd format"
            $timeInput = Read-Host "Enter the monthly run time in 24-hour format (example: 02:00)"
            try {
                $startDate = [datetime]::ParseExact($dateInput, 'yyyy-MM-dd', $null)
                $timeOnly = [datetime]::ParseExact($timeInput, 'HH:mm', $null)
            }
            catch {
                Write-WarnMsg "Invalid date or time entered. No schedule will be applied."
                return [pscustomobject]@{
                    Type = 'None'
                    RunTime = $null
                    StartDate = $null
                    DayOfWeek = $null
                    DayOfMonth = $null
                }
            }

            return [pscustomobject]@{
                Type = 'Monthly'
                RunTime = $timeOnly
                StartDate = $startDate
                DayOfWeek = $null
                DayOfMonth = $dayOfMonth
            }
        }
    }
}

function Get-CriticalGroupsConfig { @([pscustomobject]@{Name='Domain Admins';Priority='Critical'},[pscustomobject]@{Name='Enterprise Admins';Priority='Critical'},[pscustomobject]@{Name='Schema Admins';Priority='Critical'},[pscustomobject]@{Name='Administrators';Priority='High'},[pscustomobject]@{Name='Account Operators';Priority='High'},[pscustomobject]@{Name='Backup Operators';Priority='Medium'},[pscustomobject]@{Name='DNSAdmins';Priority='High'},[pscustomobject]@{Name='Group Policy Creator Owners';Priority='High'}) }

function Invoke-KerberosModule {
    param([array]$DomainControllers,[datetime]$StartTime)
    Write-Section "Running Module: Kerberos / Authentication" Yellow
    $findings = @()
    foreach ($dc in @(ConvertTo-Array $DomainControllers)) {
        Write-Info "Checking $($dc.HostName)"
        $events = @(Get-SafeEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName='Security'; ID=@(4768,4769,4770,4771,4773,4625,4776); StartTime=$StartTime })
        if ($events.Count -eq 0) { Write-Info "No matching Kerberos or authentication events found on $($dc.HostName)."; continue }
        $rc4 = @($events | Where-Object { $_.Id -eq 4769 -and (Get-SafeCount $_.Properties) -gt 7 -and $_.Properties[7].Value -eq 0x17 })
        if ($rc4.Count -gt 0) { Add-Finding -Collection ([ref]$findings) -Module 'Kerberos' -Category 'Kerberos Encryption' -Severity 'High' -DomainController $dc.HostName -Summary "RC4 service tickets detected: $($rc4.Count)." -Recommendation "Review service account encryption settings and prefer AES." }
        $afterHours = @($events | Where-Object { $_.Id -eq 4768 -and ($_.TimeCreated.Hour -lt 6 -or $_.TimeCreated.Hour -gt 22) })
        if ($afterHours.Count -gt 10) { Add-Finding -Collection ([ref]$findings) -Module 'Kerberos' -Category 'Authentication Timing' -Severity 'Medium' -DomainController $dc.HostName -Summary "After-hours TGT requests detected: $($afterHours.Count)." -Recommendation "Validate whether these logons are expected for admins or service accounts." }
        $preAuth = @($events | Where-Object { $_.Id -eq 4771 })
        if ($preAuth.Count -eq 0) { Write-Info "No failed pre-authentication events found on $($dc.HostName)." }
        $sprayGroups = @($preAuth | Where-Object { (Get-SafeCount $_.Properties) -gt 6 } | Group-Object -Property { $_.Properties[6].Value } | Where-Object { $_.Count -gt 10 })
        foreach ($spray in $sprayGroups) { Add-Finding -Collection ([ref]$findings) -Module 'Kerberos' -Category 'Password Spray' -Severity 'Critical' -DomainController $dc.HostName -Summary "Possible password spray from source '$($spray.Name)' with $($spray.Count) failed pre-authentication attempts." -Recommendation "Investigate the source host or IP and consider containment steps." }
    }
    [pscustomobject]@{ Name='Kerberos'; Findings=$findings }
}

function Invoke-PrivilegedGroupModule {
    param([array]$DomainControllers,[datetime]$StartTime)
    Write-Section "Running Module: Privileged Group Changes" Yellow
    $findings = @(); $criticalGroups = @(Get-CriticalGroupsConfig)
    foreach ($dc in @(ConvertTo-Array $DomainControllers)) {
        Write-Info "Checking $($dc.HostName)"
        $events = @(Get-SafeEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName='Security'; ID=@(4728,4729,4732,4733,4756,4757); StartTime=$StartTime })
        if ($events.Count -eq 0) { Write-Info "No privileged group change events found on $($dc.HostName)."; continue }
        foreach ($evt in $events) {
            $message = [string]$evt.Message
            $match = $criticalGroups | Where-Object { $message -match [regex]::Escape($_.Name) } | Select-Object -First 1
            if (-not $match) { continue }
            $action = switch ($evt.Id) { 4728 {'Member added to global security group'}; 4729 {'Member removed from global security group'}; 4732 {'Member added to local group'}; 4733 {'Member removed from local group'}; 4756 {'Member added to universal security group'}; 4757 {'Member removed from universal security group'}; default {'Group membership change'} }
            Add-Finding -Collection ([ref]$findings) -Module 'PrivilegedGroups' -Category 'Privileged Group Change' -Severity $match.Priority -DomainController $dc.HostName -Summary "$action detected for '$($match.Name)'." -Recommendation "Validate the user, approval, and related change request immediately."
        }
    }
    [pscustomobject]@{ Name='PrivilegedGroups'; Findings=$findings }
}

function Invoke-DCSyncModule {
    param([array]$DomainControllers,[datetime]$StartTime)
    Write-Section "Running Module: DCSync" Yellow
    $findings = @(); $replicationGuids = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2','89e95b76-444d-4c62-991a-0facbeda640c')
    foreach ($dc in @(ConvertTo-Array $DomainControllers)) {
        Write-Info "Checking $($dc.HostName)"
        $events4662 = @(Get-SafeEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName='Security'; ID=4662; StartTime=$StartTime })
        if ($events4662.Count -eq 0) { Write-Info "No Event ID 4662 results found on $($dc.HostName). Advanced DS auditing may not be enabled." }
        foreach ($evt in $events4662) {
            $message = [string]$evt.Message
            foreach ($guid in $replicationGuids) {
                if ($message -match [regex]::Escape($guid)) {
                    $dataMap = Try-GetEventDataMap -Event $evt
                    $account = $dataMap['SubjectUserName']
                    if ([string]::IsNullOrWhiteSpace($account) -and $message -match 'Account Name:\s+([^\r\n]+)') { $account = $Matches[1].Trim() }
                    if ([string]::IsNullOrWhiteSpace($account)) { $account = 'Unknown' }
                    if ($account -notmatch 'SYSTEM|LOCAL SERVICE' -and $account -notmatch '\$$') {
                        Add-Finding -Collection ([ref]$findings) -Module 'DCSync' -Category 'Replication Rights Use' -Severity 'Critical' -DomainController $dc.HostName -Summary "Possible DCSync activity by '$account'." -Recommendation "Review replication rights, investigate account usage, and remove unauthorized permissions."
                    }
                }
            }
        }
        $permChanges = @(Get-SafeEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName='Security'; ID=5136; StartTime=$StartTime } | Where-Object { [string]$_.Message -match '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c' })
        if ($permChanges.Count -eq 0) { Write-Info "No replication permission change events found on $($dc.HostName)." }
        foreach ($evt in $permChanges) { Add-Finding -Collection ([ref]$findings) -Module 'DCSync' -Category 'Replication Permission Change' -Severity 'High' -DomainController $dc.HostName -Summary "Replication rights change detected that may enable DCSync." -Recommendation "Review who granted the permission and remove unauthorized delegations." }
    }
    [pscustomobject]@{ Name='DCSync'; Findings=$findings }
}

function Invoke-KerberoastingModule {
    param([array]$DomainControllers,[datetime]$StartTime,[bool]$HasADModule)
    Write-Section "Running Module: Kerberoasting" Yellow
    $findings = @()
    foreach ($dc in @(ConvertTo-Array $DomainControllers)) {
        Write-Info "Checking $($dc.HostName)"
        $events = @(Get-SafeEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName='Security'; ID=4769; StartTime=$StartTime })
        if ($events.Count -eq 0) { Write-Info "No service ticket events found on $($dc.HostName)."; continue }
        $byAccount = @($events | Group-Object -Property { if ((Get-SafeCount $_.Properties) -gt 0) { $_.Properties[0].Value } else { 'Unknown' } })
        foreach ($account in $byAccount) {
            $buckets = @($account.Group | Group-Object -Property { "{0:yyyy-MM-dd HH}" -f $_.TimeCreated })
            foreach ($bucket in $buckets) {
                $services = @($bucket.Group | ForEach-Object { if ((Get-SafeCount $_.Properties) -gt 2) { $_.Properties[2].Value } } | Where-Object { $_ } | Select-Object -Unique)
                if ($bucket.Count -gt 20 -and $services.Count -gt 5) {
                    $severity = if ($bucket.Count -gt 50) { 'Critical' } elseif ($bucket.Count -gt 25) { 'High' } else { 'Medium' }
                    Add-Finding -Collection ([ref]$findings) -Module 'Kerberoasting' -Category 'Excessive Service Ticket Requests' -Severity $severity -DomainController $dc.HostName -Summary "Possible Kerberoasting pattern for '$($account.Name)' with $($bucket.Count) ticket requests across $($services.Count) services." -Recommendation "Review the requesting account and rotate exposed service account credentials where needed."
                }
            }
        }
    }
    if ($HasADModule) {
        try {
            Write-Info "Reviewing service account risk posture"
            $serviceAccounts = @(Get-ADUser -Filter { ServicePrincipalName -like "*" } -Properties ServicePrincipalName, PasswordLastSet, LastLogonDate, Enabled, msDS-SupportedEncryptionTypes -ErrorAction Stop)
            foreach ($acct in @($serviceAccounts | Where-Object Enabled)) {
                $issues = @()
                if ($acct.PasswordLastSet -and $acct.PasswordLastSet -lt (Get-Date).AddDays(-365)) { $issues += "Password older than 365 days" }
                $enc = $acct.'msDS-SupportedEncryptionTypes'
                if ($null -eq $enc -or (($enc -band 0x18) -eq 0)) { $issues += "AES not clearly enforced" }
                try { $groups = @(Get-ADPrincipalGroupMembership $acct -ErrorAction Stop | Select-Object -ExpandProperty Name); if ($groups -match 'Domain Admins|Enterprise Admins|Administrators') { $issues += "High privilege service account" } } catch {}
                if ($issues.Count -gt 0) { Add-Finding -Collection ([ref]$findings) -Module 'Kerberoasting' -Category 'Service Account Exposure' -Severity 'Medium' -DomainController 'DomainWide' -Summary "Service account '$($acct.SamAccountName)' may be exposed: $($issues -join '; ')." -Recommendation "Rotate passwords, reduce privileges, and enforce stronger Kerberos encryption." }
            }
        } catch { Write-WarnMsg "Service account risk review failed. $($_.Exception.Message)" }
    } else { Write-WarnMsg "ActiveDirectory module unavailable. Service account posture checks were skipped." }
    [pscustomobject]@{ Name='Kerberoasting'; Findings=$findings }
}

function Invoke-LDAPModule {
    param([array]$DomainControllers,[datetime]$StartTime)
    Write-Section "Running Module: LDAP" Yellow
    $findings = @()
    foreach ($dc in @(ConvertTo-Array $DomainControllers)) {
        Write-Info "Checking $($dc.HostName)"
        $dsEvents = @(Get-SafeEventByLog -ComputerName $dc.HostName -LogName 'Directory Service' -MaxEvents 10000 | Where-Object { $_.TimeCreated -ge $StartTime -and $_.Id -in @(1644,1139,2889,2887,2886) })
        if ($dsEvents.Count -eq 0) { Write-Info "No matching Directory Service events found on $($dc.HostName). LDAP diagnostics may be limited." }
        foreach ($evt in $dsEvents) {
            switch ($evt.Id) {
                1644 {
                    $message = [string]$evt.Message
                    if ($message -match 'Client:\s+([^\s]+)') {
                        $client = $Matches[1]
                        if ($message -match 'Entries Returned:\s+(\d+)' -and [int]$Matches[1] -gt 1000) { Add-Finding -Collection ([ref]$findings) -Module 'LDAP' -Category 'Large LDAP Query' -Severity 'High' -DomainController $dc.HostName -Summary "Large LDAP query detected from '$client' returning $($Matches[1]) entries." -Recommendation "Confirm whether the query is expected or a sign of enumeration." }
                        if ($message -match 'userPassword|unixUserPassword|unicodePwd|ms-Mcs-AdmPwd') { Add-Finding -Collection ([ref]$findings) -Module 'LDAP' -Category 'Sensitive Attribute Query' -Severity 'Critical' -DomainController $dc.HostName -Summary "Sensitive LDAP attribute query detected from '$client'." -Recommendation "Investigate the client system, user context, and intended purpose." }
                    }
                }
                2889 { Add-Finding -Collection ([ref]$findings) -Module 'LDAP' -Category 'Unsigned LDAP Bind' -Severity 'High' -DomainController $dc.HostName -Summary "Unsigned LDAP bind detected." -Recommendation "Enforce LDAP signing and identify legacy clients." }
                2887 { Add-Finding -Collection ([ref]$findings) -Module 'LDAP' -Category 'LDAP Signing Weakness' -Severity 'Medium' -DomainController $dc.HostName -Summary "LDAP signing bypass or weak usage detected." -Recommendation "Review DC LDAP policy and client compatibility." }
                1139 { if ([string]$evt.Message -match 'expensive|inefficient') { Add-Finding -Collection ([ref]$findings) -Module 'LDAP' -Category 'LDAP Performance' -Severity 'Low' -DomainController $dc.HostName -Summary "Expensive or inefficient LDAP query detected." -Recommendation "Review the source query and optimize the application or script." } }
            }
        }
    }
    [pscustomobject]@{ Name='LDAP'; Findings=$findings }
}

function Invoke-GPOModule {
    param([array]$DomainControllers,[datetime]$StartTime,[string]$DomainName,[bool]$HasGPModule)
    Write-Section "Running Module: GPO / SYSVOL" Yellow
    $findings = @()
    foreach ($dc in @(ConvertTo-Array $DomainControllers)) {
        Write-Info "Checking $($dc.HostName)"
        $events = @(Get-SafeEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName='Security'; ID=@(5136,5137,5141); StartTime=$StartTime } | Where-Object { [string]$_.Message -match 'CN=Policies,CN=System' })
        if ($events.Count -eq 0) { Write-Info "No GPO change events found on $($dc.HostName)." }
        foreach ($evt in $events) {
            $eventType = switch ($evt.Id) { 5136 {'GPO Modified'}; 5137 {'GPO Created'}; 5141 {'GPO Deleted'}; default {'GPO Activity'} }
            $message = [string]$evt.Message
            $modifiedBy = if ($message -match 'Account Name:\s+([^\r\n]+)') { $Matches[1].Trim() } else { 'Unknown' }
            $objectDn = if ($message -match 'Object DN:\s+([^\r\n]+)') { $Matches[1].Trim() } else { 'Unknown' }
            $gpoName = 'Unknown'
            if ($objectDn -match '\{([A-Fa-f0-9\-]+)\}' -and $HasGPModule) { try { $gpoName = (Get-GPO -Guid $Matches[1] -ErrorAction Stop).DisplayName } catch { $gpoName = 'Unknown or deleted' } }
            $severity = if ($eventType -eq 'GPO Deleted') { 'High' } else { 'Medium' }
            if ($gpoName -match 'temp|test|debug|backdoor' -or $modifiedBy -notmatch 'Domain Admins|Group Policy Creator Owners|Administrator') { $severity = 'High' }
            Add-Finding -Collection ([ref]$findings) -Module 'GPO' -Category 'Group Policy Change' -Severity $severity -DomainController $dc.HostName -Summary "$eventType detected for '$gpoName' by '$modifiedBy'." -Recommendation "Review linked OUs, scripts, scheduled tasks, and startup or logon actions."
        }
    }
    if ([string]::IsNullOrWhiteSpace($DomainName)) { Write-WarnMsg "Domain name could not be detected. SYSVOL checks were skipped."; return [pscustomobject]@{ Name='GPO'; Findings=$findings } }
    $sysvolPath = "\\$DomainName\SYSVOL\$DomainName\Policies"
    if (Test-Path $sysvolPath) {
        try {
            $folders = @(Get-ChildItem -Path $sysvolPath -Directory -ErrorAction Stop | Where-Object { $_.Name -match '^\{[A-Fa-f0-9\-]+\}$' })
            foreach ($folder in $folders) {
                $recent = @(Get-ChildItem -Path $folder.FullName -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $StartTime })
                if ($recent.Count -gt 0) { Add-Finding -Collection ([ref]$findings) -Module 'GPO' -Category 'SYSVOL Change' -Severity 'Medium' -DomainController 'DomainWide' -Summary "Recent SYSVOL changes detected in $($folder.Name): $($recent.Count) items changed." -Recommendation "Inspect file changes and confirm they match the intended GPO update." }
                $suspiciousFiles = @(Get-ChildItem -Path $folder.FullName -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.exe','.dll','.ps1','.bat','.cmd','.vbs','.js') -or $_.Name -match 'backdoor|malware|payload|shell' })
                foreach ($file in $suspiciousFiles) { Add-Finding -Collection ([ref]$findings) -Module 'GPO' -Category 'Suspicious SYSVOL File' -Severity 'High' -DomainController 'DomainWide' -Summary "Potentially risky file found in SYSVOL: $($file.FullName)" -Recommendation "Confirm whether the file is approved, expected, and trusted." }
            }
        } catch { Write-WarnMsg "SYSVOL review failed. $($_.Exception.Message)" }
    } else { Write-WarnMsg "SYSVOL path not reachable: $sysvolPath" }
    [pscustomobject]@{ Name='GPO'; Findings=$findings }
}

function New-ExecutiveSummary {
    param([string]$DomainName,[string]$SelectedModule,[datetime]$StartTime,[datetime]$EndTime,[array]$Findings,[int]$HoursBack)
    $critical = (@($Findings | Where-Object Severity -eq 'Critical')).Count
    $high = (@($Findings | Where-Object Severity -eq 'High')).Count
    $medium = (@($Findings | Where-Object Severity -eq 'Medium')).Count
    $low = (@($Findings | Where-Object Severity -eq 'Low')).Count
    $risk = if ($critical -gt 0) {'High'} elseif ($high -gt 2) {'Elevated'} elseif (($high + $medium) -gt 0) {'Guarded'} else {'Normal'}
    $topCategories = @($Findings | Group-Object Category | Sort-Object Count -Descending | Select-Object -First 5)
    $topModules = @($Findings | Group-Object Module | Sort-Object Count -Descending | Select-Object -First 5)
    $actions = @()
    if ($critical -gt 0) { $actions += "Investigate all critical findings immediately." }
    if ((@($Findings | Where-Object Module -eq 'PrivilegedGroups')).Count -gt 0) { $actions += "Review privileged group changes against approved change tickets." }
    if ((@($Findings | Where-Object Module -eq 'DCSync')).Count -gt 0) { $actions += "Review replication rights and verify no unauthorized DCSync-related access exists." }
    if ((@($Findings | Where-Object Module -eq 'Kerberoasting')).Count -gt 0) { $actions += "Rotate exposed service account credentials and enforce stronger Kerberos encryption." }
    if ((@($Findings | Where-Object Module -eq 'LDAP')).Count -gt 0) { $actions += "Investigate LDAP enumeration patterns and enforce LDAP signing where possible." }
    if ((@($Findings | Where-Object Module -eq 'GPO')).Count -gt 0) { $actions += "Review recent GPO and SYSVOL changes for persistence or unauthorized scripts." }
    if ($actions.Count -eq 0) { $actions += "No notable issues found in the current scan window. Continue routine monitoring." }
    [pscustomobject]@{
        DomainName = if ([string]::IsNullOrWhiteSpace($DomainName)) {'Unknown'} else {$DomainName}
        ModuleSelection = $SelectedModule
        ScanStart = $StartTime
        ScanEnd = $EndTime
        ReviewWindowHrs = $HoursBack
        OverallRisk = $risk
        TotalFindings = (Get-SafeCount $Findings)
        Critical = $critical
        High = $high
        Medium = $medium
        Low = $low
        TopCategories = (($topCategories | ForEach-Object { "{0} ({1})" -f $_.Name, $_.Count }) -join '; ')
        TopModules = (($topModules | ForEach-Object { "{0} ({1})" -f $_.Name, $_.Count }) -join '; ')
        RecommendedActions = $actions
    }
}

function Show-ExecutiveSummary {
    param([object]$Summary)
    Write-Section "Executive Report" Green
    Write-Host ("Domain               : {0}" -f $Summary.DomainName)
    Write-Host ("Module Selection     : {0}" -f $Summary.ModuleSelection)
    Write-Host ("Scan Window          : {0} to {1}" -f $Summary.ScanStart, $Summary.ScanEnd)
    Write-Host ("Review Window Hours  : {0}" -f $Summary.ReviewWindowHrs)
    Write-Host ("Overall Risk         : {0}" -f $Summary.OverallRisk)
    Write-Host ("Total Findings       : {0}" -f $Summary.TotalFindings)
    Write-Host ("Critical             : {0}" -f $Summary.Critical)
    Write-Host ("High                 : {0}" -f $Summary.High)
    Write-Host ("Medium               : {0}" -f $Summary.Medium)
    Write-Host ("Low                  : {0}" -f $Summary.Low)
    Write-Host ("Top Modules          : {0}" -f $Summary.TopModules)
    Write-Host ("Top Categories       : {0}" -f $Summary.TopCategories)
    Write-Host ""
    Write-Host "Recommended Actions:" -ForegroundColor Yellow
    foreach ($action in @($Summary.RecommendedActions)) { Write-Host ("  - {0}" -f $action) }
}
function Show-DetailedFindings {
    param([array]$Findings)
    Write-Section "Detailed Findings On Screen" Cyan
    if ((Get-SafeCount $Findings) -eq 0) { Write-Good "No findings were generated for the selected module and time range."; return }
    $display = @($Findings | Sort-Object @{ Expression = { ConvertTo-SeverityRank $_.Severity }; Descending = $true }, Time -Descending | Select-Object Time, Module, Category, Severity, DomainController, Summary)
    $display | Format-Table -AutoSize
}
function Export-Reports {
    param([string]$OutputRoot,[object]$Summary,[array]$Findings)
    $txtPath = Join-Path $OutputRoot "AD_Monitoring_Summary.txt"
    $csvPath = Join-Path $OutputRoot "AD_Monitoring_Findings.csv"
    $lines = @(
        "ACTIVE DIRECTORY MONITORING SUMMARY",
        ("Generated: {0}" -f (Get-Date)),
        "",
        ("Domain              : {0}" -f $Summary.DomainName),
        ("Module Selection    : {0}" -f $Summary.ModuleSelection),
        ("Scan Window         : {0} to {1}" -f $Summary.ScanStart, $Summary.ScanEnd),
        ("Review Window Hours : {0}" -f $Summary.ReviewWindowHrs),
        ("Overall Risk        : {0}" -f $Summary.OverallRisk),
        ("Total Findings      : {0}" -f $Summary.TotalFindings),
        ("Critical            : {0}" -f $Summary.Critical),
        ("High                : {0}" -f $Summary.High),
        ("Medium              : {0}" -f $Summary.Medium),
        ("Low                 : {0}" -f $Summary.Low),
        ("Top Modules         : {0}" -f $Summary.TopModules),
        ("Top Categories      : {0}" -f $Summary.TopCategories),
        "",
        "Recommended Actions:"
    )
    foreach ($action in @($Summary.RecommendedActions)) { $lines += (" - {0}" -f $action) }
    $lines += ""; $lines += "Detailed Findings:"; $lines += ""
    if ((Get-SafeCount $Findings) -gt 0) {
        foreach ($finding in @($Findings | Sort-Object @{ Expression = { ConvertTo-SeverityRank $_.Severity }; Descending = $true }, Time -Descending)) {
            $lines += ("[{0}] [{1}] [{2}] [{3}] {4}" -f $finding.Time, $finding.Severity, $finding.Module, $finding.DomainController, $finding.Summary)
            $lines += ("  Recommendation: {0}" -f $finding.Recommendation)
            $lines += ""
        }
    } else { $lines += "No findings generated." }
    Set-Content -Path $txtPath -Value $lines -Encoding UTF8
    @($Findings) | Select-Object Time, Module, Category, Severity, DomainController, Summary, Recommendation | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
    [pscustomobject]@{ Txt=$txtPath; Csv=$csvPath }
}

function Register-ADMonitorSchedule {
    param(
        [string]$ScheduleType,
        [string]$TaskName,
        [string]$ScriptPath,
        [string]$SelectedModule,
        [int]$HoursBack,
        [string]$OutputRoot,
        [datetime]$ScheduleStartDate,
        [datetime]$ScheduleRunTime,
        [string]$ScheduleDayOfWeek,
        [string]$ScheduleDayOfMonth
    )

    if ($ScheduleType -eq 'None') { return }

    if (-not (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue)) {
        Write-WarnMsg "Scheduled task cmdlets are not available on this system. Scheduling was skipped."
        return
    }

    if ($null -eq $ScheduleRunTime) {
        Write-WarnMsg "Schedule time was not provided. Scheduling was skipped."
        return
    }

    Write-Section "Schedule Setup" Yellow

    if ($null -eq $ScheduleStartDate) {
        $ScheduleStartDate = Get-Date
    }

    $runAt = Get-Date -Year $ScheduleStartDate.Year -Month $ScheduleStartDate.Month -Day $ScheduleStartDate.Day -Hour $ScheduleRunTime.Hour -Minute $ScheduleRunTime.Minute -Second 0

    $actionArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -NonInteractive -SelectedModule $SelectedModule -HoursBack $HoursBack -OutputRoot `"$OutputRoot`" -ScheduleType None"
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $actionArgs

    switch ($ScheduleType) {
        'Daily' {
            $trigger = New-ScheduledTaskTrigger -Daily -At $runAt
        }
        'Weekly' {
            if ([string]::IsNullOrWhiteSpace($ScheduleDayOfWeek)) {
                Write-WarnMsg "Weekly schedule requires a weekday. Scheduling was skipped."
                return
            }
            $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $ScheduleDayOfWeek -At $runAt
        }
        'Monthly' {
            if ([string]::IsNullOrWhiteSpace($ScheduleDayOfMonth)) {
                Write-WarnMsg "Monthly schedule requires a day of month. Scheduling was skipped."
                return
            }
            $trigger = New-ScheduledTaskTrigger -Monthly -DaysOfMonth $ScheduleDayOfMonth -At $runAt
        }
        default {
            return
        }
    }

    try {
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Description "Active Directory Monitoring Task" -RunLevel Highest -Force | Out-Null
        Write-Good "Scheduled task '$TaskName' created successfully."
        Write-Info ("Schedule start date : {0}" -f $ScheduleStartDate.ToString('yyyy-MM-dd'))
        Write-Info ("Schedule run time   : {0}" -f $ScheduleRunTime.ToString('HH:mm'))
        if (-not [string]::IsNullOrWhiteSpace($ScheduleDayOfWeek)) {
            Write-Info ("Schedule weekday    : {0}" -f $ScheduleDayOfWeek)
        }
        if (-not [string]::IsNullOrWhiteSpace($ScheduleDayOfMonth)) {
            Write-Info ("Schedule day        : {0}" -f $ScheduleDayOfMonth)
        }
    }
    catch {
        Write-WarnMsg "Failed to create scheduled task. $($_.Exception.Message)"
    }
}

function Invoke-SafeModule { param([string]$Name,[scriptblock]$ScriptBlock) try { & $ScriptBlock } catch { Write-WarnMsg "$Name module failed but the run will continue. $($_.Exception.Message)"; [pscustomobject]@{ Name=$Name; Findings=@(); Error=$_.Exception.Message } } }

try {
    Ensure-OutputRoot -BasePath $OutputRoot | Out-Null
    Show-Banner
    $HasADModule = Import-OptionalModule -Name 'ActiveDirectory'
    $HasGPModule = Import-OptionalModule -Name 'GroupPolicy'
    $DomainName = Get-DomainNamePortable -HasADModule $HasADModule
    $DomainControllers = Get-DomainControllersPortable -HasADModule $HasADModule
    Show-CapabilityReport -Rows (Get-CapabilityReport -HasADModule $HasADModule -HasGPModule $HasGPModule -DomainControllers $DomainControllers -DomainName $DomainName)
    $scriptPath = $MyInvocation.MyCommand.Path
    $ScheduleStartDate = $null
    $ScheduleRunTime = $null
    $ScheduleDayOfWeek = $null
    $ScheduleDayOfMonth = $null
    Write-Good ("Reports Path: {0}" -f $OutputRoot)
    if (-not $NonInteractive) {
        $SelectedModule = Get-MainMenuSelection
        if ($SelectedModule -eq 'Exit') { Write-Info "Exiting guided tool."; exit 0 }
        Show-ModuleSubmenu -ModuleName $SelectedModule
        $HoursBack = Get-ScanWindowSelection
        $scheduleConfig = Get-ScheduleSelection
        $ScheduleType = $scheduleConfig.Type
        $ScheduleStartDate = $scheduleConfig.StartDate
        $ScheduleRunTime = $scheduleConfig.RunTime
        $ScheduleDayOfWeek = $scheduleConfig.DayOfWeek
        $ScheduleDayOfMonth = $scheduleConfig.DayOfMonth
    }
    $startTime = (Get-Date).AddHours(-$HoursBack)
    $endTime = Get-Date
    Write-Section "Run Settings" Cyan
    Write-Host ("Selected Module : {0}" -f $SelectedModule)
    Write-Host ("Scan Window     : Last {0} hours" -f $HoursBack)
    Write-Host ("Schedule Type   : {0}" -f $ScheduleType)
    if ($ScheduleType -ne 'None' -and $null -ne $ScheduleStartDate) { Write-Host ("Schedule Date   : {0}" -f $ScheduleStartDate.ToString('yyyy-MM-dd')) }
    if ($ScheduleType -ne 'None' -and $null -ne $ScheduleRunTime) { Write-Host ("Schedule Time   : {0}" -f $ScheduleRunTime.ToString('HH:mm')) }
    if ($ScheduleType -eq 'Weekly' -and -not [string]::IsNullOrWhiteSpace($ScheduleDayOfWeek)) { Write-Host ("Schedule Weekday: {0}" -f $ScheduleDayOfWeek) }
    if ($ScheduleType -eq 'Monthly' -and -not [string]::IsNullOrWhiteSpace($ScheduleDayOfMonth)) { Write-Host ("Schedule Day    : {0}" -f $ScheduleDayOfMonth) }
    Write-Host ("Output Folder   : {0}" -f $OutputRoot)
    Write-Host ("Domain          : {0}" -f $(if ([string]::IsNullOrWhiteSpace($DomainName)) {'Unknown'} else {$DomainName}))
    Write-Host ("Targets         : {0}" -f (Get-SafeCount $DomainControllers))
    $results = @{}; $allFindings = @()
    switch ($SelectedModule) {
        'Kerberos' { $results.Kerberos = Invoke-SafeModule -Name 'Kerberos' -ScriptBlock { Invoke-KerberosModule -DomainControllers $DomainControllers -StartTime $startTime }; $allFindings += @($results.Kerberos.Findings) }
        'PrivilegedGroups' { $results.PrivilegedGroups = Invoke-SafeModule -Name 'PrivilegedGroups' -ScriptBlock { Invoke-PrivilegedGroupModule -DomainControllers $DomainControllers -StartTime $startTime }; $allFindings += @($results.PrivilegedGroups.Findings) }
        'DCSync' { $results.DCSync = Invoke-SafeModule -Name 'DCSync' -ScriptBlock { Invoke-DCSyncModule -DomainControllers $DomainControllers -StartTime $startTime }; $allFindings += @($results.DCSync.Findings) }
        'Kerberoasting' { $results.Kerberoasting = Invoke-SafeModule -Name 'Kerberoasting' -ScriptBlock { Invoke-KerberoastingModule -DomainControllers $DomainControllers -StartTime $startTime -HasADModule $HasADModule }; $allFindings += @($results.Kerberoasting.Findings) }
        'LDAP' { $results.LDAP = Invoke-SafeModule -Name 'LDAP' -ScriptBlock { Invoke-LDAPModule -DomainControllers $DomainControllers -StartTime $startTime }; $allFindings += @($results.LDAP.Findings) }
        'GPO' { $results.GPO = Invoke-SafeModule -Name 'GPO' -ScriptBlock { Invoke-GPOModule -DomainControllers $DomainControllers -StartTime $startTime -DomainName $DomainName -HasGPModule $HasGPModule }; $allFindings += @($results.GPO.Findings) }
        'All' {
            $results.Kerberos = Invoke-SafeModule -Name 'Kerberos' -ScriptBlock { Invoke-KerberosModule -DomainControllers $DomainControllers -StartTime $startTime }
            $results.PrivilegedGroups = Invoke-SafeModule -Name 'PrivilegedGroups' -ScriptBlock { Invoke-PrivilegedGroupModule -DomainControllers $DomainControllers -StartTime $startTime }
            $results.DCSync = Invoke-SafeModule -Name 'DCSync' -ScriptBlock { Invoke-DCSyncModule -DomainControllers $DomainControllers -StartTime $startTime }
            $results.Kerberoasting = Invoke-SafeModule -Name 'Kerberoasting' -ScriptBlock { Invoke-KerberoastingModule -DomainControllers $DomainControllers -StartTime $startTime -HasADModule $HasADModule }
            $results.LDAP = Invoke-SafeModule -Name 'LDAP' -ScriptBlock { Invoke-LDAPModule -DomainControllers $DomainControllers -StartTime $startTime }
            $results.GPO = Invoke-SafeModule -Name 'GPO' -ScriptBlock { Invoke-GPOModule -DomainControllers $DomainControllers -StartTime $startTime -DomainName $DomainName -HasGPModule $HasGPModule }
            $allFindings += @($results.Kerberos.Findings); $allFindings += @($results.PrivilegedGroups.Findings); $allFindings += @($results.DCSync.Findings); $allFindings += @($results.Kerberoasting.Findings); $allFindings += @($results.LDAP.Findings); $allFindings += @($results.GPO.Findings)
        }
        default { throw "Unknown module selection: $SelectedModule" }
    }
    $allFindings = @($allFindings | Where-Object { $_ })
    $summary = New-ExecutiveSummary -DomainName $DomainName -SelectedModule $SelectedModule -StartTime $startTime -EndTime $endTime -Findings $allFindings -HoursBack $HoursBack
    Show-ExecutiveSummary -Summary $summary
    Show-DetailedFindings -Findings $allFindings
    $reportFiles = Export-Reports -OutputRoot $OutputRoot -Summary $summary -Findings $allFindings
    Write-Section "Saved Reports" Green
    Write-Host ("TXT Summary : {0}" -f $reportFiles.Txt)
    Write-Host ("CSV Report  : {0}" -f $reportFiles.Csv)
    if (-not $NonInteractive -and $ScheduleType -ne 'None') { Register-ADMonitorSchedule -ScheduleType $ScheduleType -TaskName $TaskName -ScriptPath $scriptPath -SelectedModule $SelectedModule -HoursBack $HoursBack -OutputRoot $OutputRoot }
    Write-Good "Monitoring run completed successfully."
}
catch {
    Write-Bad "The script stopped because of an error."
    Write-Bad $_.Exception.Message
    exit 1
}
