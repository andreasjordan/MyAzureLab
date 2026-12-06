$ErrorActionPreference = 'Continue'

Import-Module -Name AutomatedLab

$LabName          = 'TestingDbatools'
$LabNetworkBase   = '192.168.3'

$LabAdminUser     = 'Admin'
$LabAdminPassword = 'P@ssw0rd'

$LabDomainName    = 'ordix.local'


# Snapshots were removed from this lab on purpose: the Level0 checkpoints never worked well, a
# drifted lab is repaired in place (testing-dbatools\Reset-TestEnvironment.ps1), and the recovery
# story for everything else is rebuilding the lab from time to time.
#
# The lab lifecycle lives in the sibling scripts start_, stop_ and remove_TestingDbatools.ps1.

function Send-Status {
    Param([string]$Message)
    Add-Content -Path "$PSScriptRoot\status.txt" -Value "$([datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss')) - $Message"
    if ($env:MyStatusUrl) {
        $requestParams = @{
            Uri             = $env:MyStatusUrl
            Method          = 'Post'
            ContentType     = 'application/json'
            Body            = @{
                IP      = '127.0.0.1'
                Host    = 'localhost'
                Message = $Message
            } | ConvertTo-Json -Compress
            UseBasicParsing = $true
        }
        try {
            $null = Invoke-WebRequest @requestParams
        } catch {
            Write-Warning -Message "Failed to send status: $_"
        }
    }
}

# The DC answers the DNS queries of the lab and forwards what it does not know to these two servers (see
# 'Setting DNS forwarders'). The first lab had no forwarders, so the DC resolved external names through the
# root hints; that is the suspect for the "remote name could not be resolved" failures of the test runs.
$LabDnsServer     = '1.1.1.1'
$LabDnsServer2    = '8.8.8.8'

$MachineDefinitionDefaults = @{
    OperatingSystem = 'Windows Server 2025 Standard Evaluation (Desktop Experience)'
    Processors      = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
    Memory          = 2GB
    Network         = $LabName
    Gateway         = "$LabNetworkBase.1"
    DomainName      = $LabDomainName
    TimeZone        = 'W. Europe Standard Time'
}

$MachineDefinition = @(
    @{
        Name            = 'DC'
        IpAddress       = "$LabNetworkBase.10"
        DnsServer1      = $LabDnsServer
        DnsServer2      = $LabDnsServer2
        Roles           = @(
            'RootDC'
            'CaRoot'
        )
    }
    # Memory budget: BASE is an E4s_v6 with 32GB, but the guests can only claim about 23.5GB: the
    # Hyper-V host reserve and the processes on BASE (ISE, VS Code, Claude Code) take the rest.
    # On 2026-11-24 the build with 26GB failed: with 23GB assigned, the Hyper-V Dynamic Memory
    # Balancer reported 0.9GB available and SQL04 (3GB) could not start.
    # ADMIN01 runs the full test suites plus SSMS, VS Code and Claude Code. Since 2026-12-05 the test
    # runner starts a new process every 100 test files, and the largest of them took 3.0GB.
    # SQL03 and SQL04 host three instances each, which is where connection timeouts and memory grant
    # timeouts under load came from on 2GB. With 3GB, SQL03 still had only 410MB available in the
    # median of a full test run (2026-12-05), so SQL03 and SQL04 got 1GB more: from ADMIN01 (9GB
    # before) and from SQL01 and SQL02 (3GB before), which host one failover cluster instance each.
    # testing-dbatools\06_configure_instances.ps1 gives every instance 640MB.
    # Current total: 2 (DC) + 8 (ADMIN01) + 2.5 + 2.5 (SQL01/02) + 4 + 4 (SQL03/04) = 23GB.
    @{
        Name            = 'ADMIN01'
        IpAddress       = "$LabNetworkBase.20"
        Memory          = 8GB
    }
    @{
        Name            = 'SQL01'
        IpAddress       = "$LabNetworkBase.31"
        Memory          = 2560MB
    }
    @{
        Name            = 'SQL02'
        IpAddress       = "$LabNetworkBase.32"
        Memory          = 2560MB
    }
    @{
        Name            = 'SQL03'
        IpAddress       = "$LabNetworkBase.33"
        Memory          = 4GB
    }
    @{
        Name            = 'SQL04'
        IpAddress       = "$LabNetworkBase.34"
        Memory          = 4GB
    }
)


$FileServerFolder = @(
    @{
        Path  = 'FileServer'
        Share = @{
            Name   = 'FileServer'
        }
    }
    @{
        Path  = 'FileServer\Software'
        Share = @{
            Name   = 'Software'
        }
    }
    @{
        Path  = 'FileServer\Software\SQLServer'
    }
    @{
        Path  = 'FileServer\Software\SQLServer\ISO'
    }
    @{
        Path      = 'FileServer\Software\SQLServer\ISO\SQLServer2025'
        ExpandISO = "$labSources\ISOs\SQLServer2025-x64-ENU.iso"
    }
    @{
        Path      = 'FileServer\Software\SQLServer\ISO\SQLServer2022'
        ExpandISO = "$labSources\ISOs\enu_sql_server_2022_developer_edition_x64_dvd_7cacf733.iso"
    }
    @{
        Path      = 'FileServer\Software\SQLServer\ISO\SQLServer2019'
        ExpandISO = "$labSources\ISOs\en_sql_server_2019_developer_x64_dvd_e5ade34a.iso"
    }
    @{
        Path         = 'FileServer\Software\SQLServer\CU'
        DownloadFile = @{
            Name = 'Get-CU.ps1'
            Url  = 'https://raw.githubusercontent.com/andreasjordan/demos/master/dbatools/Get-CU.ps1'
        }
    }
    @{
        Path     = 'FileServer\SampleDatabases'
        DownloadFile = @(
            @{
                Name = 'AdventureWorks2025.bak'
                Url  = 'https://github.com/Microsoft/sql-server-samples/releases/download/adventureworks/AdventureWorks2025.bak'
            }
            @{
                Name = 'AdventureWorks2022.bak'
                Url  = 'https://github.com/Microsoft/sql-server-samples/releases/download/adventureworks/AdventureWorks2022.bak'
            }
            @{
                Name = 'AdventureWorks2019.bak'
                Url  = 'https://github.com/Microsoft/sql-server-samples/releases/download/adventureworks/AdventureWorks2019.bak'
            }
            @{
                Name = 'AdventureWorks2017.bak'
                Url  = 'https://github.com/Microsoft/sql-server-samples/releases/download/adventureworks/AdventureWorks2017.bak'
            }
        )
        Share = @{
            Name   = 'SampleDatabases'
        }
    }
    @{
        Path  = 'FileServer\Backup'
        Share = @{
            Name   = 'Backup'
        }
    }
    @{
        Path  = 'FileServer\Temp'
        Share = @{
            Name   = 'Temp'
        }
    }
    @{
        Path  = 'FileServer\appveyor-lab'
        Share = @{
            Name   = 'appveyor-lab'
        }
    }
)

$ChocolateyPackages = @(
    'powershell-core'
    'notepadplusplus'
    '7zip'
    'git'
    'vscode'
    'sql-server-management-studio'
    'sqlcmd'
    # gh and jq belong to the ADMIN01 bootstrap: gh for the GitHub identity and the private
    # claude-memory repo, jq for the JSON parsing the dbatools Claude Code hooks need.
    # dotnet-sdk is for the C# SMO test project.
    'gh'
    'jq'
    'dotnet-sdk'
)

# Installed for the lab admin after the chocolatey packages. Claude Code is used as the VS Code
# extension, not as the standalone app (testing-dbatools\bootstrap_admin01.md, step 3).
$VSCodeExtensions = @(
    'anthropic.claude-code'
    'ms-vscode.powershell'
)

$PowerShellModules = @(
    'PSFramework'
    'dbatools'
)



### End of configuration ###

Send-Status -Message "Installing Lab"

New-LabDefinition -Name $LabName -DefaultVirtualizationEngine HyperV
Set-LabInstallationCredential -Username $LabAdminUser -Password $LabAdminPassword
Add-LabDomainDefinition -Name $LabDomainName -AdminUser $LabAdminUser -AdminPassword $LabAdminPassword
Add-LabVirtualNetworkDefinition -Name $LabName -AddressSpace "$LabNetworkBase.0/24"
foreach ($md in $MachineDefinition) {
    # $md = $MachineDefinition[0]
    $lmd = @{ }
    foreach ($key in $MachineDefinitionDefaults.Keys) {
        $lmd.$key = $MachineDefinitionDefaults.$key
    }
    foreach ($key in $md.Keys) {
        $lmd.$key = $md.$key
    }
    $lmd.ResourceName = "$LabName-$($md.Name)"
    Add-LabMachineDefinition @lmd
}
Install-Lab -NoValidation


Send-Status -Message 'Creating NetNat'
$null = New-NetNat -Name $LabName -InternalIPInterfaceAddressPrefix "$LabNetworkBase.0/24"


Send-Status -Message 'Disabling Windows Updates'
Invoke-LabCommand -ComputerName (Get-LabVM) -ActivityName 'Disabling Windows Updates' -ScriptBlock { 
    # https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings
    try {
        Set-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU -Name NoAutoUpdate -Value 1
        $true
    } catch {
        Write-Warning -Message "Failed to disable Windows Updates: $_"
        $false
    }
}


Send-Status -Message 'Disabling Firewall'
Invoke-LabCommand -ComputerName (Get-LabVM) -ActivityName 'Disabling Firewall' -ScriptBlock { 
    try {
        Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled False
        $true
    } catch {
        Write-Warning -Message "Failed to disable Firewall: $_"
        $false
    }
}


Send-Status -Message "Removing Windows Defender and auto-logon from the servers"
# Memory, measured on 2026-12-05: Defender took about 300 MB on every server, and the session that is logged on at
# every boot (AutomatedLab sets AutoAdminLogon) about 200 MB more for the shell, the start menu and the search.
# That was 2.5 GB of the 23 GB the guests have. The servers download nothing and the lab is reachable only from
# the home address. ADMIN01 is left alone: it is the workstation, and it fetches packages from the internet.
# The removal of Defender needs a restart, which also ends the logged-on session. The DC goes first, because the
# other servers need it at startup.
Invoke-LabCommand -ComputerName DC, SQL01, SQL02, SQL03, SQL04 -ActivityName "Removing Windows Defender and auto-logon" -ScriptBlock {
    try {
        $null = Uninstall-WindowsFeature -Name Windows-Defender
        $winlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        Set-ItemProperty -Path $winlogonPath -Name AutoAdminLogon -Value "0"
        foreach ($valueName in "DefaultPassword", "AutoLogonCount") {
            if ($null -ne (Get-ItemProperty -Path $winlogonPath -Name $valueName -ErrorAction SilentlyContinue)) {
                Remove-ItemProperty -Path $winlogonPath -Name $valueName
            }
        }
        $true
    } catch {
        Write-Warning -Message "Failed to remove Windows Defender and auto-logon: $_"
        $false
    }
}
Restart-LabVM -ComputerName DC -Wait
Wait-LabADReady -ComputerName DC
Restart-LabVM -ComputerName SQL01, SQL02, SQL03, SQL04 -Wait


Send-Status -Message 'Setting DNS forwarders'
Invoke-LabCommand -ComputerName DC -ActivityName 'Setting DNS forwarders' -ArgumentList $LabDnsServer, $LabDnsServer2 -ScriptBlock {
    param ($DnsServer1, $DnsServer2)

    try {
        Set-DnsServerForwarder -IPAddress $DnsServer1, $DnsServer2
        $true
    } catch {
        Write-Warning -Message "Failed to set DNS forwarders: $_"
        $false
    }
}


Send-Status -Message 'Prepare Domain'
Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Domain' -ArgumentList $LabAdminPassword -ScriptBlock {
    param ($Password)

    try {
        if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory}
        Start-Transcript -Path C:\Temp\PrepareDomain.log

        Import-Module -Name KDS
        Import-Module -Name ActiveDirectory
        Import-Module -Name GroupPolicy

        $adminComputerOU = New-ADOrganizationalUnit -Name AdminComputer -ProtectedFromAccidentalDeletion:$false -PassThru
        $adminUserOU = New-ADOrganizationalUnit -Name AdminUser -ProtectedFromAccidentalDeletion:$false -PassThru
        $sqlComputerOU = New-ADOrganizationalUnit -Name SqlComputer -ProtectedFromAccidentalDeletion:$false -PassThru
        $sqlUserOU = New-ADOrganizationalUnit -Name SqlUser -ProtectedFromAccidentalDeletion:$false -PassThru

        Get-ADComputer -Filter 'Name -like "ADMIN*"' | Move-ADObject -TargetPath $adminComputerOU.DistinguishedName
        Get-ADComputer -Filter 'Name -like "SQL*"' | Move-ADObject -TargetPath $sqlComputerOU.DistinguishedName

        $accountPassword = (ConvertTo-SecureString -String $Password -AsPlainText -Force)
        New-ADUser -Name SQLAdmin -AccountPassword $accountPassword -Enabled $true -Path $sqlUserOU.DistinguishedName
        New-ADUser -Name SQLUser1 -AccountPassword $accountPassword -Enabled $true -Path $sqlUserOU.DistinguishedName
        New-ADUser -Name SQLUser2 -AccountPassword $accountPassword -Enabled $true -Path $sqlUserOU.DistinguishedName
        New-ADUser -Name SQLUser3 -AccountPassword $accountPassword -Enabled $true -Path $sqlUserOU.DistinguishedName
        New-ADUser -Name SQLUser4 -AccountPassword $accountPassword -Enabled $true -Path $sqlUserOU.DistinguishedName
        New-ADUser -Name SQLUser5 -AccountPassword $accountPassword -Enabled $true -Path $sqlUserOU.DistinguishedName

        New-ADGroup -Name SQLAdmins -GroupCategory Security -GroupScope Global -Path $sqlUserOU.DistinguishedName
        New-ADGroup -Name SQLUsers -GroupCategory Security -GroupScope Global -Path $sqlUserOU.DistinguishedName

        Add-ADGroupMember -Identity SQLAdmins -Members SQLAdmin
        Add-ADGroupMember -Identity SQLUsers -Members SQLUser1, SQLUser2, SQLUser3, SQLUser4, SQLUser5

        # Setup of gMSA for SQL Server

        if (-not (Get-KdsRootKey)) {
            $null = Add-KdsRootKey -EffectiveTime ([datetime]::Now).AddHours(-10)
        }

        $serviceAccountName        = 'gMSA-SQLServer'
        $serviceAccountDescription = 'Group-managed service account for SQL Server'

        $computerName              = (Get-ADComputer -Filter 'Name -like "SQL*"').Name
        $computerAccountName       = $computerName | ForEach-Object { $_ + '$' }
        $serviceAccountDNSHostName = "$serviceAccountName.$((Get-ADDomain).DNSRoot)"

        $adServiceAccountParams = @{
            Path                                       = $sqlUserOU.DistinguishedName
            Name                                       = $serviceAccountName
            Description                                = $serviceAccountDescription
            DNSHostName                                = $serviceAccountDNSHostName
            PrincipalsAllowedToRetrieveManagedPassword = $computerAccountName
            Enabled                                    = $true
        }

        $serviceAcccount = New-ADServiceAccount @adServiceAccountParams -PassThru
        $null = dsacls $serviceAcccount.DistinguishedName /G "SELF:RPWP;servicePrincipalName"

        New-ADGroup -Name SQLServiceAccounts -GroupCategory Security -GroupScope Global -Path $sqlUserOU.DistinguishedName
        Add-ADGroupMember -Identity SQLServiceAccounts -Members (Get-ADServiceAccount -Identity $serviceAccountName)

        Stop-Transcript
        $true
    } catch {
        Write-Warning -Message "Failed to prepare domain: $_"
        $false
    }
}


Send-Status -Message 'Prepare Fileserver'
foreach ($folder in $FileServerFolder) {
    # $folder = $fileServerConfig.Folder[0]

    Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Fileserver' -ArgumentList "C:\$($folder.Path)" -ScriptBlock { 
        param($Path) 
        try {
            $null = New-Item -Path $Path -ItemType Directory
            $true
        } catch {
            Write-Warning -Message "Failed to create directory: $_"
            $false
        }
    }

    if ($folder.ExpandISO) {
        $isoImage = Mount-LabIsoImage -ComputerName DC -IsoPath $folder.ExpandISO -PassThru
        Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Fileserver' -ArgumentList "C:\$($folder.Path)", $isoImage.DriveLetter -ScriptBlock { 
            param($Path, $DriveLetter) 
            try {
                $null = New-Item -Path $Path -ItemType Directory -Force
                Copy-Item -Path "$DriveLetter\*" -Destination $Path -Recurse 
                $true
            } catch {
                Write-Warning -Message "Failed to expand ISO: $_"
                $false
            }
        }
        Dismount-LabIsoImage -ComputerName DC 
    }

    foreach ($file in $folder.DownloadFile) {
        Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Fileserver' -ArgumentList $file.Url, "C:\$($folder.Path)\$($file.Name)" -ScriptBlock { 
            param($Uri, $OutFile)
            try {
                Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing 
                $true
            } catch {
                Write-Warning -Message "Failed to download file: $_"
                $false
            }
        }
    }

    foreach ($file in $folder.CopyFile) {
        Copy-LabFileItem -ComputerName DC -Path $file -DestinationFolderPath "C:\$($folder.Path)"
    }

    if ($folder.CopyFolder) {
        Copy-LabFileItem -ComputerName DC -Path "$($folder.CopyFolder)\*" -DestinationFolderPath "C:\$($folder.Path)" -Recurse
    }

    if ($folder.Access) {
        Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Fileserver' -ArgumentList $folder.Path, $folder.Access -ScriptBlock { 
            param($Path, $Access)
            try {
                foreach ($acc in $Access) {
                    $accessRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                        "$domainName\$($acc.AccountName)",
                        $acc.AccessRight,
                        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit + [System.Security.AccessControl.InheritanceFlags]::ObjectInherit,
                        [System.Security.AccessControl.PropagationFlags]::None,
                        'Allow'
                    )
                    $acl = Get-Acl -Path "C:\$Path"
                    $acl.SetAccessRule($accessRule)
                    Set-Acl -Path "C:\$Path" -AclObject $acl
                }
                $true
            } catch {
                Write-Warning -Message "Failed to set access rights: $_"
                $false
            }
        }
    }

    if ($folder.Share) {
        Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Fileserver' -ArgumentList $folder.Path, $folder.Share -ScriptBlock { 
            param($Path, $Share)
            try {
                $domainName = (Get-ADDomain).NetBIOSName
                $null = New-SmbShare -Path "C:\$Path" -Name $Share.Name
                foreach ($access in $Share.Access) {
                    $null = Grant-SmbShareAccess -Name $Share.Name -AccountName "$domainName\$($access.AccountName)" -AccessRight $access.AccessRight -Force
                }
                if (-not $Share.Access) {
                    $null = Grant-SmbShareAccess -Name $Share.Name -AccountName 'Everyone' -AccessRight Full -Force
                }
                $true
            } catch {
                Write-Warning -Message "Failed to create SMB share: $_"
                $false
            }
        }
    }
}

Invoke-LabCommand -ComputerName DC -ActivityName 'Prepare Fileserver' -ScriptBlock {
    try {
        $dnsRoot = (Get-ADDomain).DNSRoot
        Add-DnsServerResourceRecordCName -ComputerName dc -ZoneName $dnsRoot -HostNameAlias dc.$dnsRoot -Name fs
        $true
    } catch {
        Write-Warning -Message "Failed to create DNS CNAME record: $_"
        $false
    }
}


Send-Status -Message 'Installing RSAT'
Install-LabWindowsFeature -ComputerName ADMIN01 -FeatureName RSAT-Clustering, RSAT-AD-Tools -IncludeAllSubFeature
Restart-LabVM -ComputerName ADMIN01 -Wait
Start-Sleep -Seconds 30


Send-Status -Message 'Installing Chocolatey Packages'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Installing Chocolatey Packages' -ArgumentList @(, $ChocolateyPackages) -ScriptBlock { 
    param($ChocolateyPackages)

    $ErrorActionPreference = 'Stop'

    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory}
    $logPath = 'C:\Temp\InstallChocolateyPackages.log'

    try {
        Invoke-Expression -Command ([System.Net.WebClient]::new().DownloadString('https://chocolatey.org/install.ps1')) *>$logPath
        # The community feed sometimes answers with 503 (2026-11-24: vscode.install failed that way and
        # ADMIN01 had no VS Code). choco install skips the packages that are already installed, so a run
        # with failures is simply repeated. A repeated run counts the skipped packages as not installed
        # ("installed 1/12"), so success is judged by the "packages failed" line, not by the counts.
        foreach ($attempt in 1..3) {
            $installResult = choco install $ChocolateyPackages --confirm --limitoutput --no-progress *>&1
            if (-not ($installResult -match '\d+ packages? failed')) {
                break
            }
            "Attempt $attempt failed: $($installResult -match 'packages? failed')" | Add-Content -Path $logPath
            $installResult | Add-Content -Path $logPath
            if ($attempt -lt 3) {
                Start-Sleep -Seconds 60
            }
        }
        if ($installResult -match 'Warnings:') {
            Write-Warning -Message 'Chocolatey generated warnings'
        }
        if ($installResult -match '\d+ packages? failed') {
            Write-Warning -Message "Chocolatey failed after 3 attempts: $($installResult -match 'packages? failed')"
        } elseif (-not ($installResult -match 'Chocolatey installed \d+/\d+ packages')) {
            Write-Warning -Message "InstallResult: $installResult"
        }
        $true
    } catch {
        $message = "Setting up Chocolatey failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Adding Git Bash to PATH'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Adding Git Bash to PATH' -ScriptBlock {
    # The chocolatey package of git only puts Git\cmd on the PATH, which has no bash.exe. The Claude Code
    # hooks of the dbatools repo are all called as "bash ...", and hooks-doctor.sh is run the same way.
    # Git\bin only holds bash.exe, sh.exe and git.exe. Git\usr\bin stays off the PATH on purpose: its GNU
    # whoami answers "Admin" instead of "ORDIX\Admin" and breaks tests (testing-dbatools\CLAUDE.md).
    try {
        $gitBin = 'C:\Program Files\Git\bin'
        if (-not (Test-Path -Path "$gitBin\bash.exe")) {
            throw "$gitBin\bash.exe is missing"
        }
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        if (($machinePath -split ';') -notcontains $gitBin) {
            [Environment]::SetEnvironmentVariable('Path', "$($machinePath.TrimEnd(';'));$gitBin", 'Machine')
        }
        $true
    } catch {
        Write-Warning -Message "Failed to add Git Bash to PATH: $_"
        $false
    }
}


Send-Status -Message 'Installing VS Code extensions'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Installing VS Code extensions' -ArgumentList @(, $VSCodeExtensions) -ScriptBlock {
    param($VSCodeExtensions)

    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory }
    $logPath = 'C:\Temp\InstallVSCodeExtensions.log'

    $ErrorActionPreference = 'Stop'

    try {
        # Invoke-LabCommand runs as the lab admin, so the extensions land in that user's profile
        # (C:\Users\Admin.ordix\.vscode\extensions), where VS Code finds them at the first logon.
        $code = 'C:\Program Files\Microsoft VS Code\bin\code.cmd'
        if (-not (Test-Path -Path $code)) {
            throw "VS Code is not installed, $code is missing"
        }
        foreach ($extension in $VSCodeExtensions) {
            # cmd merges stderr into stdout: in Windows PowerShell, stderr of a native command would be
            # turned into error records and end the try block because of ErrorActionPreference Stop.
            cmd.exe /c "`"$code`" --install-extension $extension --force 2>&1" | Add-Content -Path $logPath
            if ($LASTEXITCODE -ne 0) {
                throw "code --install-extension $extension ended with exit code $LASTEXITCODE"
            }
        }
        $installed = cmd.exe /c "`"$code`" --list-extensions 2>nul"
        $missing = $VSCodeExtensions | Where-Object { $_ -notin $installed }
        if ($missing) {
            throw "Not installed: $($missing -join ', ')"
        }
        "Installed: $($VSCodeExtensions -join ', ')" | Add-Content -Path $logPath
        $true
    } catch {
        $message = "Installing VS Code extensions failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Installing PowerShell modules'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Installing PowerShell modules' -ArgumentList @(, $PowerShellModules) -ScriptBlock { 
    param($PowerShellModules)

    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory}
    $logPath = 'C:\Temp\InstallPowerShellModules.log'

    $ErrorActionPreference = 'Stop'

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        if ((Get-PackageProvider -ListAvailable).Name -notcontains 'Nuget') {
            $null = Install-PackageProvider -Name Nuget -Force
            'Install-PackageProvider ok' | Add-Content -Path $logPath
        } else {
            'Install-PackageProvider not needed' | Add-Content -Path $logPath
        }
        if ((Get-PSRepository -Name PSGallery).InstallationPolicy -ne 'Trusted') {
            Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
            'Set-PSRepository ok' | Add-Content -Path $logPath
        } else {
            'Set-PSRepository not needed' | Add-Content -Path $logPath
        }
        foreach ($name in $PowerShellModules) {
            if (-not (Get-Module -Name $name -ListAvailable)) {
                Install-Module -Name $name
                "Install-Module $name ok" | Add-Content -Path $logPath
            } else {
                "Install-Module $name not needed" | Add-Content -Path $logPath
            }
        }

        Install-Module -Name Pester -RequiredVersion 6.0.0 -Force -SkipPublisherCheck
        Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.18.2 -Force -SkipPublisherCheck

        # Configure dbatools to suppress the message during import and to accept self-signed certificates:
        Import-Module -Name dbatools *> $null
        Set-DbatoolsConfig -FullName Import.EncryptionMessageCheck -Value $false -Register
        Set-DbatoolsConfig -FullName sql.connection.trustcert -Value $true -Register
        $true
    } catch {
        $message = "Setting up PowerShell failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Downloading SQL Server CUs'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Downloading SQL Server CUs' -ScriptBlock { 
    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory}
    $logPath = 'C:\Temp\DownloadCUs.log'

    $ErrorActionPreference = 'Stop'

    try {
        Set-Location -Path \\fs\Software\SQLServer\CU
        .\Get-CU.ps1
        $true
    } catch {
        $message = "Downloading SQL Server CUs failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Setting up CredSSP'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Setting up CredSSP' -ScriptBlock { 
    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory }
    $logPath = 'C:\Temp\SetupCredSSP.log'

    $ErrorActionPreference = 'Stop'

    try {
        Get-ADComputer -Filter 'Name -like "SQL*"' |
            ForEach-Object -Process { 
                $null = Enable-WSManCredSSP -Role Client -DelegateComputer $_.Name -Force
                $null = Enable-WSManCredSSP -Role Client -DelegateComputer $_.DNSHostName -Force
                Invoke-Command -ComputerName $_.Name -ScriptBlock { $null = Enable-WSManCredSSP -Role Server -Force }
            }
        $true
    } catch {
        $message = "Setting up CredSSP failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Installing PowerShell 7 on the SQL hosts'
# ADMIN01 gets PowerShell 7 from chocolatey. The SQL hosts get a release from GitHub and the remoting
# endpoint PowerShell.7, so that a test can see what pwsh does on the host of an instance - in the first
# lab every pwsh test reached the Windows PowerShell endpoint of the host.
# PowerShell 7.7.0 (2026-11-10) is the first release without an MSI, it ships only zip files and an
# msixbundle for Windows. So the hosts get the highest stable version that still has one (7.6.10 on
# 2026-11-24). By version, not by date: the servicing releases of 7.4, 7.5 and 7.6 come out on the same day.
$pwshReleases = Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/PowerShell/releases?per_page=30'
$pwshMsi = foreach ($release in ($pwshReleases | Where-Object -Property prerelease -EQ -Value $false)) {
    foreach ($asset in ($release.assets | Where-Object -Property name -Like -Value 'PowerShell-*-win-x64.msi')) {
        [PSCustomObject]@{
            Version = [version]$release.tag_name.TrimStart('v')
            Url     = $asset.browser_download_url
        }
    }
}
$pwshMsiUrl = ($pwshMsi | Sort-Object -Property Version -Descending | Select-Object -First 1).Url
Invoke-LabCommand -ComputerName SQL01, SQL02, SQL03, SQL04 -ActivityName 'Installing PowerShell 7' -ArgumentList $pwshMsiUrl -ScriptBlock { 
    param($MsiUrl)

    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory }
    $logPath = 'C:\Temp\InstallPowerShell7.log'

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    try {
        $msiPath = 'C:\Temp\PowerShell-7-win-x64.msi'
        Invoke-WebRequest -Uri $MsiUrl -OutFile $msiPath -UseBasicParsing
        $msiParams = @{
            FilePath     = 'msiexec.exe'
            ArgumentList = "/i `"$msiPath`" /quiet /norestart ADD_PATH=1 REGISTER_MANIFEST=1 USE_MU=0 ENABLE_MU=0"
            Wait         = $true
            PassThru     = $true
        }
        $msiProcess = Start-Process @msiParams
        if ($msiProcess.ExitCode -ne 0) {
            throw "msiexec ended with exit code $($msiProcess.ExitCode)"
        }
        # Enable-PSRemoting registers the endpoint and then restarts WinRM, which would end this session.
        # Register-PSSessionConfiguration -NoServiceRestart alone fails, because the WinRM plugin DLL is only
        # put in place by Enable-PSRemoting. So Enable-PSRemoting runs as a scheduled task outside of this
        # session, and the next step waits for it.
        $taskParams = @{
            TaskName = 'EnablePowerShell7Remoting'
            Action   = New-ScheduledTaskAction -Execute 'C:\Program Files\PowerShell\7\pwsh.exe' -Argument '-NoProfile -Command "Enable-PSRemoting -Force -SkipNetworkProfileCheck *> C:\Temp\EnablePowerShell7Remoting.log"'
            User     = 'SYSTEM'
            RunLevel = 'Highest'
            Force    = $true
        }
        $null = Register-ScheduledTask @taskParams
        Start-ScheduledTask -TaskName 'EnablePowerShell7Remoting'
        $true
    } catch {
        $message = "Installing PowerShell 7 failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}
Start-Sleep -Seconds 60
Get-PSSession | Remove-PSSession
Invoke-LabCommand -ComputerName SQL01, SQL02, SQL03, SQL04 -ActivityName 'Checking PowerShell 7 remoting' -ScriptBlock { 
    $logPath = 'C:\Temp\InstallPowerShell7.log'

    $ErrorActionPreference = 'Stop'

    try {
        $taskWatch = [System.Diagnostics.Stopwatch]::StartNew()
        while ((Get-ScheduledTask -TaskName 'EnablePowerShell7Remoting').State -eq 'Running' -and $taskWatch.Elapsed.TotalSeconds -lt 300) {
            Start-Sleep -Seconds 5
        }
        $taskResult = (Get-ScheduledTaskInfo -TaskName 'EnablePowerShell7Remoting').LastTaskResult
        Unregister-ScheduledTask -TaskName 'EnablePowerShell7Remoting' -Confirm:$false
        if ($taskResult -ne 0) {
            throw "Enable-PSRemoting ended with $taskResult, see C:\Temp\EnablePowerShell7Remoting.log"
        }
        if (-not (Get-PSSessionConfiguration -Name 'PowerShell.7' -ErrorAction SilentlyContinue)) {
            throw 'The endpoint PowerShell.7 is missing'
        }
        $true
    } catch {
        $message = "Checking PowerShell 7 remoting failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Downloading repositories'
Get-PSSession | Remove-PSSession
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Downloading repositories' -ScriptBlock { 
    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory }
    $logPath = 'C:\Temp\DownloadDemos.log'

    $ErrorActionPreference = 'Stop'

    try {
        $null = New-Item -Path C:\GitHub -ItemType Directory

        git config --global user.name 'Andreas Jordan'
        git config --global user.email 'anj@ordix.de'

        Set-Location -Path C:\GitHub
        git clone --quiet https://github.com/dataplat/dbatools.git
        git clone --quiet https://github.com/dataplat/appveyor-lab.git
        git clone --quiet https://github.com/andreasjordan/testing-dbatools.git
        git clone --quiet https://github.com/andreasjordan/demos.git
        # The private repo andreasjordan/claude-memory cannot be cloned here: this lab session has
        # no GitHub identity. It is cloned interactively after 'gh auth login' - see
        # testing-dbatools\bootstrap_admin01.md for the complete manual bootstrap of ADMIN01.
        Copy-Item -Path C:\GitHub\appveyor-lab\* -Destination \\fs\appveyor-lab -Recurse
        $true
    } catch {
        $message = "Downloading demo repository failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Installing dbatools.library'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Installing dbatools.library' -ScriptBlock { 
    if (-not (Test-Path -Path 'C:\Temp')) { $null = New-Item -Path 'C:\Temp' -ItemType Directory }
    $logPath = 'C:\Temp\InstallDbatoolsLibrary.log'

    $ErrorActionPreference = 'Stop'

    try {
        # The version that the dbatools repo pins, for both PowerShell editions: the gallery install of
        # dbatools brings some version of the library, and the editions must not share one install folder.
        # -ConfigPath is passed explicitly: in Windows PowerShell 5.1 $PSScriptRoot is empty in the default
        # value of the script's ConfigPath parameter, so Join-Path failed there (2026-11-24).
        $executables = @(
            'C:\Program Files\PowerShell\7\pwsh.exe'
            'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        )
        foreach ($executable in $executables) {
            $edition = [System.IO.Path]::GetFileNameWithoutExtension($executable)
            $installParams = @{
                FilePath               = $executable
                ArgumentList           = '-NoProfile -ExecutionPolicy Bypass -File C:\GitHub\dbatools\.github\scripts\install-dbatools-library.ps1 -ConfigPath C:\GitHub\dbatools\.github\dbatools-library-version.json'
                Wait                   = $true
                PassThru               = $true
                NoNewWindow            = $true
                RedirectStandardOutput = "C:\Temp\InstallDbatoolsLibrary.$edition.out.log"
                RedirectStandardError  = "C:\Temp\InstallDbatoolsLibrary.$edition.err.log"
            }
            $installProcess = Start-Process @installParams
            if ($installProcess.ExitCode -ne 0) {
                throw "install-dbatools-library.ps1 in $edition ended with exit code $($installProcess.ExitCode)"
            }
            "install-dbatools-library.ps1 in $edition ok" | Add-Content -Path $logPath
        }
        $true
    } catch {
        $message = "Installing dbatools.library failed: $_"
        $message | Add-Content -Path $logPath
        Write-Warning -Message $message
        $false
    }
}


Send-Status -Message 'Enabling german keyboard'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Enabling german keyboard' -ScriptBlock { 
    try {
        Set-WinUserLanguageList -LanguageList @('de-DE','en-US') -Force -WarningAction SilentlyContinue
        $true
    } catch {
        Write-Warning -Message "Failed to set language list: $_"
        $false
    }
}
# This change needs a reboot. To change the keyboard layout use "LeftAlt+Shift". 


Send-Status -Message 'Disabling hardware acceleration'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Disabling hardware acceleration' -ScriptBlock { 
    try {
        reg add "HKLM\SOFTWARE\Microsoft\Terminal Server Client" /v DisableHardwareAcceleration /t REG_DWORD /d 1 /f
        $true
    } catch {
        Write-Warning -Message "Failed to disable hardware acceleration: $_"
        $false
    }
    
}


Send-Status -Message 'Starting VS Code at logon'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Starting VS Code at logon' -ScriptBlock { 
    # VS Code opens the dbatools repo with every new RDP logon of the lab admin. Invoke-LabCommand
    # runs as that same user, so HKCU is the right hive. A reconnect to an existing session is not
    # a logon and starts nothing, which is fine: the window from the first logon is still there.
    try {
        Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name VSCode -Value '"C:\Program Files\Microsoft VS Code\Code.exe" "C:\GitHub\dbatools"'
        $true
    } catch {
        Write-Warning -Message "Failed to register VS Code autostart: $_"
        $false
    }
}


Send-Status -Message "Blocking smart card redirection"
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName "Blocking smart card redirection" -ScriptBlock {
    # Remote Desktop forwards the smart cards of the client into the session, Windows Hello for Business included, and
    # the Certificate Propagation service copies their certificates into CurrentUser\My of the lab admin. Whatever opens
    # the key of such a certificate gets a PIN prompt in the session, and an unattended test run waits for it forever
    # (Add-DbaComputerCertificate.Tests.ps1 did, 2026-11-24). This is the policy "Do not allow smart card device
    # redirection". The Remote Desktop service reads it only when it starts - neither this registry write nor a gpupdate
    # reaches the running service (2026-11-25) - so ADMIN01 restarts before the first Remote Desktop connection below.
    try {
        $policyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
        if (-not (Test-Path -Path $policyPath)) {
            $null = New-Item -Path $policyPath -Force
        }
        $null = New-ItemProperty -Path $policyPath -Name fEnableSmartCard -PropertyType DWord -Value 0 -Force
        $true
    } catch {
        Write-Warning -Message "Failed to block smart card redirection: $_"
        $false
    }
}


if ($env:MyStatusURL) {
    Send-Status -Message 'Setting environment variable MyStatusURL'
    Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Setting environment variable MyStatusURL' -ArgumentList $env:MyStatusURL -ScriptBlock { 
        try {
            [Environment]::SetEnvironmentVariable('MyStatusURL', $args[0], 'Machine')
            $true
        } catch {
            Write-Warning -Message "Failed to set environment variable MyStatusURL: $_"
            $false
        }
    }
}


Send-Status -Message 'Setting environment variable MyConfigFilename'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Setting environment variable MyConfigFilename' -ArgumentList 'TestConfig_remote_instances.ps1' -ScriptBlock { 
     [Environment]::SetEnvironmentVariable('MyConfigFilename', $args[0], 'Machine')
     $true
}


Send-Status -Message "Restarting ADMIN01"
# The Remote Desktop service reads the smart card policy of "Blocking smart card redirection" only when it starts, so
# this restart has to come before the first Remote Desktop connection.
Restart-LabVM -ComputerName ADMIN01 -Wait
Start-Sleep -Seconds 30


Get-PSSession | Remove-PSSession


cmdkey /add:TERMSRV/192.168.3.20 /user:Admin@ordix.local /pass:P@ssw0rd
mstsc /v:192.168.3.20


break

Send-Status -Message 'Installing instances'
Invoke-LabCommand -ComputerName ADMIN01 -ActivityName 'Installing instances' -ScriptBlock { 
    try {
        C:\GitHub\testing-dbatools\01_install_windows_cluster01.ps1
        C:\GitHub\testing-dbatools\02_install_windows_cluster02.ps1
        C:\GitHub\testing-dbatools\03_install_alwayson_fci.ps1
        C:\GitHub\testing-dbatools\04_install_alwayson_fci2.ps1
        C:\GitHub\testing-dbatools\05_install_remote_instances.ps1
        C:\GitHub\testing-dbatools\06_configure_instances.ps1
        C:\GitHub\testing-dbatools\07_configure_certificate_authority.ps1
        $true
    } catch {
        Write-Warning -Message "Failed to install instances: $_"
        $false
    }
}




Enter-LabPSSession -ComputerName ADMIN01

Restart-LabVM -ComputerName ADMIN01 -Wait

try {
    Send-Status -Message 'Starting to remove startup task'

    Unregister-ScheduledTask -TaskName DeploymentAtStartup -Confirm:$false

    Send-Status -Message 'Finished to remove startup task'
} catch {
    Send-Status -Message "Failed to remove startup task: $_"
    return
}

Send-Status -Message "Finished"
