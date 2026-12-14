# This file should be included from ..\init_HyperVLab.ps1

function Send-Status {
    Param([string]$Message)
    Write-PSFMessage -Level Host -Message $Message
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

trap {
    Send-Status -Message "Error in create_BASE.ps1: $_"
    throw $_
}

Send-Status -Message 'Creating virtual maschine BASE'
New-MyAzureLabVM -ComputerName BASE -SourceImage WindowsServer2022 -VMSize Standard_E4s_v6 -DiskSizeInGB 256 -Credential $initCredential -TrustedLaunch -AutomatedLab -EnableException -Verbose

# The WinRM certificate from the key vault expires 12 months after the key vault was created, and BASE lives longer
Send-Status -Message 'Replacing the WinRM certificate of BASE'
Update-MyAzureLabWinRMCertificate -ComputerName BASE -EnableException

Send-Status -Message 'Configuring virtual maschine BASE'
Invoke-MyAzureLabCommand -ComputerName BASE -Credential $initCredential -ArgumentList $labConfig -ScriptBlock {
    param($config)
    $ProgressPreference = 'SilentlyContinue'
    if (-not (Test-Path -Path 'C:\LabScripts')) {
        $null = New-Item -Path 'C:\LabScripts' -ItemType Directory
    }
    foreach ($script in $config.LabScripts) {
        Set-Content -Path "C:\LabScripts\$($script.Name)" -Value $script.Content
    }
    # Start the lab at every RDP logon. HKLM instead of HKCU so that it does not matter which
    # profile this WinRM session runs under; BASE has only the one admin who logs on anyway.
    # A reconnect to an existing session is not a logon and starts nothing, which is fine.
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name StartLab -Value '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "C:\LabScripts\start_TestingDbatools.ps1"'
    Import-Module -Name AutomatedLab
    foreach ($dl in $config.ISODownloads) {
        ([System.Net.WebClient]::new()).DownloadFile($dl.URL, "$labSources\ISOs\$($dl.FileName)")
    }
    foreach ($envVar in $config.EnvironmentVariables.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($envVar.Key, $envVar.Value, 'Machine')
    }

    Resize-Partition -DriveLetter C -Size (Get-PartitionSupportedSize -DriveLetter C).SizeMax

    Disable-ScheduledTask -TaskPath "\Microsoft\Windows\Server Manager\" -TaskName "ServerManager"

    $null = New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff" -Force

    $null = New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Reliability" -Force
    $null = New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Reliability" -Name "ShutdownReasonOn" -Value 0 -PropertyType DWord -Force

#    Set-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced "-Name "HideFileExt" -Value 0
#    Set-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "NavPaneExpandToCurrentFolder" -Value 1
#    Set-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "NavPaneShowAllFolders" -Value 1
}

<#
Invoke-MyAzureLabCommand -ComputerName BASE -Credential $initCredential -ArgumentList $labConfig -ScriptBlock {
    param($config)
    $scheduledTaskActionParams = @{
        Execute  = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        Argument = "-ExecutionPolicy RemoteSigned -NonInteractive -File C:\LabScripts\install_TestingDbatools.ps1"
    }
    $scheduledTaskParams = @{
        TaskName = 'DeploymentAtStartup'
        Trigger  = New-ScheduledTaskTrigger -AtStartup
        User     = 'SYSTEM'
        Action   = New-ScheduledTaskAction @scheduledTaskActionParams
    }
    $null = Register-ScheduledTask @scheduledTaskParams
}
Restart-MyAzureLabVM -ComputerName BASE
#>

Send-Status -Message 'Finished creating virtual maschine BASE'
