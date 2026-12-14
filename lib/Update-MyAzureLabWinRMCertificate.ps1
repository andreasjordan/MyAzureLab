function Update-MyAzureLabWinRMCertificate {
    <#
        Gives the WinRM HTTPS listener of a Windows VM a new self-signed certificate, valid for ten years.

        A VM gets its WinRM certificate from the key vault when it is created (see New-MyAzureLabVM),
        and New-MyAzureLabKeyVault creates that certificate with a validity of 12 months - counted from
        the creation of the key vault, not of the VM. After that, no WinRM session can be opened anymore:
        New-PSSessionOption can skip the CA, CN and revocation checks, but not the check of the expiry date.

        That is why this does not use WinRM but Invoke-AzVMRunCommand, which runs the script through the
        VM agent. The VM has to be running.
    #>
    [CmdletBinding()]
    Param (
        [string]$ComputerName,
        [switch]$EnableException
    )

    process {
        # Runs on the VM as SYSTEM under Windows PowerShell 5.1
        $guestScript = {
            $ErrorActionPreference = 'Stop'
            $certificate = New-SelfSignedCertificate -DnsName lab.local -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(10)
            $listener = Get-WSManInstance -ResourceURI winrm/config/Listener -Enumerate | Where-Object Transport -eq HTTPS
            $null = Set-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Address = $listener.Address ; Transport = 'HTTPS' } -ValueSet @{ CertificateThumbprint = $certificate.Thumbprint }
            "$($certificate.Thumbprint), valid until $($certificate.NotAfter.ToString('yyyy-MM-dd'))"
        }

        try {
            Write-PSFMessage -Level Host -Message "Replacing the WinRM certificate on $ComputerName"
            # On 2026-12-14 the first attempt on BASE was canceled after 3:23 minutes ("The operation was
            # canceled"), the retry returned after 38 seconds. Running the script twice does no harm, it only
            # leaves one more certificate in the store.
            $result = Invoke-MyAzureLabRetry -Activity "Invoke-AzVMRunCommand $($ComputerName)_VM" -ScriptBlock {
                Invoke-AzVMRunCommand -ResourceGroupName $resourceGroupName -VMName "$($ComputerName)_VM" -CommandId RunPowerShellScript -ScriptString $guestScript.ToString()
            }
            # Run Command reports success as soon as the script ran, so the outcome is in the output streams
            $stdOut = ($result.Value | Where-Object Code -like '*StdOut*').Message
            $stdErr = ($result.Value | Where-Object Code -like '*StdErr*').Message
            if ($stdErr) {
                Stop-PSFFunction -Message "Failed to replace the certificate: $stdErr" -EnableException $EnableException
                return
            }
            Write-PSFMessage -Level Host -Message "WinRM on $ComputerName now uses certificate $stdOut"
        } catch {
            Stop-PSFFunction -Message 'Failed' -ErrorRecord $_ -EnableException $EnableException
        }
    }
}
