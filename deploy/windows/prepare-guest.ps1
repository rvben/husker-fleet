param([switch]$FirstLogon)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root='C:\runner-fleet'
function Guest-Phase([string]$phase){@{phase=$phase;at=[DateTimeOffset]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content "$root\prepare-phase.json"}
try {
 # Early host probes can leave PowerShell Direct unavailable until first login.
 Set-Service -Name vmicvmsession -StartupType Automatic
 if($FirstLogon){Restart-Service -Name vmicvmsession}
 Set-LocalUser -Name FleetProvisioner -PasswordNeverExpires $true
 $cfg=Get-Content -Raw "$root\guest-config.json" | ConvertFrom-Json
 # First-logon setup runs with Process=Bypass, which can report an override after a successful registry update.
 try {Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy RemoteSigned -Force}
 catch {if($_.FullyQualifiedErrorId -cne 'ExecutionPolicyOverride,Microsoft.PowerShell.Commands.SetExecutionPolicyCommand'){throw}}
 if((Get-ExecutionPolicy -Scope LocalMachine) -ne 'RemoteSigned'){throw 'guest_execution_policy_not_configured'}
 foreach($item in @(
  @{Name='runner.zip';Url='https://github.com/actions/runner/releases/download/v2.338.2/actions-runner-win-x64-2.338.2.zip';Sha='a1f17aa987fc8158bc7521d284912267a0d01b7c2c4684b33c86783b5e8221cc'},
  @{Name='git.zip';Url='https://github.com/git-for-windows/git/releases/download/v2.56.0.windows.4/MinGit-2.56.0.4-64-bit.zip';Sha='e3bf78351fe777fba47ddee5950082f8a98bb0f02604fdc7ba3ee2cb68ffa877'})) {
  Guest-Phase ('download-'+$item.Name)
  $dest=Join-Path $root $item.Name
  & curl.exe --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --user-agent runner-fleet-validation/0.1 --output $dest $item.Url
  if($LASTEXITCODE -ne 0 -or (Get-FileHash $dest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $item.Sha){throw 'guest_tool_digest_mismatch'}
 }
 Guest-Phase 'create-runner'
 if(Get-LocalUser runner -ErrorAction SilentlyContinue){throw 'runner_already_exists'}
 $password=ConvertTo-SecureString $cfg.runner_password -AsPlainText -Force
 $runner=New-LocalUser -Name runner -Password $password -PasswordNeverExpires -UserMayNotChangePassword -FullName 'Fleet Runner'
 Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $runner
 Expand-Archive "$root\runner.zip" 'C:\actions-runner'
 Expand-Archive "$root\git.zip" 'C:\Git'
 New-Item -ItemType Directory -Path "$root\work",'C:\Users\runner','C:\Users\runner\_tool' | Out-Null
 $sid=$runner.SID.Value
 foreach($dir in 'C:\actions-runner','C:\Users\runner',"$root\work") {
  & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ("*$sid"+':(OI)(CI)M') | Out-Null
  if($LASTEXITCODE -ne 0){throw 'runner_acl_failed'}
 }
 Guest-Phase 'register-limited-task'
 $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoLogo -NoProfile -NonInteractive -File C:\runner-fleet\guest-job.ps1'
 $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew
 Register-ScheduledTask -TaskName 'RunnerFleet-GuestJob' -Action $action -Settings $settings -User "$env:COMPUTERNAME\runner" -Password $cfg.runner_password -RunLevel Limited | Out-Null
 Guest-Phase 'seal-image'
 Remove-Item "$root\guest-config.json","$root\runner.zip","$root\git.zip" -Force
 Get-ChildItem 'C:\Windows\Panther' -Filter '*unattend*.xml' -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force
 $key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
 Set-ItemProperty $key AutoAdminLogon '0'
 Remove-ItemProperty $key DefaultPassword,AutoLogonCount -ErrorAction SilentlyContinue
 & icacls.exe $root /grant '*S-1-5-32-545:(RX)' | Out-Null
 & icacls.exe "$root\guest-job.ps1" /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:RX' | Out-Null
 if($LASTEXITCODE -ne 0){throw 'launcher_acl_failed'}
 [IO.File]::WriteAllText("$root\image-marker",'fleet-windows-v1',[Text.UTF8Encoding]::new($false))
 & icacls.exe "$root\image-marker" /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:R' | Out-Null
 if($LASTEXITCODE -ne 0){throw 'marker_acl_failed'}
 Guest-Phase 'complete'
} catch {
 @{line=$_.InvocationInfo.ScriptLineNumber;category=$_.CategoryInfo.Category.ToString();error_id=$_.FullyQualifiedErrorId} | ConvertTo-Json | Set-Content "$root\prepare-error.json"
 'Guest image preparation failed; inspect locally as administrator.' | Set-Content "$root\prepare.failed"
 exit 1
}
