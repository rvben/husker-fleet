param([Parameter(Mandatory)][string]$Config,
 [Parameter(Mandatory)][ValidateSet('health','inventory','get','create','destroy','ready','preflight','start','session','expire')][string]$Operation,
 [object]$RequestObject, [switch]$ReuseGuestSession)
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
$cfg=Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json
$inputText=if($PSBoundParameters.ContainsKey('RequestObject')){''}elseif($Operation -eq 'expire'){''}else{[Console]::In.ReadToEnd()}; $request=if($PSBoundParameters.ContainsKey('RequestObject')){$RequestObject}elseif($inputText.Trim()){$inputText | ConvertFrom-Json}else{[pscustomobject]@{}}
$mutex=New-Object System.Threading.Mutex($false,('Global\RunnerFleet-'+$cfg.worker_id))
$locked=$false
function Save-Record($r) {
 $path=Join-Path $cfg.records ($r.name+'.json'); $temp=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
 $bytes=[Text.Encoding]::UTF8.GetBytes(($r | ConvertTo-Json -Depth 12 -Compress))
 $f=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 if(Test-Path -LiteralPath $path){[IO.File]::Replace($temp,$path,[System.Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($temp,$path)}
}
function Read-Record($name) {
 if($name -notmatch '^rf-[A-Za-z0-9_-]{1,77}$'){throw 'invalid_name'}
 $path=Join-Path $cfg.records ($name+'.json')
 if(Test-Path -LiteralPath $path){return (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json)}
 return $null
}
function Owned-VM($r) {
 $vm=if($r.id){Get-VM -Id ([guid]$r.id) -ErrorAction SilentlyContinue}else{Get-VM -Name $r.name -ErrorAction SilentlyContinue}
 if(!$vm){
  if(Get-VM -Name $r.name -ErrorAction SilentlyContinue){throw 'vm_identity_replaced'}
  return $null
 }
 if($vm.Name -cne $r.name){throw 'vm_name_replaced'}
 $note=$vm.Notes | ConvertFrom-Json
 if($note.fleet -cne $cfg.worker_id -or $note.owner -cne $r.owner -or $note.expires_at -cne $r.expires_at -or $note.id -cne $vm.Id.ToString()){throw 'vm_ownership_replaced'}
 return $vm
}
function View-VM($r,$vm) {return [pscustomobject]@{id=$vm.Id.ToString();name=$r.name;owner=$r.owner;expires_at=$r.expires_at;state=$vm.State.ToString().ToLowerInvariant()}}
function All-Records {return @(Get-ChildItem -LiteralPath $cfg.records -Filter '*.json' -File | ForEach-Object {Get-Content -Raw -LiteralPath $_.FullName | ConvertFrom-Json} | Where-Object {$_.phase -ne 'deleted'})}
function Remove-Owned($r) {
 $vm=Owned-VM $r
 if($vm){
  $r.phase='deleting';Save-Record $r
  if($vm.State -ne 'Off'){Stop-VM -VM $vm -TurnOff -Force -Confirm:$false}
  Remove-VM -VM $vm -Force -Confirm:$false
  if(Get-VM -Id $vm.Id -ErrorAction SilentlyContinue){throw 'vm_removal_unconfirmed'}
 }
 $dir=Join-Path $cfg.vm_root $r.name
 if(Test-Path -LiteralPath $dir){
  $item=Get-Item -LiteralPath $dir
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'unsafe_vm_directory'}
  Remove-Item -LiteralPath $dir -Recurse -Force
 }
 $r.phase='deleted';Save-Record $r
}
function Guest($vm,[scriptblock]$script,$argument=$null,[switch]$SynchronizeClock) {
 $credential=Import-Clixml -LiteralPath $cfg.guest_admin_credential
 $session=$null
 if($ReuseGuestSession -and $global:FleetGuestSession -and $global:FleetGuestVm -ceq $vm.Id.ToString() -and $global:FleetGuestSession.State -eq 'Opened'){$session=$global:FleetGuestSession}
 if(!$session){
  if($ReuseGuestSession -and $global:FleetGuestSession){Remove-PSSession $global:FleetGuestSession -ErrorAction SilentlyContinue;$global:FleetGuestSession=$null}
  $session=New-PSSession -VMId $vm.Id -Credential $credential -ErrorAction Stop
  if($ReuseGuestSession){$global:FleetGuestSession=$session;$global:FleetGuestVm=$vm.Id.ToString()}
 }
 try {
  if($SynchronizeClock) {
   # Capture host UTC after the slow connection handshake, not before it.
   $utc=Invoke-Command -Session $session -ArgumentList (Get-TimeZone).Id,([DateTimeOffset]::UtcNow.ToString('o')) -ScriptBlock {
    param($zone,$now)
    Set-TimeZone -Id $zone
    [TimeZoneInfo]::ClearCachedData()
    Set-Date -Date ([DateTimeOffset]::Parse($now).LocalDateTime) | Out-Null
    [DateTimeOffset]::UtcNow.ToString('o')
   } -ErrorAction Stop
   if([Math]::Abs(([DateTimeOffset]::UtcNow-[DateTimeOffset]::Parse([string]$utc)).TotalSeconds) -gt 30){throw 'guest_clock_not_synchronized'}
  }
  if($null -eq $argument){return Invoke-Command -Session $session -ScriptBlock $script -ErrorAction Stop}
  return Invoke-Command -Session $session -ScriptBlock $script -ArgumentList $argument -ErrorAction Stop
 } catch {
  if($ReuseGuestSession){$global:FleetGuestSession=$null;$global:FleetGuestVm=$null}
  Remove-PSSession $session -ErrorAction SilentlyContinue
  throw
 } finally {if(!$ReuseGuestSession){Remove-PSSession $session -ErrorAction SilentlyContinue}}
}
try {
 try{$locked=$mutex.WaitOne(10000)}catch [Threading.AbandonedMutexException]{$locked=$true}
 if(!$locked){throw 'worker_busy'}
 if($Operation -eq 'health') {
  $ok=(Get-Service vmms -ErrorAction SilentlyContinue).Status -eq 'Running'
  $ok=$ok -and (Test-Path -LiteralPath $cfg.base_vhd) -and ([DateTimeOffset]::Parse($cfg.image_valid_until) -gt [DateTimeOffset]::UtcNow.AddHours(1))
  $result=[pscustomobject]@{status=if($ok){'ok'}else{'degraded'};backend='hyper_v';version='0.1.0';image_valid_until=$cfg.image_valid_until}
 } elseif($Operation -eq 'expire') {
  $count=0
  foreach($r in (All-Records)) {if([DateTimeOffset]::Parse($r.expires_at) -le [DateTimeOffset]::UtcNow){Remove-Owned $r;$count++}}
  $result=@{expired=$count}
 } elseif($Operation -eq 'inventory') {
  $result=@(foreach($r in (All-Records)){$vm=Owned-VM $r;if($vm){View-VM $r $vm}})
 } elseif($Operation -eq 'create') {
  if($request.windows_image -cne $cfg.image){throw 'unknown_image'}
  if($request.vcpu_count -ne 2 -or $request.mem_size_mib -ne 4096){throw 'unsupported_budget'}
  $deadline=[DateTimeOffset]::UtcNow.AddSeconds([int]$request.expires_after_secs)
  if($deadline -gt [DateTimeOffset]::Parse($cfg.image_valid_until)){throw 'image_evaluation_expired'}
  if((All-Records).Count -ge 1){throw 'worker_capacity_exhausted'}
  if((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory -lt 6GB/1KB){throw 'host_memory_pressure'}
  if(Read-Record $request.name){throw 'request_name_already_used'}
  if(Get-VM -Name $request.name -ErrorAction SilentlyContinue){throw 'vm_name_already_exists'}
  $dir=Join-Path $cfg.vm_root $request.name
  if(Test-Path -LiteralPath $dir){throw 'vm_directory_already_exists'}
  if(!(Get-Item -LiteralPath $cfg.base_vhd).IsReadOnly){throw 'base_image_is_writable'}
  $r=[pscustomobject]@{name=$request.name;id=$null;owner=$request.owner;expires_at=$deadline.ToString('o');phase='creating';session_id=$null;jit_sha256=$null}
  Save-Record $r
  New-Item -ItemType Directory -Path $dir | Out-Null
  $disk=Join-Path $dir 'disk.vhdx'
  New-VHD -Path $disk -ParentPath $cfg.base_vhd -Differencing | Out-Null
  $vm=New-VM -Name $r.name -Generation 2 -MemoryStartupBytes 4GB -VHDPath $disk -Path $dir -SwitchName $cfg.switch_name
  $r.id=$vm.Id.ToString()
  Set-VM -VM $vm -Notes ((@{fleet=$cfg.worker_id;id=$r.id;owner=$r.owner;expires_at=$r.expires_at}) | ConvertTo-Json -Compress) -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled
  Save-Record $r
  Set-VMProcessor -VM $vm -Count 2 -Maximum 80 -RelativeWeight 50
  Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes 4GB
  Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
  Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
  Enable-VMTPM -VM $vm
  Start-VM -VM $vm
  $r.phase='running';Save-Record $r
  $result=View-VM $r (Owned-VM $r)
 } else {
  $r=Read-Record $request.name
  if(!$r -or $r.phase -eq 'deleted') {
   if(Get-VM -Name $request.name -ErrorAction SilentlyContinue){throw 'untracked_vm_name'}
   $result=if($Operation -eq 'destroy'){@{}}else{@{absent=$true}}
  } elseif($Operation -eq 'destroy') {Remove-Owned $r;$result=@{}}
  else {
   $vm=Owned-VM $r
   if(!$vm){$result=@{absent=$true}}
   elseif($Operation -eq 'get'){$result=View-VM $r $vm}
   elseif($Operation -eq 'ready') {
    $ready=$false
    # Avoid triggering PowerShell Direct while Windows is still initializing.
    if($vm.State -eq 'Running' -and $vm.Uptime.TotalSeconds -ge 75 -and [DateTimeOffset]::Parse($r.expires_at) -gt [DateTimeOffset]::UtcNow){
     # A slow read must not prevent the independent expiry task from reclaiming the VM.
     $mutex.ReleaseMutex();$locked=$false
     try{$marker=Guest $vm {Get-Content -Raw 'C:\runner-fleet\image-marker'};$ready=$marker.Trim() -ceq $cfg.image_marker}catch{
      $ready=$false
      $diagnostic=Join-Path (Join-Path $cfg.vm_root $r.name) 'readiness-error.json'
      @{error_id=$_.FullyQualifiedErrorId;category=$_.CategoryInfo.Category.ToString();at=[DateTimeOffset]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content -LiteralPath $diagnostic -ErrorAction SilentlyContinue
     }
     if([DateTimeOffset]::Parse($r.expires_at) -le [DateTimeOffset]::UtcNow){$ready=$false}
    }
    $result=@{ready=$ready}
   } elseif($Operation -eq 'preflight') {
    if($request.env.FLEET_IMAGE -cne $cfg.image_marker){throw 'image_marker_request_mismatch'}
    $preflight=@{marker=$cfg.image_marker;launcher=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'guest-job.ps1'))}
    $check=Guest $vm {
     param($preflight)
     $expected=$preflight.marker
     $ErrorActionPreference='Stop'
     if($env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'wrong_architecture'}
     if((Get-Content -Raw 'C:\runner-fleet\image-marker').Trim() -cne $expected){throw 'wrong_image'}
     $runner=Get-LocalUser runner
     if(!$runner.Enabled -or (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object {$_.SID -eq $runner.SID})){throw 'runner_is_privileged'}
# Grant only batch logon to the already validated, unprivileged guest runner.
if(-not ('FleetBatchLogon' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class FleetBatchLogon {
 [StructLayout(LayoutKind.Sequential)] struct Attributes {
  public uint Length; public IntPtr RootDirectory, ObjectName; public uint Flags;
  public IntPtr SecurityDescriptor, SecurityQualityOfService;
 }
 [StructLayout(LayoutKind.Sequential)] struct LsaString {
  public ushort Length, MaximumLength; public IntPtr Buffer;
 }
 [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref Attributes attributes, uint access, out IntPtr policy);
 [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, LsaString[] rights, uint count);
 [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
 [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
 static void Check(uint status) { if(status != 0) throw new Win32Exception((int)LsaNtStatusToWinError(status)); }
 public static void Grant(SecurityIdentifier sid) {
  var attributes = new Attributes(); attributes.Length = (uint)Marshal.SizeOf(typeof(Attributes));
  IntPtr policy; Check(LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x810, out policy));
  IntPtr buffer = IntPtr.Zero;
  try {
   const string right = "SeBatchLogonRight";
   buffer = Marshal.StringToHGlobalUni(right);
   var value = new LsaString { Length = (ushort)(right.Length * 2), MaximumLength = (ushort)((right.Length + 1) * 2), Buffer = buffer };
   var bytes = new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes, 0);
   Check(LsaAddAccountRights(policy, bytes, new[] { value }, 1));
  } finally { if(buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer); LsaClose(policy); }
 }
}
'@
}
[FleetBatchLogon]::Grant($runner.SID)
     if(!(Test-Path 'C:\actions-runner\run.cmd') -or !(Test-Path 'C:\Git\cmd\git.exe')){throw 'runner_tools_missing'}
     foreach($name in '.runner','.credentials','.credentials_rsaparams'){if(Test-Path (Join-Path 'C:\actions-runner' $name)){throw 'stale_registration'}}
     foreach($name in 'request.json','session.json'){if(Test-Path (Join-Path 'C:\runner-fleet\work' $name)){throw 'stale_session'}}
     $task=Get-ScheduledTask -TaskName 'RunnerFleet-GuestJob'
     $taskUser=$task.Principal.UserId
     $taskSid=if($taskUser -match '^S-1-'){$taskUser}else{([Security.Principal.NTAccount]::new($taskUser)).Translate([Security.Principal.SecurityIdentifier]).Value}
     if($task.Principal.RunLevel -ne 'Limited' -or $taskSid -cne $runner.SID.Value){throw 'unsafe_runner_task'}
     [IO.File]::WriteAllText('C:\runner-fleet\guest-job.ps1',$preflight.launcher,[Text.UTF8Encoding]::new($false))
     return $true
    } $preflight -SynchronizeClock
    if(!$check){throw 'guest_preflight_failed'}
    $result=@{exit_code=0}
   } elseif($Operation -eq 'start') {
    if($r.session_id){throw 'session_already_submitted'}
    if([DateTimeOffset]::Parse($r.expires_at) -le [DateTimeOffset]::UtcNow){throw 'vm_expired'}
    $r.session_id=$request.idempotency_key
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$r.jit_sha256=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($request.env.ACTIONS_RUNNER_INPUT_JITCONFIG))).Replace('-','')}finally{$sha.Dispose()}
    $r.phase='starting';Save-Record $r
    $payload=@{id=$r.session_id;jit=$request.env.ACTIONS_RUNNER_INPUT_JITCONFIG;deadline=$r.expires_at} | ConvertTo-Json -Compress
    $accepted=Guest $vm {
     param($payload)
     $ErrorActionPreference='Stop'
     if(Test-Path 'C:\runner-fleet\work\request.json'){throw 'request_already_exists'}
     if(Test-Path 'C:\runner-fleet\work\session.json'){throw 'session_already_exists'}
     [IO.File]::WriteAllText('C:\runner-fleet\work\request.json',$payload,[Text.UTF8Encoding]::new($false))
     Start-ScheduledTask -TaskName 'RunnerFleet-GuestJob'
     return $true
    } $payload
    if(!$accepted){throw 'guest_start_unconfirmed'}
    $r.phase='running';Save-Record $r
    $result=@{id=$r.session_id;state='running';exit_code=$null}
   } elseif($Operation -eq 'session') {
    if($request.session_id -cne $r.session_id){$result=@{absent=$true}}
    else {
     $status=Guest $vm {
      if(Test-Path 'C:\runner-fleet\work\session.json'){return Get-Content -Raw 'C:\runner-fleet\work\session.json'}
      $t=Get-ScheduledTask -TaskName 'RunnerFleet-GuestJob'
      if($t.State -eq 'Running' -or $t.State -eq 'Queued'){return ''}
      throw 'guest_task_not_running'
     }
     $result=if($status){$status | ConvertFrom-Json}else{@{id=$r.session_id;state='running';exit_code=$null}}
     if($result.id -cne $r.session_id){throw 'session_identity_mismatch'}
     if($result.error_id){@{id=$result.id;state=$result.state;exit_code=$result.exit_code;error_id=$result.error_id;error_line=$result.error_line}|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $cfg.records ($r.name+'.session-error'))}
    }
   } else {throw 'unsupported_operation'}
  }
 }
 $json=ConvertTo-Json -InputObject $result -Depth 12 -Compress
 if($PSBoundParameters.ContainsKey('RequestObject')){return ,$result}
 [Console]::Out.Write($json)
} catch {
 # Never include exception text: a remoting error may embed a request containing JIT credentials.
 if($PSBoundParameters.ContainsKey('RequestObject')){throw [InvalidOperationException]::new('Fleet host operation failed.')}
 [Console]::Error.WriteLine('Fleet host operation failed.')
 exit 1
} finally {if($locked){$mutex.ReleaseMutex()};$mutex.Dispose()}
