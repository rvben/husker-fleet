$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root='C:\runner-fleet\work';$state=$null
function Save-State {
 $temp=Join-Path $root 'session.next'
 [IO.File]::WriteAllText($temp,($state | ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
 $path=Join-Path $root 'session.json'
 if(Test-Path $path){[IO.File]::Replace($temp,$path,[System.Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($temp,$path)}
}
try {
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 $principal=[Security.Principal.WindowsPrincipal]::new($identity)
 if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $identity.Name -notmatch '\\runner$'){throw 'unsafe_identity'}
 $request=Get-Content -Raw (Join-Path $root 'request.json') | ConvertFrom-Json
 [guid]::Parse($request.id) | Out-Null
 if([DateTimeOffset]::Parse($request.deadline) -le [DateTimeOffset]::UtcNow){throw 'expired_request'}
 $state=[ordered]@{id=$request.id;state='running';exit_code=$null}
 Save-State
 $env:ACTIONS_RUNNER_INPUT_JITCONFIG=$request.jit
 $request.jit=$null
 Remove-Item -LiteralPath (Join-Path $root 'request.json') -Force
 $env:HOME='C:\Users\runner';$env:RUNNER_TOOL_CACHE='C:\Users\runner\_tool';$env:AGENT_TOOLSDIRECTORY=$env:RUNNER_TOOL_CACHE
 $env:PATH='C:\Git\cmd;'+$env:PATH
 Set-Location 'C:\actions-runner'
 # File redirection keeps native stderr out of PowerShell's terminating-error stream.
 $process=Start-Process -FilePath 'C:\actions-runner\bin\Runner.Listener.exe' -ArgumentList 'run' -NoNewWindow -Wait -PassThru -RedirectStandardOutput (Join-Path $root 'runner.stdout.log') -RedirectStandardError (Join-Path $root 'runner.stderr.log')
 $code=$process.ExitCode
 if($null -eq $code){throw 'runner_exit_code_missing'}
 $state.state='completed';$state.exit_code=$code
 Save-State
} catch {
 if($state){$state.state='interrupted';$state.exit_code=1;$state['error_id']=$_.FullyQualifiedErrorId;$state['error_line']=$_.InvocationInfo.ScriptLineNumber;Save-State}
 exit 1
} finally {Remove-Item Env:\ACTIONS_RUNNER_INPUT_JITCONFIG -ErrorAction SilentlyContinue}
