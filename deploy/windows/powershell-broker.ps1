param([Parameter(Mandatory)][string]$Config,[Parameter(Mandatory)][string]$Implementation)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
# A single serial channel owns its guest session. The worker uses a separate
# channel for host operations so a slow guest cannot occupy host-management I/O.
while($null -ne ($line=[Console]::In.ReadLine())) {
 $message=$null;$value=$null;$reply=$null
 try {
  if($line.Length -gt 131072){throw 'Request exceeds limit'}
  $message=$line|ConvertFrom-Json
  [guid]::Parse($message.id)|Out-Null
  $value=& $Implementation -Config $Config -Operation $message.operation -RequestObject $message.request -ReuseGuestSession
  $reply=@{id=$message.id;ok=$true;value=$value}
 } catch {
  # Never return exception text, invocation data, or the request (which may contain JIT).
  $reply=@{id=if($message){$message.id}else{$null};ok=$false}
 }
 [Console]::Out.WriteLine(($reply|ConvertTo-Json -Depth 20 -Compress))
 [Console]::Out.Flush()
 $line=$null;$message=$null;$value=$null;$reply=$null
}
