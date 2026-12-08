param([Parameter(Mandatory=$true)][string]$Candidate)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'apdocentepba-hub/volve-updates' -or $env:GITHUB_REF -ne 'refs/heads/lab/volve-base-native-20261208'){throw 'Hosted disposable runner required'}
if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Native elevated token missing'}
$root=Join-Path $env:ProgramData 'VOLVE-Browser-Filter'
if(Test-Path -LiteralPath $root){throw 'Runner not clean'}
$tasks=@(Get-ScheduledTask | Where-Object {$_.TaskName -like 'VOLVE-*'})
if($tasks.Count -ne 0){throw 'Existing VOLVE tasks'}
$keys=@('SOFTWARE\Policies\Google\Chrome\URLBlocklist','SOFTWARE\Policies\Microsoft\Edge\URLBlocklist','SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block')
$hklm=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
function Snapshot {
 $rows=@()
 foreach($path in $keys){
  $k=$hklm.OpenSubKey($path)
  if($null -eq $k){continue}
  try{foreach($n in ($k.GetValueNames() | Sort-Object)){$rows+= [pscustomobject]@{key=$path;name=$n;kind=$k.GetValueKind($n).ToString();value=$k.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}}}finally{$k.Dispose()}
 }
 return ConvertTo-Json -InputObject @($rows) -Depth 6 -Compress
}
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class VolveNativeDialogs {
 delegate bool Enumerate(IntPtr h, IntPtr x);
 [DllImport("user32.dll")] static extern bool EnumWindows(Enumerate f, IntPtr p);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, Enumerate f, IntPtr p);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder b,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h,uint m,IntPtr w,StringBuilder b,uint flags,uint timeout,out IntPtr result);
 [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
 [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
 public sealed class Dialog { public IntPtr Handle,Yes,OK; public string Text; }
 static string Class(IntPtr h){var b=new StringBuilder(128);GetClassName(h,b,b.Capacity);return b.ToString();}
 static string Text(IntPtr h){var b=new StringBuilder(8192);IntPtr r;SendMessageTimeout(h,13,(IntPtr)b.Capacity,b,2,500,out r);return b.ToString();}
 public static Dialog[] Find(int process){var list=new List<Dialog>();EnumWindows((h,p)=>{uint pid;GetWindowThreadProcessId(h,out pid);if(pid!=(uint)process||Class(h)!="#32770")return true;var d=new Dialog{Handle=h,Text=""};EnumChildWindows(h,(c,x)=>{if(Class(c)=="Static")d.Text+=Text(c)+"\n";if(Class(c)=="Button"){int id=GetDlgCtrlID(c);if(id==6)d.Yes=c;if(id==1)d.OK=c;}return true;},IntPtr.Zero);list.Add(d);return true;},IntPtr.Zero);return list.ToArray();}
 public static bool Answer(Dialog d,int id){IntPtr button=id==6?d.Yes:d.OK;return button!=IntPtr.Zero&&PostMessage(d.Handle,0x0111,(IntPtr)id,button);}
}
"@
function Invoke-ConfirmedTest([string]$exe,[string]$argument,[string]$confirm,[string]$success){
 if($argument){$p=Start-Process -FilePath $exe -ArgumentList $argument -PassThru}else{$p=Start-Process -FilePath $exe -PassThru}
 $approved=$false;$completed=$false;$deadline=[DateTime]::UtcNow.AddSeconds(150)
 $seen=@{}
 try {
  while([DateTime]::UtcNow -lt $deadline){
   $p.Refresh()
   if($p.HasExited){break}
   foreach($d in [VolveNativeDialogs]::Find($p.Id)){
    if($d.Text.Contains($confirm) -and -not $approved -and $d.Yes -ne [IntPtr]::Zero){if(-not [VolveNativeDialogs]::Answer($d,6)){throw 'Confirmation failed'};$approved=$true;Write-Host 'PASS expected explicit consent dialog';continue}
    if($approved -and $d.Text.Contains($success) -and -not $completed -and $d.OK -ne [IntPtr]::Zero){if(-not [VolveNativeDialogs]::Answer($d,1)){throw 'Completion dialog failed'};$completed=$true;continue}
    if(($d.Text -match 'no confirmada|rechazada|no verificado') -and $d.OK -ne [IntPtr]::Zero){Write-Host ('Candidate failure: '+($d.Text -replace '[\r\n]+',' '));[VolveNativeDialogs]::Answer($d,1)|Out-Null;throw 'Installer reported failure'}
   }
   Start-Sleep -Milliseconds 250
  }
  $p.Refresh()
  if(-not $p.HasExited -or $p.ExitCode -ne 0 -or -not $approved -or -not $completed){throw ('Native dialog or exit proof incomplete; approved='+$approved+' completed='+$completed)}
 }finally{if(-not $p.HasExited){Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue}}
}
$before=Snapshot
try {
 Invoke-ConfirmedTest $Candidate '' 'Instalar VOLVE con proteccion basica de navegador' 'Reglas basicas de navegador y Centro VOLVE instalados.'
 $receipt=Join-Path $root 'estado.json'
 $r=Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
 if($r.Status -ne 'active' -or $r.Version -ne '0.28.7' -or @($r.Entries).Count -lt 100){throw 'Invalid active receipt'}
 foreach($e in $r.Entries){
  $path=$e.Key -replace '^HKLM\\',''
  if($keys -notcontains $path){throw 'Unexpected registry key'}
  $k=$hklm.OpenSubKey($path)
  if($null -eq $k){throw 'Installed key missing'}
  try{if($k.GetValue($e.Name,$null) -cne $e.Value -or $k.GetValueKind($e.Name) -ne [Microsoft.Win32.RegistryValueKind]::String){throw 'Installed rule mismatch'}}finally{$k.Dispose()}
 }
 Write-Host ('PASS real HKLM browser rules readback count='+@($r.Entries).Count)
 $panel=Join-Path $root 'VOLVE_Centro_Proteccion_0_28_7.exe'
 if((Get-FileHash -LiteralPath $panel).Hash -ne (Get-FileHash -LiteralPath $Candidate).Hash){throw 'Installed panel mismatch'}
 $lnk=Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\VOLVE - Centro de proteccion.lnk'
 if(-not (Test-Path -LiteralPath $lnk)){throw 'Start menu shortcut missing'}
 $shortcut=(New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
 if($shortcut.TargetPath -ine $panel){throw 'Shortcut mismatch'}
 $p=Start-Process -FilePath $panel -ArgumentList '--selftest' -Wait -PassThru
 if($p.ExitCode -ne 0){throw 'Installed selftest failed'}
 Write-Host 'PASS installed panel byte identity, shortcut and selftest'
 if(@(Get-ScheduledTask | Where-Object {$_.TaskName -like 'VOLVE-*'}).Count -ne 0){throw 'Unexpected privileged tasks created'}
 Invoke-ConfirmedTest $panel '--uninstall' 'Retirar las reglas de navegador de VOLVE' 'Reglas de navegador de VOLVE retiradas.'
 if(Test-Path -LiteralPath $receipt){throw 'Receipt remains'}
 if((Snapshot) -cne $before){throw 'Original registry values not restored'}
 Write-Host 'PASS native restoration of original browser policy values'
 Write-Host 'PASS BASE_NATIVE_INSTALL_AND_RULE_RESTORATION (panel retained by design; not DNS or full uninstall)'
} finally { $hklm.Dispose() }
