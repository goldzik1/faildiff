<#
.SYNOPSIS
    Record all runs of the validation in Windows Sandbox. This computer stays as it is.

.DESCRIPTION
    Windows Sandbox starts a fresh Windows in a window and forgets everything when it ends, also the driver
    of Process Monitor. This script builds the test program and copies the installed Python and Git if
    necessary, runs run.ps1 in the sandbox and keeps the logs. It needs no administrator rights. The sandbox
    has no network and can only read this repository and the folder of Process Monitor.

    There are two rounds. The second one is described in more\README.md and has a run.ps1 of its own.

    Windows 11 Pro, Enterprise and Education have the sandbox. It has to be switched on once:
    https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/

.PARAMETER Procmon
    The folder with the unpacked Process Monitor, or one of the two programs in it.

.PARAMETER Logs
    A new folder for the recordings. The default is logs in the folder of this script. The second round uses
    more\logs, and its rehearsal more\rehearsal.

.PARAMETER Round
    first, or more for the second round. The default is first.

.PARAMETER Rehearse
    Only for the second round: go through all steps and run the programs, but record nothing.

.PARAMETER Case
    Only for the second round: record only these cases, separated by commas. This is a trial, so it needs a
    folder of its own: -Logs.

.EXAMPLE
    .\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor

.EXAMPLE
    .\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor -Round more -Rehearse
#>
[CmdletBinding(DefaultParameterSetName = 'Here')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Here')] [string] $Procmon,
    [Parameter(ParameterSetName = 'Here')] [string] $Logs,
    [ValidateSet('first', 'more')] [string] $Round = 'first',
    [switch] $Rehearse,
    [string[]] $Case,
    [Parameter(Mandatory, ParameterSetName = 'InTheSandbox', DontShow)] [string] $Tool
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$MinutesToWait = 30
$run = 'run.ps1'
$parts = 'run.ps1', 'program', 'apps'
if ($Round -eq 'more') {
    $MinutesToWait = 90
    $run = 'more\run.ps1'
    $parts = 'more\run.ps1', 'more\cases.ps1', 'more\programs', 'program', 'apps' # not the logs that can be there
}

function Invoke-InTheSandbox {
    $null = Start-Transcript C:\logs\transcript.txt
    try {
        # Everything runs from normal folders, because a shared one is not like the disk of a computer.
        $null = New-Item -ItemType Directory C:\faildiff\src\faildiff, (Split-Path "C:\faildiff\validation\$run")
        Copy-Item C:\repository\src\faildiff\record.ps1 C:\faildiff\src\faildiff
        $parts | ForEach-Object { Copy-Item "C:\repository\validation\$_" "C:\faildiff\validation\$_" -Recurse }
        Copy-Item C:\procmon C:\faildiff\procmon -Recurse
        $options = @{ Procmon = Join-Path C:\faildiff\procmon $Tool; Logs = 'C:\faildiff\logs' }
        if ($Rehearse) { $options = @{ Rehearse = $true } }
        if ($Case) { $options.Case = $Case }
        & "C:\faildiff\validation\$run" @options -Verbose
        $result = 'finished'
    } catch {
        $result = "failed: $_"
    }
    $isKept = $false
    try {
        if (Test-Path C:\faildiff\logs) { Copy-Item C:\faildiff\logs\* C:\logs -Recurse }
        $isKept = $true
    } catch {
        $result = "failed: Some logs are only in C:\faildiff\logs of the sandbox. Copy them before you close it. $_"
    }
    $null = Stop-Transcript
    Set-Content C:\logs\result.txt $result
    if ($isKept) { Stop-Computer -Force }
}

function New-Share([string] $Folder, [string] $Name, [bool] $ReadOnly) {
    $path = [Security.SecurityElement]::Escape((Convert-Path -LiteralPath $Folder))
    "<MappedFolder><HostFolder>$path</HostFolder><SandboxFolder>C:\$Name</SandboxFolder><ReadOnly>$ReadOnly</ReadOnly></MappedFolder>"
}

if ($Tool) {
    Invoke-InTheSandbox
    return
}

$sandbox = Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe'
if (-not (Test-Path -LiteralPath $sandbox)) { throw 'Windows Sandbox is not switched on. The help of this script says more: Get-Help .\validation\sandbox.ps1' }
if ($Round -eq 'first' -and ($Rehearse -or $Case)) { throw '-Rehearse and -Case are only for the second round: -Round more.' }
if ($Case -and -not $Rehearse -and -not $Logs) { throw 'A recording of chosen cases is only a trial. Give it a folder of its own: -Logs.' }
if (-not $Logs) {
    $folder = if ($Rehearse) { 'more\rehearsal' } elseif ($Round -eq 'more') { 'more\logs' } else { 'logs' }
    $Logs = Join-Path $PSScriptRoot $folder
}
if (Test-Path -LiteralPath $Logs) { throw "$Logs exists already. Rename or delete it first." }
$package = Get-Item -LiteralPath $Procmon
$name = '.'
if (-not $package.PSIsContainer) { $name = $package.Name; $package = $package.Directory }
if (-not (Test-Path -LiteralPath "$PSScriptRoot\program\build\testapp.exe")) { & "$PSScriptRoot\program\build.ps1" }
if ($Round -eq 'more' -and -not (Test-Path -LiteralPath "$PSScriptRoot\program\build\next\testapp.exe")) { & "$PSScriptRoot\program\build.ps1" -Next }
if (-not (Test-Path -LiteralPath "$PSScriptRoot\apps\build\git\cmd\git.exe")) { & "$PSScriptRoot\apps\build.ps1" }
$Logs = (New-Item -ItemType Directory $Logs).FullName

$command = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\repository\validation\sandbox.ps1 -Tool `"$name`""
if ($Round -eq 'more') { $command += ' -Round more' }
if ($Rehearse) { $command += ' -Rehearse' }
if ($Case) { $command += " -Case $($Case -join ',' -replace ' ')" } # with a blank it would be two arguments
$settings = @(
    '<Configuration>'
    '<VGpu>Disable</VGpu><Networking>Disable</Networking><AudioInput>Disable</AudioInput>'
    '<ClipboardRedirection>Disable</ClipboardRedirection><MemoryInMB>4096</MemoryInMB>'
    '<MappedFolders>'
    New-Share (Split-Path $PSScriptRoot) 'repository' $true
    New-Share $package.FullName 'procmon' $true
    New-Share $Logs 'logs' $false
    '</MappedFolders>'
    "<LogonCommand><Command>$command</Command></LogonCommand>"
    '</Configuration>'
)
$file = Join-Path $Logs 'validation.wsb'
Set-Content -LiteralPath $file $settings -Encoding UTF8
$null = [Diagnostics.Process]::Start($sandbox, "`"$file`"")
$what = if ($Rehearse) { 'rehearsal' } else { 'recording' }
"The $what runs in Windows Sandbox. Leave its window open. It closes when everything is done, and only then the logs are kept."

$result = Join-Path $Logs 'result.txt'
$deadline = (Get-Date).AddMinutes($MinutesToWait)
while (-not ($text = Get-Content -Raw -LiteralPath $result -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -gt $deadline) {
        throw "There is no result after $MinutesToWait minutes. Look into the sandbox and into $Logs\transcript.txt. Logs that are only in the sandbox are lost when you close it."
    }
    Start-Sleep -Seconds 1
}
if ($text -notlike 'finished*') { throw "The $what $($text.Trim()) See $Logs\transcript.txt for more." }
if ($Rehearse) {
    "All runs have ended as they should, see $Logs\transcript.txt."
} elseif ($Case) {
    "The logs are in $Logs. Now run: python validation\more\look.py `"$Logs`""
} elseif ($Round -eq 'more') {
    "The logs are in $Logs. Now run: python validation\evaluate.py `"$Logs`" validation\more\cases.toml"
} else {
    "The logs are in $Logs. Now run: python validation\evaluate.py"
}
