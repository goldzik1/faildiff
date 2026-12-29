<#
.SYNOPSIS
    Record all runs of the validation in Windows Sandbox. This computer stays as it is.

.DESCRIPTION
    Windows Sandbox starts a fresh Windows in a window and forgets everything when it ends, also the driver
    of Process Monitor. This script builds the test program and copies the installed Python and Git if
    necessary, runs run.ps1 in the sandbox and keeps the logs. It needs no administrator rights. The sandbox
    has no network and can only read this repository and the folder of Process Monitor.

    Windows 11 Pro, Enterprise and Education have the sandbox. It has to be switched on once:
    https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/

.PARAMETER Procmon
    The folder with the unpacked Process Monitor, or one of the two programs in it.

.PARAMETER Logs
    A new folder for the recordings. The default is logs in the folder of this script.

.EXAMPLE
    .\validation\sandbox.ps1 -Procmon C:\Tools\ProcessMonitor
#>
[CmdletBinding(DefaultParameterSetName = 'Here')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Here')] [string] $Procmon,
    [Parameter(ParameterSetName = 'Here')] [string] $Logs,
    [Parameter(Mandatory, ParameterSetName = 'InTheSandbox', DontShow)] [string] $Tool
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$MinutesToWait = 30

function Invoke-InTheSandbox {
    $null = Start-Transcript C:\logs\transcript.txt
    try {
        # Everything runs from normal folders, because a shared one is not like the disk of a computer.
        $null = New-Item -ItemType Directory C:\faildiff\src\faildiff, C:\faildiff\validation
        Copy-Item C:\repository\src\faildiff\record.ps1 C:\faildiff\src\faildiff
        'run.ps1', 'program', 'apps' | ForEach-Object { Copy-Item "C:\repository\validation\$_" C:\faildiff\validation -Recurse }
        Copy-Item C:\procmon C:\faildiff\procmon -Recurse
        & C:\faildiff\validation\run.ps1 -Procmon (Join-Path C:\faildiff\procmon $Tool) -Logs C:\faildiff\logs -Verbose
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
if (-not $Logs) { $Logs = Join-Path $PSScriptRoot 'logs' }
if (Test-Path -LiteralPath $Logs) { throw "$Logs exists already. Rename or delete it first." }
$package = Get-Item -LiteralPath $Procmon
$name = '.'
if (-not $package.PSIsContainer) { $name = $package.Name; $package = $package.Directory }
if (-not (Test-Path -LiteralPath "$PSScriptRoot\program\build\testapp.exe")) { & "$PSScriptRoot\program\build.ps1" }
if (-not (Test-Path -LiteralPath "$PSScriptRoot\apps\build\git\cmd\git.exe")) { & "$PSScriptRoot\apps\build.ps1" }
$Logs = (New-Item -ItemType Directory $Logs).FullName

$command = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\repository\validation\sandbox.ps1 -Tool `"$name`""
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
'Recording in Windows Sandbox. Leave its window open. It closes when everything is done, and only then the logs are kept.'

$result = Join-Path $Logs 'result.txt'
$deadline = (Get-Date).AddMinutes($MinutesToWait)
while (-not ($text = Get-Content -Raw -LiteralPath $result -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -gt $deadline) {
        throw "There is no result after $MinutesToWait minutes. Look into the sandbox and into $Logs\transcript.txt. Logs that are only in the sandbox are lost when you close it."
    }
    Start-Sleep -Seconds 1
}
if ($text -notlike 'finished*') { throw "The recording $($text.Trim()) See $Logs\transcript.txt for more." }
"The logs are in $Logs. Now run: python validation\evaluate.py"
