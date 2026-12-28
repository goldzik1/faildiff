#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Record all runs of the validation. It takes a few minutes.

.DESCRIPTION
    Builds the test program if necessary, sets up what it needs, and then records for each of its three
    failures: two good runs, a bad one and two more good ones. The last of them is the control run. In
    the end only the logs and the test program are left. README.md in this folder explains the purpose.

.PARAMETER Procmon
    The folder with the unpacked Process Monitor, or one of the two programs in it.

.PARAMETER Logs
    A new folder for the recordings. The default is logs in the folder of this script. Recordings contain names
    and paths of this computer, so keep them to yourself.

.EXAMPLE
    .\validation\run.ps1 -Procmon C:\Tools\ProcessMonitor
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Procmon,
    [string] $Logs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$folder = Join-Path $PSScriptRoot 'program'
$program = Join-Path $folder 'build\testapp.exe'
$record = Join-Path $PSScriptRoot '..\scripts\record.ps1'
$cases = 'registry', 'config', 'dll'
if (-not $Logs) { $Logs = Join-Path $PSScriptRoot 'logs' } # as a default value it would be empty after powershell -File

function Set-World([string] $State) {
    & (Join-Path $folder 'world.ps1') -Do $State
}

function Save-Run([string] $Case, [string] $Name) {
    $log = Join-Path $Logs "$Case\$Name.pml"
    $options = @{ Procmon = $Procmon; Log = $log; Program = $program; WorkingDirectory = $folder }
    try {
        $run = & $record @options
    } catch {
        # One hitch of Process Monitor should not cost all the other recordings.
        Write-Warning "$Case $Name is recorded once more: $_"
        Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
        $run = & $record @options
    }
    $run.Log = "$Case\$Name.pml"
    $run
    if ($null -eq $run.ExitCode -or ($run.ExitCode -eq 0) -eq ($Name -like 'bad*')) {
        throw "The run $Name of $Case ended with exit code '$($run.ExitCode)', so it is not what it should be."
    }
}

if (Test-Path $Logs) { throw "$Logs exists already. Rename or delete it first." }
if (-not (Test-Path $program)) { & (Join-Path $folder 'build.ps1') }
$null = $cases | ForEach-Object { New-Item -ItemType Directory (Join-Path $Logs $_) }

try {
    Set-World create
    # Windows examines a new program at its first start, and only then.
    Start-Process $program -WorkingDirectory $folder -NoNewWindow -Wait
    foreach ($case in $cases) {
        Save-Run $case good1
        Save-Run $case good2
        Set-World "break-$case"
        Save-Run $case bad1
        Set-World repair
        Save-Run $case good3
        Save-Run $case control
    }
} finally {
    try { Set-World remove } catch { Write-Warning "The test program has left something behind: $_" }
}
