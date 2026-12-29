#Requires -RunAsAdministrator
#Requires -PSEdition Desktop

<#
.SYNOPSIS
    Record all runs of the validation. It takes a few minutes.

.DESCRIPTION
    Records for each case in cases.toml two good runs, a bad one and two more good ones. The last of them is
    the control run. If something goes wrong with a recording, the whole case is recorded once more. The logs
    of the attempt that failed are kept in a folder of their own.

    If necessary, the script builds the test program and copies the installed Python and Git first, so that
    it can break the copies. In the end only the logs and the three programs in the build folders are left.
    README.md in this folder explains the purpose.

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

$record = Join-Path $PSScriptRoot '..\src\faildiff\record.ps1'
$program = Join-Path $PSScriptRoot 'program'
$apps = Join-Path $PSScriptRoot 'apps'

# Each of them runs in the folder with the script world.ps1 that prepares, breaks and repairs its surroundings.
$testapp = @{ Program = "$program\build\testapp.exe"; Arguments = @(); WorkingDirectory = $program }
$python = @{ Program = "$apps\build\python\python.exe"; Arguments = '-c', '"import ssl"'; WorkingDirectory = $apps }
$git = @{
    Program = "$apps\build\git\cmd\git.exe"
    Arguments = '-C', "`"$env:LOCALAPPDATA\FaildiffTestRepository`"", 'commit', '--allow-empty', '-m', '"Nightly build"'
    WorkingDirectory = $apps
}
$cases = [ordered]@{
    registry = $testapp
    config = $testapp
    dll = $testapp
    python = $python
    git = $git
}

function Set-World([string] $State, [hashtable] $Command) {
    .\world.ps1 -Do $State
    # The first run is not typical: Windows examines a new program, and Python and Git leave files for the
    # next one. A failure, too, is usually recorded after somebody has seen it.
    $ErrorActionPreference = 'Continue' # an error message of the program can be an exception for PowerShell 5.1
    & $Command.Program $Command.Arguments 2>&1 | Out-Null
}

function Save-Run([string] $Case, [string] $Name, [hashtable] $Command) {
    $run = & $record -Procmon $Procmon -Log "$Logs\$Case\$Name.pml" @Command -WarningVariable problems
    $run.Log = "$Case\$Name.pml"
    $run | Select-Object Log, Events, MB, ExitCode
    if ($problems) { throw "$Name is no good recording. $problems" } # for example because events were lost
    if ($null -eq $run.ExitCode -or ($run.ExitCode -eq 0) -eq ($Name -like 'bad*')) {
        throw "$Name ended with exit code '$($run.ExitCode)', so it is not what it should be."
    }
}

function Save-Case([string] $Case, [hashtable] $Command) {
    $null = New-Item -ItemType Directory "$Logs\$Case"
    Push-Location -LiteralPath $Command.WorkingDirectory
    try {
        Set-World create $Command
        Save-Run $Case good1 $Command
        Save-Run $Case good2 $Command
        Set-World "break-$Case" $Command
        Save-Run $Case bad1 $Command
        Set-World repair $Command
        Save-Run $Case good3 $Command
        Save-Run $Case control $Command
    } finally {
        try { .\world.ps1 -Do remove } catch { Write-Warning "Something of $Case is left behind: $_" }
        Pop-Location
    }
}

if (-not $Logs) { $Logs = Join-Path $PSScriptRoot 'logs' } # as a default value it would be empty after powershell -File
if (Test-Path -LiteralPath $Logs) { throw "$Logs exists already. Rename or delete it first." }
$Procmon = Convert-Path -LiteralPath $Procmon
if (-not (Test-Path -LiteralPath $testapp.Program)) { & "$program\build.ps1" }
if (-not (Test-Path -LiteralPath $git.Program)) { & "$apps\build.ps1" }
$Logs = (New-Item -ItemType Directory $Logs).FullName

foreach ($case in $cases.Keys) {
    foreach ($attempt in 'first', 'second') {
        try {
            Save-Case $case $cases[$case]
            break
        } catch {
            # evaluate.py looks for the plain name, so only valid recordings may have it.
            Rename-Item -LiteralPath "$Logs\$case" "$case-$attempt-attempt"
            if ($attempt -eq 'second') { throw }
            # From the beginning, because a run can leave something behind that the next one finds.
            Write-Warning "$case is recorded once more: $_"
        }
    }
}
