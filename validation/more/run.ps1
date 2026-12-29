#Requires -RunAsAdministrator
#Requires -PSEdition Desktop

<#
.SYNOPSIS
    Record all runs of the second round of the validation.

.DESCRIPTION
    Records for each case in cases.toml two good runs, a bad one and two more good ones. The last of them is
    the control run. The case that fails only now and then is recorded until there are four good runs and a bad
    one. If something goes wrong with a recording, the whole case is recorded once more. The logs of the attempt
    that failed are kept in a folder of their own.

    cases.ps1 creates, breaks and removes the surroundings of the programs. This includes a local account, a
    folder below C:\Program Files and a key in HKEY_LOCAL_MACHINE, so use Windows Sandbox:
    .\validation\sandbox.ps1 -Round more. README.md in this folder explains the purpose.

.PARAMETER Procmon
    The folder with the unpacked Process Monitor, or one of the two programs in it.

.PARAMETER Logs
    A new folder for the recordings. The default is logs in the folder of this script.

.PARAMETER Rehearse
    Go through all steps and run the programs, but record nothing. It prints how each run has ended and warns
    of each one that has not ended as it should.

.PARAMETER Case
    Only these cases, separated by commas. Recording them is a trial, so it needs another folder: -Logs.

.EXAMPLE
    .\validation\more\run.ps1 -Rehearse

.EXAMPLE
    .\validation\more\run.ps1 -Procmon C:\Tools\ProcessMonitor -Case busy, offline -Logs C:\trial
#>
[CmdletBinding(DefaultParameterSetName = 'Record')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Record')] [string] $Procmon,
    [Parameter(ParameterSetName = 'Record')] [string] $Logs,
    [Parameter(Mandatory, ParameterSetName = 'Rehearse')] [switch] $Rehearse,
    [string[]] $Case
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$LongestRun = 600 # seconds
$MostAttempts = 40 # to record a failure that comes only now and then
$record = Join-Path $PSScriptRoot '..\..\src\faildiff\record.ps1'
$work = Join-Path $env:LOCALAPPDATA 'FaildiffTest'
$surprises = 0 # in the rehearsal
$row = '{0,-8}  {1,-7}  {2,9}  {3}'

. "$PSScriptRoot\cases.ps1"

function Remove-Result([hashtable] $Plan) {
    if (-not $Plan['Result']) { return }
    $path = Join-Path $Plan.Folder $Plan.Result
    # Remove-Item needs a minute for the 16,000 files of the large case.
    if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path, $true) }
    if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
}

function Start-Program([hashtable] $Plan) {
    # As record.ps1 does it, but without a recording and with the output of the program.
    $start = New-Object Diagnostics.ProcessStartInfo $Plan.Path, ($Plan.Arguments -join ' ')
    $start.WorkingDirectory = $Plan.Folder
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($LongestRun * 1000)) {
        $process.Kill()
        throw "The program was still running after $LongestRun seconds."
    }
    [pscustomobject]@{ ExitCode = $process.ExitCode; Output = "$($output.Result)`n$($errors.Result)".Trim() }
}

function Set-World([hashtable] $Plan, [string] $Step) {
    & $Plan[$Step] $Plan.Folder | Out-Null
    # The first run is not typical: Windows examines a new program, and some leave files for the next run. A
    # failure, too, is usually recorded after somebody has seen it.
    Remove-Result $Plan
    $null = Start-Program $Plan
}

function Invoke-Run([hashtable] $Plan, [string] $Run) {
    Remove-Result $Plan
    if ($Rehearse) { return Start-Program $Plan }
    $command = @{ Program = $Plan.Path; Arguments = $Plan.Arguments; WorkingDirectory = $Plan.Folder }
    $log = "$Logs\$($Plan.Name)\$Run.pml"
    $done = & $record -Procmon $Procmon -Log $log @command -Timeout $LongestRun -WarningVariable problems
    if ($problems) { throw "$Run is no good recording. $problems" } # for example because events were lost
    $done
}

function Get-Outcome([hashtable] $Plan, [object] $ExitCode) {
    # A program can stop early and say that all is well, so its result counts as well.
    $hasResult = -not $Plan['Result'] -or (Test-Path -LiteralPath (Join-Path $Plan.Folder $Plan.Result))
    if ($ExitCode -eq $Plan.ExitCodes[0] -and $hasResult) { return 'good' }
    if ($ExitCode -eq $Plan.ExitCodes[1]) { return 'bad' }
    'odd'
}

function Show-Run([hashtable] $Plan, [string] $Run, [psobject] $Done) {
    $last = if ($Rehearse) { ($Done.Output -split '\r?\n')[-1] } else { "$($Done.Events) events, $($Done.MB) MB" }
    $row -f $Plan.Name, $Run, $Done.ExitCode, $last
}

function Save-Run([hashtable] $Plan, [string] $Run) {
    $done = Invoke-Run $Plan $Run
    Show-Run $Plan $Run $done
    $expected = if ($Run -eq 'bad1') { 'bad' } else { 'good' }
    if ((Get-Outcome $Plan $done.ExitCode) -eq $expected) { return }
    $problem = "$($Plan.Name): $Run ended with exit code '$($done.ExitCode)', so it is not what it should be."
    if (-not $Rehearse) { throw $problem }
    $script:surprises++
    Write-Warning "$problem $($done.Output)"
}

function Save-RareRuns([hashtable] $Plan) {
    # The first runs of each kind count, in the order in which they come. The fourth good one is the control run.
    $names = @{ good = 'good1', 'good2', 'good3', 'control'; bad = @('bad1') }
    $seen = @{ good = 0; bad = 0; odd = 0 }
    foreach ($attempt in 1..$MostAttempts) {
        $run = 'attempt{0:00}' -f $attempt
        $done = Invoke-Run $Plan $run
        $kind = Get-Outcome $Plan $done.ExitCode
        $seen[$kind]++
        if ($seen.odd) { throw "$run ended with exit code '$($done.ExitCode)', so it is neither good nor bad." }
        $log = "$Logs\$($Plan.Name)\$run.pml"
        if ($seen[$kind] -le $names[$kind].Count) {
            $name = $names[$kind][$seen[$kind] - 1]
            if (-not $Rehearse) { Rename-Item -LiteralPath $log "$name.pml" }
            Show-Run $Plan $name $done
        } elseif (-not $Rehearse) {
            Remove-Item -LiteralPath $log
        }
        if ($seen.good -ge 4 -and $seen.bad -ge 1) {
            return "$($Plan.Name): $attempt runs were made, and $($seen.bad) of them failed."
        }
    }
    throw "$($seen.good) good runs and $($seen.bad) bad ones after $MostAttempts attempts. Four and one are needed."
}

function Save-Case([hashtable] $Plan) {
    $null = [IO.Directory]::CreateDirectory($Plan.Folder)
    if (-not $Rehearse) { $null = New-Item -ItemType Directory "$Logs\$($Plan.Name)" }
    try {
        Set-World $Plan Create
        if (-not $Plan['Break']) {
            Save-RareRuns $Plan
            return
        }
        Save-Run $Plan good1
        Save-Run $Plan good2
        Set-World $Plan Break
        Save-Run $Plan bad1
        Set-World $Plan Repair
        Save-Run $Plan good3
        Save-Run $Plan control
    } finally {
        try {
            if ($Plan['Remove']) { & $Plan.Remove $Plan.Folder | Out-Null }
            [IO.Directory]::Delete($Plan.Folder, $true)
            [IO.Directory]::Delete($work) # it is empty, because there is only one case at a time
        } catch {
            Write-Warning "Something of $($Plan.Name) is left behind: $_"
        }
    }
}

if (-not $Case) {
    $Case = @($cases.Keys)
} elseif (-not $Rehearse -and -not $Logs) {
    throw 'A recording of chosen cases is only a trial. Give it a folder of its own: -Logs.'
}
$plans = foreach ($name in $Case -split ',' | ForEach-Object Trim) {
    if (-not $cases.Contains($name)) { throw "There is no case '$name'. The cases are $(@($cases.Keys) -join ', ')." }
    $plan = $cases[$name]
    $plan.Name = $name
    $plan.Folder = Join-Path $work $name
    $plan.Path = [IO.Path]::Combine($plan.Folder, $plan.Program)
    $plan
}
if (-not (Test-Path -LiteralPath "$testapp\build\testapp.exe")) { & "$testapp\build.ps1" }
if (-not (Test-Path -LiteralPath "$testapp\build\next\testapp.exe")) { & "$testapp\build.ps1" -Next }
if (-not (Test-Path -LiteralPath $git)) { & "$copies\..\build.ps1" }

if ($Rehearse) {
    $row -f 'case', 'run', 'exit code', 'last line of its output'
    foreach ($plan in $plans) {
        try {
            Save-Case $plan
        } catch {
            $surprises++
            Write-Warning "$($plan.Name): $_"
        }
    }
    if ($surprises) { throw "$surprises of the steps did not end as they should." }
    'All runs have ended as they should.'
    return
}

if (-not $Logs) { $Logs = Join-Path $PSScriptRoot 'logs' }
if (Test-Path -LiteralPath $Logs) { throw "$Logs exists already. Rename or delete it first." }
$Procmon = Convert-Path -LiteralPath $Procmon
$Logs = (New-Item -ItemType Directory $Logs).FullName
$row -f 'case', 'run', 'exit code', 'size of the log'
foreach ($plan in $plans) {
    foreach ($attempt in 'first', 'second') {
        try {
            Save-Case $plan
            break
        } catch {
            # evaluate.py looks for the plain name, so only valid recordings may have it.
            Rename-Item -LiteralPath "$Logs\$($plan.Name)" "$($plan.Name)-$attempt-attempt"
            if ($attempt -eq 'second') { throw }
            # From the beginning, because a run can leave something behind that the next one finds.
            Write-Warning "$($plan.Name) is recorded once more: $_"
        }
    }
}
