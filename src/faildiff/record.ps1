#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Record one run of a program with Process Monitor and close the log properly.

.DESCRIPTION
    Starts a recording, runs the program, waits for its end and lets Process Monitor finish the log.
    It works with both programs in the package of Process Monitor: procmonc64.exe, which has no
    window and comes with version 4.2 and later, and Procmon64.exe.

    Process Monitor is not included. Download it from
    https://learn.microsoft.com/sysinternals/downloads/procmon. The script passes the option that
    accepts its licence, so read the licence first.

    Recording needs administrator rights, and a program that this script starts gets them as well.
    To record a program the way it is usually started, leave out -Program and start it yourself.

    The command "faildiff record" runs this script. It also works without faildiff.

.PARAMETER Procmon
    The folder with the unpacked Process Monitor, or one of the two programs in it.

.PARAMETER Log
    The log to write: a new file with the ending .pml.

.PARAMETER Program
    The program to run. Without it, you run the program yourself and press Enter when it has ended,
    within an hour.

.PARAMETER Arguments
    Arguments for the program. One that contains a blank needs quotation marks of its own.

.PARAMETER WorkingDirectory
    The current directory of the program. The default is the one of this window.

.PARAMETER Timeout
    Seconds to wait for the end of the program. After that the recording ends and the program goes on.

.PARAMETER Settle
    Seconds to go on recording after the end of the program, because some events arrive late.

.EXAMPLE
    .\record.ps1 -Procmon C:\Tools\ProcessMonitor -Log good1.pml -Program C:\Acme\app.exe

.EXAMPLE
    .\record.ps1 -Procmon C:\Tools\ProcessMonitor -Log bad1.pml
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Procmon,
    [Parameter(Mandatory)] [string] $Log,
    [string] $Program,
    [string[]] $Arguments,
    [string] $WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath,
    [ValidateRange(1, 3000)] [int] $Timeout = 120,
    [ValidateRange(0, 60)] [int] $Settle = 2
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Categories = 'process,file-system,registry,network'
$LongestCapture = 3600 # seconds, a limit of procmonc
$SecondsToStart = 30
$SecondsToClose = 180 # a long log takes a while

function Find-Procmon([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "$Path does not exist." }
    $found = Get-Item -LiteralPath $Path
    if (-not $found.PSIsContainer) { return $found.FullName }
    $platform = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { '64a' } else { '64' }
    foreach ($name in "procmonc$platform.exe", "Procmon$platform.exe") {
        $candidate = Join-Path $found.FullName $name
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    throw "There is no Process Monitor in $Path. Download it from https://learn.microsoft.com/sysinternals/downloads/procmon"
}

function Get-NewLogPath([string] $Path) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ([IO.Path]::GetExtension($full) -ne '.pml') { throw "The name of the log must end in .pml: $Path" }
    if ([IO.Path]::GetFileNameWithoutExtension($full) -match '-\d+$') {
        throw "Process Monitor uses names like run-1.pml for the parts of a long log. Choose a name without '-' before the number: $Path"
    }
    if (Test-Path -LiteralPath $full) { throw "$Path exists already. Give each run a log of its own." }
    if (-not (Test-Path -LiteralPath (Split-Path $full))) { throw "The folder $(Split-Path $full) does not exist." }
    $full
}

function Find-Program([string] $Name) {
    # With a wildcard Get-Command would name any program that fits, and that one would run. [ and ] are wildcards, too,
    # but a real path can have them, as in "setup[1].exe".
    $found = @(if ($Name -notmatch '[][*?]') {
        Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | ForEach-Object Source
    } elseif (Split-Path $Name) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Name)
        @('') + "$env:PATHEXT".Split(';') | ForEach-Object { "$full$_" } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
    })
    if (-not $found) {
        $hint = if (-not (Split-Path $Name)) { " Write .\$Name if it is in the current folder." }
        throw "There is no program $Name.$hint"
    }
    $found[0]
}

function Assert-NothingRecords {
    # After the last recording Process Monitor may need a moment to end.
    $null = Wait-Until { -not (Get-Process -Name 'procmon*') } 10
    $running = @(Get-Process -Name 'procmon*' | ForEach-Object Id)
    if ($running) {
        throw "Process Monitor is already running (PID $($running -join ', ')). Close it first, so that nothing gets mixed up."
    }
}

function Assert-NothingIsDropped {
    # The window version remembers this setting, and with it the log would lack whatever its filter hides.
    $settings = Get-ItemProperty 'HKCU:\Software\Sysinternals\Process Monitor' -ErrorAction SilentlyContinue
    if ($settings -and $settings.PSObject.Properties['DestructiveFilter'] -and $settings.DestructiveFilter) {
        throw 'Process Monitor is set to drop filtered events. Open it, switch off Filter > Drop Filtered Events and close it.'
    }
}

function Wait-Until([scriptblock] $Condition, [int] $Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $deadline) { return $false }
        Start-Sleep -Milliseconds 200
    }
    $true
}

function Invoke-WithoutCtrlC([scriptblock] $Action) {
    # It would also end the command that starts or stops Process Monitor, and then the recording would just go on.
    try { [Console]::TreatControlCAsInput = $true } catch { } # without a console nobody can press it
    try { & $Action } finally { try { [Console]::TreatControlCAsInput = $false } catch { } }
}

function Test-CtrlC {
    # Whether somebody has pressed it while it was only a key like the others.
    try { while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).KeyChar -eq 3) { return $true } } } catch { }
    $false
}

function Invoke-Procmonc {
    # What a program writes to its error stream is an exception for PowerShell 5.1 unless this is set.
    $ErrorActionPreference = 'Continue'
    $output = & $tool @args 2>&1
    $answer = ($output | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] }) -join "`n"
    if ($LASTEXITCODE) {
        throw "$(Split-Path $tool -Leaf) $($args[0..1] -join ' ') failed with exit code ${LASTEXITCODE}: $($output -join ' ')"
    }
    Write-Verbose $answer
    $answer
}

function Invoke-Procmon([string] $Option, [int] $Seconds) {
    # It needs a limit, because it waits for ever when it shows a message.
    [Diagnostics.Process]::Start($tool, "/AcceptEula $Option").WaitForExit($Seconds * 1000)
}

function Start-Recording([int] $Seconds) {
    if ($isConsole) {
        $answer = Invoke-Procmonc session start --output $logPath --duration $Seconds --categories $Categories --accept-eula
        return (ConvertFrom-Json $answer).meta.session_id
    }
    # Start-Process would fail in a folder with brackets in its name.
    $null = [Diagnostics.Process]::Start($tool, "/AcceptEula /Quiet /Minimized /BackingFile `"$logPath`"")
}

function Wait-ForRecording([string] $Session) {
    $hasBegun = if ($isConsole) {
        Wait-Until {
            try { (Invoke-Procmonc session status --session $Session) -notmatch ':\s*"starting"' } catch { $false }
        } $SecondsToStart
    } else {
        (Invoke-Procmon '/WaitForIdle' $SecondsToStart) -and (Wait-Until { Test-Path -LiteralPath $logPath } $SecondsToStart)
    }
    if (-not $hasBegun) {
        throw "Process Monitor did not begin to record within $SecondsToStart seconds. If it shows a message, read and close it, then try again."
    }
    Start-Sleep -Seconds 1 # to be sure, because nothing would tell that the first events are missing
}

function Stop-Recording([string] $Session) {
    if (-not $isConsole) {
        $null = Invoke-Procmon '/Terminate' $SecondsToClose
        return
    }
    try {
        $null = Invoke-Procmonc session stop --session $Session --timeout $SecondsToClose
    } catch {
        # Somebody who runs the program by hand can be slower than the longest recording.
        if ($Program -or -not (Get-EventCount $logPath)) { throw }
        Write-Warning 'The recording reached its longest duration and ended before the program did.'
    }
}

function Invoke-Program {
    if (-not $Program) {
        $null = Read-Host 'Recording. Run the program now and press Enter when it has ended'
        return $null
    }
    # Start-Process can lose the exit code of a program that ends at once.
    $start = New-Object Diagnostics.ProcessStartInfo $programPath, ($Arguments -join ' ')
    $start.WorkingDirectory = $WorkingDirectory
    $start.UseShellExecute = $false
    # PowerShell hands its execution policy on. Scripts that the program runs would not meet the usual one.
    $policy = $env:PSExecutionPolicyPreference
    $env:PSExecutionPolicyPreference = $null
    try {
        $process = [Diagnostics.Process]::Start($start)
    } catch {
        throw "$programPath cannot be started: $($_.Exception.GetBaseException().Message)"
    } finally {
        $env:PSExecutionPolicyPreference = $policy
    }
    # Not with WaitForExit, because PowerShell takes no notice of Ctrl+C until such a call is over.
    if (Wait-Until { $process.HasExited } $Timeout) { return $process.ExitCode }
    Write-Warning "$Program is still running after $Timeout seconds. The recording ends here."
    return $null
}

function Get-EventCount([string] $Path) {
    # Process Monitor enters the places of its tables into the header when it closes the log. 0 means: not yet.
    # The first look leaves the file open to everybody. Otherwise Process Monitor could not write to it at that moment,
    # and the log would never be finished. The second one works only when nobody writes any more.
    $header = New-Object byte[] 936
    foreach ($share in 'ReadWrite, Delete', 'Read') {
        try { $stream = [IO.File]::Open($Path, 'Open', 'Read', $share) } catch [IO.IOException] { return 0 }
        try {
            if ($stream.Read($header, 0, $header.Length) -lt $header.Length) { return 0 }
        } finally {
            $stream.Dispose()
        }
        foreach ($place in 576, 584, 592, 600, 608) {
            if ([BitConverter]::ToUInt64($header, $place) -eq 0) { return 0 }
        }
    }
    [BitConverter]::ToUInt32($header, 564)
}

function Close-Session([string] $Session) {
    # Returns whether the log has all events, or nothing when Process Monitor does not say it.
    try {
        $answer = Invoke-Procmonc session results --session $Session
        if ($answer -match '"loss_detected"\s*:\s*true') {
            Write-Warning 'Process Monitor has lost events, so this log has gaps. Record the run again.'
            $false
        } elseif ($answer -match '"loss_detected"\s*:\s*false') {
            $true
        } else {
            Write-Warning 'Process Monitor does not say whether it has lost events, so this log may have gaps.'
        }
        $null = Invoke-Procmonc session cleanup --session $Session --yes
    } catch {
        Write-Warning "The log is there, but Process Monitor could not tidy up: $_"
    }
}

function Complete-Recording([string] $Session) {
    if (-not (Wait-Until { Get-EventCount $logPath } $SecondsToClose)) {
        throw "$logPath was not closed within $SecondsToClose seconds, so it cannot be read. Is Process Monitor still running?"
    }
    if ($isConsole) { Close-Session $Session }
}

function Stop-InterruptedRecording([string] $Session) {
    # After Ctrl+C nothing else runs, and nobody would see an error.
    try {
        Stop-Recording $Session
        if (-not (Test-Path -LiteralPath $logPath)) { return }
        $null = Complete-Recording $Session
        Write-Warning "The recording was interrupted. $logPath is closed and has what happened until then."
    } catch {
        Write-Warning "The recording was interrupted, and Process Monitor may still be running: $_"
    }
}

$tool = Find-Procmon $Procmon
$isConsole = (Split-Path $tool -Leaf) -like 'procmonc*'
$logPath = Get-NewLogPath $Log
$programPath = if ($Program) { Find-Program $Program }
if (-not (Test-Path -LiteralPath $WorkingDirectory -PathType Container)) { throw "The folder $WorkingDirectory does not exist." }
Assert-NothingRecords
if (-not $isConsole) { Assert-NothingIsDropped }

$seconds = if ($Program) { $Timeout + $Settle + 60 } else { $LongestCapture }
$session = Invoke-WithoutCtrlC { Start-Recording $seconds }
$state = 'interrupted'
try {
    Invoke-WithoutCtrlC { Wait-ForRecording $session }
    if (Test-CtrlC) { return }
    $exitCode = Invoke-Program
    Start-Sleep -Seconds $Settle
    $state = 'finished'
} catch {
    $state = 'failed'
    throw
} finally {
    $isComplete = Invoke-WithoutCtrlC {
        if ($state -eq 'interrupted') {
            Stop-InterruptedRecording $session
        } else {
            Stop-Recording $session
            if ($state -eq 'finished') { Complete-Recording $session }
        }
    }
}

$file = Get-Item -LiteralPath $logPath
if (Get-ChildItem -LiteralPath $file.DirectoryName -Filter "$($file.BaseName)-*.pml" | Where-Object BaseName -Match '-\d+$') {
    Write-Warning 'Process Monitor split the log into several files. faildiff reads only one of them, so record a shorter run.'
    $isComplete = $false
}
[pscustomobject]@{
    Log      = $file.Name
    Program  = "$programPath" # empty when somebody else has started it
    Events   = Get-EventCount $logPath
    MB       = [math]::Round($file.Length / 1MB, 1)
    ExitCode = $exitCode
    Complete = [Nullable[bool]] $isComplete # empty when nobody knows
}
