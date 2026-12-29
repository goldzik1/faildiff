# Starts backup.py and returns its exit code. If there is an account beside this script, the program runs with
# that account, otherwise with the current one. Nothing else is different, not even the command line.

$ErrorActionPreference = 'Stop'

$folder = Join-Path $env:ProgramFiles 'FaildiffTest'
$account = Join-Path $PSScriptRoot 'account.xml'

try {
    $start = New-Object Diagnostics.ProcessStartInfo "$folder\python\python.exe", 'backup.py'
    $start.WorkingDirectory = $folder
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true # the other account may not use this console
    $start.RedirectStandardError = $true
    if (Test-Path -LiteralPath $account) {
        $credential = Import-Clixml -LiteralPath $account
        $start.UserName = $credential.UserName
        $start.Password = $credential.Password
        $start.Domain = $env:COMPUTERNAME
        $start.LoadUserProfile = $true
    }
    $process = [Diagnostics.Process]::Start($start)
    $process.StandardError.ReadToEnd()
    $process.WaitForExit()
}
catch {
    "$_"
    exit 99 # the program was not even started, and that must not look like its failure
}
exit $process.ExitCode
