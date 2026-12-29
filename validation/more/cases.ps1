# The nine cases, as run.ps1 needs them. For each one there is the command, the exit codes of a good and of a bad
# run, and what creates, breaks, repairs and removes everything that the program finds around itself. cases.toml
# says what Process Monitor should show in the bad run.
#
# Each case gets a new folder, which is the current one of the program. The script blocks receive its path.
# "Result" is what a good run leaves there. run.ps1 deletes it before every run, so all of them begin alike. Two
# programs have none, because they replace their old files or add to them.

$programs = Join-Path $PSScriptRoot 'programs'
$testapp = Join-Path (Split-Path $PSScriptRoot) 'program'
$copies = Join-Path (Split-Path $PSScriptRoot) 'apps\build'
$system = Join-Path $env:SystemRoot 'System32'
$powershell = "$system\WindowsPowerShell\v1.0\powershell.exe"
$python = "$copies\python\python.exe"
$git = "$copies\git\cmd\git.exe"

$className = 'HKCU:\Software\Classes\FaildiffTest.Files'
# Not 127.0.0.1, because there the curl of Windows gives up at once. Every address that begins with 127 is this
# computer.
$address = '127.0.0.2'
$port = 8417
$installed = Join-Path $env:ProgramFiles 'FaildiffTest'
$userName = 'FaildiffTest'
$guestKey = 'HKLM:\SOFTWARE\Oracle\VirtualBox Guest Additions'

# What has to be closed or removed in the end, whatever happens before.
$workbook = $null
$server = $null
$newKey = $null

function New-Letters([string] $Folder, [int] $Count) {
    # The large case needs 16,000 of them, and a cmdlet for each file would take minutes.
    $null = [IO.Directory]::CreateDirectory($Folder)
    foreach ($number in 1..$Count) {
        $month = 1 + [Math]::Floor(12 * ($number - 1) / $Count)
        $text = "2026-{0:00}`n" -f $month + 'We have checked your order and will send the parts. ' * (2 + $number * 13 % 30)
        [IO.File]::WriteAllText(('{0}\letter-{1:000}.txt' -f $Folder, $number), $text)
    }
}

function Copy-Program([string] $Name, [string] $Folder) {
    Copy-Item -LiteralPath "$programs\$Name" $Folder
    if ($Name -like '*.py') {
        # Python compiles its library when it is used. If a recorded run had to do that, it would look different.
        & $python -m compileall -q "$copies\python\Lib"
    }
}

function Register-Class {
    # The name of our own leads to Scripting.FileSystemObject, which is a part of Windows.
    $null = New-Item -Path "$className\CLSID" -Value '{0D43FE01-F093-11CF-8940-00A0C9054228}' -Force
}

function Close-Workbook {
    if ($workbook) { $workbook.Dispose() }
    $script:workbook = $null
}

function Test-Port {
    $listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    [bool] ($listeners | Where-Object Port -EQ $port)
}

function Start-Server([string] $Folder) {
    if (Test-Port) { throw "Another program already uses port $port." }
    $start = New-Object Diagnostics.ProcessStartInfo $python, "-m http.server $port --bind $address --directory site"
    $start.WorkingDirectory = $Folder
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $script:server = [Diagnostics.Process]::Start($start)
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Port)) {
        if ($server.HasExited -or (Get-Date) -gt $deadline) { throw 'The server does not start.' }
        Start-Sleep -Milliseconds 100
    }
}

function Stop-Server {
    if ($server -and -not $server.HasExited) {
        $server.Kill()
        $server.WaitForExit()
    }
    $script:server = $null
}

function New-Account([string] $File) {
    # Nobody needs to know the password. The file can only be read by the account that runs this script.
    $password = ConvertTo-SecureString "$([Guid]::NewGuid())-Aa1" -AsPlainText -Force
    $null = New-LocalUser -Name $userName -Password $password -Description 'Test account of faildiff, can be deleted'
    # Only members of the group Users may log on. Its name depends on the language of Windows.
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $userName
    New-Object Management.Automation.PSCredential $userName, $password | Export-Clixml -LiteralPath $File
}

function Remove-Account {
    $account = Get-LocalUser -Name $userName -ErrorAction SilentlyContinue
    if (-not $account) { return }
    Remove-LocalUser -SID $account.SID
    foreach ($second in 1..30) {
        $files = Get-CimInstance Win32_UserProfile | Where-Object SID -EQ $account.SID.Value
        if (-not $files) { return }
        if (-not $files.Loaded) { return Remove-CimInstance $files }
        Start-Sleep -Seconds 1 # Windows lets go of them a moment after the last program has ended
    }
    throw "The profile of $userName is still in use."
}

function New-GuestKey {
    $script:newKey = if (Test-Path -LiteralPath (Split-Path $guestKey)) { $guestKey } else { Split-Path $guestKey }
    $null = New-Item -Path $guestKey -Force
}

function Remove-GuestKey {
    if ($newKey) { Remove-Item -LiteralPath $newKey -Recurse }
    $script:newKey = $null
}

function Set-LetterAccess([string] $Folder, [string[]] $Change) {
    & "$system\icacls.exe" "$Folder\source\customer-200\letter-020.txt" $Change | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'icacls.exe could not change the access to the letter.' }
}

# Names of users depend on the computer, the SID does not depend on the language.
$currentUser = '*' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

$cases = [ordered]@{
    blocked = @{
        Program = $powershell
        Arguments = '-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', 'report.ps1'
        ExitCodes = 0, 1
        Result = 'report.csv'
        Create = {
            param($folder)
            Copy-Program report.ps1 $folder
            New-Letters "$folder\letters" 30
        }
        # Browsers and mail programs leave this mark on a file from the internet.
        Break = {
            param($folder)
            Set-Content -LiteralPath "$folder\report.ps1" -Stream Zone.Identifier '[ZoneTransfer]', 'ZoneId=3'
        }
        Repair = { param($folder) Unblock-File -LiteralPath "$folder\report.ps1" }
    }
    com = @{
        Program = "$system\cscript.exe"
        Arguments = '//nologo', 'inventory.vbs'
        ExitCodes = 0, 1
        Result = 'inventory.txt'
        Create = {
            param($folder)
            Copy-Program inventory.vbs $folder
            New-Letters "$folder\letters" 30
            Register-Class
        }
        Break = { Remove-Item -LiteralPath $className -Recurse }
        Repair = { Register-Class }
        Remove = { if (Test-Path -LiteralPath $className) { Remove-Item -LiteralPath $className -Recurse } }
    }
    busy = @{
        Program = $git
        Arguments = 'add', 'report.xlsx'
        ExitCodes = 0, 128
        Result = '.git\index' # with it Git would skip a file that it knows already
        Create = {
            param($folder)
            & $git init --quiet $folder
            New-Letters "$folder\letters" 30
            $content = New-Object byte[] 200000 # a workbook is an archive, so its bytes look like chance
            (New-Object Random 1).NextBytes($content)
            [IO.File]::WriteAllBytes("$folder\report.xlsx", $content)
        }
        # Excel does this as long as a workbook is open.
        Break = {
            param($folder)
            $script:workbook = [IO.File]::Open("$folder\report.xlsx", 'Open', 'ReadWrite', 'None')
        }
        Repair = { Close-Workbook }
        Remove = {
            param($folder)
            Close-Workbook
            Remove-Item -LiteralPath "$folder\.git" -Recurse -Force # Git protects its files against changes
        }
    }
    offline = @{
        Program = "$system\curl.exe"
        Arguments = '-f', '-s', '-S', '-o', 'prices.json', "http://${address}:$port/prices.json"
        ExitCodes = 0, 7
        Result = 'prices.json'
        Create = {
            param($folder)
            $null = New-Item -ItemType Directory "$folder\site"
            Set-Content -LiteralPath "$folder\site\prices.json" '{"seal": 4.20, "lamp": 11.90, "paint": 23.50}'
            Start-Server $folder
        }
        Break = { Stop-Server }
        Repair = { param($folder) Start-Server $folder }
        Remove = { Stop-Server }
    }
    # Nothing breaks this one. It fails by itself, but only now and then.
    race = @{
        Program = $python
        Arguments = 'sort_letters.py'
        ExitCodes = 0, 1
        Result = 'sorted'
        Create = {
            param($folder)
            Copy-Program sort_letters.py $folder
            New-Letters "$folder\letters" 60
        }
    }
    account = @{
        Program = $powershell
        Arguments = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'start.ps1'
        ExitCodes = 0, 1
        Create = {
            param($folder)
            Copy-Program start.ps1 $folder
            $null = New-Item -ItemType Directory $installed
            Copy-Program backup.py $installed
            New-Letters "$installed\letters" 30
            # Another account may have no access to the folder where this script is.
            & "$system\robocopy.exe" "$copies\python" "$installed\python" /E /NJH /NJS /NFL /NDL /NP | Out-Null
            if ($LASTEXITCODE -ge 8) { throw "robocopy.exe could not copy $copies\python." }
        }
        Break = { param($folder) New-Account "$folder\account.xml" }
        Repair = { param($folder) Remove-Item -LiteralPath "$folder\account.xml" }
        Remove = {
            if (Test-Path -LiteralPath $installed) { Remove-Item -LiteralPath $installed -Recurse -Force }
            Remove-Account
        }
    }
    upgrade = @{
        Program = 'testapp.exe'
        Arguments = @()
        ExitCodes = 0, 20
        Create = {
            param($folder)
            & "$testapp\world.ps1" -Do create
            Copy-Item -LiteralPath "$testapp\build\testapp.exe", "$testapp\build\testcodec.dll" $folder
        }
        Break = { param($folder) Copy-Item -LiteralPath "$testapp\build\next\testapp.exe" $folder -Force }
        Repair = { param($folder) Copy-Item -LiteralPath "$testapp\build\testapp.exe" $folder -Force }
        Remove = { & "$testapp\world.ps1" -Do remove }
    }
    silent = @{
        Program = $python
        Arguments = 'stand_in.py'
        ExitCodes = 0, 0 # it does not say that it has stopped, so only the result tells
        Result = 'words.csv'
        Create = {
            param($folder)
            if (Test-Path -LiteralPath $guestKey) {
                throw "$guestKey is there already. In a guest of VirtualBox no run can be a good one. " +
                    'If this is none, an earlier start was aborted. Delete the key then.'
            }
            Copy-Program stand_in.py $folder
            New-Letters "$folder\letters" 30
        }
        Break = { New-GuestKey }
        Repair = { Remove-GuestKey }
        Remove = { Remove-GuestKey }
    }
    large = @{
        Program = "$system\robocopy.exe"
        Arguments = 'source', 'target', '/E', '/MT:16', '/R:0', '/W:0', '/NJH', '/NJS', '/NFL', '/NDL', '/NP'
        ExitCodes = 1, 9 # 1 means that files were copied, and 8 that others could not be copied
        Result = 'target'
        Create = {
            param($folder)
            foreach ($customer in 1..400) { New-Letters ('{0}\source\customer-{1:000}' -f $folder, $customer) 40 }
        }
        Break = { param($folder) Set-LetterAccess $folder '/deny', "${currentUser}:(RD)" }
        Repair = { param($folder) Set-LetterAccess $folder '/remove:d', $currentUser }
    }
}
