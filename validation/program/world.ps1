# Creates, breaks, repairs and removes everything testapp.exe finds around itself.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('create', 'break-registry', 'break-config', 'break-dll', 'repair', 'remove')]
    [string] $Do
)

$ErrorActionPreference = 'Stop'

$dataFolder = Join-Path $env:LOCALAPPDATA 'FaildiffTestApp'
$inputFolder = Join-Path $dataFolder 'input'
$settingsFile = Join-Path $dataFolder 'settings.ini'
$rootKey = 'HKCU:\Software\FaildiffTestApp'
$reportKey = "$rootKey\Report"
$codec = Join-Path $PSScriptRoot 'build\testcodec.dll'
$codecAside = "$codec.disabled"
# Names of users and groups depend on the language of Windows, the SID does not.
$currentUser = '*' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Write-Settings {
    New-Item -ItemType Directory -Force -Path $dataFolder | Out-Null
    [IO.File]::WriteAllText($settingsFile, "[work]`r`nworkers=8`r`nblock_size=512`r`n")
}

function Write-Notes {
    $sentences = @(
        'The pump in the north hall was checked again'
        'It needs a new seal before the winter'
        'Every sensor of the old line still works'
        'Nobody has asked for spare parts since March'
        'The door of the store does not close any more'
        'Two lamps were replaced on Monday'
        'We should paint the railing in spring'
        'The meter shows a little more than last week'
        'A visitor left an umbrella at the gate'
        'The keys are back in the cabinet'
        'Someone has to call the electrician'
    )
    New-Item -ItemType Directory -Force -Path $inputFolder | Out-Null
    foreach ($number in 1..48) {
        $text = New-Object Text.StringBuilder
        foreach ($position in 1..(40 + $number * 17 % 90)) {
            $sentence = $sentences[($number * 5 + $position * (1 + $number % 7)) % $sentences.Count]
            $end = if ($position % 3 -eq 0) { ".`r`n" } else { '. ' }
            [void] $text.Append($sentence).Append($end)
        }
        [IO.File]::WriteAllText((Join-Path $inputFolder ('note-{0:00}.txt' -f $number)), $text.ToString())
    }
    foreach ($number in 5, 17, 31) {
        [IO.File]::WriteAllText((Join-Path $inputFolder ('note-{0:00}.tags' -f $number)), 'urgent')
    }
}

function Set-RegistryText([string] $Key, [string] $Name, [string] $Text) {
    # New-Item -Force would empty a key that is already there.
    if (-not (Test-Path -LiteralPath $Key)) {
        New-Item -Path $Key -Force | Out-Null
    }
    Set-ItemProperty -LiteralPath $Key -Name $Name -Value $Text
}

function Set-SettingsAccess([string[]] $Change) {
    & "$env:SystemRoot\System32\icacls.exe" $settingsFile $Change | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls.exe could not change the access to $settingsFile."
    }
}

function Repair-Registry {
    # Name, category, tags, words, lines and excerpts of a note.
    Set-RegistryText $reportKey 'RowFormat' '{0};{1};{2};{3};{4};{5}'
}

function Repair-Settings {
    if (Test-Path -LiteralPath $settingsFile) {
        Set-SettingsAccess '/remove:d', $currentUser
    }
    else {
        Write-Settings
    }
}

function Repair-Codec {
    if (-not (Test-Path -LiteralPath $codecAside)) {
        return
    }
    if (Test-Path -LiteralPath $codec) {
        # A new build has put a new DLL beside the renamed one. The new one counts.
        Remove-Item -LiteralPath $codecAside -Force
    }
    else {
        Move-Item -LiteralPath $codecAside -Destination $codec
    }
}

switch ($Do) {
    'create' {
        Write-Settings
        Write-Notes
        Set-RegistryText $rootKey 'ResultFolder' 'results'
        Set-RegistryText "$rootKey\Notes\note-12" 'Category' 'private'
        Set-RegistryText "$rootKey\Notes\note-29" 'Category' 'private'
        Repair-Registry
        Repair-Settings
        Repair-Codec
    }
    'break-registry' {
        if ((Get-Item -LiteralPath $reportKey).GetValueNames() -contains 'RowFormat') {
            Remove-ItemProperty -LiteralPath $reportKey -Name 'RowFormat'
        }
    }
    'break-config' {
        Set-SettingsAccess '/deny', "${currentUser}:(RD)"
    }
    'break-dll' {
        if (Test-Path -LiteralPath $codec) {
            Move-Item -LiteralPath $codec -Destination $codecAside -Force
        }
    }
    'repair' {
        Repair-Registry
        Repair-Settings
        Repair-Codec
        if (-not (Test-Path -LiteralPath $codec)) {
            throw 'testcodec.dll is missing. Run build.ps1 first.'
        }
    }
    'remove' {
        Repair-Codec
        if (Test-Path -LiteralPath $settingsFile) {
            Repair-Settings
        }
        foreach ($place in $dataFolder, $rootKey) {
            if (Test-Path -LiteralPath $place) {
                Remove-Item -LiteralPath $place -Recurse -Force
            }
        }
    }
}
