# Creates, breaks, repairs and removes what the runs of Python and Git find around them. It changes only
# the copies that build.ps1 has made, never the installed programs.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('create', 'break-python', 'break-git', 'repair', 'remove')]
    [string] $Do
)

$ErrorActionPreference = 'Stop'

$libraries = Join-Path $PSScriptRoot 'build\python\DLLs'
$git = Join-Path $PSScriptRoot 'build\git\cmd\git.exe'
# It is outside of the repository of faildiff, so that no command can reach that one by mistake.
$repository = Join-Path $env:LOCALAPPDATA 'FaildiffTestRepository'
$lock = Join-Path $repository '.git\index.lock'

function New-Repository {
    & $git init --quiet $repository
    # These settings count more than those of the user, which may demand a signature or start hooks.
    & $git -C $repository config user.name Example
    & $git -C $repository config user.email example@example.org
    & $git -C $repository config commit.gpgSign false
    & $git -C $repository config core.hooksPath .git/hooks
    if ($LASTEXITCODE -ne 0) {
        throw "git.exe could not create $repository."
    }
}

function Repair-Library {
    # Its full name depends on who has built this Python.
    Get-ChildItem -LiteralPath $libraries -Filter 'libcrypto-3*.disabled' |
        Rename-Item -NewName { $_.Name -replace '\.disabled$' }
}

function Repair-Repository {
    if (Test-Path -LiteralPath $lock) {
        Remove-Item -LiteralPath $lock -Force
    }
}

switch ($Do) {
    'create' {
        Repair-Library
        New-Repository
        Repair-Repository
    }
    'break-python' {
        Get-ChildItem -LiteralPath $libraries -Filter 'libcrypto-3*.dll' |
            Rename-Item -NewName { "$($_.Name).disabled" }
    }
    'break-git' {
        # Git leaves this file behind when it is killed at the wrong moment.
        New-Item -ItemType File -Path $lock -Force | Out-Null
    }
    'repair' {
        Repair-Library
        Repair-Repository
    }
    'remove' {
        Repair-Library
        if (Test-Path -LiteralPath $repository) {
            Remove-Item -LiteralPath $repository -Recurse -Force
        }
    }
}
