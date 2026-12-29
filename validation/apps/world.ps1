# Creates, breaks, repairs and removes what the runs of Python and Git find around them. It changes only
# the copies that build.ps1 has made, never the installed programs.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('create', 'break-python', 'break-git', 'repair', 'remove')]
    [string] $Do
)

$ErrorActionPreference = 'Stop'

$python = Join-Path $PSScriptRoot 'build\python'
# For the missing DLL. Python lists the folder DLLs, so the file must not stay there under another name.
$aside = Join-Path $PSScriptRoot 'build'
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

function Clear-Python {
    # It keeps what it has compiled. Every case begins without that.
    Get-ChildItem -LiteralPath "$python\Lib" -Filter '__pycache__' -Directory -Recurse | Remove-Item -Recurse -Force
}

function Move-Library([string] $From, [string] $To) {
    # Its full name depends on who has built this Python.
    Get-ChildItem -LiteralPath $From -Filter 'libcrypto-3*.dll' | Move-Item -Destination $To -Force
}

function Repair-Library {
    Move-Library $aside "$python\DLLs"
}

function Repair-Repository {
    if (Test-Path -LiteralPath $lock) {
        Remove-Item -LiteralPath $lock -Force
    }
}

switch ($Do) {
    'create' {
        Clear-Python
        Repair-Library
        New-Repository
        Repair-Repository
    }
    'break-python' {
        Move-Library "$python\DLLs" $aside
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
