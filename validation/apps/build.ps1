# Copies what the two cases need of the installed Python and Git into the sub-folder "build".

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$build = Join-Path $PSScriptRoot 'build'
$encoding = [Console]::OutputEncoding

function Get-Installed([string] $Name) {
    # Often the one in WindowsApps only says where to get the program.
    $found = Get-Command $Name -CommandType Application -All -ErrorAction SilentlyContinue |
        Where-Object Source -NotLike '*\WindowsApps\*' | Select-Object -First 1
    if (-not $found) {
        throw "There is no $Name on the PATH. One in WindowsApps does not count, but a virtual environment does."
    }
    $found.Source
}

function Copy-Part([string] $From, [string] $To, [string[]] $What) {
    & robocopy.exe $From $To $What /NJH /NJS /NFL /NDL /NP | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "robocopy.exe could not copy $From."
    }
}

try {
    # Both write the names of folders in this encoding, and a name can have letters outside ASCII.
    [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
    $python = & (Get-Installed 'python.exe') -X utf8 -c 'import sys; print(sys.base_prefix)'
    $core = Convert-Path -LiteralPath (& (Get-Installed 'git.exe') --exec-path)
}
finally {
    [Console]::OutputEncoding = $encoding
}

Copy-Part $python "$build\python" '*.exe', '*.dll', 'LICENSE.txt'
Copy-Part "$python\DLLs" "$build\python\DLLs" '*'
Copy-Part "$python\Lib" "$build\python\Lib" '/E', '/XD', 'site-packages', '__pycache__', 'test'
& "$build\python\python.exe" -B -c 'import ssl'
if ($LASTEXITCODE -ne 0 -or -not (Get-ChildItem -LiteralPath "$build\python\DLLs" -Filter 'libcrypto-3*.dll')) {
    throw "There is no OpenSSL 3 in $python\DLLs. Put another Python first on the PATH, for example one from python.org."
}

$system = Convert-Path -LiteralPath "$core\..\.."
$target = "$build\git\$(Split-Path $system -Leaf)"
Copy-Part $core "$target\libexec\git-core" 'git.exe', 'lib*.dll', 'zlib*.dll'
Copy-Part "$system\bin" "$target\bin" 'git.exe', 'lib*.dll', 'zlib*.dll'
Copy-Part "$system\share\git-core" "$target\share\git-core" '/E'
Copy-Part "$system\..\etc" "$build\git\etc" 'gitconfig', 'gitattributes'
Copy-Part "$system\..\cmd" "$build\git\cmd" 'git.exe' # the last one, because the other scripts look for it
