# Copies what the two cases need of the installed Python and Git into the sub-folder "build".

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$build = Join-Path $PSScriptRoot 'build'

function Get-Installed([string] $Name) {
    # The programs in WindowsApps only open the Microsoft Store.
    $found = Get-Command $Name -CommandType Application -All -ErrorAction SilentlyContinue |
        Where-Object Source -NotLike '*\WindowsApps\*' | Select-Object -First 1
    if (-not $found) {
        throw "$Name is not on the PATH."
    }
    $found.Source
}

function Copy-Part([string] $From, [string] $To, [string[]] $What) {
    & robocopy.exe $From $To $What /NJH /NJS /NFL /NDL /NP | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "robocopy.exe could not copy $From."
    }
}

$python = & (Get-Installed 'python.exe') -c 'import sys; print(sys.base_prefix)'
$core = Convert-Path -LiteralPath (& (Get-Installed 'git.exe') --exec-path)

Copy-Part $python "$build\python" '*.exe', '*.dll', 'LICENSE.txt'
Copy-Part "$python\DLLs" "$build\python\DLLs" '*'
Copy-Part "$python\Lib" "$build\python\Lib" '/E', '/XD', 'site-packages', '__pycache__', 'test'

$system = Convert-Path -LiteralPath "$core\..\.."
$target = "$build\git\$(Split-Path $system -Leaf)"
Copy-Part $core "$target\libexec\git-core" 'git.exe'
Copy-Part "$system\bin" "$target\bin" 'git.exe', 'lib*.dll', 'zlib*.dll'
Copy-Part "$system\share\git-core" "$target\share\git-core" '/E'
Copy-Part "$system\..\etc" "$build\git\etc" 'gitconfig', 'gitattributes'
Copy-Part "$system\..\cmd" "$build\git\cmd" 'git.exe' # the last one, because the other scripts look for it
