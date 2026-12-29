# Compiles testapp.exe and testcodec.dll into the sub-folder "build".

param(
    [switch] $Next # compiles only the next version of testapp.exe, into "build\next", for ..\more
)

$ErrorActionPreference = 'Stop'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw 'vswhere.exe is missing. Install the Visual Studio Build Tools with the C++ tools.'
}
$visualStudio = & $vswhere -products * -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $visualStudio) {
    throw 'There is no Visual Studio with the C++ tools for x64.'
}
$setup = Join-Path $visualStudio 'VC\Auxiliary\Build\vcvars64.bat'

$folder = if ($Next) { 'build\next' } else { 'build' }
$options = "/nologo /std:c++20 /utf-8 /EHsc /O2 /MT /W4 /Fo$folder\"
$compile = if ($Next) {
    "cl $options /DNEXT_VERSION testapp.cpp /Fe$folder\testapp.exe /link advapi32.lib rpcrt4.lib"
} else {
    "cl $options testcodec.cpp /LD /Fe$folder\testcodec.dll"
    "cl $options testapp.cpp /Fe$folder\testapp.exe /link advapi32.lib rpcrt4.lib"
}
$commands = @(
    'set "VSCMD_SKIP_SENDTELEMETRY=1"'
    "call `"$setup`" >nul 2>&1"
    $compile
)

Push-Location -LiteralPath $PSScriptRoot
try {
    New-Item -ItemType Directory -Force $folder | Out-Null
    # One command line for cmd.exe, so that the compiler's variables do not stay in this session.
    cmd.exe /d /s /c ($commands -join ' && ')
    if ($LASTEXITCODE -ne 0) {
        throw "The compiler stopped with exit code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}
