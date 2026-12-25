<#
.SYNOPSIS
  Builds build\bbhr.exe with MSYS2's MinGW toolchain.

.DESCRIPTION
  Needs MSYS2 (https://www.msys2.org) with, from its shell:
    pacman -S make perl curl mingw-w64-i686-gcc mingw-w64-x86_64-python-capstone mingw-w64-x86_64-python-pyelftools

.EXAMPLE
  .\build.ps1 -Dump <cabinet pm folder>
  .\build.ps1 -Dump <cabinet pm folder> -Target clean
.PARAMETER Dump
  The cabinet /pm folder (holds `game`).
.PARAMETER Target
  The make target (default: all).
.PARAMETER Msys
  The MSYS2 folder (default: $env:MSYS2_ROOT, else C:\msys64 or D:\msys64).
#>
param(
    [Parameter(Mandatory)] [string] $Dump,
    [string] $Target = 'all',
    [string] $Msys = $env:MSYS2_ROOT
)
$ErrorActionPreference = 'Stop'
if (-not $Msys) { $Msys = @('C:\msys64', 'D:\msys64') | Where-Object { Test-Path "$_\usr\bin\make.exe" } | Select-Object -First 1 }
if (-not $Msys -or -not (Test-Path "$Msys\usr\bin\make.exe")) { throw 'MSYS2 not found: pass -Msys <folder> or set MSYS2_ROOT' }
if (-not (Test-Path "$Msys\mingw32\bin\i686-w64-mingw32-gcc.exe")) { throw "no mingw-w64-i686-gcc in $Msys (pacman -S mingw-w64-i686-gcc)" }
$python = "$Msys\mingw64\bin\python.exe"
if (-not (Test-Path $python)) { throw "no Python in $Msys\mingw64 (pacman -S mingw-w64-x86_64-python-capstone mingw-w64-x86_64-python-pyelftools)" }

$env:PATH = "$Msys\mingw32\bin;$Msys\usr\bin;$env:PATH"
$env:MSYSTEM = 'MINGW32'
$env:CHERE_INVOKING = '1'
$pm = (& "$Msys\usr\bin\cygpath.exe" -u (Resolve-Path $Dump).Path).Trim()
$py = (& "$Msys\usr\bin\cygpath.exe" -u $python).Trim()
$ErrorActionPreference = 'Continue'   # compiler warnings arrive on stderr
& "$Msys\usr\bin\make.exe" -C $PSScriptRoot "PM=$pm" "PYTHON=$py" $Target
if ($LASTEXITCODE) { throw "build failed ($LASTEXITCODE)" }
