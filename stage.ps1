<#
.SYNOPSIS
  Stages a playable Big Buck Hunter Reloaded folder: bbhr.exe next to the game data (g6\), laid
  out as /pm was on the cabinet. The dump is decrypted in place (decrypt.py), or -Decrypted gives the
  decrypted files to put over it.

.PARAMETER Dump
  The cabinet /pm folder (the one holding `g6\`).
.PARAMETER Decrypted
  Optional: the folder written by `decrypt.py <Dump> --out <folder>`, put over the dump's
  encrypted files.
.PARAMETER Out
  The folder to stage into (default: build\BBHR).
.PARAMETER LinkOver
  Files at least this big are hard links into the dump instead of copies (default 1 MB; the
  game data is ~32 GB). They are the .g6 asset packs, videos and sounds, which the game only
  reads. Needs the dump and Out on the same NTFS volume; otherwise everything is copied.
#>
param(
    [Parameter(Mandatory)] [string] $Dump,
    [string] $Decrypted,
    [string] $Out = (Join-Path $PSScriptRoot 'build\BBHR'),
    [long] $LinkOver = 1MB
)
$ErrorActionPreference = 'Stop'
$Dump = (Resolve-Path $Dump).Path
if (-not (Test-Path (Join-Path $Dump 'g6\bbh2019'))) { throw "$Dump has no g6\bbh2019" }
$exe = Join-Path $PSScriptRoot 'build\bbhr.exe'
if (-not (Test-Path $exe)) { throw "build bbhr.exe first (build.ps1)" }

Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
public static class BbhrStage {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateHardLink(string link, string target, IntPtr sa);
    // mirror src into dst: big files as hard links (when possible), small ones copied;
    // the subfolder `skip` (saved state) is left out
    public static long[] Mirror(string src, string dst, long linkOver, string skip) {
        long linked = 0, copied = 0;
        string sk = Path.Combine(src, skip) + Path.DirectorySeparatorChar;
        foreach (string d in Directory.EnumerateDirectories(src, "*", SearchOption.AllDirectories))
            if (!(d + Path.DirectorySeparatorChar).StartsWith(sk, StringComparison.OrdinalIgnoreCase))
                Directory.CreateDirectory(dst + d.Substring(src.Length));
        Directory.CreateDirectory(dst);
        foreach (string f in Directory.EnumerateFiles(src, "*", SearchOption.AllDirectories)) {
            if (f.StartsWith(sk, StringComparison.OrdinalIgnoreCase)) continue;
            string t = dst + f.Substring(src.Length);
            if (File.Exists(t)) continue;
            if (new FileInfo(f).Length >= linkOver && CreateHardLink(t, f, IntPtr.Zero)) { linked++; continue; }
            File.Copy(f, t); copied++;
        }
        return new long[] { linked, copied };
    }
    // put the decrypted files in place; a hard link is removed first so the dump is never written
    public static long Overlay(string src, string dst) {
        long n = 0;
        foreach (string f in Directory.EnumerateFiles(src, "*", SearchOption.AllDirectories)) {
            string t = dst + f.Substring(src.Length);
            Directory.CreateDirectory(Path.GetDirectoryName(t));
            if (File.Exists(t)) File.Delete(t);
            File.Copy(f, t); n++;
        }
        return n;
    }
}
'@

# the exe carries the program and its libraries; the folder gets the exe and the game data (g6\)
New-Item -ItemType Directory -Force $Out | Out-Null
Copy-Item $exe $Out -Force

$g = Join-Path $Dump 'g6\bbh2019'
$dst = "$Out\g6\bbh2019"
if (Test-Path "$dst\.staged") { Write-Host "game data already staged in $dst"; exit 0 }
# pmuser is the cabinet's saved state (settings, audits, logs); the game creates a fresh one
$r = [BbhrStage]::Mirror($g, $dst, $LinkOver, 'pmuser')
Write-Host "data: $($r[0]) files linked, $($r[1]) copied"
if ($Decrypted) {
    $n = [BbhrStage]::Overlay((Resolve-Path $Decrypted).Path, $dst)
    Write-Host "data: $n decrypted files in place"
}
Set-Content "$dst\.staged" (Get-Date -Format s)
Write-Host "staged $Out"
