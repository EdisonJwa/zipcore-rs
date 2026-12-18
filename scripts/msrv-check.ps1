# Verify the crate's stated MSRV is real, on every toolchain it claims.
#
# The floor is whatever the dependencies need, and it is tracked rather than advertised: a
# dependency bump raising it is acceptable (Rust releases fix things), but it must not happen
# silently. This script is the check that makes the number real.
#
# Historical note: this promised 1.70 for the default build. That promise silently broke once, when a
# dependency raised its own MSRV during a routine `cargo add`; this script exists so it cannot
# happen quietly again.
#
# Requires rustup toolchains 1.85.1, 1.87.0, 1.88.0 and 1.89.0.
#   rustup toolchain install 1.85.1 1.87.0 1.88.0 1.89.0
#
# Exit code is non-zero if any claimed floor stops building.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tmp  = Join-Path ([System.IO.Path]::GetTempPath()) ("zipcore-msrv-" + [guid]::NewGuid().ToString('N'))

# The lockfile is deliberately excluded so dependency *resolution* runs fresh on every old
# toolchain and catches a manifest requirement that would silently raise the floor.
$copy = Join-Path $tmp 'crate'
New-Item -ItemType Directory -Force -Path $copy | Out-Null
robocopy $root $copy /E /XD target review .git .github /XF Cargo.lock /NFL /NDL /NJH /NJS /NC /NS | Out-Null

$cases = @(
  @{ Toolchain = '1.85.1'; Features = '';                                    Label = 'default' }
  @{ Toolchain = '1.85.1'; Features = 'deflate-zlib-rs';                     Label = 'deflate-zlib-rs' }
  @{ Toolchain = '1.85.1'; Features = 'bzip2';                               Label = 'bzip2' }
  @{ Toolchain = '1.85.1'; Features = 'zstd';                                Label = 'zstd' }
  @{ Toolchain = '1.89.0'; Features = 'aes-crypto';                          Label = 'aes-crypto' }
  @{ Toolchain = '1.85.1'; Features = 'ppmd';                                Label = 'ppmd' }
  @{ Toolchain = '1.88.0'; Features = 'lzma';                                Label = 'lzma' }
  @{ Toolchain = '1.87.0'; Features = 'deflate64';                           Label = 'deflate64' }
)

$failed = @()
Push-Location $copy
try {
  foreach ($c in $cases) {
    $cargoArgs = @(('+' + $c.Toolchain), 'build', '--lib', '-q')
    if ($c.Features) { $cargoArgs += @('--features', $c.Features) }
    & cargo @cargoArgs 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) {
      Write-Host ("  ok    {0,-18} {1}" -f $c.Label, $c.Toolchain)
    } else {
      Write-Host ("  FAIL  {0,-18} {1}" -f $c.Label, $c.Toolchain) -ForegroundColor Red
      $failed += "$($c.Label)@$($c.Toolchain)"
    }
  }
} finally {
  Pop-Location
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failed.Count -gt 0) {
  Write-Host ""
  Write-Host ("MSRV check FAILED: " + ($failed -join ', ')) -ForegroundColor Red
  exit 1
}
Write-Host ""
Write-Host "MSRV check passed."
exit 0
