# Run the published instructions outside the checkout. A native cargo executable
# records the arguments and environment that reach the actual process boundary.
$ErrorActionPreference = 'Stop'
$doc = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../docs/operations.md')
$snippet = [regex]::Match($doc, '(?ms)^### Building from crates\.io\r?\n.*?^```powershell\r?\n(.+?)^```\r?$')
if (!$snippet.Success) { throw 'Missing documented PowerShell source install' }
$command = [scriptblock]::Create($snippet.Groups[1].Value)

$scratch = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName()))).FullName
Set-Location -LiteralPath $scratch
[Environment]::CurrentDirectory = $scratch
@'
use std::{env, fs};
fn main() {
    let args = env::args().skip(1).collect::<Vec<_>>().join("|");
    let flags = |key| env::var(key).unwrap_or_else(|_| "<unset>".to_string());
    fs::write("cargo-argv-env", format!("{}\n{}\n{}", args, flags("RUSTFLAGS"),
        flags("CARGO_ENCODED_RUSTFLAGS"))).unwrap();
}
'@ | Set-Content -Encoding ascii -LiteralPath probe.rs
$exe = if ($env:OS -eq 'Windows_NT') { 'cargo.exe' } else { 'cargo' }
rustc probe.rs -o $exe
if ($LASTEXITCODE -ne 0) { throw 'Could not compile native cargo recorder' }
$env:PATH = $scratch + [IO.Path]::PathSeparator + $env:PATH

$env:RUSTFLAGS = '--cfg caller_cfg -C debuginfo=1'
$remap = '--remap-path-prefix=/some path --cfg=curve25519_dalek_backend="simd"=/mapped'
$encoded = '--cfg' + [char]31 + 'caller_cfg' + [char]31 + $remap
$serial = '--cfg=curve25519_dalek_backend="serial"'
foreach ($mode in 'plain', 'encoded') {
    $env:CARGO_ENCODED_RUSTFLAGS = if ($mode -eq 'encoded') { $encoded } else { $null }
    Set-Content -LiteralPath cargo-argv-env -Value 'Cargo did not run'
    & $command
    $seen = @(Get-Content -LiteralPath cargo-argv-env)
    if ($seen.Count -ne 3 -or $seen[0] -cne '+nightly-2026-05-11|install|--locked|--force|oraclemcp') {
        throw "Unexpected source-install cargo arguments in $mode mode"
    }
    $plainFlags = if ($mode -eq 'encoded') { $env:RUSTFLAGS } else { "$env:RUSTFLAGS $serial" }
    $encodedFlags = if ($mode -eq 'encoded') { $encoded + [char]31 + $serial } else { '<unset>' }
    if ($seen[1] -cne $plainFlags -or $seen[2] -cne $encodedFlags) {
        throw "PowerShell source install lost caller flags or serial in $mode mode"
    }
}
$conflict = 'curve25519_dalek_backend="simd"'
foreach ($selector in ("--cfg=$conflict"), ('--cfg' + [char]31 + $conflict)) {
    $env:CARGO_ENCODED_RUSTFLAGS = $selector
    Set-Content -LiteralPath cargo-argv-env -Value 'Cargo did not run'
    try { & $command }
    catch {
        if ($_.Exception.Message -notlike '*conflicting curve25519-dalek backend*') { throw }
        if ((Get-Content -LiteralPath cargo-argv-env) -cne 'Cargo did not run') {
            throw 'A conflicting backend reached Cargo'
        }
        continue
    }
    throw 'PowerShell source install accepted a conflicting encoded backend'
}
