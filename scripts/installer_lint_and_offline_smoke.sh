#!/usr/bin/env bash
# Offline installer gate: syntax, shellcheck/PSSA when available, dry-run
# contract, optional built-artifact offline install, and no service-manager
# mutation unless explicitly requested.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

E2E_LOG=0
for arg in "$@"; do
  case "$arg" in
    --log)
      E2E_LOG=1
      ;;
    --help | -h)
      cat <<'USAGE'
Run installer lint, offline smoke, idempotency, update, and reversibility checks.

Options:
  --log       emit structured JSON-line events to stderr
  --help      show this help
USAGE
      exit 0
      ;;
    *)
      printf 'installer-smoke: unknown argument: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

E2E_SCENARIO="installer_lint_and_offline_smoke"
E2E_LANE="installer"
E2E_PROFILE="offline"
E2E_LEVEL="READ_ONLY"
export E2E_LOG E2E_SCENARIO E2E_LANE E2E_PROFILE E2E_LEVEL
# shellcheck disable=SC1091 # ROOT is computed from this script's location.
source "$ROOT/scripts/e2e/lib.sh"

note() {
  if [ "$E2E_LOG" = "1" ]; then
    printf 'installer-smoke: %s\n' "$*"
  else
    printf 'installer-smoke: %s\n' "$*" >&2
  fi
}

log_pass() {
  e2e_log_event "component_gate" "assert" "pass" 0 "$1"
}

log_skip() {
  e2e_log_event "component_gate" "assert" "skipped" 0 "$1"
}

fail() {
  e2e_log_event "component_gate" "assert" "fail" 0 "$*"
  if [ "$E2E_LOG" = "1" ]; then
    printf 'installer-smoke: %s\n' "$*"
  else
    printf 'installer-smoke: %s\n' "$*" >&2
  fi
  exit 1
}

contains() {
  local haystack="$1" needle="$2"
  [[ "$haystack" == *"$needle"* ]] || fail "expected output to contain: $needle"
}

contains_unwrapped_fragments() {
  local haystack="$1" label="$2" fragment normalized
  shift 2
  normalized="${haystack//$'\r'/}"
  normalized="${normalized//$'\n'/}"
  for fragment in "$@"; do
    [[ "$normalized" == *"$fragment"* ]] \
      || fail "expected unwrapped $label output to contain fragment: $fragment"
  done
}

not_contains() {
  local haystack="$1" needle="$2"
  [[ "$haystack" != *"$needle"* ]] || fail "output unexpectedly contained: $needle"
}

checksum_file() {
  local archive="$1" base
  base="$(basename "$archive")"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname "$archive")" && sha256sum "$base" > "$base.sha256")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$(dirname "$archive")" && shasum -a 256 "$base" > "$base.sha256")
  else
    fail "sha256sum or shasum is required for built artifact smoke"
  fi
}

write_fake_release_archive() {
  local archive="$1" target="$2" root dist
  root="$(dirname "$archive")"
  dist="$root/oraclemcp-$target"
  mkdir -p "$dist"
  cat >"$dist/oraclemcp" <<'BIN'
#!/usr/bin/env sh
echo "oraclemcp installer smoke binary"
BIN
  chmod +x "$dist/oraclemcp"
  (cd "$root" && tar czf "$(basename "$archive")" "oraclemcp-$target")
  checksum_file "$archive"
}

write_versioned_release_archive() {
  local archive="$1" target="$2" version="$3" root dist
  root="$(dirname "$archive")"
  dist="$root/oraclemcp-$target"
  mkdir -p "$dist"
  cat >"$dist/oraclemcp" <<BIN
#!/usr/bin/env sh
if [ "\${1:-}" = "--version" ]; then
  echo "oraclemcp $version"
  exit 0
fi
if [ "\${1:-}" = "doctor" ] || { [ "\${1:-}" = "--json" ] && [ "\${2:-}" = "doctor" ]; }; then
  echo '{"ok":true,"exit_code":0}'
  exit 0
fi
echo "oraclemcp $version installer smoke binary"
BIN
  chmod +x "$dist/oraclemcp"
  (cd "$root" && tar czf "$(basename "$archive")" "oraclemcp-$target")
  checksum_file "$archive"
}

run_built_artifact_smoke() {
  local built_binary="$1"
  local smoke_target="${ORACLEMCP_INSTALLER_SMOKE_TARGET:-x86_64-unknown-linux-musl}"
  local bundle_root dist archive fake_bin fake_log fake_cosign trusted_root built_prefix install_output install_status reinstall_output reinstall_status cosign_output

  [ -x "$built_binary" ] || fail "ORACLEMCP_INSTALLER_BUILT_BINARY is not executable: $built_binary"
  case "$smoke_target" in
    x86_64-unknown-linux-musl | aarch64-unknown-linux-musl | x86_64-apple-darwin | aarch64-apple-darwin)
      ;;
    *)
      fail "unsupported ORACLEMCP_INSTALLER_SMOKE_TARGET for install.sh smoke: $smoke_target"
      ;;
  esac

  bundle_root="$SMOKE_ROOT/built-artifact-$$"
  dist="$bundle_root/oraclemcp-$smoke_target"
  archive="$bundle_root/oraclemcp-$smoke_target.tar.gz"
  fake_bin="$bundle_root/fake-bin"
  fake_log="$bundle_root/fake-cosign.log"
  fake_cosign="$fake_bin/cosign"
  trusted_root="$bundle_root/sigstore-trusted-root.json"
  built_prefix="$SMOKE_ROOT/built-prefix-$$"

  mkdir -p "$dist" "$fake_bin"
  cp "$built_binary" "$dist/oraclemcp"
  chmod +x "$dist/oraclemcp"
  (cd "$bundle_root" && tar czf "$(basename "$archive")" "oraclemcp-$smoke_target")
  checksum_file "$archive"
  : >"$archive.sigstore.json"
  : >"$archive.attestation.sigstore.json"
  printf '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n' >"$trusted_root"

  cat >"$fake_cosign" <<'COSIGN'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  verify-blob | verify-blob-attestation)
    ;;
  *)
    printf 'fake-cosign: unexpected command: %s\n' "${1:-<missing>}" >&2
    exit 2
    ;;
esac
printf '%s\n' "$*" >> "${ORACLEMCP_INSTALLER_FAKE_COSIGN_LOG:?}"
COSIGN
  chmod +x "$fake_cosign"

  set +e
  install_output="$(
    env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
      PATH="$fake_bin:$PATH" \
      ORACLEMCP_INSTALLER_FAKE_COSIGN_LOG="$fake_log" \
      bash install.sh \
        --offline "$archive" \
        --version "$SMOKE_VERSION" \
        --target "$smoke_target" \
        --prefix "$built_prefix" \
        --trusted-root "$trusted_root" \
        --force \
        --no-service 2>&1
  )"
  install_status=$?
  set -e
  [ "$install_status" -eq 0 ] || fail "built artifact offline install failed: $install_output"

  contains "$install_output" "oraclemcp installer: service install skipped"
  not_contains "$install_output" "service install --yes"
  not_contains "$install_output" "clients issue"
  [ -x "$built_prefix/bin/oraclemcp" ] || fail "built artifact smoke did not install oraclemcp"
  [ -e "$built_prefix/bin/om" ] || fail "built artifact smoke did not install om alias"
  [ -f "$built_prefix/share/powershell/Completions/oraclemcp.ps1" ] || fail "built artifact smoke did not install PowerShell completion"

  cosign_output="$(cat "$fake_log")"
  contains "$cosign_output" "verify-blob"
  contains "$cosign_output" "verify-blob-attestation"
  contains "$cosign_output" "--trusted-root $trusted_root"

  set +e
  reinstall_output="$(
    env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
      PATH="$fake_bin:$PATH" \
      ORACLEMCP_INSTALLER_FAKE_COSIGN_LOG="$fake_log" \
      bash install.sh \
        --offline "$archive" \
        --version "$SMOKE_VERSION" \
        --target "$smoke_target" \
        --prefix "$built_prefix" \
        --trusted-root "$trusted_root" \
        --no-service 2>&1
  )"
  reinstall_status=$?
  set -e
  [ "$reinstall_status" -eq 0 ] || fail "built artifact idempotent reinstall failed: $reinstall_output"
  contains "$reinstall_output" "oraclemcp installer: service install skipped"
  not_contains "$reinstall_output" "service install --yes"
  not_contains "$reinstall_output" "clients issue"
  log_pass "built artifact offline install and idempotent reinstall"
}

e2e_log_event "scenario_start" "setup" "running" 0 "installer lint and offline acceptance suite"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck install.sh scripts/installer_lint_and_offline_smoke.sh
elif [ "${ORACLEMCP_INSTALLER_REQUIRE_SHELLCHECK:-0}" = "1" ]; then
  fail "shellcheck is required but not installed"
else
  note "shellcheck not installed; skipping shellcheck"
  log_skip "shellcheck unavailable"
fi

bash -n install.sh
bash -n scripts/installer_lint_and_offline_smoke.sh

if command -v dash >/dev/null 2>&1; then
  set +e
  dash_output="$(env -u BASH_VERSION dash install.sh --dry-run 2>&1)"
  dash_status=$?
  set -e
  [ "$dash_status" -eq 2 ] || fail "dash install.sh must exit 2 before any installer work: $dash_output"
  contains "$dash_output" "run with bash"
  not_contains "$dash_output" "Illegal option -o pipefail"
  log_pass "non-bash interpreter diagnostic"
else
  log_skip "dash unavailable; non-bash installer diagnostic not exercised"
fi

ps_text="$(tr -d '\r' < install.ps1)"
contains "$ps_text" "Get-FileHash -LiteralPath \$Archive -Algorithm SHA256"
not_contains "$ps_text" "certutil.exe -hashfile"
contains "$ps_text" "cosign verify-blob"
contains "$ps_text" "cosign verify-blob-attestation"
# shellcheck disable=SC2016 # PowerShell variables must remain literal here.
contains "$ps_text" '--bundle $SignatureBundle'
# shellcheck disable=SC2016 # PowerShell variables must remain literal here.
contains "$ps_text" 'Assert-CanonicalRepository -Repository $Repo'
contains "$ps_text" "MaximumRedirection 0 -TimeoutSec 120"
contains "$ps_text" "Get-NormalizedVerifyPosture"
contains "$ps_text" "cosign is required by -Verify require"
contains "$ps_text" "authenticity unverified: cosign not installed; SHA-256 checksum verified"
contains "$ps_text" "cosign verification intentionally skipped by -Verify checksum-only"
contains "$ps_text" "ORACLEMCP_INSTALL_TRUSTED_ROOT_REQUIRED"
# shellcheck disable=SC2016 # PowerShell variables must remain literal here.
contains "$ps_text" '@("--trusted-root", $TrustedRoot)'
contains "$ps_text" "completions powershell"
not_contains "$ps_text" "Test-AlreadyCurrentByVersion"
contains "$ps_text" "ORACLEMCP_INSTALL_DOWNGRADE_REFUSED"
contains "$ps_text" "Get-SafeBackupVersion"
contains "$ps_text" "Backup-ExistingFile"
contains "$ps_text" "Install-ExecutableAtomically"
contains "$ps_text" "Write-UninstallPlan"
contains "$ps_text" "uninstall requires -Yes or -DryRun"
contains "$ps_text" "-Uninstall cannot be combined with -Update"
contains "$ps_text" "Write-PathGuidance"
contains "$ps_text" "Run oraclemcp doctor now?"
contains "$ps_text" "Print an MCP client wiring snippet now?"
contains "$ps_text" "Install and start the local oraclemcp service now?"
contains "$ps_text" "-HonorYes \$false"
contains "$ps_text" "oraclemcp installer: next steps"
contains "$ps_text" "service install requires -Service -Yes or -DryRun"
contains "$ps_text" "service: not requested; no service-manager files or units will be touched"
contains "$ps_text" "ORACLEMCP_INSTALL_OFFLINE_BUNDLE_MISSING"
log_pass "static installer contracts"

if command -v pwsh >/dev/null 2>&1; then
  # shellcheck disable=SC2016 # PowerShell variables must not be expanded by Bash.
  pwsh -NoLogo -NoProfile -Command '
    $errors = $null
    [System.Management.Automation.PSParser]::Tokenize((Get-Content -LiteralPath "install.ps1" -Raw), [ref]$errors) | Out-Null
    if ($errors.Count -gt 0) {
      $errors | Format-List | Out-String | Write-Error
      exit 1
    }
  '

  if pwsh -NoLogo -NoProfile -Command 'if (Get-Module -ListAvailable PSScriptAnalyzer) { exit 0 } exit 1'; then
    # shellcheck disable=SC2016 # PowerShell variables must not be expanded by Bash.
    pwsh -NoLogo -NoProfile -Command '
      Import-Module PSScriptAnalyzer
      $violations = Invoke-ScriptAnalyzer -Path "install.ps1" -Severity Error,Warning
      if ($violations) {
        $violations | Format-Table -AutoSize | Out-String | Write-Error
        exit 1
      }
    '
  elif [ "${ORACLEMCP_INSTALLER_REQUIRE_PSSA:-0}" = "1" ]; then
    fail "PSScriptAnalyzer is required but not installed"
  else
    note "PSScriptAnalyzer not installed; skipping PSSA"
    log_skip "PSScriptAnalyzer unavailable"
  fi

  mkdir -p "$ROOT/target"
  PS_FUNCTIONS="$ROOT/target/installer-smoke-powershell-functions-$$.ps1"
  PS_BACKUP_ROOT="$ROOT/target/installer-smoke-powershell-backup-$$"
  sed '/^Invoke-Main$/d' install.ps1 >"$PS_FUNCTIONS"
  # shellcheck disable=SC2016 # The command is PowerShell, not Bash.
  env ORACLEMCP_PS_FUNCTIONS="$PS_FUNCTIONS" ORACLEMCP_SEMVER_VECTORS="$ROOT/tests/fixtures/installer_semver_vectors.tsv" \
    ORACLEMCP_PS_BACKUP_ROOT="$PS_BACKUP_ROOT" \
    pwsh -NoLogo -NoProfile -Command '
      . $env:ORACLEMCP_PS_FUNCTIONS
      foreach ($row in (Import-Csv -LiteralPath $env:ORACLEMCP_SEMVER_VECTORS -Delimiter "`t" -Header kind,left,right,expected | Where-Object { -not $_.kind.StartsWith("#") })) {
        switch ($row.kind) {
          "valid" {
            $actual = Get-NormalizedVersion -InputVersion $row.left
            if ($actual -cne $row.expected) { throw "valid SemVer mismatch: $($row.left) -> $actual" }
          }
          "invalid" {
            $rejected = $false
            try { $null = Get-NormalizedVersion -InputVersion $row.left } catch { $rejected = $true }
            if (-not $rejected) { throw "invalid SemVer accepted: $($row.left)" }
          }
          "compare" {
            $actual = Compare-Semver -Left $row.left -Right $row.right
            if ($actual -ne [int]$row.expected) { throw "SemVer order mismatch: $($row.left) ? $($row.right) = $actual" }
          }
          default { throw "unknown SemVer vector kind: $($row.kind)" }
        }
      }

      New-Item -ItemType Directory -Path $env:ORACLEMCP_PS_BACKUP_ROOT -Force | Out-Null
      $sourceFile = Join-Path $env:ORACLEMCP_PS_BACKUP_ROOT "installed-oraclemcp.exe"
      Set-Content -LiteralPath $sourceFile -Value "untrusted installed bytes"
      $script:ReportedInstalledVersion = ""
      function Get-InstalledVersion { return $script:ReportedInstalledVersion }
      $caseNumber = 0
      foreach ($reported in @("segment/../../slash-escape", "..\..\dotdot-escape")) {
        $script:ReportedInstalledVersion = $reported
        $script:Prefix = Join-Path $env:ORACLEMCP_PS_BACKUP_ROOT "case-$caseNumber"
        Backup-ExistingFile -Path $sourceFile -Name "oraclemcp.exe" | Out-Null
        $backupDir = Join-Path $script:Prefix "backups"
        $backupFiles = @(Get-ChildItem -LiteralPath $backupDir -File)
        if ($backupFiles.Count -ne 1 -or
            $backupFiles[0].Name -notmatch "^oraclemcp\.exe-unknown-[0-9]{8}T[0-9]{6}Z$") {
          throw "malformed installed version did not produce exactly one sanitized backup: $reported"
        }
        $expectedParent = [IO.Path]::GetFullPath($backupDir)
        $actualParent = [IO.Path]::GetFullPath($backupFiles[0].DirectoryName)
        if (-not [string]::Equals($expectedParent, $actualParent, [StringComparison]::OrdinalIgnoreCase)) {
          throw "PowerShell backup escaped its root for installed version: $reported"
        }
        if ((Get-FileHash -LiteralPath $sourceFile -Algorithm SHA256).Hash -ne
            (Get-FileHash -LiteralPath $backupFiles[0].FullName -Algorithm SHA256).Hash) {
          throw "sanitized PowerShell backup changed the prior binary bytes"
        }
        $caseNumber++
      }
    '
  log_pass "shared PowerShell SemVer vectors"
  log_pass "PowerShell backup traversal containment"
elif [ "${ORACLEMCP_INSTALLER_REQUIRE_PWSH:-0}" = "1" ]; then
  fail "pwsh is required but not installed"
else
  note "pwsh not installed; skipping install.ps1 parse/dry-run"
  log_skip "pwsh unavailable for Windows installer parse/dry-run"
fi

# Keep each run isolated: several negative-path checks assert that a rejected
# installer invocation did not create a prefix. A fixed root lets stale prefixes
# from a prior run make a correct rejection look like it installed.
SMOKE_ROOT="${ORACLEMCP_INSTALLER_SMOKE_ROOT:-$ROOT/target/installer-smoke-$$}"
# A present, always-succeeding cosign stand-in (/bin/true is absent on macOS).
TRUE_BIN="$(type -P true)"
PREFIX="$SMOKE_ROOT/prefix"
HOME_DIR="$SMOKE_ROOT/home"
CONFIG_HOME="$SMOKE_ROOT/config"
TMP_DIR="$SMOKE_ROOT/tmp"
SMOKE_VERSION="9.9.9-installer-smoke"
mkdir -p "$SMOKE_ROOT" "$HOME_DIR" "$CONFIG_HOME" "$TMP_DIR"

INSTALLER_FUNCTIONS="$SMOKE_ROOT/install-functions.sh"
sed '/^main "\$@"$/d' install.sh >"$INSTALLER_FUNCTIONS"
while IFS=$'\t' read -r kind left right expected; do
  case "$kind" in
    \#* | "")
      continue
      ;;
    valid)
      actual="$(bash -c 'source "$1"; normalize_version "$2"' _ "$INSTALLER_FUNCTIONS" "$left")"
      [ "$actual" = "$expected" ] || fail "valid SemVer mismatch: $left -> $actual"
      ;;
    invalid)
      set +e
      bash -c 'source "$1"; normalize_version "$2"' _ "$INSTALLER_FUNCTIONS" "$left" >/dev/null 2>&1
      vector_status=$?
      set -e
      [ "$vector_status" -ne 0 ] || fail "invalid SemVer accepted: $left"
      ;;
    compare)
      actual="$(bash -c 'source "$1"; version_compare "$2" "$3"' _ "$INSTALLER_FUNCTIONS" "$left" "$right")"
      [ "$actual" = "$expected" ] \
        || fail "SemVer order mismatch: $left ? $right = $actual (expected $expected)"
      ;;
    *)
      fail "unknown SemVer vector kind: $kind"
      ;;
  esac
done < tests/fixtures/installer_semver_vectors.tsv
log_pass "shared Bash SemVer vectors"

if [ -n "${ORACLEMCP_INSTALLER_BUILT_BINARY:-}" ]; then
  run_built_artifact_smoke "$ORACLEMCP_INSTALLER_BUILT_BINARY"
else
  log_skip "built artifact smoke not requested"
fi

if command -v pwsh >/dev/null 2>&1; then
  WIN_PREFIX="$SMOKE_ROOT/windows-prefix"
  WIN_OFFLINE_ARCHIVE="$SMOKE_ROOT/offline/oraclemcp-x86_64-pc-windows-msvc.zip"
  win_dry_output="$(
    pwsh -NoLogo -NoProfile -File ./install.ps1 \
      -DryRun \
      -Version "$SMOKE_VERSION" \
      -Prefix "$WIN_PREFIX" \
      -Offline "$WIN_OFFLINE_ARCHIVE" \
      -Verify checksum-only \
      -NoService
  )"
  contains "$win_dry_output" "oraclemcp Windows installer plan"
  contains "$win_dry_output" "mode: offline"
  contains "$win_dry_output" "update: False"
  contains "$win_dry_output" "verify: checksum-only"
  contains "$win_dry_output" "offline_archive: $WIN_OFFLINE_ARCHIVE"
  contains "$win_dry_output" "offline_checksum: $WIN_OFFLINE_ARCHIVE.sha256"
  contains "$win_dry_output" "oraclemcp.exe"
  contains "$win_dry_output" "om.exe"
  contains "$win_dry_output" "service: not requested; no service-manager files or units will be touched"
  not_contains "$win_dry_output" "service install --yes"

  win_service_output="$(
    pwsh -NoLogo -NoProfile -File ./install.ps1 \
      -DryRun \
      -Version "$SMOKE_VERSION" \
      -Prefix "$WIN_PREFIX" \
      -Service \
      -Yes \
      -Profile db_ro \
      -Listen 127.0.0.1:7070
  )"
  contains "$win_service_output" "service install --yes --name oraclemcp --listen 127.0.0.1:7070 --profile db_ro"
  contains "$win_service_output" "readyz_gate: Invoke-WebRequest -UseBasicParsing http://127.0.0.1:7070/readyz"

  win_uninstall_output="$(
    pwsh -NoLogo -NoProfile -File ./install.ps1 \
      -DryRun \
      -Uninstall \
      -Prefix "$WIN_PREFIX"
  )"
  contains "$win_uninstall_output" "oraclemcp Windows uninstall plan"
  contains "$win_uninstall_output" "$WIN_PREFIX"
  contains "$win_uninstall_output" "oraclemcp.exe"
  contains "$win_uninstall_output" "om.exe"
  log_pass "Windows installer dry-run service and uninstall contract"
fi

dry_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX"
)"

contains "$dry_output" "mode: prebuilt"
contains "$dry_output" "lock: $TMP_DIR/oraclemcp-install-"
contains "$dry_output" "archive: https://github.com/MuhDur/oraclemcp/releases/download/v$SMOKE_VERSION/oraclemcp-x86_64-unknown-linux-musl.tar.gz"
contains "$dry_output" "verification_posture: prefer"
contains "$dry_output" "checksum verifies transport integrity; cosign verifies authenticity/provenance when available"
contains "$dry_output" "$PREFIX/bin/oraclemcp"
contains "$dry_output" "$PREFIX/bin/om"
contains "$dry_output" "$PREFIX/share/bash-completion/completions/oraclemcp"
contains "$dry_output" "$PREFIX/share/zsh/site-functions/_om"
contains "$dry_output" "$PREFIX/share/fish/vendor_completions.d/om.fish"
contains "$dry_output" "$PREFIX/share/powershell/Completions/oraclemcp.ps1"
contains "$dry_output" "service: not requested; no service-manager files or units will be touched"
contains "$dry_output" "client_registration: not requested; no clients.json credential will be issued"
not_contains "$dry_output" "service install --yes"
not_contains "$dry_output" "clients issue"

if [ -e "$PREFIX/bin/oraclemcp" ] || [ -e "$PREFIX/bin/om" ]; then
  fail "dry-run created installed files under $PREFIX"
fi
log_pass "non-TTY dry-run agent path"

# Field-test bead: gnu triples are reachable, but only via explicit --target
# (auto-detection stays musl); anything outside the release matrix still fails.
gnu_dry_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-gnu \
      --prefix "$PREFIX"
)"
contains "$gnu_dry_output" "mode: prebuilt"
contains "$gnu_dry_output" "archive: https://github.com/MuhDur/oraclemcp/releases/download/v$SMOKE_VERSION/oraclemcp-x86_64-unknown-linux-gnu.tar.gz"
log_pass "explicit --target linux-gnu dry-run plans the published gnu tarball"

set +e
unsupported_target_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-pc-windows-msvc \
      --prefix "$PREFIX" 2>&1
)"
unsupported_target_status=$?
set -e
[ "$unsupported_target_status" -ne 0 ] || fail "unsupported target triple unexpectedly accepted"
contains "$unsupported_target_output" "unsupported target"
log_pass "non-Unix target triple still rejected"

# Field-test bead: the dry-run plan must be honest about the cosign soft-skip.
# Without cosign, posture prefer skips authenticity (SHA-256 still enforced)
# and posture require will fail closed; with cosign present no notice appears.
no_cosign_dry_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$SMOKE_ROOT/missing-cosign" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX"
)"
contains "$no_cosign_dry_output" "verification_posture: prefer"
contains "$no_cosign_dry_output" "cosign: not installed - authenticity check will be skipped (SHA-256 still enforced); install cosign or use --verify require to change this"
log_pass "dry-run surfaces the cosign soft-skip under posture prefer"

no_cosign_require_dry_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$SMOKE_ROOT/missing-cosign" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX" \
      --verify require
)"
contains "$no_cosign_require_dry_output" "cosign: not installed - the real run will fail closed (ORACLEMCP_INSTALL_COSIGN_REQUIRED); install cosign before rerunning"
log_pass "dry-run surfaces the cosign fail-closed gap under posture require"

with_cosign_dry_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$TRUE_BIN" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX"
)"
not_contains "$with_cosign_dry_output" "cosign: not installed"
log_pass "dry-run stays quiet about cosign when it is present"

NO_COSIGN_DIR="$SMOKE_ROOT/no-cosign"
NO_COSIGN_ARCHIVE="$NO_COSIGN_DIR/oraclemcp-x86_64-unknown-linux-musl.tar.gz"
NO_COSIGN_PREFIX="$SMOKE_ROOT/no-cosign-prefix"
mkdir -p "$NO_COSIGN_DIR"
write_fake_release_archive "$NO_COSIGN_ARCHIVE" x86_64-unknown-linux-musl

no_cosign_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$SMOKE_ROOT/missing-cosign" \
    PATH="/usr/bin:/bin" \
    bash install.sh \
      --offline "$NO_COSIGN_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$NO_COSIGN_PREFIX" \
      --verify prefer \
      --no-completions \
      --no-service 2>&1
)"
contains "$no_cosign_output" "authenticity unverified: cosign not installed; SHA-256 checksum verified"
contains "$no_cosign_output" "oraclemcp installer: $NO_COSIGN_PREFIX/bin is not on PATH"
contains "$no_cosign_output" "export PATH='$NO_COSIGN_PREFIX/bin':\"\$PATH\""
contains "$no_cosign_output" "$NO_COSIGN_PREFIX/bin/oraclemcp --json doctor"
contains "$no_cosign_output" "$NO_COSIGN_PREFIX/bin/oraclemcp --json setup --write --profile db_ro"
contains "$no_cosign_output" "$NO_COSIGN_PREFIX/bin/oraclemcp --json setup --profile db_ro"
not_contains "$no_cosign_output" "Add $NO_COSIGN_PREFIX/bin to PATH in"
[ -x "$NO_COSIGN_PREFIX/bin/oraclemcp" ] || fail "no-cosign prefer install did not install oraclemcp"
log_pass "cosign-absent prefer install path"

ON_PATH_PREFIX="$SMOKE_ROOT/on-path-prefix"
on_path_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    PATH="$ON_PATH_PREFIX/bin:/usr/bin:/bin" \
    bash install.sh \
      --offline "$NO_COSIGN_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$ON_PATH_PREFIX" \
      --verify checksum-only \
      --no-completions \
      --no-service 2>&1
)"
not_contains "$on_path_output" "is not on PATH"
not_contains "$on_path_output" "export PATH="
contains "$on_path_output" "oraclemcp --json doctor"
contains "$on_path_output" "oraclemcp --json setup --write --profile db_ro"
log_pass "PATH-present install path"

# The PTY legs use util-linux `script -qefc` and run `timeout` from /usr/bin:/bin;
# BSD script (macOS) takes different flags, so those hosts skip them.
if command -v script >/dev/null 2>&1 && script --version 2>/dev/null | grep -q util-linux \
  && PATH="/usr/bin:/bin" command -v timeout >/dev/null 2>&1; then
  PTY_PREFIX="$SMOKE_ROOT/pty-prefix-$$"
  pty_command=""
  printf -v pty_command 'bash install.sh --offline %q --version %q --target %q --prefix %q --verify checksum-only --no-completions --no-service' \
    "$NO_COSIGN_ARCHIVE" \
    "$SMOKE_VERSION" \
    "x86_64-unknown-linux-musl" \
    "$PTY_PREFIX"
  # NO_COLOR=1 pins prompt_yes_no to its plain read-based prompts: the piped
  # line answers (and the prompt-text assertions below) are written for that
  # path, and a host-installed gum would otherwise swallow keypresses and hang.
  pty_output="$(
    printf 'y\nn\nn\nn\n' | env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
      CI= SHELL="/bin/bash" PATH="/usr/bin:/bin" NO_COLOR=1 \
      timeout 20s script -qefc "$pty_command" /dev/null 2>&1
  )"
  contains_unwrapped_fragments "$pty_output" "PATH prompt" \
    "Add " \
    " to PATH in " \
    ".bashrc? [y/N]"
  contains "$pty_output" "oraclemcp installer: appended PATH line to $HOME_DIR/.bashrc"
  rc_text="$(cat "$HOME_DIR/.bashrc")"
  contains "$rc_text" "export PATH='$PTY_PREFIX/bin':\"\$PATH\""

  PTY_DEFAULT_PREFIX="$SMOKE_ROOT/pty-default-prefix-$$"
  printf -v pty_command 'bash install.sh --offline %q --version %q --target %q --prefix %q --verify checksum-only --no-completions' \
    "$NO_COSIGN_ARCHIVE" \
    "$SMOKE_VERSION" \
    "x86_64-unknown-linux-musl" \
    "$PTY_DEFAULT_PREFIX"
  pty_default_output="$(
    printf '\n\n\n\n\n' | env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
      CI= SHELL="/bin/bash" PATH="/usr/bin:/bin" NO_COLOR=1 \
      timeout 20s script -qefc "$pty_command" /dev/null 2>&1
  )"
  contains_unwrapped_fragments "$pty_default_output" "PATH prompt" \
    "Add " \
    " to PATH in " \
    ".bashrc? [y/N]"
  contains "$pty_default_output" "Run oraclemcp doctor now? [Y/n]"
  contains "$pty_default_output" "Print an MCP client wiring snippet now? [Y/n]"
  contains "$pty_default_output" '"args": ["serve", "--profile", "db_ro"]'
  contains "$pty_default_output" "Install and start the local oraclemcp service now? [y/N]"
  contains "$pty_default_output" "oraclemcp installer: service install skipped"
  contains "$pty_default_output" "Discover databases from tnsnames.ora now? [y/N]"
  log_pass "TTY guided install path"
else
  note "util-linux script or /usr/bin timeout unavailable; skipping TTY prompt smoke"
  log_skip "TTY prompt smoke unavailable"
fi

UPDATE_DIR="$SMOKE_ROOT/update"
UPDATE_TARGET="x86_64-unknown-linux-musl"
UPDATE_ARCHIVE="$UPDATE_DIR/oraclemcp-$UPDATE_TARGET.tar.gz"
UPDATE_PREFIX="$SMOKE_ROOT/update-prefix"
mkdir -p "$UPDATE_DIR" "$UPDATE_PREFIX/bin"
cat >"$UPDATE_PREFIX/bin/oraclemcp" <<'OLD_BIN'
#!/usr/bin/env sh
if [ "${1:-}" = "--version" ]; then
  echo "oraclemcp 1.0.0"
  exit 0
fi
echo old-oraclemcp
OLD_BIN
chmod +x "$UPDATE_PREFIX/bin/oraclemcp"
cp "$UPDATE_PREFIX/bin/oraclemcp" "$UPDATE_DIR/oraclemcp-old-copy"
write_versioned_release_archive "$UPDATE_ARCHIVE" "$UPDATE_TARGET" "1.1.0"

update_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    PATH="/usr/bin:/bin" \
    bash install.sh \
      --offline "$UPDATE_ARCHIVE" \
      --version 1.1.0 \
      --target "$UPDATE_TARGET" \
      --prefix "$UPDATE_PREFIX" \
      --verify checksum-only \
      --no-completions \
      --no-service 2>&1
)"
contains "$update_output" "oraclemcp installer: backed up previous binary to"
contains "$update_output" "oraclemcp installer: installed oraclemcp to $UPDATE_PREFIX/bin/oraclemcp"
contains "$update_output" "oraclemcp installer: $UPDATE_PREFIX/bin is not on PATH"
backup_file="$(find "$UPDATE_PREFIX/share/oraclemcp/backups" -type f -name 'oraclemcp-1.0.0-*' | head -n 1)"
[ -n "$backup_file" ] || fail "update did not create a versioned backup"
cmp -s "$backup_file" "$UPDATE_DIR/oraclemcp-old-copy" || fail "backup is not byte-identical to prior binary"
new_version="$("$UPDATE_PREFIX/bin/oraclemcp" --version)"
contains "$new_version" "oraclemcp 1.1.0"

already_current_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    PATH="/usr/bin:/bin" \
    bash install.sh \
      --offline "$UPDATE_ARCHIVE" \
      --version 1.1.0 \
      --target "$UPDATE_TARGET" \
      --prefix "$UPDATE_PREFIX" \
      --verify checksum-only \
      --no-completions \
      --no-service 2>&1
)"
contains "$already_current_output" "oraclemcp installer: already current: $UPDATE_PREFIX/bin/oraclemcp matches release archive"
contains "$already_current_output" "$UPDATE_PREFIX/bin/oraclemcp --json doctor"

cat >"$UPDATE_PREFIX/bin/oraclemcp" <<'SAME_VERSION_DIFFERENT_BYTES'
#!/usr/bin/env sh
if [ "${1:-}" = "--version" ]; then
  echo "oraclemcp 1.1.0"
  exit 0
fi
echo "same version, different unverified bytes"
SAME_VERSION_DIFFERENT_BYTES
chmod +x "$UPDATE_PREFIX/bin/oraclemcp"
same_version_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    PATH="/usr/bin:/bin" \
    bash install.sh \
      --offline "$UPDATE_ARCHIVE" \
      --version 1.1.0 \
      --target "$UPDATE_TARGET" \
      --prefix "$UPDATE_PREFIX" \
      --verify checksum-only \
      --no-completions \
      --no-service 2>&1
)"
contains "$same_version_output" "oraclemcp installer: installed oraclemcp to $UPDATE_PREFIX/bin/oraclemcp"
cmp -s "$UPDATE_PREFIX/bin/oraclemcp" "$UPDATE_DIR/oraclemcp-$UPDATE_TARGET/oraclemcp" \
  || fail "same-version payload with different bytes was not replaced by the verified archive"

DOWNGRADE_DIR="$SMOKE_ROOT/downgrade"
DOWNGRADE_ARCHIVE="$DOWNGRADE_DIR/oraclemcp-$UPDATE_TARGET.tar.gz"
mkdir -p "$DOWNGRADE_DIR"
write_versioned_release_archive "$DOWNGRADE_ARCHIVE" "$UPDATE_TARGET" "0.9.0"
set +e
downgrade_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --offline "$DOWNGRADE_ARCHIVE" \
      --version 0.9.0 \
      --target "$UPDATE_TARGET" \
      --prefix "$UPDATE_PREFIX" \
      --verify checksum-only \
      --no-completions \
      --no-service 2>&1
)"
downgrade_status=$?
set -e
[ "$downgrade_status" -ne 0 ] || fail "forced downgrade guard did not reject older target"
contains "$downgrade_output" "ORACLEMCP_INSTALL_DOWNGRADE_REFUSED"

cp "$backup_file" "$UPDATE_PREFIX/bin/oraclemcp"
cmp -s "$UPDATE_PREFIX/bin/oraclemcp" "$UPDATE_DIR/oraclemcp-old-copy" || fail "rollback from backup did not restore prior bytes"
log_pass "update backup idempotency and rollback"

assert_malformed_version_backup_contained() {
  local case_name="$1" reported="$2" setup_component="$3"
  local malicious_prefix backup_dir old_copy output backup_file backup_count escaped_file
  malicious_prefix="$SMOKE_ROOT/malformed-version-$case_name"
  backup_dir="$malicious_prefix/share/oraclemcp/backups"
  old_copy="$SMOKE_ROOT/malformed-version-$case_name-old-copy"
  mkdir -p "$malicious_prefix/bin" "$backup_dir/$setup_component"
  cat >"$malicious_prefix/bin/oraclemcp" <<'MALICIOUS_VERSION_BIN'
#!/usr/bin/env sh
if [ "${1:-}" = "--version" ]; then
  printf 'oraclemcp %s\n' "${ORACLEMCP_FAKE_INSTALLED_VERSION:?}"
  exit 0
fi
printf 'untrusted installed bytes\n'
MALICIOUS_VERSION_BIN
  chmod +x "$malicious_prefix/bin/oraclemcp"
  cp "$malicious_prefix/bin/oraclemcp" "$old_copy"

  output="$(
    env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
      PATH="/usr/bin:/bin" ORACLEMCP_FAKE_INSTALLED_VERSION="$reported" \
      bash install.sh \
        --offline "$UPDATE_ARCHIVE" \
        --version 1.1.0 \
        --target "$UPDATE_TARGET" \
        --prefix "$malicious_prefix" \
        --verify checksum-only \
        --force \
        --no-completions \
        --no-service 2>&1
  )"
  contains "$output" "oraclemcp installer: backed up previous binary to $backup_dir/oraclemcp-unknown-"
  backup_count="$(find "$backup_dir" -type f -name 'oraclemcp-unknown-*' | wc -l | tr -d '[:space:]')"
  [ "$backup_count" -eq 1 ] \
    || fail "malformed installed version created $backup_count sanitized backups for $case_name"
  backup_file="$(find "$backup_dir" -type f -name 'oraclemcp-unknown-*' | head -n 1)"
  case "$backup_file" in
    "$backup_dir"/oraclemcp-unknown-*) ;;
    *) fail "malformed installed version escaped backup root for $case_name: $backup_file" ;;
  esac
  cmp -s "$backup_file" "$old_copy" \
    || fail "sanitized backup is not byte-identical for malformed version case $case_name"
  escaped_file="$(find "$SMOKE_ROOT" -type f -name "*$case_name-escape-*" | head -n 1)"
  [ -z "$escaped_file" ] \
    || fail "malformed installed version wrote outside backup root for $case_name: $escaped_file"
}

assert_malformed_version_backup_contained \
  "slash" \
  "segment/../../../../../slash-escape" \
  "oraclemcp-segment"
assert_malformed_version_backup_contained \
  "dotdot" \
  "../../../../../dotdot-escape" \
  "oraclemcp-.."
log_pass "malformed installed versions stay within backup root"

set +e
require_no_cosign_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$SMOKE_ROOT/missing-cosign" \
    bash install.sh \
      --offline "$NO_COSIGN_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$SMOKE_ROOT/require-no-cosign-prefix" \
      --verify require \
      --force \
      --no-completions \
      --no-service 2>&1
)"
require_no_cosign_status=$?
set -e
[ "$require_no_cosign_status" -ne 0 ] || fail "--verify require without cosign unexpectedly succeeded"
contains "$require_no_cosign_output" "ORACLEMCP_INSTALL_COSIGN_REQUIRED"
log_pass "verify-require without cosign fails closed"

: >"$NO_COSIGN_ARCHIVE.sigstore.json"
: >"$NO_COSIGN_ARCHIVE.attestation.sigstore.json"
SIGSTORE_TRUSTED_ROOT="$NO_COSIGN_DIR/sigstore-trusted-root.json"
printf '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n' >"$SIGSTORE_TRUSTED_ROOT"

set +e
missing_trusted_root_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$TRUE_BIN" \
    bash install.sh \
      --offline "$NO_COSIGN_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$SMOKE_ROOT/missing-trusted-root-prefix" \
      --verify require \
      --force \
      --no-completions \
      --no-service 2>&1
)"
missing_trusted_root_status=$?
set -e
[ "$missing_trusted_root_status" -ne 0 ] || fail "offline cosign verification without a trusted root unexpectedly succeeded"
contains "$missing_trusted_root_output" "ORACLEMCP_INSTALL_TRUSTED_ROOT_REQUIRED"
log_pass "offline cosign verification requires an explicit trusted root"

FAILING_COSIGN="$NO_COSIGN_DIR/failing-cosign"
cat >"$FAILING_COSIGN" <<'COSIGN'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  version)
    exit 0
    ;;
  verify-blob | verify-blob-attestation)
    printf 'fake-cosign: forced verification failure for %s\n' "$1" >&2
    exit 9
    ;;
  *)
    printf 'fake-cosign: unexpected command: %s\n' "${1:-<missing>}" >&2
    exit 2
    ;;
esac
COSIGN
chmod +x "$FAILING_COSIGN"
set +e
bad_signature_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    ORACLEMCP_COSIGN="$FAILING_COSIGN" \
    bash install.sh \
      --offline "$NO_COSIGN_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$SMOKE_ROOT/bad-signature-prefix" \
      --trusted-root "$SIGSTORE_TRUSTED_ROOT" \
      --verify prefer \
      --force \
      --no-completions \
      --no-service 2>&1
)"
bad_signature_status=$?
set -e
[ "$bad_signature_status" -ne 0 ] || fail "bad cosign signature unexpectedly succeeded"
contains "$bad_signature_output" "fake-cosign: forced verification failure"
log_pass "bad cosign signature fails closed"

printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' \
  "$(basename "$NO_COSIGN_ARCHIVE")" >"$NO_COSIGN_ARCHIVE.sha256"
set +e
tampered_checksum_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --offline "$NO_COSIGN_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$SMOKE_ROOT/tampered-prefix" \
      --verify checksum-only \
      --force \
      --no-completions \
      --no-service 2>&1
)"
tampered_checksum_status=$?
set -e
[ "$tampered_checksum_status" -ne 0 ] || fail "tampered checksum unexpectedly succeeded"
contains "$tampered_checksum_output" "ORACLEMCP_INSTALL_CHECKSUM_MISMATCH"
log_pass "tampered checksum fails closed"

checksum_file "$NO_COSIGN_ARCHIVE"
NO_COSIGN_DIGEST="$(awk 'NR == 1 { print $1 }' "$NO_COSIGN_ARCHIVE.sha256")"
assert_checksum_sidecar_rejected() {
  local case_name="$1" sidecar_contents="$2" prefix output status
  prefix="$SMOKE_ROOT/checksum-reject-$case_name"
  printf '%s' "$sidecar_contents" >"$NO_COSIGN_ARCHIVE.sha256"
  set +e
  output="$(
    env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
      ORACLEMCP_COSIGN="$SMOKE_ROOT/missing-cosign" \
      bash install.sh \
        --offline "$NO_COSIGN_ARCHIVE" \
        --version "$SMOKE_VERSION" \
        --target x86_64-unknown-linux-musl \
        --prefix "$prefix" \
        --verify prefer \
        --force \
        --no-completions \
        --no-service 2>&1
  )"
  status=$?
  set -e
  [ "$status" -ne 0 ] || fail "invalid checksum sidecar case $case_name unexpectedly succeeded"
  contains "$output" "ORACLEMCP_INSTALL_CHECKSUM_INVALID"
  [ ! -e "$prefix/bin/oraclemcp" ] \
    || fail "invalid checksum sidecar case $case_name reached archive installation"
}

assert_checksum_sidecar_rejected \
  "device" \
  "$NO_COSIGN_DIGEST  /dev/null"$'\n'
assert_checksum_sidecar_rejected \
  "other-file" \
  "$NO_COSIGN_DIGEST  another.tar.gz"$'\n'
assert_checksum_sidecar_rejected \
  "absolute" \
  "$NO_COSIGN_DIGEST  $NO_COSIGN_ARCHIVE"$'\n'
assert_checksum_sidecar_rejected \
  "parent" \
  "$NO_COSIGN_DIGEST  ../$(basename "$NO_COSIGN_ARCHIVE")"$'\n'
assert_checksum_sidecar_rejected \
  "digest-only" \
  "$NO_COSIGN_DIGEST"$'\n'
assert_checksum_sidecar_rejected \
  "extra-record" \
  "$NO_COSIGN_DIGEST  $(basename "$NO_COSIGN_ARCHIVE")"$'\n'"$NO_COSIGN_DIGEST  another.tar.gz"$'\n'

VERIFY_FUNCTION_SOURCE="$SMOKE_ROOT/install-checksum-functions.sh"
awk '/^cosign_required_message\(\)/ { exit } { print }' install.sh >"$VERIFY_FUNCTION_SOURCE"
UPPER_NO_COSIGN_DIGEST="$(printf '%s' "$NO_COSIGN_DIGEST" | tr '[:lower:]' '[:upper:]')"
printf '%s  %s\n' "$UPPER_NO_COSIGN_DIGEST" "$(basename "$NO_COSIGN_ARCHIVE")" \
  >"$NO_COSIGN_ARCHIVE.sha256"
# shellcheck disable=SC2016 # Variables expand inside the deliberately single-quoted child shell.
env EXPECTED_ARCHIVE="$NO_COSIGN_ARCHIVE" EXPECTED_DIGEST="$NO_COSIGN_DIGEST" \
  bash -c '
    set -euo pipefail
    # shellcheck source=/dev/null
    source "$1"
    have() { [ "$1" = "shasum" ]; }
    shasum() {
      [ "$#" -eq 4 ] && [ "$1" = "-a" ] && [ "$2" = "256" ] \
        && [ "$3" = "--" ] && [ "$4" = "$EXPECTED_ARCHIVE" ] \
        || fail "shasum fallback did not hash the selected archive argument"
      printf "%s  %s\n" "$EXPECTED_DIGEST" "$4"
    }
    verify_checksum "$EXPECTED_ARCHIVE" "$EXPECTED_ARCHIVE.sha256"
  ' _ "$VERIFY_FUNCTION_SOURCE"
checksum_file "$NO_COSIGN_ARCHIVE"
log_pass "checksum sidecars are bound to the selected archive"

# The planned unit follows the host service manager (install.sh
# service_unit_path): systemd user units on Linux, LaunchAgents on macOS.
if [ "$(uname -s)" = "Darwin" ]; then
  EXPECTED_UNIT="$HOME_DIR/Library/LaunchAgents/io.github.MuhDur.oraclemcp.plist" # honesty-allow: launchd label, not an install channel
  EXPECTED_NAMED_UNIT="$HOME_DIR/Library/LaunchAgents/oraclemcp.service.plist"
else
  EXPECTED_UNIT="$CONFIG_HOME/systemd/user/oraclemcp.service"
  EXPECTED_NAMED_UNIT="$CONFIG_HOME/systemd/user/oraclemcp.service"
fi

service_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX" \
      --service \
      --yes \
      --profile db_ro \
      --listen 127.0.0.1:7070
)"

contains "$service_output" "unit: $EXPECTED_UNIT"
contains "$service_output" "$PREFIX/bin/oraclemcp service install --yes --name oraclemcp --listen 127.0.0.1:7070 --profile db_ro"
contains "$service_output" "readyz_gate: curl --fail --silent --show-error --noproxy '*' http://127.0.0.1:7070/readyz"
log_pass "service dry-run consent plan"

service_name_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX" \
      --service \
      --yes \
      --service-name oraclemcp.service
)"

contains "$service_name_output" "unit: $EXPECTED_NAMED_UNIT"
contains "$service_name_output" "$PREFIX/bin/oraclemcp service install --yes --name oraclemcp.service"
log_pass "service-name accepts the normal .service form"

client_service_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX" \
      --service \
      --yes \
      --profile db_ro \
      --listen 127.0.0.1:7070 \
      --register-client codex-cli \
      --client-scope oracle:read \
      --client-scope oracle:execute
)"

contains "$client_service_output" "$PREFIX/bin/oraclemcp service install --yes --name oraclemcp --listen 127.0.0.1:7070 --profile db_ro --client-credentials"
contains "$client_service_output" "$PREFIX/bin/oraclemcp clients issue --label codex-cli --scope oracle:read --scope oracle:execute"
contains "$client_service_output" "secret_rule: bearer is printed once by the command"
log_pass "client registration dry-run plan"

source_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --source \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX"
)"

contains "$source_output" "mode: source"
contains "$source_output" "cargo +nightly-2026-05-11 install oraclemcp --locked --root $PREFIX --version $SMOKE_VERSION --target x86_64-unknown-linux-musl"
[ "$(grep -o -- '--target' <<<"$source_output" | wc -l)" -eq 1 ] \
  || fail "source dry-run must forward --target exactly once"
contains "$source_output" "source builds are explicit opt-in"
log_pass "explicit source dry-run path forwards target once"

FAKE_CARGO_DIR="$SMOKE_ROOT/fake-cargo"
FAKE_CARGO_LOG="$FAKE_CARGO_DIR/argv.log"
SOURCE_PREFIX="$SMOKE_ROOT/source-prefix"
mkdir -p "$FAKE_CARGO_DIR"
cat >"$FAKE_CARGO_DIR/cargo" <<'FAKE_CARGO'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\0' "$@" >"${ORACLEMCP_FAKE_CARGO_LOG:?}"
printf '%s\n' "${RUSTFLAGS-<unset>}" >"$ORACLEMCP_FAKE_CARGO_LOG.plain"
printf '%s\n' "${CARGO_ENCODED_RUSTFLAGS-<unset>}" >"$ORACLEMCP_FAKE_CARGO_LOG.encoded"
root=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--root" ]; then
    shift
    root="${1:-}"
    break
  fi
  shift
done
[ -n "$root" ]
mkdir -p "$root/bin"
cat >"$root/bin/oraclemcp" <<'FAKE_BINARY'
#!/usr/bin/env sh
case "${1:-}" in
  --version) printf 'oraclemcp 9.9.9-installer-smoke\n' ;;
  completions) printf '# completion\n' ;;
  *) printf '{"ok":true}\n' ;;
esac
FAKE_BINARY
chmod +x "$root/bin/oraclemcp"
FAKE_CARGO
chmod +x "$FAKE_CARGO_DIR/cargo"
source_installer="$ROOT/install.sh"
capture_source_install() (
  cd /
  env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
    HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    PATH="$FAKE_CARGO_DIR:/usr/bin:/bin" ORACLEMCP_FAKE_CARGO_LOG="$FAKE_CARGO_LOG" \
    "$@" bash "$source_installer" \
    --source \
    --version "$SMOKE_VERSION" \
    --target x86_64-unknown-linux-musl \
    --prefix "$SOURCE_PREFIX" --force \
    --no-completions \
    --no-service >"$FAKE_CARGO_DIR/installer.log" 2>&1 || {
      status=$?
      cat "$FAKE_CARGO_DIR/installer.log" >&2
      return "$status"
    }
)
serial_flag='--cfg=curve25519_dalek_backend="serial"'
capture_source_install
[ "$(cat "$FAKE_CARGO_LOG.plain")" = "$serial_flag" ] || fail "external source install omitted serial"
[ "$(cat "$FAKE_CARGO_LOG.encoded")" = '<unset>' ] || fail "source install unexpectedly set encoded flags"
mapfile -d '' -t fake_cargo_argv <"$FAKE_CARGO_LOG"
[[ " ${fake_cargo_argv[*]} " == *' --force '* ]] || fail "source reinstall omitted --force"
target_count=0
for ((index = 0; index < ${#fake_cargo_argv[@]}; index++)); do
  if [ "${fake_cargo_argv[$index]}" = "--target" ]; then
    target_count=$((target_count + 1))
    [ "${fake_cargo_argv[$((index + 1))]:-}" = "x86_64-unknown-linux-musl" ] \
      || fail "source install forwarded the wrong target argument"
  fi
done
[ "$target_count" -eq 1 ] || fail "source install must forward --target exactly once, observed $target_count"
log_pass "source install forwards target exactly once"

plain_flags='--cfg caller_cfg -C debuginfo=1'
encoded_flags=$'--cfg\x1fcaller_cfg\x1f--remap-path-prefix=/some path=/mapped'
capture_source_install "RUSTFLAGS=$plain_flags"
[ "$(cat "$FAKE_CARGO_LOG.plain")" = "$plain_flags $serial_flag" ] || fail "source install lost caller flags"
capture_source_install "RUSTFLAGS=$plain_flags" "CARGO_ENCODED_RUSTFLAGS=$encoded_flags"
[ "$(cat "$FAKE_CARGO_LOG.plain")" = "$plain_flags" ] || fail "source install changed shadowed flags"
[ "$(cat "$FAKE_CARGO_LOG.encoded")" = "$encoded_flags"$'\x1f'"$serial_flag" ] || fail "source install lost encoded arguments or serial"
capture_source_install "RUSTFLAGS=$plain_flags" 'CARGO_ENCODED_RUSTFLAGS='
[ "$(cat "$FAKE_CARGO_LOG.encoded")" = "$serial_flag" ] || fail "empty encoded flags shadowed serial"
if capture_source_install 'RUSTFLAGS=--cfg curve25519_dalek_backend="simd"' 2>"$FAKE_CARGO_DIR/conflict.log"; then
  fail "a conflicting backend reached Cargo"
fi
contains "$(cat "$FAKE_CARGO_DIR/conflict.log")" "conflicting curve25519-dalek backend"
cmp "$ROOT/install.sh" "$ROOT/crates/oraclemcp/install.sh" || fail "packaged source installer drifted"
remap='--remap-path-prefix=/some path --cfg=curve25519_dalek_backend="simd"=/mapped'
conflict='curve25519_dalek_backend="simd"'
for source_installer in "$ROOT/install.sh" "$ROOT/crates/oraclemcp/install.sh"; do
  for selector in "--cfg=$conflict" "--cfg"$'\x1f'"$conflict"; do
    if capture_source_install "CARGO_ENCODED_RUSTFLAGS=$selector" \
      "ORACLEMCP_FAKE_CARGO_LOG=$FAKE_CARGO_DIR/refused-argv" 2>"$FAKE_CARGO_DIR/conflict.log"; then
      fail "$source_installer accepted a conflicting encoded backend"
    fi
    contains "$(cat "$FAKE_CARGO_DIR/conflict.log")" "conflicting curve25519-dalek backend"
    [ ! -e "$FAKE_CARGO_DIR/refused-argv" ] || fail "a conflicting backend reached Cargo"
  done
  capture_source_install "CARGO_ENCODED_RUSTFLAGS=$remap"
  [ "$(cat "$FAKE_CARGO_LOG.encoded")" = "$remap"$'\x1f'"$serial_flag" ] || fail "source install altered a remap path containing --cfg"
done
log_pass "source install preserves effective caller flags and requires serial"

if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoLogo -NoProfile -File "$ROOT/scripts/test_windows_source_install.ps1"
  log_pass "documented PowerShell source command preserves compiler flags"
fi

OFFLINE_DIR="$SMOKE_ROOT/offline"
OFFLINE_ARCHIVE="$OFFLINE_DIR/oraclemcp-x86_64-unknown-linux-musl.tar.gz"
mkdir -p "$OFFLINE_DIR"

offline_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --offline "$OFFLINE_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX"
)"

contains "$offline_output" "mode: offline"
contains "$offline_output" "offline_archive: $OFFLINE_ARCHIVE"
contains "$offline_output" "offline_checksum: $OFFLINE_ARCHIVE.sha256"
contains "$offline_output" "offline_cosign_signature: $OFFLINE_ARCHIVE.sigstore.json"
contains "$offline_output" "offline_cosign_attestation: $OFFLINE_ARCHIVE.attestation.sigstore.json"
contains "$offline_output" "offline_sigstore_trusted_root: required for cosign verification"
not_contains "$offline_output" "archive: https://github.com"

set +e
offline_latest_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --offline "$OFFLINE_ARCHIVE" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX" 2>&1
)"
offline_latest_status=$?
set -e
[ "$offline_latest_status" -ne 0 ] || fail "offline latest dry-run unexpectedly succeeded"
contains "$offline_latest_output" "--offline requires an explicit --version"

set +e
invalid_repo_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --dry-run \
      --source \
      --version "$SMOKE_VERSION" \
      --repo 'MuhDur/oraclemcp?ref=main' \
      --prefix "$PREFIX" 2>&1
)"
invalid_repo_status=$?
set -e
[ "$invalid_repo_status" -ne 0 ] || fail "non-canonical repository slug unexpectedly succeeded"
contains "$invalid_repo_output" "unsupported repository"
log_pass "offline version and repository identity fail closed"

TRAVERSAL_PREFIX="$SMOKE_ROOT/service-name-traversal-prefix-$$"
TRAVERSAL_CONFIG="$SMOKE_ROOT/service-name-traversal-config-$$"
TRAVERSAL_SENTINEL="$TRAVERSAL_CONFIG/systemd/escaped.service"
mkdir -p "$TRAVERSAL_CONFIG/systemd/user"
printf 'must survive rejected traversal\n' >"$TRAVERSAL_SENTINEL"
set +e
traversal_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$TRAVERSAL_CONFIG" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --uninstall \
      --service \
      --yes \
      --service-name ../escaped \
      --prefix "$TRAVERSAL_PREFIX" 2>&1
)"
traversal_status=$?
set -e
[ "$traversal_status" -ne 0 ] || fail "traversing service name unexpectedly reached direct uninstall"
contains "$traversal_output" "invalid --service-name '../escaped'"
[ -f "$TRAVERSAL_SENTINEL" ] \
  || fail "traversing service name escaped the Linux user-unit directory before rejection"
log_pass "service-name traversal is rejected before direct uninstall mutation"

: >"$OFFLINE_ARCHIVE"
set +e
offline_missing_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --offline "$OFFLINE_ARCHIVE" \
      --version "$SMOKE_VERSION" \
      --target x86_64-unknown-linux-musl \
      --prefix "$PREFIX" 2>&1
)"
offline_missing_status=$?
set -e
[ "$offline_missing_status" -ne 0 ] || fail "offline install without bundle metadata unexpectedly succeeded"
contains "$offline_missing_output" "ORACLEMCP_INSTALL_OFFLINE_BUNDLE_MISSING"
log_pass "offline plan and missing metadata failure"

UNINSTALL_PREFIX="$SMOKE_ROOT/uninstall-prefix-$$"
UNINSTALL_BIN="$UNINSTALL_PREFIX/bin"
mkdir -p \
  "$UNINSTALL_BIN" \
  "$UNINSTALL_PREFIX/share/bash-completion/completions" \
  "$UNINSTALL_PREFIX/share/zsh/site-functions" \
  "$UNINSTALL_PREFIX/share/fish/vendor_completions.d" \
  "$UNINSTALL_PREFIX/share/powershell/Completions"
printf '#!/bin/sh\n' >"$UNINSTALL_BIN/oraclemcp"
printf 'alias\n' >"$UNINSTALL_BIN/om"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/bash-completion/completions/oraclemcp"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/bash-completion/completions/om"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/zsh/site-functions/_oraclemcp"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/zsh/site-functions/_om"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/fish/vendor_completions.d/oraclemcp.fish"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/fish/vendor_completions.d/om.fish"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/powershell/Completions/oraclemcp.ps1"
printf 'complete\n' >"$UNINSTALL_PREFIX/share/powershell/Completions/om.ps1"

uninstall_dry_output="$(
  env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
    bash install.sh \
      --uninstall \
      --dry-run \
      --no-service \
      --prefix "$UNINSTALL_PREFIX"
)"

contains "$uninstall_dry_output" "oraclemcp uninstall plan"
contains "$uninstall_dry_output" "remove if present: $UNINSTALL_BIN/oraclemcp"
contains "$uninstall_dry_output" "service: not requested; no service-manager files or units will be touched"
[ -e "$UNINSTALL_BIN/oraclemcp" ] || fail "uninstall dry-run removed oraclemcp"

env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
  bash install.sh --uninstall --yes --no-service --prefix "$UNINSTALL_PREFIX" >/dev/null
env HOME="$HOME_DIR" XDG_CONFIG_HOME="$CONFIG_HOME" TMPDIR="$TMP_DIR" \
  bash install.sh --uninstall --yes --no-service --prefix "$UNINSTALL_PREFIX" >/dev/null

for removed in \
  "$UNINSTALL_BIN/oraclemcp" \
  "$UNINSTALL_BIN/om" \
  "$UNINSTALL_PREFIX/share/bash-completion/completions/oraclemcp" \
  "$UNINSTALL_PREFIX/share/bash-completion/completions/om" \
  "$UNINSTALL_PREFIX/share/zsh/site-functions/_oraclemcp" \
  "$UNINSTALL_PREFIX/share/zsh/site-functions/_om" \
  "$UNINSTALL_PREFIX/share/fish/vendor_completions.d/oraclemcp.fish" \
  "$UNINSTALL_PREFIX/share/fish/vendor_completions.d/om.fish" \
  "$UNINSTALL_PREFIX/share/powershell/Completions/oraclemcp.ps1" \
  "$UNINSTALL_PREFIX/share/powershell/Completions/om.ps1"
do
  if [ -e "$removed" ] || [ -L "$removed" ]; then
    fail "uninstall left installed file: $removed"
  fi
done

log_pass "uninstall preview remove and idempotent rerun"
e2e_log_event "suite_summary" "assert" "pass" 0 "installer acceptance cases passed: static, agent dry-run, TTY, cosign, update, rollback, service, offline, uninstall"
e2e_finish_pass
printf 'installer-smoke: OK\n'
