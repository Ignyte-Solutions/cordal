param(
  [string]$InstallDir = "$env:ProgramFiles\Cordal",
  [string]$PackageRoot = "",
  [switch]$InstallService,
  [switch]$ServiceNoCloudSync,
  [switch]$RegisterUrlHandler,
  [string]$UrlHandlerScheme = "cordal",
  [string]$UrlHandlerRegistryFile = "",
  [string]$Workspace = "",
  [string]$StateDir = "",
  [string]$ApiBaseUrl = "",
  [string]$AuthToken = "",
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
  $PackageRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
} else {
  $PackageRoot = (Resolve-Path $PackageRoot).Path
}

function Throw-PackageManifestError([string]$Message) {
  throw $Message
}

function Test-PackageManifestPath([string]$RelativePath) {
  if (
    [string]::IsNullOrWhiteSpace($RelativePath) -or
    $RelativePath.StartsWith("/") -or
    $RelativePath.StartsWith("\") -or
    $RelativePath.Contains("\") -or
    $RelativePath.Contains(":") -or
    $RelativePath.Contains(" ") -or
    $RelativePath -match '(^|/)\.\.(/|$)'
  ) {
    Throw-PackageManifestError "Invalid package manifest path: $RelativePath"
  }
}

function Test-PackageManifest([string]$Root) {
  $Manifest = Join-Path $Root "PACKAGE-MANIFEST"
  if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    Throw-PackageManifestError "Package manifest missing: $Manifest"
  }

  $RootFull = [System.IO.Path]::GetFullPath($Root)
  $RootFull = $RootFull.TrimEnd(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar
  ) + [System.IO.Path]::DirectorySeparatorChar

  $InFiles = $false
  $SeenFiles = 0
  foreach ($RawLine in Get-Content -LiteralPath $Manifest) {
    $Line = $RawLine.Trim()
    if ([string]::IsNullOrWhiteSpace($Line) -or $Line.StartsWith("#")) {
      continue
    }
    if ($Line -eq "files:") {
      $InFiles = $true
      continue
    }
    if (-not $InFiles) {
      continue
    }

    $Parts = $Line -split " "
    if ($Parts.Count -ne 4) {
      Throw-PackageManifestError "Malformed package manifest file entry: $Line"
    }
    $ExpectedHash = $Parts[0]
    $ExpectedMode = $Parts[1]
    $ExpectedSize = $Parts[2]
    $RelativePath = $Parts[3]
    if ($ExpectedHash -notmatch '^[0-9a-f]{64}$') {
      Throw-PackageManifestError "Malformed package manifest hash for $RelativePath"
    }
    if ($ExpectedMode -notmatch '^[0-9]{4}$') {
      Throw-PackageManifestError "Malformed package manifest mode for $RelativePath"
    }
    if ($ExpectedSize -notmatch '^[0-9]+$') {
      Throw-PackageManifestError "Malformed package manifest size for $RelativePath"
    }

    Test-PackageManifestPath $RelativePath
    $NativeRelativePath = $RelativePath.Replace("/", [System.IO.Path]::DirectorySeparatorChar)
    $FullPath = [System.IO.Path]::GetFullPath((Join-Path $Root $NativeRelativePath))
    if (-not $FullPath.StartsWith($RootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
      Throw-PackageManifestError "Invalid package manifest path: $RelativePath"
    }
    if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
      Throw-PackageManifestError "Package manifest file missing: $RelativePath"
    }

    $Item = Get-Item -LiteralPath $FullPath
    if ($Item.Length -ne [Int64]$ExpectedSize) {
      Throw-PackageManifestError "Package manifest size mismatch for $RelativePath"
    }
    $ActualHash = (Get-FileHash -LiteralPath $FullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
      Throw-PackageManifestError "Package manifest hash mismatch for $RelativePath"
    }
    $SeenFiles += 1
  }

  if ($SeenFiles -eq 0) {
    Throw-PackageManifestError "Package manifest contains no files"
  }
}

Test-PackageManifest $PackageRoot

if ($InstallService -and ([string]::IsNullOrWhiteSpace($Workspace) -or [string]::IsNullOrWhiteSpace($StateDir))) {
  throw "-InstallService requires -Workspace and -StateDir"
}

if ($UrlHandlerScheme -notmatch "^[A-Za-z][A-Za-z0-9.+-]*$") {
  throw "-UrlHandlerScheme must be a valid URL scheme"
}

function ConvertTo-RegString([string]$Value) {
  return $Value.Replace("\", "\\").Replace('"', '\"')
}

function ConvertTo-PSQuotedString([string]$Value) {
  return $Value.Replace("'", "''")
}

function Get-ConfirmedSecureStoreFallbackEnvLines {
  $FallbackPath = $env:CORDAL_SECURE_STORE_FALLBACK_PATH
  $FallbackKeyHex = $env:CORDAL_SECURE_STORE_FALLBACK_KEY_HEX
  $FallbackConfirm = $env:CORDAL_SECURE_STORE_FALLBACK_CONFIRM
  if (
    [string]::IsNullOrWhiteSpace($FallbackPath) -and
    [string]::IsNullOrWhiteSpace($FallbackKeyHex) -and
    [string]::IsNullOrWhiteSpace($FallbackConfirm)
  ) {
    return @()
  }
  if (
    [string]::IsNullOrWhiteSpace($FallbackPath) -or
    [string]::IsNullOrWhiteSpace($FallbackKeyHex) -or
    $FallbackConfirm -ne "1"
  ) {
    throw "CORDAL_SECURE_STORE_FALLBACK_PATH, CORDAL_SECURE_STORE_FALLBACK_KEY_HEX, and CORDAL_SECURE_STORE_FALLBACK_CONFIRM=1 are required together"
  }
  if ($FallbackKeyHex -notmatch "^[0-9A-Fa-f]{64}$") {
    throw "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX must be 32 bytes of hex"
  }
  return @(
    "`$env:CORDAL_SECURE_STORE_FALLBACK_PATH = '$(ConvertTo-PSQuotedString $FallbackPath)'",
    "`$env:CORDAL_SECURE_STORE_FALLBACK_KEY_HEX = '$(ConvertTo-PSQuotedString $FallbackKeyHex)'",
    "`$env:CORDAL_SECURE_STORE_FALLBACK_CONFIRM = '1'"
  )
}

function Write-UrlHandlerRegistryExport([string]$Path, [string]$Scheme, [string]$OpenCommand) {
  $RegistryDir = Split-Path -Parent $Path
  if (-not [string]::IsNullOrWhiteSpace($RegistryDir)) {
    New-Item -ItemType Directory -Force -Path $RegistryDir | Out-Null
  }
  $EscapedOpenCommand = ConvertTo-RegString $OpenCommand
  $Body = @"
Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Classes\$Scheme]
@="URL:Cordal Approval Links"
"URL Protocol"=""

[HKEY_CURRENT_USER\Software\Classes\$Scheme\shell]

[HKEY_CURRENT_USER\Software\Classes\$Scheme\shell\open]

[HKEY_CURRENT_USER\Software\Classes\$Scheme\shell\open\command]
@="$EscapedOpenCommand"
"@
  Set-Content -Encoding UTF8 -Path $Path -Value $Body
}

$BinDir = Join-Path $InstallDir "bin"
$Copies = @(
  @{ Source = Join-Path $PackageRoot "bin\cordal.exe"; Destination = Join-Path $BinDir "cordal.exe" },
  @{ Source = Join-Path $PackageRoot "bin\cordal-daemon.exe"; Destination = Join-Path $BinDir "cordal-daemon.exe" }
)

if ($DryRun) {
  Write-Output "Would create $BinDir"
  foreach ($Copy in $Copies) {
    Write-Output "Would copy $($Copy.Source) to $($Copy.Destination)"
  }
} else {
  New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
  foreach ($Copy in $Copies) {
    Copy-Item -Force $Copy.Source $Copy.Destination
  }
}

if ($InstallService) {
  $Cordal = Join-Path $BinDir "cordal.exe"
  $Args = @("install-service", "--workspace", $Workspace, "--state-dir", $StateDir)
  if (-not [string]::IsNullOrWhiteSpace($ApiBaseUrl)) {
    $Args += @("--api-base-url", $ApiBaseUrl)
  }
  if ($ServiceNoCloudSync) {
    $Args += @("--service-no-cloud-sync")
  }
  if ($DryRun) {
    $Prefix = ""
    if (-not [string]::IsNullOrWhiteSpace($AuthToken)) {
      $Prefix = "CORDAL_AUTH_TOKEN=[redacted] "
    }
    Write-Output "Would run: $Prefix$Cordal $($Args -join ' ')"
  } else {
    $PreviousAuthToken = $env:CORDAL_AUTH_TOKEN
    try {
      if (-not [string]::IsNullOrWhiteSpace($AuthToken)) {
        $env:CORDAL_AUTH_TOKEN = $AuthToken
      }
      & $Cordal @Args
    } finally {
      if ($null -eq $PreviousAuthToken) {
        Remove-Item Env:\CORDAL_AUTH_TOKEN -ErrorAction SilentlyContinue
      } else {
        $env:CORDAL_AUTH_TOKEN = $PreviousAuthToken
      }
    }
  }
}

if ($RegisterUrlHandler) {
  $Cordal = Join-Path $BinDir "cordal.exe"
  $HandlerScript = Join-Path $BinDir "cordal-url-handler.ps1"
  $LocalAppData = $env:LOCALAPPDATA
  if ([string]::IsNullOrWhiteSpace($LocalAppData)) {
    $UserHome = $env:USERPROFILE
    if ([string]::IsNullOrWhiteSpace($UserHome)) {
      $UserHome = $env:HOME
    }
    if ([string]::IsNullOrWhiteSpace($UserHome)) {
      $UserHome = $InstallDir
    }
    $LocalAppData = Join-Path $UserHome "AppData\Local"
  }
  $EnvDir = Join-Path $LocalAppData "Cordal"
  $EnvFile = Join-Path $EnvDir "url-handler.env.ps1"
  $RegistryPath = "HKCU:\Software\Classes\$UrlHandlerScheme"
  $CommandRegistryPath = "HKCU:\Software\Classes\$UrlHandlerScheme\shell\open\command"
  $OpenCommand = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$HandlerScript`" `"%1`""

  if ($DryRun) {
    Write-Output "Would write Cordal URL handler wrapper to $HandlerScript"
    if (-not [string]::IsNullOrWhiteSpace($AuthToken)) {
      Write-Output "Would write local URL handler auth environment"
    }
    $FallbackEnvLines = Get-ConfirmedSecureStoreFallbackEnvLines
    if ($FallbackEnvLines.Count -gt 0) {
      Write-Output "Would write confirmed local URL handler secure-store fallback environment"
    }
    Write-Output "Would register ${UrlHandlerScheme}:// URL handler in $RegistryPath"
  } else {
    New-Item -ItemType Directory -Force -Path $EnvDir | Out-Null
    $EnvLines = @("# Cordal local URL handler environment")
    if (-not [string]::IsNullOrWhiteSpace($AuthToken)) {
      $EscapedAuthToken = ConvertTo-PSQuotedString $AuthToken
      $EnvLines += "`$env:CORDAL_AUTH_TOKEN = '$EscapedAuthToken'"
    }
    $EnvLines += Get-ConfirmedSecureStoreFallbackEnvLines
    Set-Content -Encoding UTF8 -Path $EnvFile -Value $EnvLines

    $EscapedCordal = $Cordal.Replace("'", "''")
    $EscapedEnvFile = $EnvFile.Replace("'", "''")
    $HandlerBody = @"
param([string]`$ApprovalUrl)
`$ErrorActionPreference = "Stop"
`$EnvFile = `$env:CORDAL_URL_HANDLER_ENV
if ([string]::IsNullOrWhiteSpace(`$EnvFile)) {
  `$EnvFile = '$EscapedEnvFile'
}
`$EnvFileExists = Test-Path `$EnvFile
if (`$EnvFileExists) {
  . `$EnvFile
}
if ([string]::IsNullOrWhiteSpace(`$ApprovalUrl)) {
  throw "cordal-url-handler requires an approval URL"
}
`$DecodedApprovalUrl = [System.Uri]::UnescapeDataString(`$ApprovalUrl).ToLowerInvariant()
`$ForbiddenUrlSecretPattern = "(^|[?&;])(auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer|content[_-]?key|private[_-]?key|raw[_-]?key|recovery[_-]?phrase|secret|envelope[_-]?ciphertext)="
if (`$DecodedApprovalUrl -match `$ForbiddenUrlSecretPattern) {
  throw "approval URL must not contain auth tokens or key material"
}
`$RecordPath = `$env:CORDAL_URL_HANDLER_RECORD_PATH
if (-not [string]::IsNullOrWhiteSpace(`$RecordPath)) {
  `$RecordDir = Split-Path -Parent `$RecordPath
  if (-not [string]::IsNullOrWhiteSpace(`$RecordDir)) {
    New-Item -ItemType Directory -Force -Path `$RecordDir | Out-Null
  }
  `$ParsedApprovalUrl = [System.Uri]`$ApprovalUrl
  `$Sha256 = [System.Security.Cryptography.SHA256]::Create()
  try {
    `$UrlBytes = [System.Text.Encoding]::UTF8.GetBytes(`$ApprovalUrl)
    `$UrlHash = [System.BitConverter]::ToString(`$Sha256.ComputeHash(`$UrlBytes)).Replace("-", "").ToLowerInvariant()
  } finally {
    `$Sha256.Dispose()
  }
  Add-Content -Encoding UTF8 -Path `$RecordPath -Value "scheme=`$(`$ParsedApprovalUrl.Scheme) url_sha256=`$UrlHash"
  `$FallbackEnvPresent = -not [string]::IsNullOrWhiteSpace(`$env:CORDAL_SECURE_STORE_FALLBACK_KEY_HEX)
  Add-Content -Encoding UTF8 -Path `$RecordPath -Value "env_file_exists=`$EnvFileExists fallback_env_present=`$FallbackEnvPresent"
}
function ConvertTo-NativeArgument([string]`$Value) {
  if (`$null -eq `$Value) {
    return '""'
  }
  if (`$Value -notmatch '[\s"]') {
    return `$Value
  }
  return '"' + `$Value.Replace('\', '\\').Replace('"', '\"') + '"'
}
function Protect-HandlerDiagnostic([string]`$Value) {
  if (`$null -eq `$Value) {
    return ""
  }
  `$SafeValue = `$Value.Replace(`$ApprovalUrl, "[approval-url]")
  if (-not [string]::IsNullOrWhiteSpace(`$env:CORDAL_AUTH_TOKEN)) {
    `$SafeValue = `$SafeValue.Replace(`$env:CORDAL_AUTH_TOKEN, "[auth-token]")
  }
  if (-not [string]::IsNullOrWhiteSpace(`$env:CORDAL_SECURE_STORE_FALLBACK_KEY_HEX)) {
    `$SafeValue = `$SafeValue.Replace(`$env:CORDAL_SECURE_STORE_FALLBACK_KEY_HEX, "[fallback-key]")
  }
  `$SafeValue = `$SafeValue -replace "recipient_device_id=[^&\s]+", "recipient_device_id=[redacted]"
  `$SafeValue = `$SafeValue -replace "api_base_url=[^&\s]+", "api_base_url=[redacted]"
  `$SafeValue = `$SafeValue -replace "workspace=[^&\s]+", "workspace=[redacted]"
  `$SafeValue = `$SafeValue -replace 'envelopeCiphertext["''=:%0-9A-Za-z._~-]*', "envelopeCiphertext=[redacted]"
  `$SafeValue = `$SafeValue -replace "(`r`n|`n|`r)+", "\n"
  if (`$SafeValue.Length -gt 1200) {
    `$SafeValue = `$SafeValue.Substring(0, 1200) + "[truncated]"
  }
  return `$SafeValue
}
try {
  `$Args = @("security", "approve-join-link", `$ApprovalUrl)
  `$RunningOnWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
  if (-not [string]::IsNullOrWhiteSpace(`$RecordPath)) {
    Add-Content -Encoding UTF8 -Path `$RecordPath -Value "cordal_start=1 runtime_windows=`$RunningOnWindows"
  }
  if (`$RunningOnWindows) {
    `$NativeArgumentLine = ((`$Args | ForEach-Object { ConvertTo-NativeArgument `$_ }) -join " ")
    `$StdoutPath = `$null
    `$StderrPath = `$null
    `$StartArgs = @{
      FilePath = '$EscapedCordal'
      ArgumentList = `$NativeArgumentLine
      PassThru = `$true
      WindowStyle = "Hidden"
    }
    if (-not [string]::IsNullOrWhiteSpace(`$RecordPath)) {
      `$StdoutPath = [System.IO.Path]::GetTempFileName()
      `$StderrPath = [System.IO.Path]::GetTempFileName()
      `$StartArgs.RedirectStandardOutput = `$StdoutPath
      `$StartArgs.RedirectStandardError = `$StderrPath
    }
    try {
      `$CordalProcess = Start-Process @StartArgs
      `$ChildTimeoutSeconds = 45
      `$ParsedTimeout = 0
      if (
        -not [string]::IsNullOrWhiteSpace(`$env:CORDAL_URL_HANDLER_CHILD_TIMEOUT_SECONDS) -and
        [int]::TryParse(`$env:CORDAL_URL_HANDLER_CHILD_TIMEOUT_SECONDS, [ref]`$ParsedTimeout) -and
        `$ParsedTimeout -gt 0
      ) {
        `$ChildTimeoutSeconds = `$ParsedTimeout
      }
      if (-not `$CordalProcess.WaitForExit(`$ChildTimeoutSeconds * 1000)) {
        try {
          `$CordalProcess.Kill()
        } catch {}
        `$CordalExitCode = 124
        `$CordalOutput = @("cordal timed out after `$ChildTimeoutSeconds seconds")
      } else {
        `$CordalExitCode = `$CordalProcess.ExitCode
        `$CordalOutput = @()
        if (`$StdoutPath -and (Test-Path -LiteralPath `$StdoutPath -PathType Leaf)) {
          `$CordalOutput += Get-Content -Raw -LiteralPath `$StdoutPath
        }
        if (`$StderrPath -and (Test-Path -LiteralPath `$StderrPath -PathType Leaf)) {
          `$CordalOutput += Get-Content -Raw -LiteralPath `$StderrPath
        }
      }
    } finally {
      if (`$StdoutPath) {
        Remove-Item -Force -LiteralPath `$StdoutPath -ErrorAction SilentlyContinue
      }
      if (`$StderrPath) {
        Remove-Item -Force -LiteralPath `$StderrPath -ErrorAction SilentlyContinue
      }
    }
  } elseif (-not [string]::IsNullOrWhiteSpace(`$RecordPath)) {
    `$CordalOutput = & '$EscapedCordal' @Args 2>&1
    `$CordalExitCode = `$LASTEXITCODE
  } else {
    & '$EscapedCordal' @Args
    `$CordalExitCode = `$LASTEXITCODE
    `$CordalOutput = @()
  }
  if (`$null -eq `$CordalExitCode) {
    `$CordalExitCode = 0
  }
  if (-not [string]::IsNullOrWhiteSpace(`$RecordPath)) {
    Add-Content -Encoding UTF8 -Path `$RecordPath -Value "cordal_exit=`$CordalExitCode"
    Add-Content -Encoding UTF8 -Path `$RecordPath -Value "cordal_output=`$(Protect-HandlerDiagnostic (`$CordalOutput | Out-String))"
  }
  exit `$CordalExitCode
} catch {
  if (-not [string]::IsNullOrWhiteSpace(`$RecordPath)) {
    Add-Content -Encoding UTF8 -Path `$RecordPath -Value "handler_error=`$(Protect-HandlerDiagnostic (`$_ | Out-String))"
  }
  throw
}
"@
    Set-Content -Encoding UTF8 -Path $HandlerScript -Value $HandlerBody

    if (-not [string]::IsNullOrWhiteSpace($UrlHandlerRegistryFile)) {
      Write-UrlHandlerRegistryExport $UrlHandlerRegistryFile $UrlHandlerScheme $OpenCommand
      Write-Output "Cordal ${UrlHandlerScheme}:// URL handler registry export written to $UrlHandlerRegistryFile"
    } else {
      New-Item -Force -Path $RegistryPath | Out-Null
      Set-Item -Path $RegistryPath -Value "URL:Cordal Approval Links"
      New-ItemProperty -Force -Path $RegistryPath -Name "URL Protocol" -Value "" | Out-Null
      New-Item -Force -Path "HKCU:\Software\Classes\$UrlHandlerScheme\shell\open\command" | Out-Null
      Set-Item -Path $CommandRegistryPath -Value $OpenCommand
      Write-Output "Cordal ${UrlHandlerScheme}:// URL handler registered for this user"
    }
  }
}

Write-Output "Cordal binaries installed under $BinDir"
