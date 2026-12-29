param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

if (-not $SkipBuild) {
    $Cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) {
        'cargo'
    } else {
        Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    }
    $Rustc = if (Get-Command rustc -ErrorAction SilentlyContinue) {
        'rustc'
    } else {
        Join-Path $env:USERPROFILE '.cargo\bin\rustc.exe'
    }

    $CargoHome = if ($env:CARGO_HOME) {
        $env:CARGO_HOME
    } else {
        Join-Path $env:USERPROFILE '.cargo'
    }

    # Order matters: rustc evaluates --remap-path-prefix in reverse (last match wins),
    # so broadest prefixes come first and most specific prefixes come last.
    $RemapPairs = @(
        @($env:USERPROFILE, '/user'),
        @($CargoHome, '/cargo'),
        @((Join-Path $CargoHome 'git\checkouts'), '/git'),
        @((Join-Path $CargoHome 'registry\src'), '/crates')
    )
    $RegSrcDir = Join-Path $CargoHome 'registry\src'
    if (Test-Path $RegSrcDir) {
        foreach ($idxDir in (Get-ChildItem -Path $RegSrcDir -Directory -ErrorAction SilentlyContinue)) {
            $RemapPairs += ,@($idxDir.FullName, '/crates')
        }
    }
    $RemapPairs += @(
        @($RepoRoot, '/src'),
        @((Join-Path $RepoRoot 'target'), '/target')
    )
    $Sysroot = (& $Rustc --print sysroot 2>$null)
    if ($LASTEXITCODE -eq 0 -and $Sysroot) {
        $RemapPairs += ,@($Sysroot.Trim(), '/rustc')
    }

    $RemapFlags = New-Object System.Collections.Generic.List[string]
    $Seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($pair in $RemapPairs) {
        $from = $pair[0]
        $to   = $pair[1]
        if ([string]::IsNullOrWhiteSpace($from)) { continue }
        $fromBs = $from.TrimEnd('\', '/')
        $fromFs = $fromBs.Replace('\', '/')
        foreach ($variant in @($fromBs, $fromFs)) {
            $flag = "--remap-path-prefix=$variant=$to"
            if ($Seen.Add($flag)) {
                $RemapFlags.Add($flag)
            }
        }
    }

    $PrevRustFlags = $env:RUSTFLAGS
    $PrevPath = $env:PATH
    $JoinedRemap = ($RemapFlags -join ' ')
    $env:RUSTFLAGS = if ([string]::IsNullOrWhiteSpace($PrevRustFlags)) {
        $JoinedRemap
    } else {
        "$PrevRustFlags $JoinedRemap"
    }
    if ($Sysroot) {
        $SelfContainedBin = Join-Path $Sysroot.Trim() 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
        if (Test-Path $SelfContainedBin) {
            $env:PATH = "$SelfContainedBin;$env:PATH"
        }
    }

    try {
        Write-Host "Building sterile release binary..."
        & $Cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        $env:RUSTFLAGS = $PrevRustFlags
        $env:PATH = $PrevPath
    }
}

$DistRoot = Join-Path $RepoRoot 'dist'
$OutDir   = Join-Path $DistRoot 'CLIX-portable'
$OutSb    = Join-Path $OutDir 'sing-box'

if (Test-Path $OutDir) {
    Remove-Item -Path $OutDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutSb -Force | Out-Null

# Core application binary (from fresh release build)
$ExeSrc = Join-Path $RepoRoot 'target\release\clix.exe'
if (-not (Test-Path $ExeSrc)) {
    throw "Missing release binary: $ExeSrc"
}
$OutExe = Join-Path $OutDir 'clix.exe'
Copy-Item -Path $ExeSrc -Destination $OutExe -Force

# Clean runtime core binaries only (personal configs in portable/ are untouched)
$CoreCopies = @(
    @{ Src = 'portable\tunnel.exe';            Dst = 'tunnel.exe' },
    @{ Src = 'portable\sing-box\sing-box.exe'; Dst = 'sing-box\sing-box.exe' }
)
foreach ($item in $CoreCopies) {
    $srcPath = Join-Path $RepoRoot $item.Src
    if (-not (Test-Path $srcPath)) {
        throw "Missing required core file: $srcPath"
    }
    Copy-Item -Path $srcPath -Destination (Join-Path $OutDir $item.Dst) -Force
}

# Portable mode marker
Set-Content -Path (Join-Path $OutDir 'portable.txt') -Value 'CLIX portable mode: data is stored next to clix.exe' -Encoding UTF8

# Public documentation ONLY (internal WINDOWS.md, UI.md, LINUX_PORTING_GUIDE.md, AGENTS.md are forbidden)
foreach ($doc in @('README.md', 'README.en.md')) {
    $docPath = Join-Path $RepoRoot $doc
    if (Test-Path $docPath) {
        Copy-Item -Path $docPath -Destination (Join-Path $OutDir $doc) -Force
    }
}

# Safety verification: ensure no personal/runtime/internal files slipped into dist/CLIX-portable/
$ForbiddenNames = @(
    'config.json',
    'settings.json',
    'state.json',
    'tray.ini',
    'vpn-source.txt',
    'vpn-provider.txt',
    'vpn-selected.txt',
    'vpn-active-server.txt',
    'vpn-servers.json',
    'vpn-userinfo.json',
    'vpn-config.json',
    'direct-apps.txt',
    'wgcf-account.toml',
    'wgcf-profile.conf',
    'extrachat.txt',
    'WINDOWS.md',
    'UI.md',
    'LINUX_PORTING_GUIDE.md',
    'AGENTS.md'
)
$ForbiddenPatterns = @(
    '*.log',
    '*.cmd',
    '*.old',
    '*.old.*',
    '*.bak',
    '*.d',
    '*.pdb',
    '*.tmp',
    '*.tmp.*',
    '*.pid',
    '.clix-*',
    'vpn-config.check*.json'
)

$Found = Get-ChildItem -Path $OutDir -Recurse -File
foreach ($f in $Found) {
    if ($ForbiddenNames -contains $f.Name) {
        throw "PRIVACY CHECK FAILED: forbidden file found in dist: $($f.FullName)"
    }
    foreach ($pat in $ForbiddenPatterns) {
        if ($f.Name -like $pat) {
            throw "PRIVACY CHECK FAILED: forbidden pattern '$pat' matched: $($f.FullName)"
        }
    }
}

# Binary OPSEC verification: ensure no local build paths, user home dirs, cargo cache paths, or PDB paths leaked into clix.exe
$ExeBytes = [System.IO.File]::ReadAllBytes($OutExe)
$AsciiText = [System.Text.Encoding]::ASCII.GetString($ExeBytes)
$Utf16Text = [System.Text.Encoding]::Unicode.GetString($ExeBytes)
$RepoFs = $RepoRoot.Replace('\', '/')
$ForbiddenBinaryStrings = @(
    'C:\Users\',
    'C:/Users/',
    '\Users\',
    '/Users/',
    '/home/',
    '/user\',
    '/user/',
    '.cargo\registry',
    '.cargo/registry',
    'index.crates.io-',
    '.pdb',
    $RepoRoot,
    $RepoFs
)
foreach ($needle in $ForbiddenBinaryStrings) {
    if ([string]::IsNullOrWhiteSpace($needle)) { continue }
    if ($AsciiText.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "OPSEC CHECK FAILED: forbidden ASCII string '$needle' found in $OutExe"
    }
    if ($Utf16Text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "OPSEC CHECK FAILED: forbidden UTF-16LE string '$needle' found in $OutExe"
    }
}
Write-Host "Binary OPSEC check passed (0 forbidden paths/cache/PDB strings in clix.exe)."

# Text docs OPSEC verification inside dist/CLIX-portable/
$ForbiddenDocStrings = @(
    'C:\Users\',
    'C:/Users/',
    '/home/',
    $RepoRoot,
    $RepoFs
)
foreach ($f in ($Found | Where-Object { $_.Extension -in @('.md', '.txt') })) {
    $docText = Get-Content -Path $f.FullName -Raw -Encoding UTF8
    foreach ($needle in $ForbiddenDocStrings) {
        if ([string]::IsNullOrWhiteSpace($needle)) { continue }
        if ($docText.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "OPSEC CHECK FAILED: forbidden string '$needle' found in packaged doc $($f.FullName)"
        }
    }
}
Write-Host "Packaged docs OPSEC check passed."

# Build clean release ZIP archive (ZipFile avoids PowerShell 5.1 Write-Progress console issues)
$CargoToml = Get-Content -Path (Join-Path $RepoRoot 'Cargo.toml') -Raw
$Version = if ($CargoToml -match '(?m)^version\s*=\s*"([^"]+)"') { $Matches[1] } else { '0.1.0' }
$ZipName = "CLIX-v$Version-win64-portable.zip"
$ZipPath = Join-Path $DistRoot $ZipName
if (Test-Path $ZipPath) {
    Remove-Item -Path $ZipPath -Force
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $OutDir,
    $ZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true
)

Write-Host ""
Write-Host "Clean release package assembled at: $OutDir"
$Found | Select-Object @{ Name = 'File'; Expression = { $_.FullName.Substring($OutDir.Length + 1) } }, Length | Format-Table -AutoSize
$ExeHash = (Get-FileHash $OutExe -Algorithm MD5).Hash
$ZipHash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash
Write-Host "clix.exe MD5: $ExeHash"
Write-Host "Archive: $ZipPath ($((Get-Item $ZipPath).Length) bytes)"
Write-Host "Archive SHA256: $ZipHash"
