# Builds the Android app: the Go core for each ABI, then the APK with Gradle.
#
# Run from the repo root:  powershell -ExecutionPolicy Bypass -File build-android.ps1
# Release APK, all three ABIs (signed with ADNESIA_KEYSTORE_FILE/PASSWORD and
# ADNESIA_KEY_ALIAS/PASSWORD when set, else with the debug key):
#                          powershell -ExecutionPolicy Bypass -File build-android.ps1 -Release
#
# The core is a plain Go executable placed where Android installs native
# libraries, lib/<abi>/libadnesia.so, so the app can execute it. arm64 (every
# phone) builds without cgo and needs no NDK; 32-bit arm and x86_64 (the
# emulator) need the NDK's clang and are built only when an NDK is found.
# Gradle needs the Android SDK (android\local.properties or ANDROID_HOME) and
# a JDK 17 to 24 (a JDK from ~\.jdks is picked when JAVA_HOME is not set).
param(
    [switch]$Release,
    [switch]$CoreOnly,
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not $Version) { $Version = (Get-Content VERSION -Raw).Trim() }
$stamp = Get-Date -Format "yyyy-MM-dd_HH.mm"

$ndk = $env:ANDROID_NDK_HOME
if (-not $ndk) { $ndk = $env:ANDROID_NDK_LATEST_HOME }
if (-not $ndk) {
    # Newest NDK under the SDK: ANDROID_HOME / ANDROID_SDK_ROOT (CI runners) or
    # Android Studio's default location.
    foreach ($sdk in @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, (Join-Path $env:LOCALAPPDATA "Android\Sdk"))) {
        if (-not $sdk) { continue }
        $ndkRoot = Join-Path $sdk "ndk"
        if (Test-Path $ndkRoot) {
            $ndk = (Get-ChildItem $ndkRoot -Directory | Sort-Object { [version]($_.Name -replace "[^0-9.]", "") } -Descending | Select-Object -First 1).FullName
            break
        }
    }
}
if ($ndk) { Write-Host "NDK = $ndk" }
$ndkBin = if ($ndk) { Join-Path $ndk "toolchains\llvm\prebuilt\windows-x86_64\bin" } else { "" }

$targets = @(
    @{ GOARCH = "arm64"; GOARM = "";  ABI = "arm64-v8a";   CC = "" },
    @{ GOARCH = "arm";   GOARM = "7"; ABI = "armeabi-v7a"; CC = "armv7a-linux-androideabi29-clang.cmd" },
    @{ GOARCH = "amd64"; GOARM = "";  ABI = "x86_64";      CC = "x86_64-linux-android29-clang.cmd" }
)
foreach ($t in $targets) {
    $out = "android\app\src\main\jniLibs\$($t.ABI)\libadnesia.so"
    if ($t.CC) {
        $cc = if ($ndkBin) { Join-Path $ndkBin $t.CC } else { "" }
        if (-not $cc -or -not (Test-Path $cc)) {
            if ($Release) { throw "Release build needs the Android NDK for $($t.ABI) (set ANDROID_NDK_HOME)" }
            Write-Host "Skipping $($t.ABI): no Android NDK found (set ANDROID_NDK_HOME)"
            continue
        }
        $env:CGO_ENABLED = "1"
        $env:CC = $cc
    } else {
        $env:CGO_ENABLED = "0"
    }
    New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
    $env:GOOS = "android"
    $env:GOARCH = $t.GOARCH
    $env:GOARM = $t.GOARM
    $env:GOFLAGS = "-mod=vendor"
    # The NDK linker defaults to 4 KB page alignment, which 16 KB-page devices
    # (Android 15+, incl. the emulator) refuse to load; and Bionic wants a
    # usable hash table, which only the SysV one is here. Go's own linker
    # (the arm64 build) already does both.
    $ld = "-s -w -X main.build=$stamp -X main.version=$Version"
    if ($t.CC) { $ld += " -extldflags=-Wl,--hash-style=both,-z,max-page-size=16384,-z,common-page-size=16384" }
    go build -trimpath -ldflags $ld -o $out .\cmd\adnesia-android
    $code = $LASTEXITCODE
    Remove-Item Env:GOOS, Env:GOARCH, Env:GOARM, Env:CGO_ENABLED, Env:CC, Env:GOFLAGS -ErrorAction SilentlyContinue
    if ($code -ne 0) { throw "go build for $($t.ABI) failed" }
    Write-Host "Built $out ($([math]::Round((Get-Item $out).Length / 1MB, 1)) MB)"
}
if ($CoreOnly) { exit 0 }

if (-not $env:JAVA_HOME) {
    # Gradle 8.14 runs on JDK 17 to 24; Android Studio's own JDK may be newer,
    # so prefer one it downloaded into ~\.jdks.
    $candidates = @()
    $jdks = Join-Path $env:USERPROFILE ".jdks"
    if (Test-Path $jdks) {
        $candidates += Get-ChildItem $jdks -Directory | Where-Object { $_.Name -match "(jbr|ms|temurin|corretto|openjdk)-?(17|21)" } | Sort-Object Name -Descending | ForEach-Object { $_.FullName }
    }
    $candidates += "C:\Program Files\Android\Android Studio\jbr"
    foreach ($c in $candidates) {
        if (Test-Path "$c\bin\java.exe") { $env:JAVA_HOME = $c; break }
    }
    Write-Host "JAVA_HOME = $env:JAVA_HOME"
}
$task = if ($Release) { "assembleRelease" } else { "assembleDebug" }
# --no-daemon: a lingering daemon would keep this script's output pipe open.
& ".\android\gradlew.bat" -p android $task --console=plain --no-daemon
if ($LASTEXITCODE -ne 0) { throw "gradle $task failed" }
$apk = if ($Release) { "android\app\build\outputs\apk\release\app-release.apk" } else { "android\app\build\outputs\apk\debug\app-debug.apk" }
Write-Host "Built $apk (version $Version, core build $stamp)."
