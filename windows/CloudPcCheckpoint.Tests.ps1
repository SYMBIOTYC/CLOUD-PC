$ErrorActionPreference = "Stop"
$secure = ConvertTo-SecureString "test-only-not-a-real-token" -AsPlainText -Force
. (Join-Path $PSScriptRoot "CloudPcCheckpoint.ps1") -Action Snapshot -GatewayUrl "https://gateway.invalid" -SessionId "session-test" -CheckpointId "checkpoint-test" -WorkspacePath $PSScriptRoot -AccessClientId "test" -AccessClientSecret $secure -WorkerToken $secure -WorkerId "worker-test" -LeaseEpoch 1

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERTION_FAILED: $Message" }
}

$root = Join-Path $env:TEMP ("cloudpc-adapter-tests-" + [guid]::NewGuid().ToString("N"))
[System.IO.Directory]::CreateDirectory($root) | Out-Null
try {
    $source = Join-Path $root "source.bin"
    $bytes = [byte[]]::new(1024 * 1024 + 37)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    [System.IO.File]::WriteAllBytes($source, $bytes)

    $chunks = @(Split-FileIntoChunks -SourcePath $source -OutputDirectory (Join-Path $root "chunks"))
    Assert-True ($chunks.Count -eq 1) "small test archive is a single upload chunk"
    Assert-True ((Get-Sha256Hex $chunks[0].Path) -eq $chunks[0].Sha256) "chunk digest is stable"

    $workspace = Join-Path $root "workspace"
    [System.IO.Directory]::CreateDirectory($workspace) | Out-Null
    Set-Content -LiteralPath (Join-Path $workspace "project.txt") -Value "restore-test"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archivePath = Join-Path $root "workspace.zip"
    [System.IO.Compression.ZipFile]::CreateFromDirectory($workspace, $archivePath)
    $restored = Join-Path $root "restored"
    Expand-SafeArchive -ArchivePath $archivePath -DestinationPath $restored
    Assert-True ((Get-Content -LiteralPath (Join-Path $restored "project.txt") -Raw).Trim() -eq "restore-test") "archive restores expected file"

    $maliciousPath = Join-Path $root "malicious.zip"
    $zip = [System.IO.Compression.ZipFile]::Open($maliciousPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $entry = $zip.CreateEntry("../escape.txt")
        $writer = [System.IO.StreamWriter]::new($entry.Open())
        try { $writer.Write("blocked") } finally { $writer.Dispose() }
    }
    finally { $zip.Dispose() }

    $blocked = $false
    try { Expand-SafeArchive -ArchivePath $maliciousPath -DestinationPath (Join-Path $root "unsafe") }
    catch { $blocked = $_.Exception.Message -match "CHECKPOINT_ARCHIVE_PATH_TRAVERSAL" }
    Assert-True $blocked "archive path traversal is rejected"

    Write-Output "Windows checkpoint adapter tests passed"
}
finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
