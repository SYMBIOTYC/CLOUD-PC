[CmdletBinding()]
param(
    [ValidateSet("Snapshot", "Restore")]
    [string] $Action,

    [uri] $GatewayUrl,

    [ValidatePattern("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    [string] $SessionId,

    [ValidatePattern("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    [string] $CheckpointId,

    [string] $WorkspacePath,

    [string] $AccessClientId,

    [securestring] $AccessClientSecret,

    [securestring] $WorkerToken,

    [string] $WorkerId,
    [ValidateRange(1, 2147483647)]
    [int] $LeaseEpoch,
    [string] $BackendUrl,
    [string] $RestartCommandsPath,
    [string[]] $QuiesceProcessNames = @(),
    [ValidateRange(1, 300)]
    [int] $QuiesceTimeoutSeconds = 30,
    [ValidateRange(15, 120)]
    [int] $LeaseSeconds = 30
)

$ErrorActionPreference = "Stop"
$script:ChunkSize = 7MB

function ConvertFrom-SecureStringToPlainText {
    param([Parameter(Mandatory = $true)][securestring] $Value)
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Get-CloudPcHeaders {
    param([string] $CurrentWorkerId, [int] $CurrentLeaseEpoch)
    $headers = @{
        "CF-Access-Client-Id" = $AccessClientId
        "CF-Access-Client-Secret" = ConvertFrom-SecureStringToPlainText $AccessClientSecret
        "X-Worker-Authorization" = "Bearer $(ConvertFrom-SecureStringToPlainText $WorkerToken)"
    }
    if ($CurrentWorkerId) {
        $headers["X-Cloud-PC-Worker-Id"] = $CurrentWorkerId
        $headers["X-Cloud-PC-Lease-Epoch"] = [string]$CurrentLeaseEpoch
    }
    return $headers
}

function Get-Endpoint {
    param([string] $Path)
    return "$($GatewayUrl.AbsoluteUri.TrimEnd('/'))/v1/sessions/$SessionId$Path"
}

function Get-Sha256Hex {
    param([string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Split-FileIntoChunks {
    param(
        [Parameter(Mandatory = $true)][string] $SourcePath,
        [Parameter(Mandatory = $true)][string] $OutputDirectory
    )
    [System.IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
    $inputStream = [System.IO.File]::OpenRead($SourcePath)
    $chunks = [System.Collections.Generic.List[object]]::new()
    try {
        $buffer = [byte[]]::new($script:ChunkSize)
        $index = 0
        while (($read = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $chunkPath = Join-Path $OutputDirectory ("chunk-{0:D6}.bin" -f $index)
            $output = [System.IO.File]::Open($chunkPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try { $output.Write($buffer, 0, $read) }
            finally { $output.Dispose() }
            $chunks.Add([pscustomobject]@{
                Index = $index
                Path = $chunkPath
                Sha256 = Get-Sha256Hex $chunkPath
                Length = $read
            })
            $index++
            if ($index -gt 64) { throw "CHECKPOINT_TOO_MANY_CHUNKS" }
        }
    }
    finally { $inputStream.Dispose() }
    if ($chunks.Count -eq 0) { throw "CHECKPOINT_ARCHIVE_EMPTY" }
    return $chunks.ToArray()
}

function Expand-SafeArchive {
    param(
        [Parameter(Mandatory = $true)][string] $ArchivePath,
        [Parameter(Mandatory = $true)][string] $DestinationPath
    )
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Directory]::CreateDirectory($DestinationPath) | Out-Null
    $root = [System.IO.Path]::GetFullPath($DestinationPath).TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $archive.Entries) {
            $target = [System.IO.Path]::GetFullPath((Join-Path $DestinationPath $entry.FullName))
            if (-not $target.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "CHECKPOINT_ARCHIVE_PATH_TRAVERSAL"
            }
            $unixType = ($entry.ExternalAttributes -shr 28) -band 0xF
            if ($unixType -eq 0xA) { throw "CHECKPOINT_ARCHIVE_SYMLINK_REJECTED" }
            if ([string]::IsNullOrEmpty($entry.Name)) {
                [System.IO.Directory]::CreateDirectory($target) | Out-Null
                continue
            }
            $parent = [System.IO.Path]::GetDirectoryName($target)
            [System.IO.Directory]::CreateDirectory($parent) | Out-Null
            $source = $entry.Open()
            $destination = [System.IO.File]::Open($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try { $source.CopyTo($destination) }
            finally { $destination.Dispose(); $source.Dispose() }
        }
    }
    finally { $archive.Dispose() }
}

function Invoke-LeaseRenewal {
    param([string] $CurrentWorkerId, [int] $CurrentLeaseEpoch)
    $headers = Get-CloudPcHeaders $CurrentWorkerId $CurrentLeaseEpoch
    $body = @{ lease_epoch = $CurrentLeaseEpoch; lease_seconds = $LeaseSeconds } | ConvertTo-Json -Compress
    Invoke-RestMethod -Uri (Get-Endpoint "/lease/renew") -Method Post -Headers $headers -ContentType "application/json" -Body $body | Out-Null
}

function Invoke-WorkerQuiesce {
    foreach ($name in $QuiesceProcessNames) {
        $processes = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($process in $processes) {
            if ($process.MainWindowHandle -ne 0) { [void]$process.CloseMainWindow() }
        }
        foreach ($process in $processes) {
            try { [void]$process.WaitForExit($QuiesceTimeoutSeconds * 1000) } catch { }
            $stillRunning = Get-Process -Id $process.Id -ErrorAction SilentlyContinue
            if ($stillRunning) { Stop-Process -Id $process.Id -Force }
        }
    }
}

function Invoke-LocalRestartCommands {
    if (-not $RestartCommandsPath) { return }
    $commands = Get-Content -LiteralPath $RestartCommandsPath -Raw | ConvertFrom-Json
    if ($commands -isnot [System.Array]) { throw "RESTART_COMMANDS_INVALID" }
    foreach ($command in $commands) {
        if (-not $command.filePath -or -not [System.IO.Path]::IsPathRooted($command.filePath) -or
            -not (Test-Path -LiteralPath $command.filePath -PathType Leaf)) {
            throw "RESTART_COMMAND_EXECUTABLE_INVALID"
        }
        $workingDirectory = $command.workingDirectory
        if (-not $workingDirectory) { $workingDirectory = [System.IO.Path]::GetDirectoryName($command.filePath) }
        if (-not (Test-Path -LiteralPath $workingDirectory -PathType Container)) {
            throw "RESTART_COMMAND_DIRECTORY_INVALID"
        }
        Start-Process -FilePath $command.filePath -ArgumentList @($command.arguments) -WorkingDirectory $workingDirectory | Out-Null
    }
}

function Invoke-CloudPcSnapshot {
    $resolvedWorkspace = (Resolve-Path -LiteralPath $WorkspacePath).Path
    if (-not (Test-Path -LiteralPath $resolvedWorkspace -PathType Container)) { throw "WORKSPACE_NOT_FOUND" }
    if (-not $WorkerId -or $LeaseEpoch -lt 1) { throw "CURRENT_WORKER_LEASE_REQUIRED" }

    Invoke-WorkerQuiesce
    $temporary = Join-Path $env:TEMP ("cloudpc-snapshot-" + [guid]::NewGuid().ToString("N"))
    [System.IO.Directory]::CreateDirectory($temporary) | Out-Null
    $archivePath = Join-Path $temporary "workspace.zip"
    $snapshotCompleted = $false
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory($resolvedWorkspace, $archivePath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
        $archiveHash = Get-Sha256Hex $archivePath
        $chunks = @(Split-FileIntoChunks -SourcePath $archivePath -OutputDirectory (Join-Path $temporary "chunks"))
        $headers = Get-CloudPcHeaders $WorkerId $LeaseEpoch

        foreach ($chunk in $chunks) {
            Invoke-LeaseRenewal $WorkerId $LeaseEpoch
            $chunkHeaders = @{} + $headers
            $chunkHeaders["X-Chunk-SHA256"] = $chunk.Sha256
            Invoke-WebRequest -Uri (Get-Endpoint "/checkpoints/$CheckpointId/chunks/$($chunk.Index)") -Method Put -Headers $chunkHeaders -ContentType "application/octet-stream" -InFile $chunk.Path | Out-Null
        }

        Invoke-LeaseRenewal $WorkerId $LeaseEpoch
        $commit = @{
            workerId = $WorkerId
            leaseEpoch = $LeaseEpoch
            chunkCount = $chunks.Count
            archiveSha256 = $archiveHash
        } | ConvertTo-Json -Compress
        $result = Invoke-RestMethod -Uri (Get-Endpoint "/checkpoints/$CheckpointId/commit") -Method Post -Headers $headers -ContentType "application/json" -Body $commit

        $release = @{ lease_epoch = $LeaseEpoch } | ConvertTo-Json -Compress
        Invoke-RestMethod -Uri (Get-Endpoint "/lease/release") -Method Post -Headers $headers -ContentType "application/json" -Body $release | Out-Null
        $snapshotCompleted = $true
        return $result
    }
    catch {
        if (-not $snapshotCompleted -and $RestartCommandsPath) {
            try { Invoke-LocalRestartCommands } catch { Write-Warning "Snapshot failed and local process restart also failed." }
        }
        throw
    }
    finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
    }
}

function Invoke-CloudPcRestore {
    if (-not $BackendUrl) { throw "BACKEND_URL_REQUIRED" }
    $parent = Split-Path -Parent ([System.IO.Path]::GetFullPath($WorkspacePath))
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    $temporary = Join-Path $env:TEMP ("cloudpc-restore-" + [guid]::NewGuid().ToString("N"))
    [System.IO.Directory]::CreateDirectory($temporary) | Out-Null
    $headers = Get-CloudPcHeaders
    $leaseAcquired = $false
    $target = [System.IO.Path]::GetFullPath($WorkspacePath)
    $backup = $null
    $hadWorkspace = $false
    $workspaceSwapped = $false
    try {
        $acquire = @{ request_id = [guid]::NewGuid().ToString("N"); lease_seconds = $LeaseSeconds } | ConvertTo-Json -Compress
        $leaseResponse = Invoke-RestMethod -Uri (Get-Endpoint "/lease/acquire") -Method Post -Headers $headers -ContentType "application/json" -Body $acquire
        $currentWorkerId = [string]$leaseResponse.lease.worker_id
        $currentLeaseEpoch = [int]$leaseResponse.lease.lease_epoch
        if (-not $currentWorkerId -or $currentLeaseEpoch -lt 1) { throw "LEASE_ACQUIRE_RESPONSE_INVALID" }
        $leaseAcquired = $true
        $headers = Get-CloudPcHeaders $currentWorkerId $currentLeaseEpoch

        $manifest = Invoke-RestMethod -Uri (Get-Endpoint "/checkpoints/$CheckpointId/manifest") -Method Get -Headers $headers
        if ($manifest.schemaVersion -ne 1 -or $manifest.sessionId -ne $SessionId -or
            $manifest.checkpointId -ne $CheckpointId -or $manifest.encryption -ne "AES-256-GCM" -or
            $manifest.chunkCount -lt 1 -or $manifest.chunkCount -gt 64) {
            throw "CHECKPOINT_MANIFEST_INVALID"
        }

        $archivePath = Join-Path $temporary "workspace.zip"
        $archive = [System.IO.File]::Open($archivePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            for ($index = 0; $index -lt [int]$manifest.chunkCount; $index++) {
                Invoke-LeaseRenewal $currentWorkerId $currentLeaseEpoch
                $chunkPath = Join-Path $temporary ("chunk-{0:D6}.bin" -f $index)
                $response = Invoke-WebRequest -Uri (Get-Endpoint "/checkpoints/$CheckpointId/chunks/$index") -Method Get -Headers $headers -OutFile $chunkPath -PassThru
                $expectedChunkHash = [string]$response.Headers["x-chunk-sha256"]
                if ((Get-Sha256Hex $chunkPath) -ne $expectedChunkHash) { throw "RESTORED_CHUNK_DIGEST_MISMATCH" }
                $chunkStream = [System.IO.File]::OpenRead($chunkPath)
                try { $chunkStream.CopyTo($archive) }
                finally { $chunkStream.Dispose() }
                Remove-Item -LiteralPath $chunkPath -Force
            }
        }
        finally { $archive.Dispose() }

        if ((Get-Sha256Hex $archivePath) -ne [string]$manifest.archiveSha256) {
            throw "RESTORED_ARCHIVE_DIGEST_MISMATCH"
        }

        $staging = Join-Path $parent (".cloudpc-restore-" + [guid]::NewGuid().ToString("N"))
        Expand-SafeArchive -ArchivePath $archivePath -DestinationPath $staging
        $backup = "$target.cloudpc-backup-$([guid]::NewGuid().ToString('N'))"
        $hadWorkspace = Test-Path -LiteralPath $target
        if ($hadWorkspace) { Move-Item -LiteralPath $target -Destination $backup }
        Move-Item -LiteralPath $staging -Destination $target
        $workspaceSwapped = $true

        $status = Invoke-RestMethod -Uri (Get-Endpoint "/status") -Method Get -Headers $headers
        $route = @{
            sessionId = $SessionId
            workerId = $currentWorkerId
            leaseEpoch = $currentLeaseEpoch
            backendUrl = $BackendUrl
            expectedGeneration = [int]$status.generation
        } | ConvertTo-Json -Compress
        Invoke-LocalRestartCommands
        Invoke-RestMethod -Uri (Get-Endpoint "/route") -Method Put -Headers $headers -ContentType "application/json" -Body $route | Out-Null

        if ($hadWorkspace -and (Test-Path -LiteralPath $backup)) { Remove-Item -LiteralPath $backup -Recurse -Force }
        return [pscustomobject]@{
            restored = $true
            sessionId = $SessionId
            checkpointId = $CheckpointId
            workerId = $currentWorkerId
            leaseEpoch = $currentLeaseEpoch
            workspace = $target
        }
    }
    catch {
        if ($workspaceSwapped -and (Test-Path -LiteralPath $target)) {
            try { Invoke-WorkerQuiesce } catch { }
            $failedWorkspace = "$target.cloudpc-failed-$([guid]::NewGuid().ToString('N'))"
            Move-Item -LiteralPath $target -Destination $failedWorkspace
            Remove-Item -LiteralPath $failedWorkspace -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($hadWorkspace -and $backup -and (Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $target)) {
            Move-Item -LiteralPath $backup -Destination $target
        }
        if ($leaseAcquired) {
            try {
                $release = @{ lease_epoch = $currentLeaseEpoch } | ConvertTo-Json -Compress
                Invoke-RestMethod -Uri (Get-Endpoint "/lease/release") -Method Post -Headers $headers -ContentType "application/json" -Body $release | Out-Null
            } catch { }
        }
        throw
    }
    finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    if (-not $Action -or -not $GatewayUrl -or -not $SessionId -or -not $CheckpointId -or
        -not $WorkspacePath -or -not $AccessClientId -or -not $AccessClientSecret -or -not $WorkerToken) {
        throw "REQUIRED_PARAMETERS_MISSING"
    }
    if ($Action -eq "Snapshot") { Invoke-CloudPcSnapshot }
    else { Invoke-CloudPcRestore }
}
