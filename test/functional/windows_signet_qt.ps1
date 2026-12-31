# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# Windows smoke test for a built litecoin-qt.exe and litecoin-cli.exe.
param(
    [Parameter(Mandatory = $true)][string]$QtExe,
    [Parameter(Mandatory = $true)][string]$CliExe
)

$ErrorActionPreference = 'Stop'
$QtExe = (Get-Item -LiteralPath $QtExe).FullName
$CliExe = (Get-Item -LiteralPath $CliExe).FullName
$genesis = '41b5ad040995f9deab05f0a61c0e992164f6e689a8ea32a4b7450bd313210a43'

# Ask Windows for a free loopback port so a running Signet can keep its own.
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
} finally {
    $listener.Stop()
}

$testName = 'litecoin-signet-qt-' + [Guid]::NewGuid().ToString('N')
$dataDir = Join-Path ([IO.Path]::GetTempPath()) $testName
New-Item -ItemType Directory -Path $dataDir | Out-Null
function Wait-SignetQtRpc {
    # Older Litecoin Core CLIs have -rpcwait but no -rpcwaittimeout.
    $ErrorActionPreference = 'Continue'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 60) {
        if ($qt.HasExited) { throw "Qt exited during startup with code $($qt.ExitCode)" }
        $reply = & $CliExe @cliArgs getblockchaininfo 2>$null
        if ($LASTEXITCODE -eq 0) { return $reply }
        Start-Sleep -Milliseconds 250
    }
    throw 'Qt did not answer getblockchaininfo within 60 seconds'
}

$qt = $null
try {
    # Start-Process joins its arguments into one command line. Quote paths with spaces.
    $qtArgs = @(
        ('"-datadir=' + $dataDir + '"'), '-signet', '-server', '-nosettings',
        '-disablewallet', '-min', '-splash=0', '-choosedatadir=0', '-networkactive=0', '-listen=0',
        '-connect=0', '-dnsseed=0', '-discover=0', '-listenonion=0',
        '-rpcbind=127.0.0.1', '-rpcallowip=127.0.0.1', "-rpcport=$port"
    )
    $qt = Start-Process -FilePath $QtExe -ArgumentList $qtArgs -WindowStyle Hidden -PassThru
    $cliArgs = @('-signet', "-datadir=$dataDir", '-rpcconnect=127.0.0.1', "-rpcport=$port", '-rpcclienttimeout=10')
    $reply = Wait-SignetQtRpc
    $info = $reply | ConvertFrom-Json
    if ($info.chain -ne 'signet' -or $info.signet_challenge -ne '51' -or
        $info.blocks -ne 0 -or $info.bestblockhash -ne $genesis) {
        throw "Unexpected default Signet state: $reply"
    }

    & $CliExe @cliArgs stop | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Qt did not accept the stop RPC' }
    if (-not $qt.WaitForExit(45000)) { throw 'Qt did not shut down within 45 seconds' }
    if ($qt.ExitCode -ne 0) { throw "Qt exited with code $($qt.ExitCode)" }
    $log = Join-Path $dataDir 'signet\debug.log'
    if (-not (Select-String -LiteralPath $log -SimpleMatch 'Shutdown: done' -Quiet)) {
        throw 'Qt did not log a clean shutdown'
    }
} catch {
    Write-Warning "Signet test data retained in $dataDir"
    throw
} finally {
    if ($null -ne $qt -and -not $qt.HasExited) {
        Stop-Process -InputObject $qt -Force
    }
}

# Remove only the unique directory created above on a successful run.
$resolved = (Resolve-Path -LiteralPath $dataDir).ProviderPath
if ($resolved -ne [IO.Path]::GetFullPath($dataDir)) { throw "Unexpected test path $resolved" }
Remove-Item -LiteralPath $resolved -Recurse -Force
Write-Output 'Windows Qt Signet startup and shutdown passed'
