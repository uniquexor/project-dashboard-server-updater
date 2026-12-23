# Windows CNG keeps the private key in the current user's key store.
param([switch]$Initialize, [string]$Agent, [string]$Reporter, [string]$Builder, [string]$Updater,
      [string]$AgentVersion, [string]$ReporterVersion, [string]$UpdaterVersion, [string]$BuilderVersion)
$ErrorActionPreference = 'Stop'
$name = 'ProjectDashboardReleaseSigner-v1'
$public = Join-Path $PSScriptRoot 'release.pem'
if ($Initialize) {
    if ((Test-Path -LiteralPath $public) -or [Security.Cryptography.CngKey]::Exists($name)) {
        throw 'A signing key already exists.'
    }
    $options = [Security.Cryptography.CngKeyCreationParameters]::new()
    $options.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $options.Parameters.Add([Security.Cryptography.CngProperty]::new('Length', [BitConverter]::GetBytes(3072), 0))
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa, $name, $options)
} else {
    $key = [Security.Cryptography.CngKey]::Open($name)
}
$rsa = [Security.Cryptography.RSACng]::new($key)
try {
    $p = $rsa.ExportParameters($false)
    # Only public parameters go to the PEM encoder.
    $pem = @'
import sys, base64
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives import serialization
e, n = [int.from_bytes(base64.b64decode(v), 'big') for v in sys.argv[1:]]
print(RSAPublicNumbers(e,n).public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode().strip())
'@ | python - ([Convert]::ToBase64String($p.Exponent)) ([Convert]::ToBase64String($p.Modulus))
    if ($LASTEXITCODE -ne 0) { throw 'Public key conversion failed' }
    $pem = ($pem -join [char]10) + [char]10
    if ($Initialize) {
        [IO.File]::WriteAllText($public, $pem, [Text.Encoding]::ASCII)
        return
    }
    if ([IO.File]::ReadAllText($public).Trim().Replace([string][char]13,'') -cne $pem.Trim()) { throw 'Public key mismatch' }
    $releases = [ordered]@{
        agent = @{version=$AgentVersion; commit=$Agent}
        reporter = @{version=$ReporterVersion; commit=$Reporter}
        builder = @{version=$BuilderVersion; commit=$Builder}
        updater = @{version=$UpdaterVersion; commit=$Updater}
    }
    foreach ($r in $releases.Values) {
        if ($r.version -cnotmatch '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$' -or $r.commit -cnotmatch '^[a-f0-9]{40}$') {
            throw 'Pass all four reviewed release versions and full Git commit IDs.'
        }
    }
    # The 1.0.0 worker always looks for the reporter inside the private dashboard.
    $publicReporter = $releases.reporter
    $releases.reporter = @{version='1.0.0'; commit='95acc9b9190fd872fd4a0dc791a58552cd88bedd'}
    $json = ConvertTo-Json -Depth 5 -Compress -InputObject ([ordered]@{format=1; releases=$releases; public_reporter=$publicReporter})
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $signature = $rsa.SignData($bytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $output = ConvertTo-Json -InputObject ([ordered]@{payload=[Convert]::ToBase64String($bytes);signature=[Convert]::ToBase64String($signature)})
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'releases.json'), $output.Replace([string][char]13,'') + [char]10, [Text.Encoding]::ASCII)
} finally {
    $rsa.Dispose()
    $key.Dispose()
}
