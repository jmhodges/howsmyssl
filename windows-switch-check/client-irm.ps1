# Runs under both Windows PowerShell 5.1 (powershell.exe) and PowerShell 7
# (pwsh.exe). Invoke-RestMethod with no TLS settings of its own, so the
# ClientHello is whatever that PowerShell sends through Schannel by default.
param([string]$Uri, [string]$Out)
$ErrorActionPreference = 'Stop'
$info = [ordered]@{
  PSVersion       = "$($PSVersionTable.PSVersion)"
  PSEdition       = "$($PSVersionTable.PSEdition)"
  CLRVersion      = "$($PSVersionTable.CLRVersion)"
  SecurityProtocol = "$([Net.ServicePointManager]::SecurityProtocol)"
}
$info | ConvertTo-Json | Set-Content -Encoding UTF8 "$Out.client.json"
try {
  $r = Invoke-RestMethod -Uri $Uri -UseBasicParsing
  $r | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $Out
} catch {
  "ERROR: " + $_.Exception.ToString() | Set-Content -Encoding UTF8 $Out
  exit 1
}
