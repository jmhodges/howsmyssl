# Measures how howsmyssl rates Windows' own TLS clients (Schannel) just
# before and just after the 2026-12-14 18:00 UTC switch. The server is
# main's code, run on this runner only, with its rating clock pinned by
# HOWSMYSSL_CLOCK. Nothing here talks to any outside site.
param(
  [Parameter(Mandatory)] [string]$Site,   # checkout of main
  [Parameter(Mandatory)] [string]$Check,  # this directory
  [Parameter(Mandatory)] [string]$Out
)
$ErrorActionPreference = 'Stop'
$Site = (Resolve-Path $Site).Path
$Check = (Resolve-Path $Check).Path
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$Work = Join-Path $env:RUNNER_TEMP 'wsc'
New-Item -ItemType Directory -Force $Work | Out-Null

function Save-Native([string]$Name, [scriptblock]$Block) {
  $text = & $Block 2>&1 | Out-String
  Set-Content -Encoding UTF8 (Join-Path $Out $Name) $text
}

# --- The image: Windows build and Schannel settings -----------------------
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[ordered]@{
  ProductName    = $cv.ProductName
  DisplayVersion = $cv.DisplayVersion
  CurrentBuild   = $cv.CurrentBuild
  UBR            = $cv.UBR
  EditionID      = $cv.EditionID
  InstallationType = $cv.InstallationType
  OSVersion      = [Environment]::OSVersion.VersionString
  ImageOS        = $env:ImageOS
  ImageVersion   = $env:ImageVersion
  RunnerOS       = $env:RUNNER_OS
} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $Out 'windows.json')

Save-Native 'schannel-ecc-curves.txt' { try { Get-TlsEccCurve } catch { "Get-TlsEccCurve failed: $_" } }
Save-Native 'schannel-cipher-suites.txt' { try { Get-TlsCipherSuite | Select-Object -ExpandProperty Name } catch { "Get-TlsCipherSuite failed: $_" } }
Save-Native 'reg-schannel.txt' { cmd /c 'reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" /s 2>&1' }
Save-Native 'reg-ssl-local-config.txt' { cmd /c 'reg query "HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL" /s 2>&1' }
Save-Native 'reg-ssl-policy.txt' { cmd /c 'reg query "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL" /s 2>&1' }
Save-Native 'reg-netfx.txt' {
  cmd /c 'reg query "HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319" 2>&1'
  cmd /c 'reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319" 2>&1'
  cmd /c 'reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release 2>&1'
}
Save-Native 'cng-ecc-curves.txt' { certutil -displayEccCurve }
Save-Native 'curl-version.txt' { & "$env:SystemRoot\System32\curl.exe" -V }
Save-Native 'dotnet-info.txt' { dotnet --list-sdks; dotnet --list-runtimes }
Save-Native 'go-version.txt' { go version }

# --- Build the server from main, with the local clock seam --------------
Copy-Item (Join-Path $Check 'zz_clock_env.go.txt') (Join-Path $Site 'zz_clock_env.go')
$exe = Join-Path $Work 'howsmyssl.exe'
Push-Location $Site
go build -mod=vendor -o $exe .
if ($LASTEXITCODE -ne 0) { throw 'server build failed' }
Pop-Location
Remove-Item (Join-Path $Site 'zz_clock_env.go')

# --- Build the .NET and Go clients --------------------------------------
dotnet build (Join-Path $Check 'dncheck\dncheck.csproj') -c Release -o (Join-Path $Work 'dncheck') --nologo -v q
if ($LASTEXITCODE -ne 0) { throw 'dotnet build failed' }
$goctl = Join-Path $Work 'gocontrol'
New-Item -ItemType Directory -Force $goctl | Out-Null
Copy-Item (Join-Path $Check 'gocontrol\main.go.txt') (Join-Path $goctl 'main.go')
Set-Content -Encoding ASCII (Join-Path $goctl 'go.mod') "module gocontrol`n`ngo 1.27.5`n"
Push-Location $goctl
go build -o (Join-Path $Work 'gocontrol.exe') .
if ($LASTEXITCODE -ne 0) { throw 'go control build failed' }
Pop-Location

# --- Trust the dev CA for this run --------------------------------------
Save-Native 'trust-ca.txt' { certutil -addstore -f Root (Join-Path $Site 'config\development_ca_cert.pem') }

# --- Measure ---------------------------------------------------------------
$uri = 'https://localhost:10443/a/check'
$irm = Join-Path $Check 'client-irm.ps1'
$times = [ordered]@{ '1759' = '2026-12-14T17:59:00Z'; '1801' = '2026-12-14T18:01:00Z' }
$rows = @()
foreach ($phase in 'image-as-is', 'policy-removed') {
if ($phase -eq 'policy-removed') {
  # GitHub's images set a Group Policy curve list (NistP384, NistP256) over
  # Windows' own default list. Remove that policy and measure again, to see
  # what Schannel offers without it. Whether Schannel picks the change up
  # without a reboot is recorded by the groups the clients then offer.
  Remove-Item -Recurse -Force 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -ErrorAction SilentlyContinue
  Save-Native 'policy-removed-ecc-curves.txt' { try { Get-TlsEccCurve } catch { "Get-TlsEccCurve failed: $_" } }
  Save-Native 'policy-removed-reg-ssl-policy.txt' { cmd /c 'reg query "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL" /s 2>&1' }
}
foreach ($label in $times.Keys) {
  $clk = $times[$label]
  $dir = Join-Path $Out "$phase\at-$label"
  New-Item -ItemType Directory -Force $dir | Out-Null
  $env:HOWSMYSSL_CLOCK = $clk
  $srv = Start-Process -FilePath $exe -WorkingDirectory $Site -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $dir 'server.stdout.log') `
    -RedirectStandardError (Join-Path $dir 'server.stderr.log') `
    -ArgumentList '-httpsAddr=:10443', '-httpAddr=127.0.0.1:10080', '-adminAddr=127.0.0.1:4567', '-vhost=localhost:10443'
  $up = $false
  for ($i = 0; $i -lt 100; $i++) {
    try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:10080/healthcheck | Out-Null; $up = $true; break } catch { Start-Sleep -Milliseconds 200 }
  }
  if (-not $up) { throw "server did not start for $clk" }

  # curl.exe that ships with Windows (Schannel backend).
  $f = Join-Path $dir 'curl-exe.json'
  & "$env:SystemRoot\System32\curl.exe" -sS --max-time 20 -o $f $uri 2> (Join-Path $dir 'curl-exe.err')
  if ($LASTEXITCODE -ne 0) {
    # Schannel's revocation check can fail on a private CA with no CRL; that
    # changes nothing in the ClientHello. Record that the retry was needed.
    "first try exit $LASTEXITCODE; retried with --ssl-no-revoke" | Set-Content (Join-Path $dir 'curl-exe.note')
    & "$env:SystemRoot\System32\curl.exe" -sS --ssl-no-revoke --max-time 20 -o $f $uri 2>> (Join-Path $dir 'curl-exe.err')
  }

  # Windows PowerShell 5.1 and PowerShell 7.
  & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $irm -Uri $uri -Out (Join-Path $dir 'powershell51.json')
  & pwsh -NoProfile -NonInteractive -File $irm -Uri $uri -Out (Join-Path $dir 'pwsh7.json')

  # .NET HttpClient program.
  & dotnet (Join-Path $Work 'dncheck\dncheck.dll') $uri (Join-Path $dir 'dotnet-httpclient.json') > (Join-Path $dir 'dotnet-httpclient.runtime.txt')

  # Control: Go's own TLS, which offers X25519MLKEM768.
  & (Join-Path $Work 'gocontrol.exe') $uri (Join-Path $dir 'go-control.json')

  Stop-Process -Id $srv.Id -Force
  Start-Sleep -Seconds 1
  Remove-Item Env:HOWSMYSSL_CLOCK

  foreach ($c in 'curl-exe', 'powershell51', 'pwsh7', 'dotnet-httpclient', 'go-control') {
    $p = Join-Path $dir "$c.json"
    $row = [ordered]@{ phase = $phase; image = $env:ImageOS; build = "$($cv.CurrentBuild).$($cv.UBR)"; clock = $clk; client = $c; rating = ''; tls_version = ''; post_quantum = ''; groups = ''; error = '' }
    try {
      $j = Get-Content -Raw $p | ConvertFrom-Json
      $row.rating = $j.rating; $row.tls_version = $j.tls_version
      $row.post_quantum = "$($j.post_quantum_key_agreement)"
      $row.groups = ($j.given_named_groups -join ',')
    } catch {
      $row.error = (Get-Content -Raw $p -ErrorAction SilentlyContinue)
      if (-not $row.error) { $row.error = "$_" }
      $row.error = ($row.error -replace '\s+', ' ')
      if ($row.error.Length -gt 300) { $row.error = $row.error.Substring(0, 300) }
    }
    $rows += [pscustomobject]$row
  }
}
}

$rows | Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $Out 'results.csv')
$rows | Format-Table -AutoSize -Wrap | Out-String -Width 400 | Set-Content -Encoding UTF8 (Join-Path $Out 'results.txt')
Get-Content (Join-Path $Out 'results.txt')
