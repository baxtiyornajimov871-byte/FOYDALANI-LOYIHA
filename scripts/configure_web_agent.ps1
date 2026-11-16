$ErrorActionPreference = "Stop"

$endpoint = "https://integrix-pi.vercel.app"
Write-Host "INTEGRIX veb agent ulanishini sozlash" -ForegroundColor Cyan
Write-Host "Token Vercel > integrix > Settings > Environment Variables ichidagi INTEGRIX_AGENT_TOKEN qiymati bilan bir xil bo‘lishi kerak."
$secureToken = Read-Host "INTEGRIX_AGENT_TOKEN qiymatini kiriting" -AsSecureString

$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
try {
    $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    if ([string]::IsNullOrWhiteSpace($token) -or $token.Length -lt 48 -or $token -match '\s') {
        throw "Token noto‘g‘ri yoki juda qisqa."
    }

    [Environment]::SetEnvironmentVariable("INTEGRIX_WEB_API_URL", $endpoint, "User")
    [Environment]::SetEnvironmentVariable("INTEGRIX_AGENT_TOKEN", $token, "User")

    # Make the values available to this PowerShell process too.
    $env:INTEGRIX_WEB_API_URL = $endpoint
    $env:INTEGRIX_AGENT_TOKEN = $token
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    $token = $null
    $secureToken.Dispose()
}

Write-Host "Tayyor. Yangi ochiladigan INTEGRIX jarayoni bu sozlamalarni oladi." -ForegroundColor Green
Write-Host "INTEGRIX dasturini to‘liq yoping va qayta oching."
