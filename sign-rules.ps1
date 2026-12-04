# ============================================================
# sign-rules.ps1 — Ký file luật VBA bằng khoá riêng (RSA-SHA256)
# Cách dùng:
#   1. Sửa nội dung luật trong:  %AppData%\MacroCleanerNG\rules.txt
#   2. Chạy:  powershell -File sign-rules.ps1
#   3. Tool sẽ ưu tiên dùng rules_signed.txt (đã ký) khi quét.
# LƯU Ý: rules_private_key.xml là CHIẾA KHOÁ — không chia sẻ,
#        chỉ giữ trên máy của người quản trị luật.
# ============================================================
$ErrorActionPreference = 'Stop'
$keyFile = Join-Path $PSScriptRoot 'rules_private_key.xml'
if (-not (Test-Path $keyFile)) { Write-Error "Không tìm thấy khoá: $keyFile" }

$rulesPath = Join-Path $env:APPDATA 'MacroCleanerNG\rules.txt'
if (-not (Test-Path $rulesPath)) { Write-Error "Không tìm thấy $rulesPath" }

# Đọc phần luật (bỏ các dòng #SIGNATURE cũ nếu có)
$rules = (Get-Content $rulesPath -Encoding UTF8 | Where-Object { $_ -notmatch '^#SIGNATURE:' }) -join "`n"
if ($rules.Length -eq 0) { Write-Error 'File luật trống.' }
if (-not $rules.EndsWith("`n")) { $rules += "`n" }

# Ký RSA-SHA256
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
$rsa.FromXmlString((Get-Content $keyFile -Raw))
$sig = [Convert]::ToBase64String($rsa.SignData(
    [System.Text.Encoding]::UTF8.GetBytes($rules),
    [System.Security.Cryptography.SHA256]::Create()))

$out = $rules + '#SIGNATURE:' + $sig
$signedPath = Join-Path $env:APPDATA 'MacroCleanerNG\rules_signed.txt'
[IO.File]::WriteAllText($signedPath, $out, (New-Object System.Text.UTF8Encoding $true))
Write-Output "OK — đã ký: $signedPath"
Write-Output 'Bấm QUÉT trong tool để áp dụng luật mới.'
