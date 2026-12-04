; ============================================================
; MacroCleanerNG.iss — Inno Setup 6 script
; Biên dịch: cài Inno Setup (winget install JRSoftware.InnoSetup)
;            rồi mở file này bằng Inno Setup → Compile
; Gỡ cài đặt sạch: xoá file + xoá khóa Run + tắt Lính gác
; ============================================================
#define MyAppName "Macro Cleaner NG"
#define MyAppVersion "3.0.0"
#define MyAppExeName "MacroCleanerNG.exe"

[Setup]
AppId={{8A6C2B54-7E1D-4F3A-9C21-MACROCLEANER}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=TrumSo
DefaultDirName={autopf}\MacroCleanerNG
DefaultGroupName={#MyAppName}
UninstallDisplayName={#MyAppName} — Diệt virus macro Word/Excel
OutputDir=installer
OutputBaseFilename=MacroCleanerNG_Setup
Compression=lzma2/max
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
SetupIconFile=..\icon.ico

[Files]
Source: "publish\MacroCleanerNG.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "sign-rules.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "PRIVACY.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "Cleaner.cs"; DestDir: "{app}\manguon"; Flags: ignoreversion
Source: "Program.cs"; DestDir: "{app}\manguon"; Flags: ignoreversion
Source: "TestRunner\TestRunner.cs"; DestDir: "{app}\manguon"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Tạo icon ngoài Desktop"; GroupDescription: "Tùy chọn:"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Chạy {#MyAppName} ngay"; Flags: nowait postinstall skipifsilent

; Gỡ cài đặt: tắt tiến trình + xoá khóa Run (gỡ cài đặt sạch — mục 23)
[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM MacroCleanerNG.exe /F"; Flags: runhidden
Filename: "reg.exe"; Parameters: "delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v MacroCleanerNG /f"; Flags: runhidden

[UninstallDelete]
; file cách ly + log giữ lại để an toàn dữ liệu — xoá thủ công nếu muốn
Type: files; Name: "{app}\sign-rules.ps1"
