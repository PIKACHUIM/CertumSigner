; CertumSigner Windows x64 安装包（Inno Setup）
; 工作流通过 /D 传入 SourceExe、OutputDir、RepoRoot、AppVersion。

#ifndef SourceExe
  #define SourceExe "..\dist-local-preview\expired-cert\CertumSigner-2.1-windows_x64\CertumSigner.exe"
#endif
#ifndef OutputDir
  #define OutputDir ".."
#endif
#ifndef RepoRoot
  #define RepoRoot "..\.."
#endif
#ifndef AppVersion
  #define AppVersion "2.1"
#endif

#define AppName "CertumSigner"
#define AppExeName "CertumSigner.exe"
#define AppPublisher "PIKACHUIM"
#define AppURL "https://github.com/PIKACHUIM/CertumSigner"

[Setup]
AppId={{7A5F2A5E-6C43-4C57-9B6B-5A7D1D7A2B21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
AppUpdatesURL={#AppURL}/releases
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=certumsigner-winnt-x64-setup
SetupIconFile={#RepoRoot}\client\res\app.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "{#AppExeName}"; Flags: ignoreversion
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall; Check: ShouldLaunchApp

[Code]
function ShouldLaunchApp(): Boolean;
begin
  Result := (not WizardSilent) or (ExpandConstant('{param:LAUNCHAPP|0}') = '1');
end;
