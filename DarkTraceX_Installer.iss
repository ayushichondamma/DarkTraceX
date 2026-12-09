#define MyAppName "DarkTrace X"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Ayushi Chondamma"
#define MyAppExeName "DarkTraceX.exe"

[Setup]
AppId={{15D98997-8C8D-46BD-ABC5-4D90D339243E}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\DarkTrace X
UninstallDisplayIcon={app}\DarkTraceX.exe
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
OutputDir=C:\Users\Ayushi Chondamma\Desktop\DarkTracex\InstallerOutput
OutputBaseFilename=DarkTraceX_Setup
SolidCompression=yes
WizardStyle=modern dark

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "C:\Users\Ayushi Chondamma\Desktop\DarkTracex\dist\DarkTraceX\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: ".env"

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch DarkTrace X"; Flags: nowait postinstall skipifsilent
