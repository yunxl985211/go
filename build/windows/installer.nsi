; Shadowless NSIS Installer Script
; 用于生成 Windows 平台安装包(Shadowless-Setup.exe)

Unicode true

Name "Shadowless"
OutFile "Shadowless-Setup.exe"

InstallDir "$PROGRAMFILES\Shadowless"

Page directory
Page instfiles

Section "Shadowless"
  SetOutPath "$INSTDIR"
  ; File "shadowless.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Shadowless.lnk" "$INSTDIR\shadowless.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$SMPROGRAMS\Shadowless.lnk"
  RMDir "$INSTDIR"
SectionEnd
