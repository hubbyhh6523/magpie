; Magpie (fork build) Windows installer.
; Per-user install, no admin rights needed.
; Built by CI (.github/workflows/release-fork.yml) with NSIS 3.09+.
; Payload filenames are ASCII only (NSIS 3.09 on Linux segfaults on
; non-ASCII File names). CreateShortCut showmode uses the SW_* names;
; numeric values are rejected.
;
; Defines the workflow passes in:
;   APP_VERSION       numeric x.y.z, from the tag / git describe
;   MAGPIE_EXE        path to the built magpie-windows-amd64.exe
;   ESTIMATED_SIZE_KB installed size for Add/Remove Programs
; The defaults below make a local build work from a checkout where
; dist/magpie-windows-amd64.exe already exists:
;   makensis -DAPP_VERSION=0.1.5861 packaging/windows/magpie.nsi
; (makensis runs in the script's folder, so the relative defaults
; resolve against packaging/windows/.)

Unicode True

!include "MUI2.nsh"

!define APP_NAME        "Magpie"
!ifndef APP_VERSION
  !define APP_VERSION   "0.0.0"
!endif
!define APP_PUBLISHER   "hubbyhh6523 (fork of yetone/magpie)"
!ifndef MAGPIE_EXE
  !define MAGPIE_EXE    "../../dist/magpie-windows-amd64.exe"
!endif
!ifndef MAGPIE_ICON
  !define MAGPIE_ICON   "../../internal/gui/icon-windows.ico"
!endif
!ifndef ESTIMATED_SIZE_KB
  !define ESTIMATED_SIZE_KB 102870
!endif
!define UNINSTALL_KEY   "Software\Microsoft\Windows\CurrentVersion\Uninstall\Magpie"
!define RUN_KEY         "Software\Microsoft\Windows\CurrentVersion\Run"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "Magpie-Setup-v${APP_VERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\Magpie"
InstallDirRegKey HKCU "Software\Magpie" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "${APP_NAME} v${APP_VERSION} (fork build)"

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME} Setup"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 yetone (MIT License)"

!define MUI_ICON "${MAGPIE_ICON}"
!define MUI_UNICON "${MAGPIE_ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\magpie.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Run Magpie"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  SetShellVarContext current
FunctionEnd

Function un.onInit
  SetShellVarContext current
FunctionEnd

Section "Magpie (required)" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  File /oname=magpie.exe "${MAGPIE_EXE}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Shortcuts (current user: desktop + Start menu)
  CreateShortCut "$DESKTOP\Magpie.lnk" "$INSTDIR\magpie.exe" "" "$INSTDIR\magpie.exe" 0 SW_SHOWNORMAL
  CreateDirectory "$SMPROGRAMS\Magpie"
  CreateShortCut "$SMPROGRAMS\Magpie\Magpie.lnk" "$INSTDIR\magpie.exe" "" "$INSTDIR\magpie.exe" 0 SW_SHOWNORMAL
  CreateShortCut "$SMPROGRAMS\Magpie\Uninstall Magpie.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0 SW_SHOWNORMAL

  ; Remember the install folder for upgrades
  WriteRegStr HKCU "Software\Magpie" "InstallDir" "$INSTDIR"

  ; Add/Remove Programs entry
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\magpie.exe,0"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" ${ESTIMATED_SIZE_KB}

  ; Clear any previous auto-start entry; the optional section below
  ; re-adds it when left checked, so unchecking it really disables it.
  DeleteRegValue HKCU "${RUN_KEY}" "Magpie"
SectionEnd

Section "Start Magpie at logon" SecAutoStart
  WriteRegStr HKCU "${RUN_KEY}" "Magpie" '"$INSTDIR\magpie.exe"'
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "The Magpie desktop app (required)."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutoStart} "Start Magpie automatically when you log on."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  ; Program files. magpie.com is the console launcher Magpie writes
  ; beside itself at runtime, so remove that too.
  Delete "$INSTDIR\magpie.exe"
  Delete "$INSTDIR\magpie.com"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  ; Shortcuts
  Delete "$DESKTOP\Magpie.lnk"
  Delete "$SMPROGRAMS\Magpie\Magpie.lnk"
  Delete "$SMPROGRAMS\Magpie\Uninstall Magpie.lnk"
  RMDir "$SMPROGRAMS\Magpie"

  ; Registry: auto-start, Add/Remove Programs entry, install folder.
  ; User config lives outside the install folder and is left untouched.
  DeleteRegValue HKCU "${RUN_KEY}" "Magpie"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\Magpie"
SectionEnd
