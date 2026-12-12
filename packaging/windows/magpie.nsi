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
;
; Official Magpie handling: the official installer is built in a
; separate repo (yetone/magpie-releases), so its exact registry
; details are not known here. Detection is therefore generic: any
; uninstall entry whose DisplayName contains "Magpie" and whose
; Publisher does not contain "hubbyhh6523" (this fork) counts as an
; official install. Both registry views are scanned (SetRegView 64
; and 32, HKCU and HKLM) because this 32-bit installer would
; otherwise miss a 64-bit official install's HKLM/HKCU entry.
; Sequence when one is found: ask (interactive) -> back up the
; shared config folder %USERPROFILE%\.config\magpie to a timestamped
; sibling folder -> run the official uninstaller -> restore the
; config from the backup if the uninstaller deleted it. The backup
; folder is kept either way. If the backup fails, the official
; uninstall is skipped (never uninstall without a backup) and this
; install continues. Our own previous install is never treated as
; official, so fork upgrades behave as before.

Unicode True

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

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
; The entry's key name is its product code to winget: under "Magpie"
; winget took the entry for newdee.Magpie, an unrelated app declaring
; that code, so this fork's entry is named for the fork. The old name
; and the app's own ai.usemagpie.magpie entry are cleared on install
; (RemoveDuplicateEntries) so Installed apps lists magpie once.
!define UNINSTALL_KEY   "Software\Microsoft\Windows\CurrentVersion\Uninstall\hubbyhh6523.Magpie"
!define LEGACY_UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Magpie"
!define APP_UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ai.usemagpie.magpie"
!define UNINSTALL_ROOT  "Software\Microsoft\Windows\CurrentVersion\Uninstall"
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

; --- Official-install handling state ---------------------------------
Var OffCount          ; unattempted official candidates found by last scan
Var OffName           ; first candidate: DisplayName
Var OffPublisher      ; first candidate: Publisher
Var OffUninstall      ; first candidate: UninstallString
Var OffQuiet          ; first candidate: QuietUninstallString
Var OffLocation       ; first candidate: InstallLocation
Var OffWhere          ; first candidate: hive/view it was found in
Var OffCmd            ; command line built for the uninstaller
Var AttemptedList     ; "|cmd|cmd|" uninstall strings already attempted
Var WatchUninstall    ; uninstall string to watch for disappearance
Var WatchFound        ; 1 if WatchUninstall still registered after scan
Var ConfigDir
Var BackupDir
Var BackupMade
Var BackupFailed
Var RestoreHappened
; Scan scratch
Var ScanIdx
Var ScanKey
Var ScanName
Var ScanPublisher
Var ScanUninstall
Var ScanLocation
; Contains scratch
Var C_Hay
Var C_Needle
Var C_Result
Var C_Idx
Var C_LenH
Var C_LenN
Var C_Sub
Var C_Max
; Misc scratch
Var T_Day
Var T_Month
Var T_Year
Var T_DayName
Var T_Hour
Var T_Min
Var T_Sec
Var PadLen
Var LoopCount
Var WaitCount
Var ExecCode
Var JustAttempted
Var JustName
Var NeedRestore
Var SuffixCount

Function .onInit
  SetShellVarContext current
FunctionEnd

Function un.onInit
  SetShellVarContext current
FunctionEnd

; Contains: $C_Result = 1 if $C_Hay contains $C_Needle (case-sensitive;
; callers check the case variants they care about).
Function Contains
  StrCpy $C_Result 0
  StrLen $C_LenN $C_Needle
  ${If} $C_LenN == 0
    StrCpy $C_Result 1
    Return
  ${EndIf}
  StrLen $C_LenH $C_Hay
  IntOp $C_Max $C_LenH - $C_LenN
  ${If} $C_Max < 0
    Return
  ${EndIf}
  StrCpy $C_Idx 0
  ${Do}
    StrCpy $C_Sub $C_Hay $C_LenN $C_Idx
    ${If} $C_Sub S== $C_Needle
      StrCpy $C_Result 1
      Return
    ${EndIf}
    IntOp $C_Idx $C_Idx + 1
  ${LoopUntil} $C_Idx > $C_Max
FunctionEnd

; One hive of the official-install scan. Expanded by ScanOfficial for
; HKCU/HKLM in both registry views. Counts candidates that have not
; been attempted yet and captures the first one in the Off* vars.
!macro ScanHive ROOT WHERE SUFFIX
  StrCpy $ScanIdx 0
scan_loop_${SUFFIX}:
  EnumRegKey $ScanKey ${ROOT} "${UNINSTALL_ROOT}" $ScanIdx
  StrCmp $ScanKey "" scan_done_${SUFFIX}
  IntOp $ScanIdx $ScanIdx + 1
  ReadRegStr $ScanName ${ROOT} "${UNINSTALL_ROOT}\$ScanKey" "DisplayName"
  StrCpy $C_Hay $ScanName
  StrCpy $C_Needle "Magpie"
  Call Contains
  ${If} $C_Result == 0
    StrCpy $C_Needle "magpie"
    Call Contains
  ${EndIf}
  ${If} $C_Result == 0
    StrCpy $C_Needle "MAGPIE"
    Call Contains
  ${EndIf}
  ${If} $C_Result == 0
    Goto scan_loop_${SUFFIX}
  ${EndIf}
  ${If} $ScanKey S== "ai.usemagpie.magpie"
    ; The entry the app itself registers on every start
    ; (shortcut.Ensure, Publisher yetone): this fork's own install,
    ; not an official one. Offering to uninstall it opened our own
    ; uninstall window and killed our own process on every upgrade.
    Goto scan_loop_${SUFFIX}
  ${EndIf}
  ReadRegStr $ScanLocation ${ROOT} "${UNINSTALL_ROOT}\$ScanKey" "InstallLocation"
  StrCmp $ScanLocation $INSTDIR scan_loop_${SUFFIX}
  StrCmp $ScanLocation "$INSTDIR\" scan_loop_${SUFFIX}
  ReadRegStr $ScanPublisher ${ROOT} "${UNINSTALL_ROOT}\$ScanKey" "Publisher"
  StrCpy $C_Hay $ScanPublisher
  StrCpy $C_Needle "hubbyhh6523"
  Call Contains
  ${If} $C_Result == 1
    ; Our own fork build: never treat it as official.
    Goto scan_loop_${SUFFIX}
  ${EndIf}
  ReadRegStr $ScanUninstall ${ROOT} "${UNINSTALL_ROOT}\$ScanKey" "UninstallString"
  StrCpy $C_Hay $ScanUninstall
  StrCpy $C_Needle "uninstall --window"
  Call Contains
  ${If} $C_Result == 1
    ; The app's own uninstall window, however the entry is named.
    Goto scan_loop_${SUFFIX}
  ${EndIf}
  ${If} $ScanUninstall S== ""
    ; Nothing we can run; not actionable.
    Goto scan_loop_${SUFFIX}
  ${EndIf}
  ${If} $WatchUninstall S!= ""
  ${AndIf} $ScanUninstall S== $WatchUninstall
    StrCpy $WatchFound 1
  ${EndIf}
  StrCpy $C_Hay $AttemptedList
  StrCpy $C_Needle "|$ScanUninstall|"
  Call Contains
  ${If} $C_Result == 1
    Goto scan_loop_${SUFFIX}
  ${EndIf}
  IntOp $OffCount $OffCount + 1
  ${If} $OffCount == 1
    StrCpy $OffName $ScanName
    StrCpy $OffPublisher $ScanPublisher
    StrCpy $OffUninstall $ScanUninstall
    ReadRegStr $OffQuiet ${ROOT} "${UNINSTALL_ROOT}\$ScanKey" "QuietUninstallString"
    ReadRegStr $OffLocation ${ROOT} "${UNINSTALL_ROOT}\$ScanKey" "InstallLocation"
    StrCpy $OffWhere "${WHERE}"
  ${EndIf}
  Goto scan_loop_${SUFFIX}
scan_done_${SUFFIX}:
!macroend

; One hive of the duplicate-entry cleanup: the app's own entry
; (ai.usemagpie.magpie, UninstallString running magpie's uninstall
; window) and this installer's entry under its old name "Magpie"
; (UninstallString running this folder's Uninstall.exe) go, so the
; entry written below is the only one. Anything else under those
; names — a real official entry included — stays.
!macro RemoveDuplicatesHive ROOT SUFFIX
  ReadRegStr $ScanUninstall ${ROOT} "${APP_UNINSTALL_KEY}" "UninstallString"
  StrCpy $C_Hay $ScanUninstall
  StrCpy $C_Needle "uninstall --window"
  Call Contains
  ${If} $C_Result == 1
    DeleteRegKey ${ROOT} "${APP_UNINSTALL_KEY}"
  ${EndIf}
  ReadRegStr $ScanUninstall ${ROOT} "${LEGACY_UNINSTALL_KEY}" "UninstallString"
  StrCpy $C_Hay $ScanUninstall
  StrCpy $C_Needle "$INSTDIR\Uninstall.exe"
  Call Contains
  ${If} $C_Result == 1
    DeleteRegKey ${ROOT} "${LEGACY_UNINSTALL_KEY}"
  ${EndIf}
!macroend

Function RemoveDuplicateEntries
  ; The app is 64-bit and registers in the 64-bit view; this
  ; installer is 32-bit, so both views of both hives are checked.
  SetRegView 64
  !insertmacro RemoveDuplicatesHive HKCU 64cu
  !insertmacro RemoveDuplicatesHive HKLM 64lm
  SetRegView 32
  !insertmacro RemoveDuplicatesHive HKCU 32cu
  !insertmacro RemoveDuplicatesHive HKLM 32lm
  SetRegView 32
FunctionEnd

Function ScanOfficial
  StrCpy $OffCount 0
  StrCpy $OffName ""
  StrCpy $OffPublisher ""
  StrCpy $OffUninstall ""
  StrCpy $OffQuiet ""
  StrCpy $OffLocation ""
  StrCpy $OffWhere ""
  ; 64-bit view first: a 64-bit official installer registers there,
  ; invisible to this 32-bit installer without SetRegView.
  SetRegView 64
  !insertmacro ScanHive HKCU "HKCU (64-bit view)" 64cu
  !insertmacro ScanHive HKLM "HKLM (64-bit view)" 64lm
  SetRegView 32
  !insertmacro ScanHive HKCU "HKCU (32-bit view)" 32cu
  !insertmacro ScanHive HKLM "HKLM (32-bit view)" 32lm
  SetRegView 32
FunctionEnd

!macro Pad2 VAR
  StrLen $PadLen ${VAR}
  ${If} $PadLen == 1
    StrCpy ${VAR} "0${VAR}"
  ${EndIf}
!macroend

; Back up %USERPROFILE%\.config\magpie to a timestamped sibling
; folder. Sets $BackupMade / $BackupFailed. A failed backup must
; abort the official uninstall: its uninstaller deleted the config
; last time, so uninstalling without a backup is not an option.
Function BackupConfig
  StrCpy $ConfigDir "$PROFILE\.config\magpie"
  StrCpy $BackupMade 0
  StrCpy $BackupFailed 0
  StrCpy $BackupDir ""
  IfFileExists "$ConfigDir\*.*" config_exists
    DetailPrint "No config folder at $ConfigDir; nothing to back up."
    Return
  config_exists:
  ${GetTime} "" "L" $T_Day $T_Month $T_Year $T_DayName $T_Hour $T_Min $T_Sec
  !insertmacro Pad2 $T_Month
  !insertmacro Pad2 $T_Day
  !insertmacro Pad2 $T_Hour
  !insertmacro Pad2 $T_Min
  !insertmacro Pad2 $T_Sec
  StrCpy $BackupDir "$PROFILE\.config\magpie-backup-$T_Year$T_Month$T_Day-$T_Hour$T_Min$T_Sec"
  StrCpy $SuffixCount 1
  backup_name_loop:
  IfFileExists "$BackupDir\*.*" 0 backup_name_ok
  IntOp $SuffixCount $SuffixCount + 1
  ${If} $SuffixCount > 9
    Goto backup_name_ok
  ${EndIf}
  StrCpy $BackupDir "$PROFILE\.config\magpie-backup-$T_Year$T_Month$T_Day-$T_Hour$T_Min$T_Sec-$SuffixCount"
  Goto backup_name_loop
  backup_name_ok:
  ; If every suffix up to -9 was taken, CopyFiles merges into the
  ; existing folder, which is still a usable backup.
  DetailPrint "Backing up config $ConfigDir to $BackupDir ..."
  ClearErrors
  CreateDirectory "$BackupDir"
  IfErrors backup_fail
  ClearErrors
  ; CopyFiles with *.* copies the contents recursively (subfolders
  ; included) via the shell file operation.
  CopyFiles /SILENT "$ConfigDir\*.*" "$BackupDir"
  IfErrors backup_fail
  ; Verify the files that matter actually arrived.
  IfFileExists "$ConfigDir\providers.json" 0 check_settings
    IfFileExists "$BackupDir\providers.json" check_settings backup_fail
  check_settings:
  IfFileExists "$ConfigDir\settings.json" 0 backup_ok
    IfFileExists "$BackupDir\settings.json" backup_ok backup_fail
  backup_ok:
  StrCpy $BackupMade 1
  DetailPrint "Config backed up to $BackupDir"
  Return
  backup_fail:
  StrCpy $BackupFailed 1
  DetailPrint "ERROR: config backup to $BackupDir failed."
FunctionEnd

; After the official uninstall: if it deleted the config, copy the
; backup back. If the config survived, keep the backup folder as an
; extra safety copy and just say where it is.
Function RestoreConfigIfNeeded
  ${If} $BackupMade == 0
    Return
  ${EndIf}
  StrCpy $NeedRestore 0
  IfFileExists "$ConfigDir\*.*" config_dir_there
    StrCpy $NeedRestore 1
  config_dir_there:
  IfFileExists "$BackupDir\providers.json" 0 check_settings2
    IfFileExists "$ConfigDir\providers.json" check_settings2
      StrCpy $NeedRestore 1
  check_settings2:
  IfFileExists "$BackupDir\settings.json" 0 restore_decide
    IfFileExists "$ConfigDir\settings.json" restore_decide
      StrCpy $NeedRestore 1
  restore_decide:
  ${If} $NeedRestore == 0
    DetailPrint "Config folder survived the official uninstall; backup kept at $BackupDir"
    Return
  ${EndIf}
  DetailPrint "Config folder was removed by the official uninstaller; restoring from $BackupDir ..."
  ClearErrors
  CreateDirectory "$ConfigDir"
  ClearErrors
  CopyFiles /SILENT "$BackupDir\*.*" "$ConfigDir"
  IfErrors restore_fail
  IfFileExists "$BackupDir\providers.json" 0 restore_ok
    IfFileExists "$ConfigDir\providers.json" restore_ok restore_fail
  restore_ok:
  StrCpy $RestoreHappened 1
  DetailPrint "Config restored to $ConfigDir (backup kept at $BackupDir)"
  ${IfNot} ${Silent}
    MessageBox MB_OK|MB_ICONINFORMATION "The official uninstaller removed your Magpie config folder, so it was restored from the backup taken before uninstalling.$\r$\n$\r$\nBackup kept at:$\r$\n$BackupDir"
  ${EndIf}
  Return
  restore_fail:
  DetailPrint "ERROR: restoring config from $BackupDir failed."
  ${IfNot} ${Silent}
    MessageBox MB_OK|MB_ICONEXCLAMATION "Restoring your Magpie config from the backup failed. Your config is still in the backup folder:$\r$\n$\r$\n$BackupDir$\r$\n$\r$\nCopy its contents to $ConfigDir manually."
  ${EndIf}
FunctionEnd

; If the official magpie.exe is running its files are locked and its
; uninstaller may fail. Detect via a write-open test (append mode,
; nothing is written). Interactive: offer to close it. Silent: warn
; only, never kill without asking.
Function CheckRunningOfficial
  ${If} $OffLocation S== ""
    Return
  ${EndIf}
  IfFileExists "$OffLocation\magpie.exe" 0 not_running
  ClearErrors
  FileOpen $0 "$OffLocation\magpie.exe" a
  IfErrors locked
  FileClose $0
  not_running:
  Return
  locked:
  DetailPrint "Warning: $OffLocation\magpie.exe appears to be running (file locked)."
  ${If} ${Silent}
    Return
  ${EndIf}
  MessageBox MB_YESNO|MB_ICONQUESTION "Magpie appears to be running from the official installation folder:$\r$\n$OffLocation$\r$\n$\r$\nClose Magpie now so it can be uninstalled?" IDYES close_it
  Return
  close_it:
  DetailPrint "Closing Magpie ..."
  ExecWait 'taskkill /IM magpie.exe'
  Sleep 1500
  ClearErrors
  FileOpen $0 "$OffLocation\magpie.exe" a
  IfErrors still_locked
  FileClose $0
  Return
  still_locked:
  ExecWait 'taskkill /IM magpie.exe /F'
  Sleep 1000
FunctionEnd

; Build the uninstall command: QuietUninstallString wins. Otherwise
; the plain UninstallString; silent switches are appended only in
; silent mode and only when the uninstaller type is recognizable
; from its filename (Inno Setup: uninsNNN.exe; NSIS: Uninstall.exe).
; Interactive mode runs it as-is so the official UI (and any
; keep-config choice it offers) stays visible.
Function BuildUninstallCmd
  ${If} $OffQuiet S!= ""
    StrCpy $OffCmd $OffQuiet
    Return
  ${EndIf}
  StrCpy $OffCmd $OffUninstall
  ${IfNot} ${Silent}
    Return
  ${EndIf}
  StrCpy $C_Hay $OffUninstall
  StrCpy $C_Needle "unins"
  Call Contains
  ${If} $C_Result == 1
    StrCpy $OffCmd "$OffUninstall /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
    Return
  ${EndIf}
  StrCpy $C_Needle "Uninstall"
  Call Contains
  ${If} $C_Result == 0
    StrCpy $C_Needle "uninstall"
    Call Contains
  ${EndIf}
  ${If} $C_Result == 1
    StrCpy $OffCmd "$OffUninstall /S"
    Return
  ${EndIf}
  DetailPrint "Note: unrecognized official uninstaller type; running it as registered: $OffUninstall"
FunctionEnd

; An NSIS uninstaller copies itself to a temp folder and the process
; ExecWait launched exits before the uninstall really happens, so
; poll the registry until the entry disappears (max ~60s) before
; judging the result or restoring the config.
Function WaitCandidateGone
  StrCpy $WatchUninstall $JustAttempted
  StrCpy $WaitCount 0
  ${Do}
    StrCpy $WatchFound 0
    Call ScanOfficial
    ${If} $WatchFound == 0
      Goto wait_done
    ${EndIf}
    IntOp $WaitCount $WaitCount + 1
    ${If} $WaitCount > 60
      DetailPrint "Warning: official entry for $JustName is still registered after 60s; it may have been cancelled or is still running."
      Goto wait_done
    ${EndIf}
    Sleep 1000
  ${Loop}
  wait_done:
  StrCpy $WatchUninstall ""
FunctionEnd

Function HandleOfficial
  StrCpy $AttemptedList "|"
  StrCpy $WatchUninstall ""
  StrCpy $RestoreHappened 0
  Call ScanOfficial
  ${If} $OffCount == 0
    Return
  ${EndIf}
  DetailPrint "Found $OffCount official Magpie installation(s); first: $OffName ($OffPublisher) at $OffLocation [$OffWhere]"
  ${IfNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONQUESTION "An existing official Magpie installation was found:$\r$\n$\r$\n$OffName ($OffPublisher)$\r$\n$OffLocation$\r$\n$\r$\nUninstall it before installing this fork build? Your config folder (%USERPROFILE%\.config\magpie) will be backed up first and restored afterwards if the official uninstaller removes it.$\r$\n$\r$\nIf you choose No, both versions will stay installed; they share the same config folder and gateway port, so only one of them can run at a time." IDYES proceed
    DetailPrint "Keeping the official Magpie; both versions will coexist and share the config folder and gateway port."
    Return
  ${EndIf}
  proceed:
  Call BackupConfig
  ${If} $BackupFailed == 1
    DetailPrint "Skipping the official uninstall because the config backup failed."
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "Backing up your Magpie config folder failed, so the official Magpie was NOT uninstalled (its uninstaller is known to delete the config).$\r$\n$\r$\nThis fork build will still be installed; both versions will coexist and share the config folder and gateway port."
    ${EndIf}
    Return
  ${EndIf}
  ; Uninstall every candidate found. Rescan after each one: the
  ; registry list shifts as entries are removed, and attempted
  ; entries are skipped so a failed/cancelled uninstall cannot loop.
  StrCpy $LoopCount 0
  uninstall_loop:
  Call ScanOfficial
  ${If} $OffCount == 0
    Goto uninstall_done
  ${EndIf}
  IntOp $LoopCount $LoopCount + 1
  ${If} $LoopCount > 10
    DetailPrint "Warning: stopping after 10 official uninstall attempts."
    Goto uninstall_done
  ${EndIf}
  Call CheckRunningOfficial
  Call BuildUninstallCmd
  StrCpy $JustAttempted $OffUninstall
  StrCpy $JustName $OffName
  StrCpy $AttemptedList "$AttemptedList$OffUninstall|"
  DetailPrint "Uninstalling official Magpie: $OffName [$OffWhere] ..."
  DetailPrint "Running: $OffCmd"
  ClearErrors
  ExecWait '$OffCmd' $ExecCode
  IfErrors exec_failed
  DetailPrint "Official uninstaller exited with code $ExecCode."
  Goto wait_gone
  exec_failed:
  DetailPrint "ERROR: could not run the official uninstaller: $OffCmd"
  wait_gone:
  Call WaitCandidateGone
  Goto uninstall_loop
  uninstall_done:
  ; Anything official still registered (failed or cancelled)?
  StrCpy $AttemptedList "|"
  Call ScanOfficial
  ${If} $OffCount > 0
    DetailPrint "Warning: $OffCount official Magpie installation(s) still present; both versions will coexist and share the config folder and gateway port."
    ${IfNot} ${Silent}
      MessageBox MB_OK|MB_ICONEXCLAMATION "The official Magpie could not be fully uninstalled, so it is still installed alongside this fork build. They share the same config folder and gateway port, so only one of them can run at a time."
    ${EndIf}
  ${EndIf}
  Call RestoreConfigIfNeeded
FunctionEnd

Section "-Handle official Magpie" SecOfficial
  Call HandleOfficial
SectionEnd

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
  Call RemoveDuplicateEntries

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
  ; The duplicates RemoveDuplicateEntries clears on install, in case
  ; an older build wrote them after: only exact matches for this
  ; folder's own commands go.
  SetRegView 64
  ReadRegStr $0 HKCU "${APP_UNINSTALL_KEY}" "UninstallString"
  StrCmp $0 '"$INSTDIR\magpie.exe" uninstall --window' 0 +2
    DeleteRegKey HKCU "${APP_UNINSTALL_KEY}"
  ReadRegStr $0 HKCU "${LEGACY_UNINSTALL_KEY}" "UninstallString"
  StrCmp $0 '"$INSTDIR\Uninstall.exe"' 0 +2
    DeleteRegKey HKCU "${LEGACY_UNINSTALL_KEY}"
  SetRegView 32
  ReadRegStr $0 HKCU "${APP_UNINSTALL_KEY}" "UninstallString"
  StrCmp $0 '"$INSTDIR\magpie.exe" uninstall --window' 0 +2
    DeleteRegKey HKCU "${APP_UNINSTALL_KEY}"
  ReadRegStr $0 HKCU "${LEGACY_UNINSTALL_KEY}" "UninstallString"
  StrCmp $0 '"$INSTDIR\Uninstall.exe"' 0 +2
    DeleteRegKey HKCU "${LEGACY_UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\Magpie"
SectionEnd
