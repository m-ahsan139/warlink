; Lets the squad reach games on this PC, over the WARLINK adapter only.
!macro NSIS_HOOK_POSTINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="WARLINK"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="WARLINK" dir=in action=allow protocol=UDP program="$INSTDIR\warlink.exe" profile=any'
  nsExec::Exec 'netsh advfirewall firewall add rule name="WARLINK" dir=in action=allow localip=10.87.0.0/16 remoteip=10.87.0.0/16 profile=any'
!macroend
!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM warlink.exe'
!macroend
!macro NSIS_HOOK_POSTUNINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="WARLINK"'
!macroend
