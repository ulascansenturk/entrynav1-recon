@echo off
REM --- self-elevate to Administrator ---
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
set DIAG=recon_diag.txt

echo ============ EntryNav recon run ============> "%DIAG%"
echo timestamp: %date% %time%>> "%DIAG%"
echo.>> "%DIAG%"

echo === Get-NetAdapter ===>> "%DIAG%"
powershell -NoProfile -Command "Get-NetAdapter | Sort-Object Status | Format-Table Name,Status,LinkSpeed,InterfaceDescription -Auto | Out-String -Width 400" >> "%DIAG%" 2>&1
echo.>> "%DIAG%"

echo === configure first UP wired adapter ===>> "%DIAG%"
powershell -NoProfile -Command "$a=Get-NetAdapter | ?{$_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Wi-?Fi|Wireless|802\.11|Bluetooth|Loopback|Virtual'} | select -First 1; if($a){ Set-NetIPInterface -InterfaceIndex $a.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue; Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ?{$_.IPAddress -like '169.254.*'} | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; try{ New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress 169.254.1.100 -PrefixLength 16 -ErrorAction Stop | Out-Null; 'OK set 169.254.1.100/16 on: '+$a.Name } catch { 'set note: '+$_.Exception.Message } } else { 'NO UP WIRED ADAPTER FOUND -> cable/dongle/ignition problem, not software' }" >> "%DIAG%" 2>&1
echo.>> "%DIAG%"

REM let the static address bind
timeout /t 3 >nul

echo === firewall allow rules (diagnostic) ===>> "%DIAG%"
netsh advfirewall firewall delete rule name="en2recon_udp" >nul 2>&1
netsh advfirewall firewall add rule name="en2recon_udp" dir=in action=allow protocol=UDP localport=6801,6811,13400 >> "%DIAG%" 2>&1
echo.>> "%DIAG%"

echo === broadcast ping + ARP sweep (find the gateway at L2) ===>> "%DIAG%"
ping -n 2 -w 300 169.254.255.255 >nul 2>&1
for /L %%i in (1,1,80) do @ping -n 1 -w 60 169.254.0.%%i >nul 2>&1
ping -n 1 -w 300 169.254.1.0 >nul 2>&1
echo.>> "%DIAG%"
echo === arp -a ===>> "%DIAG%"
arp -a >> "%DIAG%" 2>&1
echo.>> "%DIAG%"

echo === ipconfig ===>> "%DIAG%"
ipconfig >> "%DIAG%" 2>&1
echo.>> "%DIAG%"

echo === recon script ===>> "%DIAG%"
python en2_recon.py >> "%DIAG%" 2>&1
echo.>> "%DIAG%"

echo === arp -a (after) ===>> "%DIAG%"
arp -a >> "%DIAG%" 2>&1
echo.>> "%DIAG%"
echo ============ DONE ============>> "%DIAG%"
timeout /t 3 >nul
