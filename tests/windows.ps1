# Runs two engines on this Windows PC. One uses a real Wintun adapter, the other
# answers pings and UDP by itself, so every packet really crosses the adapter and
# the encrypted tunnel. Needs administrator rights.
$ErrorActionPreference = "Stop"; $root = Split-Path $PSScriptRoot; $cli = "$root\target\release\warlink-cli.exe"; $srv = "$root\target\release\warlink-server.exe"
$env:WARLINK_WINTUN = "$root\desktop\src-tauri\resources\wintun.dll"; $t = New-Item -ItemType Directory "$env:TEMP\wl$(Get-Random)"; $script:bad = 0
function Check($name, $ok, $note) { if ($ok) { "PASS $name  [$note]" } else { "FAIL $name  [$note]"; $script:bad++ } }
function Wait-For($f, $s = 20) { $z = Get-Date; while (((Get-Date) - $z).TotalSeconds -lt $s) { if (& $f) { return $true }; Start-Sleep -Milliseconds 200 }; $false }
"Windows: $((Get-CimInstance Win32_OperatingSystem).Caption) build $([Environment]::OSVersion.Version.Build)"
"Driver signature: $((Get-AuthenticodeSignature $env:WARLINK_WINTUN).Status), $((Get-AuthenticodeSignature $env:WARLINK_WINTUN).SignerCertificate.Subject)"
$sk, $pk = (& $cli signkey) -split " "; $env:WARLINK_TICKET_PUBLIC_KEY = $pk; $s = Start-Process $srv -PassThru -NoNewWindow -RedirectStandardOutput "$t\srv.log"; Start-Sleep 1
$a = (& $cli device) -split " "; $b = (& $cli device) -split " "
& $cli ticket $sk WL-TEST-0001 devA PC-A 10.87.5.1 $a[1] 3600 | Set-Content -NoNewline "$t\a.ticket"; & $cli ticket $sk WL-TEST-0001 devB PC-B 10.87.5.2 $b[1] 3600 | Set-Content -NoNewline "$t\b.ticket"
function Up($n, $k, $ad) { Start-Process $cli -PassThru -NoNewWindow -ArgumentList "up", "$t\$n.ticket", "ws://127.0.0.1:41821/ws", $pk, $k, $ad, "$t\$n.json" -RedirectStandardError "$t\$n.log" }
function St($n) { try { Get-Content "$t\$n.json" -Raw | ConvertFrom-Json } catch { $null } }
$p2 = Up "b" $b[0] "echo"; $p1 = Up "a" $a[0] "WARLINK"
$ok = Wait-For { (Get-NetAdapter -Name WARLINK -ErrorAction SilentlyContinue).Status -eq "Up" }; Check "virtual network adapter is created" $ok "$((Get-NetAdapter -Name WARLINK -ErrorAction SilentlyContinue).InterfaceDescription)"
$ok = Wait-For { (Get-NetIPAddress -InterfaceAlias WARLINK -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress -eq "10.87.5.1" }; Check "virtual IP is assigned" $ok (Get-NetIPInterface -InterfaceAlias WARLINK -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "metric $($_.InterfaceMetric), MTU $($_.NlMtu)" })
$ok = Wait-For { (St "a").peers[0].state -eq "connected" }; Check "encrypted tunnel is established" $ok (St "a").peers[0].path
Start-Sleep 2; $r = ping.exe -n 20 -w 1000 10.87.5.2 | Out-String; $got = ([regex]::Matches($r, "TTL=")).Count; Check "ping through the adapter" ($got -ge 19) "$got of 20"
function Udp($to) { $u = [Net.Sockets.UdpClient]::new(0); $u.EnableBroadcast = $true; $u.Client.ReceiveTimeout = 2000; $n = 0; 1..20 | ForEach-Object { $m = [Text.Encoding]::ASCII.GetBytes("getinfo $_"); [void]$u.Send($m, $m.Length, $to, 28960); $e = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0); try { $x = $u.Receive([ref]$e); if ($e.Address.ToString() -eq "10.87.5.2") { $n++ } } catch { } }; $u.Close(); $n }
netsh advfirewall firewall add rule name=wltest dir=in action=allow protocol=UDP remoteip=10.87.0.0/16 | Out-Null
$n = Udp "10.87.5.2"; Check "game UDP traffic, there and back" ($n -ge 19) "$n of 20"; $n = Udp "255.255.255.255"; Check "LAN server search (broadcast) reaches the peer" ($n -ge 19) "$n of 20"
Stop-Process $s; Start-Sleep 8; $r = ping.exe -n 5 -w 1000 10.87.5.2 | Out-String; $got = ([regex]::Matches($r, "TTL=")).Count; Check "tunnel survives losing the server" ($got -ge 4) "$got of 5"
$s = Start-Process $srv -PassThru -NoNewWindow -RedirectStandardOutput "$t\srv2.log"; $ok = Wait-For { (St "a").server_online } 40; Check "returns to the server by itself" $ok ""
Stop-Process $p1, $p2, $s; $ok = Wait-For { -not (Get-NetAdapter -Name WARLINK -ErrorAction SilentlyContinue) } 10; Check "adapter disappears when the app ends" $ok ""
if ($script:bad) { "--- log A"; Get-Content "$t\a.log" -Tail 40; "--- log B"; Get-Content "$t\b.log" -Tail 20; "--- status"; Get-Content "$t\a.json"; exit 1 }
