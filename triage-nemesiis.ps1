<#
  Triage de NemesIIS (CVE-2026-142748) para Windows Server 2012 / 2012 R2 (PowerShell 3.0+).
  Por defecto SOLO LEE: no borra ni modifica nada del sistema; escribe en la carpeta de salida.
  Ejecutar como Administrador:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\triage-nemesiis.ps1 -Salida E:\evidencia
  Opciones:
    -Desde 2026-12-08   fecha a partir de la cual se busca
    -DetenerIIS         al final, detiene y deshabilita IIS (contencion)
  Que no encuentre nada NO significa que el servidor este limpio.
#>
param(
    [string]$Salida = "$env:SystemDrive\TriageNemesIIS",
    [datetime]$Desde = '2026-12-08',
    [switch]$DetenerIIS
)

$ErrorActionPreference = 'Continue'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Error "Ejecutar como Administrador."; exit 1 }

$dir = Join-Path $Salida ("{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$dir = (Resolve-Path $dir).ProviderPath
$reporte = Join-Path $dir 'reporte.txt'
$script:hallazgos = New-Object System.Collections.ArrayList
$script:tiempo    = New-Object System.Collections.ArrayList
$script:aHashear  = @{}

function Escribir($t) { $t | Out-String -Width 300 | ForEach-Object { $_.TrimEnd() } | Add-Content $reporte -Encoding UTF8 }
function Alerta($t)   { [void]$script:hallazgos.Add($t); Write-Host "[!] $t" -ForegroundColor Red; Escribir "[!] $t" }
function Hito($fecha, $fuente, $detalle) {
    if ($fecha) { [void]$script:tiempo.Add((New-Object PSObject -Property @{ Fecha=([datetime]$fecha).ToString('yyyy-MM-dd HH:mm:ss'); Fuente=$fuente; Detalle=$detalle })) }
}
function Marcar($ruta, $motivo) {
    if (-not $ruta) { return }
    $r = [Environment]::ExpandEnvironmentVariables($ruta.Trim('"')) -replace '^\\\?\?\\', ''
    if (Test-Path -LiteralPath $r -PathType Leaf) { $script:aHashear[$r] = $motivo }
}
# Busca rutas de ejecutables dentro de una linea de comandos (omite binarios propios de Windows)
function MarcarRutas($texto, $motivo) {
    if (-not $texto) { return }
    $t = [Environment]::ExpandEnvironmentVariables($texto)
    $m = [regex]::Matches($t, '(?i)"([a-z]:\\[^"]+?\.(exe|dll|ps1|bat|cmd|vbs|js))"|([a-z]:\\[^\s"'';|<>]+\.(exe|dll|ps1|bat|cmd|vbs|js))')
    foreach ($x in $m) {
        $r = $x.Groups[1].Value; if (-not $r) { $r = $x.Groups[3].Value }
        if ($r -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\') { Marcar $r $motivo }
    }
}
function Seccion($nombre, [scriptblock]$codigo) {
    Write-Host "== $nombre" -ForegroundColor Cyan
    Escribir "`r`n==================== $nombre ===================="
    try { & $codigo } catch { Escribir "ERROR en la seccion: $_"; Write-Warning "$nombre : $_" }
}
function DatosEvento($e) {
    $h = @{}; $x = [xml]$e.ToXml()
    foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } }
    return $h
}

# ---- Indicadores publicados (Huntress, Field Effect y otros, al 12/12/2026). Cambian seguido.
$ips = @(
 '38.107.226.234','38.114.120.119','38.143.66.60','38.75.137.171','38.91.106.108','38.91.106.5',
 '38.91.107.112','38.99.82.151','23.166.88.6','23.166.88.28','23.166.88.129','23.166.88.228',
 '23.154.136.177','67.220.7.79','67.220.72.79','67.220.73.34','67.220.85.202','68.168.29.21',
 '68.168.29.23','68.164.5.119','169.197.142.15','203.55.81.2','149.104.111.71','179.43.175.22',
 '179.43.140.215','45.248.9.172','45.86.68.64','180.71.194.241')
$dominios = @('888317.xyz','f1push-eino.workers.dev','moneroocean.stream','filebin.net','sslip.io','nip.io')
$reCmd = 'NEMESIIS|3024601841|-nop -c \(pwd\)\.Path|-e(nc|ncodedcommand)? [A-Za-z0-9+/=]{40,}|DownloadString|DownloadFile|certutil.+(urlcache|decode)|GodPotato|--bypass'
$reRecon = 'whoami|\\net1?\.exe|net1? (user|group|localgroup)|nltest|quser|ipconfig|systeminfo|tasklist|mimikatz|procdump|psexec|wmic|schtasks|vssadmin|wbadmin|bcdedit|wevtutil|rclone'
$appcfg = "$env:windir\System32\inetsrv\config\applicationHost.config"

Seccion 'Sistema' {
    Escribir (Get-WmiObject Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime, InstallDate)
    Escribir ("Fecha del equipo: {0}  Zona: {1}" -f (Get-Date -Format o), [TimeZoneInfo]::Local.Id)
    Escribir (Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description, IPAddress)
    $s = Get-Service W3SVC -ErrorAction SilentlyContinue
    if ($s) { Escribir "W3SVC: $($s.Status)" } else { Escribir "W3SVC no instalado." }
}

Seccion 'Origen del ataque (logs de IIS)' {
    $carpetas = @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles\W3SVC1")
    if (Test-Path $appcfg) {
        [xml]$x = Get-Content $appcfg
        $x.SelectNodes('//logFile[@directory]') | ForEach-Object { $carpetas += [Environment]::ExpandEnvironmentVariables($_.directory) }
    }
    $q = [string][char]0x201D; $q2 = [string][char]0x201C; $ls = [string][char]0x2028
    $patron = "($q|$q2|$ls|%E2%80%(9C|9D|A8)|%u(201C|201D|2028)|WinSxS|aspnet_webadmin|Sub\+R\(__ctrl\)|#Const\+P=1|/\.\.\./|o_[a-z0-9]{6}\.txt)"
    $re = New-Object Text.RegularExpressions.Regex($patron, 'IgnoreCase')
    $logs = @($carpetas | Sort-Object -Unique | Where-Object { Test-Path $_ } | ForEach-Object {
        Get-ChildItem $_ -Recurse -Filter *.log -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Desde -and $_.Name -match '^(u_|nc|in|ex)' }
    } | Sort-Object FullName -Unique)
    Escribir "Logs revisados: $($logs.Count)"
    if (-not $logs) { Alerta "No hay logs de IIS desde $Desde (deshabilitados, en otra ruta o borrados)."; return }

    $copia = Join-Path $dir 'logs_iis'
    New-Item -ItemType Directory $copia -Force | Out-Null
    $atacantes = @{}
    $ips | ForEach-Object { $atacantes[$_] = 0 }
    # Pasada 1: detectar pedidos maliciosos e IPs. Pasada 2: todo lo que hicieron esas IPs.
    foreach ($pasada in 1,2) {
        $filas = New-Object System.Collections.ArrayList
        foreach ($l in $logs) {
            if ($pasada -eq 1) { Copy-Item $l.FullName (Join-Path $copia ($l.Directory.Name + '_' + $l.Name)) -ErrorAction SilentlyContinue }
            $campos = @()
            $fs = New-Object IO.FileStream($l.FullName, 'Open', 'Read', 'ReadWrite')
            $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
            while (($linea = $sr.ReadLine()) -ne $null) {
                if ($linea.StartsWith('#')) {
                    if ($linea.StartsWith('#Fields:')) { $campos = $linea.Substring(8).Trim().Split(' ') }
                    continue
                }
                $v = $linea.Split(' ')
                $iIp = [array]::IndexOf($campos, 'c-ip')
                $ip = $(if ($iIp -ge 0 -and $iIp -lt $v.Count) { $v[$iIp] })
                $malo = $re.IsMatch($linea)
                if ($pasada -eq 1) { $tomar = $malo -or ($ip -and $atacantes.ContainsKey($ip)) }
                else               { $tomar = $ip -and $atacantes.ContainsKey($ip) }
                if (-not $tomar) { continue }
                $h = @{}; for ($i = 0; $i -lt $campos.Count -and $i -lt $v.Count; $i++) { $h[$campos[$i]] = $v[$i] }
                if ($pasada -eq 1 -and $ip -and $ip -ne '127.0.0.1' -and $ip -ne '::1') { $atacantes[$ip] = 1 + [int]$atacantes[$ip] }
                $utc = "$($h['date']) $($h['time'])"
                $local = $null
                try { $local = [datetime]::SpecifyKind([datetime]$utc, 'Utc').ToLocalTime() } catch { }
                [void]$filas.Add((New-Object PSObject -Property @{
                    FechaUTC=$utc; FechaLocal=$local; IP=$ip; XForwardedFor=$h['X-Forwarded-For']; Metodo=$h['cs-method']
                    Recurso=$h['cs-uri-stem']; Query=$h['cs-uri-query']; Estado=$h['sc-status']; UserAgent=$h['cs(User-Agent)']
                    Sospechoso=$malo; Log=$l.FullName }))
            }
            $sr.Close()
        }
        # Las IPs publicadas que no aparecieron no cuentan
        @($atacantes.Keys) | Where-Object { $atacantes[$_] -eq 0 } | ForEach-Object { $atacantes.Remove($_) }
        if ($pasada -eq 2 -and $filas.Count) {
            $filas | Sort-Object FechaUTC | Select-Object FechaUTC,FechaLocal,IP,XForwardedFor,Metodo,Recurso,Query,Estado,UserAgent,Sospechoso,Log |
                Export-Csv (Join-Path $dir 'origen_pedidos_atacante.csv') -NoTypeInformation -Encoding UTF8
            $resumen = $filas | Group-Object IP | ForEach-Object {
                $o = $_.Group | Sort-Object FechaUTC
                New-Object PSObject -Property @{ IP=$_.Name; Pedidos=$_.Count; Maliciosos=@($o | Where-Object {$_.Sospechoso}).Count
                    Primero=@($o)[0].FechaLocal; Ultimo=@($o)[-1].FechaLocal; IPPublicada=($ips -contains $_.Name) }
            } | Sort-Object Primero
            $resumen | Select-Object IP,IPPublicada,Pedidos,Maliciosos,Primero,Ultimo |
                Export-Csv (Join-Path $dir 'origen_ips.csv') -NoTypeInformation -Encoding UTF8
            Escribir ($resumen | Format-Table IP,IPPublicada,Pedidos,Maliciosos,Primero,Ultimo -AutoSize)
            $resumen | ForEach-Object { Alerta "Origen probable: $($_.IP) - $($_.Pedidos) pedidos, primero $($_.Primero)" }
            $filas | Where-Object { $_.Sospechoso } | Select-Object -First 5000 | ForEach-Object {
                Hito $_.FechaLocal 'IIS' "$($_.IP) $($_.Metodo) $($_.Recurso) -> $($_.Estado)"
            }
        }
    }
}

Seccion 'Que ejecuto: codigo compilado y salidas de comandos' {
    $ev = Join-Path $dir 'codigo_y_salidas'
    New-Item -ItemType Directory $ev -Force | Out-Null
    $n = 0
    Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Recurse -Force -ErrorAction SilentlyContinue |
        Where-Object { -not $_.PSIsContainer -and $_.CreationTime -ge $Desde -and $_.Extension -match '^\.(cs|vb|out|cmdline)$' } |
        ForEach-Object {
            $n++
            Copy-Item -LiteralPath $_.FullName (Join-Path $ev ("asp{0}_{1}.txt" -f $n, $_.Name))
            if (Select-String -LiteralPath $_.FullName -Quiet -Pattern '__ctrl|#Const|Process\.Start|ProcessStartInfo|WScript\.Shell|FromBase64String|NEMESIIS') {
                Alerta "Codigo compilado sospechoso: $($_.FullName)"; Hito $_.CreationTime 'ASP.NET' $_.FullName
            }
        }
    Get-ChildItem "$env:windir\Temp" -Force -Filter 'o_*.txt' -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName $ev
        Alerta "Salida de comandos del atacante: $($_.FullName)"; Hito $_.CreationTime 'Salida' $_.FullName
    }
}

Seccion 'Que ejecuto: eventos de procesos y PowerShell' {
    $p = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$Desde} -MaxEvents 30000 -ErrorAction SilentlyContinue | ForEach-Object {
        $d = DatosEvento $_
        New-Object PSObject -Property @{ Fecha=$_.TimeCreated; Usuario=$d['SubjectUserName']; Proceso=$d['NewProcessName']
            PID=$d['NewProcessId']; PIDPadre=$d['ProcessId']; Padre=$d['ParentProcessName']; Linea=$d['CommandLine'] }
    })
    if ($p) {
        $p | Sort-Object Fecha | Select-Object Fecha,Usuario,Proceso,PID,PIDPadre,Padre,Linea |
            Export-Csv (Join-Path $dir 'ejecuciones.csv') -NoTypeInformation -Encoding UTF8
        $p | Where-Object { "$($_.Proceso) $($_.Linea)" -match "$reCmd|$reRecon|\\Temp\\|\\ProgramData\\|\\Users\\Public\\" -or $_.Usuario -match '\$$' -and $_.Padre -match 'w3wp' } |
            ForEach-Object { Hito $_.Fecha 'Proceso' "$($_.Usuario): $($_.Proceso) $($_.Linea)"; MarcarRutas "$($_.Proceso) $($_.Linea)" 'ejecutado (4688)' }
    } else { Alerta "Sin eventos 4688 (auditoria de procesos desactivada): el historial de ejecucion sera parcial." }

    $ps = @(Get-WinEvent -FilterHashtable @{LogName='Windows PowerShell'; Id=400; StartTime=$Desde} -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Message -match '(?m)HostApplication=(.*)$') { New-Object PSObject -Property @{ Fecha=$_.TimeCreated; Linea=$matches[1].Trim() } }
    })
    $ps | Sort-Object Fecha | Select-Object Fecha,Linea | Export-Csv (Join-Path $dir 'powershell.csv') -NoTypeInformation -Encoding UTF8
    $ps | Where-Object { $_.Linea -notmatch 'triage-nemesiis' } | ForEach-Object {
        Hito $_.Fecha 'PowerShell' $_.Linea
        if ($_.Linea -match $reCmd) { Alerta "PowerShell sospechoso ($($_.Fecha)): $($_.Linea)" }
        MarcarRutas $_.Linea 'PowerShell'
    }
}

Seccion 'Procesos activos' {
    $procs = Get-WmiObject Win32_Process
    $porId = @{}; $procs | ForEach-Object { $porId[[int]$_.ProcessId] = $_ }
    $lista = $procs | ForEach-Object {
        $padre = $porId[[int]$_.ParentProcessId]
        New-Object PSObject -Property @{ PID=$_.ProcessId; Nombre=$_.Name; Padre=$(if($padre){$padre.Name}); Ruta=$_.ExecutablePath; Linea=$_.CommandLine }
    }
    $lista | Select-Object PID,Nombre,Padre,Ruta,Linea | Export-Csv (Join-Path $dir 'procesos.csv') -NoTypeInformation -Encoding UTF8
    foreach ($p in $lista) {
        if ($p.PID -eq $PID) { continue }
        $motivo = $null
        if ($p.Padre -eq 'w3wp.exe' -and $p.Nombre -match '^(cmd|powershell|whoami|net1?|certutil|cscript|wscript|python|pythonw|mshta|rundll32)\.exe$') { $motivo = 'hijo de w3wp.exe' }
        elseif ($p.Ruta -match '\\(Temp|ProgramData|Users\\Public)\\') { $motivo = 'ejecuta desde carpeta inusual' }
        elseif ($p.Nombre -eq 'svchost.exe' -and $p.Ruta -and $p.Ruta -notmatch '\\Windows\\(System32|SysWOW64)\\') { $motivo = 'svchost falso' }
        elseif ($p.Linea -match $reCmd) { $motivo = 'linea de comandos sospechosa' }
        if ($motivo) {
            Alerta "Proceso $($p.Nombre) PID $($p.PID) ($motivo): $($p.Linea)"
            Marcar $p.Ruta "proceso activo: $motivo"; MarcarRutas $p.Linea "proceso activo: $motivo"
        }
    }
}

Seccion 'Movimientos: red' {
    $conn = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Established' -or $_.State -eq 'Listen' } |
        Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
            @{n='Proceso';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}
    $conn | Export-Csv (Join-Path $dir 'conexiones.csv') -NoTypeInformation -Encoding UTF8
    $conn | Where-Object { $ips -contains $_.RemoteAddress } | ForEach-Object { Alerta "Conexion ACTIVA a IP maliciosa $($_.RemoteAddress):$($_.RemotePort) ($($_.Proceso))" }
    Escribir "Conexiones salientes hacia puertos de administracion (22,135,445,3389,5985,5986):"
    Escribir ($conn | Where-Object { $_.State -eq 'Established' -and (22,135,445,3389,5985,5986) -contains $_.RemotePort } | Format-Table -AutoSize)
    $dns = ipconfig /displaydns
    $dns | Set-Content (Join-Path $dir 'dns_cache.txt')
    foreach ($d in $dominios) { if ($dns -match [regex]::Escape($d)) { Alerta "Dominio en cache DNS: $d" } }
}

Seccion 'Movimientos: inicios de sesion' {
    # 4624 entrada, 4625 fallo, 4648 uso de credenciales hacia otro equipo (movimiento lateral)
    $m = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4648; StartTime=$Desde} -MaxEvents 50000 -ErrorAction SilentlyContinue | ForEach-Object {
        $d = DatosEvento $_
        $remoto = $d['IpAddress'] -and $d['IpAddress'] -notmatch '^(-|::1|127\.)'
        $sale = $_.Id -eq 4648 -and $d['TargetServerName'] -and $d['TargetServerName'] -ne 'localhost'
        if (($_.Id -ne 4648 -and $remoto -and (3,10) -contains [int]$d['LogonType']) -or $sale) {
            New-Object PSObject -Property @{ Fecha=$_.TimeCreated; Evento=$_.Id; Usuario=$d['TargetUserName']; Tipo=$d['LogonType']
                IPOrigen=$d['IpAddress']; Destino=$d['TargetServerName']; Proceso=$d['ProcessName'] }
        }
    })
    $m | Sort-Object Fecha | Select-Object Fecha,Evento,Usuario,Tipo,IPOrigen,Destino,Proceso |
        Export-Csv (Join-Path $dir 'movimientos.csv') -NoTypeInformation -Encoding UTF8
    $m | Where-Object { $_.Evento -ne 4625 -and ($_.Evento -eq 4648 -or $_.Tipo -eq '10') } | Select-Object -First 3000 | ForEach-Object {
        Hito $_.Fecha "Sesion $($_.Evento)" "$($_.Usuario) origen=$($_.IPOrigen) destino=$($_.Destino) tipo=$($_.Tipo)"
    }
    $m | Where-Object { $_.Evento -eq 4624 -and $_.IPOrigen -and $_.IPOrigen -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)' } |
        Group-Object IPOrigen, Usuario | ForEach-Object { Alerta "Inicio de sesion desde IP publica: $($_.Name) ($($_.Count) veces)" }
    # RDP saliente desde este servidor
    Escribir (Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-RDPClient/Operational'; Id=1024; StartTime=$Desde} -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Message | Format-List)
}

Seccion 'Persistencia: cuentas' {
    $g = Get-WmiObject Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'"
    if ($g) {
        $grupo = [ADSI]"WinNT://$env:COMPUTERNAME/$($g.Name),group"
        $grupo.psbase.Invoke('Members') | ForEach-Object {
            $ruta = $_.GetType().InvokeMember('ADsPath','GetProperty',$null,$_,$null)
            Escribir "Admin: $ruta"
            if ($ruta -match '\$$') { Alerta "Cuenta terminada en signo pesos en Administradores (posible cuenta oculta): $ruta" }
        }
    } else { Escribir "Sin grupo local (es un DC?). Revisar Domain Admins en AD." }
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (Test-Path $k) { Alerta "Hay cuentas ocultas de la pantalla de inicio: $((Get-Item $k).Property -join ', ')" }
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4728,4732,4698,1102; StartTime=$Desde} -ErrorAction SilentlyContinue | ForEach-Object {
        $t = "$($_.Id): $(($_.Message -split "`n")[0])"
        Hito $_.TimeCreated 'Seguridad' $t; Alerta "Evento $($_.TimeCreated) $t"
    }
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045,104; StartTime=$Desde} -ErrorAction SilentlyContinue | ForEach-Object {
        $t = "$($_.Id): $($_.Message -replace '\s+', ' ')"
        Hito $_.TimeCreated 'Sistema' $t; Alerta "Evento $($_.TimeCreated) $t"
        MarcarRutas $_.Message 'servicio instalado'
    }
}

Seccion 'Persistencia: tareas, servicios, Run y WMI' {
    $t = Get-ScheduledTask | ForEach-Object {
        New-Object PSObject -Property @{ Ruta=$_.TaskPath; Nombre=$_.TaskName; Usuario=$_.Principal.UserId
            Accion=(($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ') }
    }
    $t | Export-Csv (Join-Path $dir 'tareas.csv') -NoTypeInformation -Encoding UTF8
    foreach ($x in $t) {
        if ($x.Nombre -match '^(npp_\d+|MicrosoftEdgeUpdateTask[0-9a-f]{4}|WinComponent|WinUpdate|WinWatchdog)$' -or
            $x.Ruta -match 'DeviceHealth' -or $x.Accion -match "$reCmd|\\Temp\\|\\ProgramData\\|\\Users\\Public\\") {
            Alerta "Tarea sospechosa $($x.Ruta)$($x.Nombre): $($x.Accion)"; MarcarRutas $x.Accion 'tarea programada'
        }
    }
    $svc = Get-WmiObject Win32_Service | Select-Object Name, State, StartMode, StartName, PathName
    $svc | Export-Csv (Join-Path $dir 'servicios.csv') -NoTypeInformation -Encoding UTF8
    $svc | Where-Object { $_.PathName -match "\\Temp\\|\\ProgramData\\|\\Users\\|$reCmd" } | ForEach-Object {
        Alerta "Servicio a revisar $($_.Name): $($_.PathName)"; MarcarRutas $_.PathName 'servicio' }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run') {
        if (Test-Path $k) { $v = Get-ItemProperty $k; Escribir $k; Escribir $v
            $v.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { MarcarRutas "$($_.Value)" 'clave Run' } }
    }
    foreach ($c in '__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer') {
        $o = Get-WmiObject -Namespace root\subscription -Class $c -ErrorAction SilentlyContinue
        if ($o) {
            Escribir "--- $c"; Escribir ($o | Format-List Name, Query, CommandLineTemplate, ScriptText)
            if ($c -match 'Consumer$') {
                Alerta "Persistencia WMI posible: $c ($(($o | ForEach-Object {$_.Name}) -join ', '))"
                $o | ForEach-Object { MarcarRutas $_.CommandLineTemplate 'consumidor WMI' }
            }
        }
    }
}

Seccion 'Archivos' {
    $raices = @("$env:SystemDrive\inetpub\wwwroot")
    if (Test-Path $appcfg) {
        [xml]$x = Get-Content $appcfg
        $x.SelectNodes('//virtualDirectory') | ForEach-Object { $raices += [Environment]::ExpandEnvironmentVariables($_.physicalPath) }
    }
    foreach ($r in ($raices | Sort-Object -Unique | Where-Object { Test-Path $_ })) {
        Escribir "Sitio: $r"
        Get-ChildItem $r -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
            $motivo = $null
            if ($_.Name -match '^(default_jsbg\.ashx|w[0-9a-f]{8}\.aspx|zz_probe\.txt)$') { $motivo = 'web shell / artefacto conocido' }
            elseif (($_.LastWriteTime -ge $Desde -or $_.CreationTime -ge $Desde) -and $_.Extension -match '^\.(aspx|ashx|asmx|asax|asp|cshtml|config|dll|exe|ps1|php)$') { $motivo = 'nuevo o modificado en el sitio' }
            if ($motivo) { Alerta "$motivo : $($_.FullName)"; Marcar $_.FullName $motivo; Hito $_.CreationTime 'Archivo' "$motivo $($_.FullName)" }
        }
    }
    foreach ($z in "$env:windir\Temp", $env:ProgramData, "$env:SystemDrive\Users") {
        Get-ChildItem $z -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
            $conocido = $_.Name -match '^(p\.ps1|gp\.exe|nm-helper\.exe|m15\.dll|install\.ps1|payload\.dat|FileEncryptor20\.dll|winsvc\.exe|v8agent\.exe|svchost\.exe.*)$'
            $binario = $_.CreationTime -ge $Desde -and $_.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|sys|b64)$'
            if ($conocido -or $binario) { Alerta "Archivo sospechoso: $($_.FullName) ($($_.CreationTime))"; Marcar $_.FullName 'archivo sospechoso'; Hito $_.CreationTime 'Archivo' $_.FullName }
        }
    }
}

Seccion 'Ransomware' {
    Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        $u = $_.DeviceID + '\'
        $r = Get-ChildItem $u -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'RECOVERY INFORMATION.txt' -or $_.Extension -eq '.rox' -or $_.Extension -eq '.sorry' } | Select-Object -First 20
        if ($r) { Alerta "Indicios de ransomware en $u"; Escribir ($r | Select-Object FullName, CreationTime) }
    }
}

Seccion 'Hashes para VirusTotal' {
    $sha = [Security.Cryptography.SHA256]::Create()
    $h = @($script:aHashear.Keys | ForEach-Object {
        try {
            $f = Get-Item -LiteralPath $_ -Force
            $s = [IO.File]::Open($_, 'Open', 'Read', 'ReadWrite')
            $v = [BitConverter]::ToString($sha.ComputeHash($s)).Replace('-','').ToLower(); $s.Close()
            New-Object PSObject -Property @{ SHA256=$v; Archivo=$_; Motivo=$script:aHashear[$_]; Creado=$f.CreationTime
                Firma=(Get-AuthenticodeSignature -LiteralPath $_).Status; VirusTotal="https://www.virustotal.com/gui/file/$v" }
        } catch { Escribir "No se pudo leer $_ : $($Error[0])" }
    })
    $h | Select-Object SHA256,Archivo,Motivo,Creado,Firma,VirusTotal | Export-Csv (Join-Path $dir 'hashes.csv') -NoTypeInformation -Encoding UTF8
    Escribir ($h | Format-List SHA256,Archivo,Motivo,Creado,Firma,VirusTotal)
    foreach ($x in $h) { Write-Host "$($x.SHA256)  $($x.Archivo)" -ForegroundColor Yellow }
}

Seccion 'Linea de tiempo y registros' {
    $script:tiempo | Sort-Object Fecha | Select-Object Fecha,Fuente,Detalle |
        Export-Csv (Join-Path $dir 'linea_de_tiempo.csv') -NoTypeInformation -Encoding UTF8
    foreach ($l in 'Security','System','Application','Windows PowerShell') {
        wevtutil epl "$l" (Join-Path $dir ($l.Replace(' ','_') + '.evtx'))
    }
}

if ($DetenerIIS) {
    Seccion 'Contencion: detener IIS' {
        foreach ($n in 'W3SVC','WAS') {
            Stop-Service $n -Force -ErrorAction SilentlyContinue
            Set-Service $n -StartupType Disabled -ErrorAction SilentlyContinue
            Escribir "$n : $((Get-Service $n -ErrorAction SilentlyContinue).Status)"
        }
    }
}

Seccion 'RESUMEN' {
    Escribir "Hallazgos: $($script:hallazgos.Count)"
    $script:hallazgos | ForEach-Object { Escribir " - $_" }
}
Write-Host "`nListo. Hallazgos: $($script:hallazgos.Count). Todo en $dir" -ForegroundColor Green
