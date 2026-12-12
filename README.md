# triage-nemesiis.ps1

Script de PowerShell para revisar si un Windows Server 2012 / 2012 R2 con IIS fue comprometido mediante **NemesIIS (CVE-2026-142748)**: desde dónde, qué se ejecutó, qué movimientos hubo y qué hashes validar.

> **Estado:** todavía no fue probado, ni siquiera se validó su sintaxis en PowerShell.

## Antes de ejecutar

1. **Sacá el servidor de la red.** No hay parche de Microsoft para Windows Server 2012 / 2012 R2.
2. No lo apagues ni lo reinicies: se pierde evidencia en memoria.
3. Verificá que tengas un backup desconectado.
4. Usá un disco externo para la salida.

## Requisitos

- Windows Server 2012 o 2012 R2
- PowerShell 3.0 o superior
- Consola abierta como Administrador

## Uso

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\triage-nemesiis.ps1 -Salida E:\evidencia
```

| Parámetro | Por defecto | Descripción |
|---|---|---|
| `-Salida` | `C:\TriageNemesIIS` | Carpeta donde se guarda la evidencia |
| `-Desde` | `2026-12-08` | Fecha a partir de la cual se buscan cambios y eventos |
| `-DetenerIIS` | desactivado | Al terminar, detiene y deshabilita IIS (los sitios quedan caídos) |

Sin `-DetenerIIS`, el script no borra ni modifica la configuración del servidor: lee y escribe en la carpeta de salida.

Para volver a habilitar IIS después de usar `-DetenerIIS`:

```powershell
Set-Service WAS -StartupType Manual
Set-Service W3SVC -StartupType Automatic
Start-Service W3SVC
```

## Resultados

Se crea una subcarpeta `EQUIPO_fecha_hora`. Algunos archivos aparecen solo si hay datos.

| Archivo | Contenido |
|---|---|
| `reporte.txt` | Alertas (`[!]`) y detalle. **Empezá por acá** |
| `linea_de_tiempo.csv` | Hechos relevantes en orden cronológico |
| `origen_ips.csv` | IPs sospechosas, cantidad de pedidos, primera y última vez |
| `origen_pedidos_atacante.csv` | Todos los pedidos web de esas IPs |
| `ejecuciones.csv` | Procesos creados (evento 4688) |
| `powershell.csv` | Líneas de comando de PowerShell |
| `codigo_y_salidas\` | Código compilado por ASP.NET y salidas de comandos |
| `procesos.csv` | Procesos activos al momento de la ejecución |
| `conexiones.csv`, `dns_cache.txt` | Conexiones de red y caché DNS |
| `movimientos.csv` | Inicios de sesión remotos y uso de credenciales hacia otros equipos |
| `tareas.csv`, `servicios.csv` | Tareas programadas y servicios |
| `hashes.csv` | SHA-256, firma digital y link a VirusTotal |
| `logs_iis\`, `*.evtx` | Copia de logs de IIS y eventos de Windows |

## Cómo validar en VirusTotal

Abrí `hashes.csv` y entrá al link de cada fila, o pegá el SHA-256 en el buscador de VirusTotal.

- Buscá el hash; no subas el archivo, porque puede contener datos sensibles.
- Que un hash no figure **no** significa que el archivo sea limpio.

## Limitaciones

- **No encontrar nada no descarta un compromiso.** El atacante puede haber borrado rastros.
- Los indicadores (IPs, dominios, nombres de archivos) son los publicados al 12/12/2026 y cambian seguido.
- Sin auditoría de creación de procesos, el historial de comandos queda incompleto.
- Detrás de un proxy o balanceador, la IP de origen puede ser la del intermediario.
- Puede haber falsos positivos, por ejemplo un deploy legítimo posterior a `-Desde`.

## Si se confirma el compromiso

1. Reconstruir el servidor en una versión de Windows con soporte.
2. Cambiar desde un equipo limpio las contraseñas de administradores, cuentas de servicio y bases de datos.
3. Generar `machineKey` nuevas para las aplicaciones.
4. Revisar el resto de los equipos y el controlador de dominio.

## Cuidado con la evidencia

La carpeta de salida puede contener IPs, usuarios, líneas de comando y hasta credenciales. Guardala con acceso restringido y no la publiques.
