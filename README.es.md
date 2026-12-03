# pesping v1.3.0rc1

**Versión de evaluación local. No está publicada en GitHub ni en PyPI.**

Herramienta de diagnóstico para ingenieros de redes: ping concurrente, monitoreo de disponibilidad, traceroute ICMP nativo IPv4, tablas sencillas con `tabulate`, reportes JSON y Excel.

## Instalación desde la carpeta del proyecto

```powershell
py -m pip install -e ".[excel]"
pesping --help
```

## Argumentos principales

| Corto | Largo | Función |
| --- | --- | --- |
| `-h` | `--host` | Una IP o hostname; la ayuda queda como `--help` |
| `-hf` | `--hostfile` | Archivo de equipos o IPs |
| `-t` | `--traceroute` | Traceroute ICMP IPv4 nativo |
| `-s` | `--subnet` | Red CIDR |
| `-r` | `--range` | Rango de direcciones |
| `-a` | `--all` | Estadísticas detalladas |

Se conservan `-sf`, `-c` (4 paquetes por destino de forma predeterminada), `--monitor`, `--timeout`, `--workers`, `--show`, `--json`, `--excel`, `--exclude` y otras opciones existentes.

## Ejemplos

```powershell
pesping -h 192.0.2.10
pesping -hf hosts.txt
pesping -hf hosts.txt -a
pesping -hf hosts.txt -c 100 -a
pesping -r 192.0.2.100-200
pesping -s 198.51.100.0/26
pesping -h 192.0.2.50 -t
pesping -hf hosts.txt -t --max-hops 30 --trace-probes 3
pesping -h 192.0.2.50 -t --json trace.json --excel trace.xlsx
pesping --help
```

La salida normal es `HOST | IP | STATUS`; con `-a` se muestran las estadísticas. `UP`: todas las sondas enviadas recibieron respuestas válidas; `DEGRADED`: sólo una parte; `DOWN`: ninguna respuesta válida. Los mensajes `Destination host unreachable` no cuentan como respuestas exitosas.

Traceroute produce la tabla `HOP | IP | RTT 1 | RTT 2 | RTT 3 | STATUS` y un resumen. Envía tres solicitudes ICMP Echo por salto con TTL creciente. En Windows utiliza la API nativa `IcmpSendEcho`; en Linux/macOS necesita permisos para sockets ICMP raw (por ejemplo, `sudo` o `CAP_NET_RAW`). El traceroute nativo de esta versión sólo acepta IPv4 y aún requiere validación en equipos Windows reales. Si hay ECMP, diferentes sondas del mismo salto podrían mostrar distintos routers; la tabla utiliza la primera IP observada.

**Importante:** El ping normal aún utiliza el comando `ping` del sistema, pero verifica que exista una respuesta real desde la dirección destino. La migración completa del ping al motor ICMP nativo queda pendiente. Las respuestas ICMP no garantizan disponibilidad de aplicaciones ni que todos los saltos intermedios vayan a responder.

Todas las IPs de ejemplo están reservadas para documentación (RFC 5737). Realiza pruebas sólo sobre infraestructura autorizada.

## Interfaz interactiva con Textual

Al ejecutar un escaneo o traceroute **finito** en una terminal interactiva, aparece una tabla con las secciones desplegables `PING SCAN SUMMARY`, `TRACEROUTE SUMMARY` y `DETAILED STATISTICS` (esta última con `-a`). Haz clic en el encabezado del bloque o usa el teclado para abrir y cerrarlo; `q` sale. En PowerShell o la terminal integrada de VS Code funciona siempre que exista una consola TTY real.

- `--tui`: fuerza la interfaz interactiva al terminar un escaneo finito.
- `--no-tui`: conserva salida de `tabulate` y bloques `rich.Panel`/ASCII, ideal para logs, redirección y automatización.
- El monitoreo continuo `--monitor` mantiene salida tradicional: la vista interactiva para monitoreo en vivo aún no está implementada.

**Nota:** traceroute IPv4 usa sondas ICMP nativas, mientras el ping estándar todavía usa el comando `ping` con verificación estricta del Echo Reply. Antes de publicar, validar la API ICMP de Windows y los permisos de sockets en Linux/macOS.