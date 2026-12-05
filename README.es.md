# pesping v1.3.2

**Versión para consola tradicional con estados coloreados mediante colorama.**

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

## Salida normal de consola

pesping muestra los resultados en una tabla sencilla con `tabulate` y termina con un bloque fijo `PING SCAN SUMMARY` o `TRACEROUTE SUMMARY` delimitado por bordes ASCII. **No hay ventanas, interfaz interactiva ni secciones desplegables.** UP se muestra verde, DOWN rojo y DEGRADED amarillo en una terminal interactiva. Usa `NO_COLOR=1` para desactivar los colores; la salida redirigida permanece sin códigos ANSI. Utiliza `-a` para mostrar más columnas. `--monitor` imprime cada ciclo en la consola sin borrar la pantalla, ideal para PowerShell, VS Code y logs.

**Nota:** traceroute IPv4 utiliza sondas ICMP nativas. El ping normal todavía utiliza el comando `ping` del sistema con validación estricta de Echo Reply. Es necesario realizar pruebas específicas de traceroute en Windows y de permisos de sockets en Linux/macOS.
