# pesping v1.2.2

**Escáner ICMP/TCP concurrente y monitor de upgrades con tabla en tiempo real.** [English documentation](README.md).

Compatible con Windows, Linux y macOS (Python 3.10+). Al pasar un archivo de hosts, muestra una **tabla con el nombre del dispositivo, destino, IP resuelta y la IP que respondió**. Si el dispositivo no responde, `REPLY IP` muestra `-`, aunque exista una IP resuelta por DNS.

## Instalación

```powershell
py -m pip install -e .
# Para generar reportes Excel:
py -m pip install -e ".[excel]"
pesping --help
```

Después de publicar en PyPI: `pip install 'pesping[excel]'`.

## Ejemplo hosts.txt

```text
# nombre,IPv4
switch01.example.test,192.0.2.10
switch02.example.test,192.0.2.11
router01.example.test
192.0.2.12
```

Se aceptan nombres DNS sin IP y registros `nombre,dirección`. Todas las direcciones pertenecen a rangos de documentación y los nombres `.test` son ficticios.

## Comandos

```powershell
# Una IP o un hostname
pesping -ho 192.0.2.10
# Lista de hosts y tabla con IPs que respondieron
pesping -hf hosts.txt
pesping -hf hosts.txt --show up
# Rangos abreviados y completos
pesping -r 192.0.2.100-200
pesping -r 192.0.2.100-192.0.2.200
# CIDR, varias redes y exclusiones
pesping -s 198.51.100.0/26
pesping -sf networks.txt --exclude 192.0.2.1
# Dashboard continuo o tabla periódica
pesping -hf hosts.txt --monitor
pesping -hf hosts.txt --watch --interval 3 --cycles 20
# Sólo cambios de UP/DOWN
pesping -hf hosts.txt --monitor --only-changes --stop-when-all-up
# Comprobar TCP 443 o usar IPv6
pesping -hf hosts.txt --tcp 443
pesping -ho 2001:db8::10 --ipv6
# DNS reverso, JSON, Excel, historial y evidencias
pesping -hf hosts.txt --reverse-dns --json scan.json --excel scan.xlsx
pesping -hf hosts.txt --monitor --json results.json --excel upgrade.xlsx --history history.csv --csv events.csv --log events.log
```

Un archivo `networks.txt` puede incluir CIDR IPv4/IPv6, rangos IPv4, IPs sueltas, hostnames y comentarios. Las direcciones repetidas se eliminan. En CIDR IPv4 ordinarios se excluyen red/broadcast; se admiten `/31` y `/32`. Los rangos incluyen ambos extremos. `--max-hosts` limita la expansión predeterminada a 4096 destinos.

## Columnas de la tabla

| Columna | Significado |
|---|---|
| HOST | Nombre de equipo o alias del archivo |
| TARGET | Hostname o IP indicada como destino |
| RESOLVED IP | IP seleccionada tras resolver DNS (aun cuando el ping falle) |
| REPLY IP | IP utilizada **sólo si respondió**; `-` en caso contrario |
| STATUS | UP / DOWN / PENDING en la fase inicial del monitor |
| RTT ms | Latencia ICMP o duración de conexión TCP |
| LOSS % | Porcentaje de intentos sin respuesta exitosa |
| OUTAGES | Caídas confirmadas |

Si un hostname tiene varias IPs DNS, la herramienta comprueba una dirección preferida, normalmente IPv4 o IPv6 con `--ipv6`, **no todas**. Si se utiliza `--tcp`, UP significa conexión TCP establecida, no una respuesta ICMP.

## Monitoreo avanzado

- Dashboard con `rich`, actualizado en la terminal. `--no-live` genera una tabla en cada ciclo; `--only-changes` muestra únicamente eventos de estado.
- Confirmación de caídas: `--fail-threshold 3`; recuperación: `--recovery-threshold 2`.
- Configuración: `--interval`, `--timeout`, `--workers`, `--max-hosts`.
- Alertas visuales de degradación: `--latency-warning 100` (ms), `--loss-warning 20` (%). No alteran los estados UP/DOWN.
- Reportes con latencia mínima/media/máxima, pérdida, éxito de sondas, disponibilidad estimada de la sesión, interrupciones y downtime.
- DNS reverso opcional con `--reverse-dns`, incluido en los reportes.
- `--excel`: hojas Summary, Devices, Events y Statistics; `--json`: datos estructurados; `--history`: CSV histórico acumulativo; `--csv` y `--log`: eventos.
- Para detener: Ctrl+C. `--cycles N` limita ciclos. `--wait-for-up` y `--stop-when-all-up` conservan las opciones anteriores.

**Importante:** el RTT depende del texto que devuelve el comando ping del sistema, y puede quedar como `-` si está en otro idioma. La pérdida y el porcentaje de éxito corresponden a las muestras observadas. La disponibilidad estimada de una sesión **no es un SLA contractual**, ni reconstruye períodos entre ejecuciones. Una IP sin respuesta ICMP puede estar protegida por firewall.

## Pruebas y publicación

```powershell
py -m pip install -e ".[excel]" pytest
py -m pytest -q
py -m pip install build twine
py -m build
py -m twine check dist/*
```

No se incluye ninguna IP de producción, usuario real ni contraseña. Los reportes ejecutados en redes reales sí pueden almacenar datos internos y deben protegerse. Licencia MIT.

## Escaneo de múltiples paquetes e IP esperada (v1.2.2)

Por defecto un escaneo único envía cuatro paquetes por destino. Con `-c 100`, envía **100 paquetes por host**, contando enviados, recibidos, pérdida de paquetes y RTT promedio/mínimo/máximo de las respuestas exitosas. Las rondas se ejecutan concurrentemente; `--probe-interval` define la pausa entre rondas (0.2 segundos por defecto).

```powershell
pesping -hf hosts.txt -c 100
pesping -ho 192.0.2.10 -c 100 --probe-interval 0.1
pesping -s 198.51.100.0/26 -c 5 --show down
```

La tabla muestra TARGET (destino original), EXPECTED IP (dirección resuelta aunque esté DOWN) y REPLY IP (última dirección confirmada por una respuesta o `-` si nunca respondió). Si DNS falla, EXPECTED IP muestra `-` y TARGET conserva el hostname. En un escaneo finito, UP significa al menos una respuesta; LOSS % refleja fallos parciales. Para monitoreo continuo utiliza `--monitor --cycles N` en vez de `-c`. El ping no garantiza la salud de las aplicaciones.

## Tabla sencilla y modo detallado (v1.2.2)
En un escaneo normal se envían **4 paquetes por host**. La tabla predeterminada incluye únicamente **HOST | IP | STATUS**; IP muestra el destino esperado o resuelto por DNS, incluso si no responde. Si un nombre no se resuelve, muestra `-`.

```powershell
pesping -hf hosts.txt                  # 4 paquetes, tabla sencilla
pesping -hf hosts.txt --all            # Tabla completa con RTT, pérdida y respuesta
pesping -hf hosts.txt -c 100 --all     # 100 paquetes por equipo
pesping -hf hosts.txt --show down      # Solo DOWN
pesping -hf hosts.txt --show all --all # Todos los estados y columnas
```

`--show all` significa *todos los estados*, mientras que `--all` significa *todas las columnas*. En monitoreo continuo, cada ciclo realiza una prueba; `-c` no aplica.