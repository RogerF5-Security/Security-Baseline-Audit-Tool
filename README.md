# Security Baseline Audit Tool

Herramienta profesional de auditoria externa/caja negra para validar si un servidor cumple una linea base minima antes de exponerse publicamente. El resultado es un reporte HTML por objetivo con score cuantitativo, veredicto `PASSED (GO)` o `FAILED (NO-GO)`, evidencia tecnica y recomendaciones de remediacion.

## Alcance

La herramienta realiza validaciones de reconocimiento y configuracion. No explota vulnerabilidades, no fuerza credenciales y no modifica los sistemas auditados. Debe ejecutarse unicamente sobre IPs, subredes o hosts bajo autorizacion expresa.

Modulos incluidos:

- Deteccion HTTP/S de WAF y proxies inversos por firmas en cabeceras, cuerpo y respuesta ante solicitudes anomalas.
- Escaneo TCP nativo para puertos criticos y pruebas UDP ligeras para NTP, SNMP e IPMI/RMCP.
- Evaluacion TLS con handshakes nativos y, si existe `nmap`, `ssl-enum-ciphers` y `ssl-cert`.
- Validaciones SMB, SSH y RDP apoyadas en `nmap` y `paramiko` cuando estan disponibles.
- Fuzzing web asincrono desde `wordlist/rutas.txt` y pruebas elementales de bypass 403 con `wordlist/403bypass.txt`.
- Reporte HTML autonomo en `reports/`.

## Requisitos

Python 3.10 o superior.

Dependencias Python recomendadas:

```bash
sudo apt update
sudo apt install -y python3-venv nmap

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt

```

Dependencias externas recomendadas:

- `nmap` en el `PATH` para validaciones profundas de TLS, SMB y RDP.
- Permisos de red suficientes para conectar a los puertos definidos.

En Windows, instale Nmap desde el instalador oficial y marque la opcion para agregarlo al `PATH`. En Linux:

```bash
sudo apt-get update
sudo apt-get install -y nmap
```

## Estructura

```text
.
├── main.py
├── targets.txt
├── wordlist/
│   ├── rutas.txt
│   └── 403bypass.txt
└── reports/
```

`reports/` se crea automaticamente si no existe. Si faltan las wordlists, `main.py` genera listas base funcionales.

## Configuracion de objetivos

Edite `targets.txt` y agregue una IP, host o subred autorizada por linea:

```text
192.168.1.10
192.168.1.0/29
servidor-preprod.example.com
```

Las subredes se expanden localmente. Por seguridad operativa, el limite predeterminado es 256 hosts por CIDR; puede cambiarlo con `--max-cidr-hosts`.

## Uso

Ejecucion basica:

```bash
python main.py
```

Ejecucion con mayor control:

```bash
python main.py --targets targets.txt --target-concurrency 2 --port-concurrency 128 --http-concurrency 24 --timeout 3
```

Opciones utiles:

```bash
python main.py --fuzz-limit 200
python main.py --skip-udp
python main.py --skip-fuzz
python main.py --skip-nmap
python main.py --sni app.example.com
```

El codigo de salida es `0` si todos los objetivos pasan la linea base, `2` si al menos un objetivo queda en `NO-GO`, y `1` ante errores de ejecucion.

## Modelo de scoring

Cada objetivo inicia con 100 puntos.

| Severidad | Penalizacion |
| --- | ---: |
| Critico | -40 |
| Alto | -25 |
| Medio | -10 |
| Bajo | -5 |
| Informativo | 0 |

Ejemplos de hallazgos criticos:

- Telnet expuesto.
- SMBv1 habilitado.
- Acceso SMB anonimo o invitado.
- IPMI/RMCP expuesto por UDP/623.
- Bypass 403 exitoso.
- SSL/TLS obsoleto confirmado.

Ejemplos de hallazgos altos:

- Bases de datos expuestas.
- SMB publico.
- SNMP con comunidad `public`.
- Certificado TLS expirado o autofirmado.
- SSH con autenticacion por contraseña.
- RDP sin NLA obligatorio.

## Veredicto Go/No-Go

`PASSED (GO)`:

- Score mayor o igual a 85.
- Cero hallazgos criticos o altos.

`FAILED (NO-GO)`:

- Score menor a 85, o
- Existe al menos un hallazgo critico o alto.

## Reportes

Por cada objetivo se genera un archivo:

```text
reports/security_baseline_<objetivo>_<timestamp>.html
```

El reporte incluye:

- Encabezado ejecutivo con objetivo, fecha, score y veredicto.
- Resumen de superficie con puertos abiertos, WAF y proxy detectado.
- Tabla ordenable de hallazgos con severidad, impacto, evidencia y penalizacion.
- Recursos web relevantes descubiertos por fuzzing.
- Plan de accion con remediaciones concretas.
- Descargo de responsabilidad legal.

## Wordlists

`wordlist/rutas.txt` contiene rutas para discovery web. Una ruta por linea:

```text
/admin
/.env
/.git/config
/phpmyadmin
```

`wordlist/403bypass.txt` admite dos formatos:

Cabeceras:

```text
X-Forwarded-For: 127.0.0.1
X-Custom-IP-Authorization: 127.0.0.1
```

Mutaciones URI:

```text
URI /%2e{path}
URI {path}/.
URI {path}%20
```

`{path}` se reemplaza por la ruta original que devolvio `403 Forbidden`.

## Solucion de problemas

`aiohttp no esta instalado`

Ejecute:

```bash
python -m pip install aiohttp
```

`nmap no disponible`

La herramienta continua con validaciones nativas, pero TLS/SMB/RDP tendran menor profundidad. Instale `nmap` y confirme:

```bash
nmap --version
```

`targets.txt no contiene objetivos activos`

Revise que el archivo exista y tenga IPs, hosts o subredes sin comentar.

`Timeouts frecuentes`

Aumente el timeout:

```bash
python main.py --timeout 6
```

`Muchas rutas web y ejecucion lenta`

Reduzca temporalmente el fuzzing:

```bash
python main.py --fuzz-limit 100
```

`Subred demasiado grande`

Use un CIDR mas especifico o aumente el limite solo si la ventana de auditoria lo permite:

```bash
python main.py --max-cidr-hosts 1024
```

## Hardening recomendado por categoria

SSH:

```text
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
```

Nginx TLS:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
ssl_prefer_server_ciphers off;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

Apache TLS:

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
ServerTokens Prod
ServerSignature Off
```

Windows SMB:

```powershell
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
Set-SmbServerConfiguration -RequireSecuritySignature $true
```

RDP:

- Requerir NLA.
- Publicar mediante VPN o RD Gateway con MFA.
- Aplicar allowlist de origenes.
- Usar certificados confiables para TLS.

SNMP:

- Deshabilitar SNMPv1/v2c publico.
- Usar SNMPv3 con autenticacion y privacidad.
- Restringir por allowlist de gestores.

IPMI:

- Aislar BMC/IPMI en una red de administracion dedicada.
- Bloquear UDP/623 desde redes no confiables.
- Rotar credenciales y actualizar firmware del BMC.
