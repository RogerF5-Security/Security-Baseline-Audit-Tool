#!/usr/bin/env python3
"""
Security Baseline Audit Tool

Auditor externo de linea base para servidores pre-produccion. La herramienta
realiza reconocimiento HTTP, escaneo de puertos TCP/UDP, validaciones TLS,
controles administrativos (SMB/SSH/RDP) y fuzzing web con pruebas elementales
de bypass 403. El resultado por objetivo es un reporte HTML autocontenido con
score, veredicto Go/No-Go y recomendaciones accionables.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import html
import ipaddress
import os
import re
import shutil
import socket
import ssl
import sys
import time
import uuid
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence
from urllib.parse import urlsplit, urlunsplit

try:
    import aiohttp
except ImportError:  # pragma: no cover - handled at runtime
    aiohttp = None  # type: ignore[assignment]

try:
    from cryptography import x509
except Exception:  # pragma: no cover - optional dependency
    x509 = None  # type: ignore[assignment]


DEFAULT_TCP_PORTS = [21, 22, 23, 25, 80, 139, 443, 445, 1433, 3306, 3389, 8080, 8443]
DEFAULT_UDP_PORTS = [123, 161, 623]
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
SOFT_REDIRECT_THRESHOLD = 3

TCP_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    80: "HTTP",
    139: "NetBIOS/SMB",
    443: "HTTPS",
    445: "SMB",
    1433: "Microsoft SQL Server",
    3306: "MySQL/MariaDB",
    3389: "RDP",
    8080: "HTTP alternativo",
    8443: "HTTPS alternativo",
}

UDP_SERVICES = {
    123: "NTP",
    161: "SNMP",
    623: "IPMI/RMCP",
}

SEVERITY_PENALTY = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 10,
    "LOW": 5,
    "INFO": 0,
}

SEVERITY_ES = {
    "CRITICAL": "Critico",
    "HIGH": "Alto",
    "MEDIUM": "Medio",
    "LOW": "Bajo",
    "INFO": "Informativo",
}

DISCLAIMER = (
    "Este reporte es confidencial y ha sido generado con fines exclusivamente de auditoría "
    "interna y validación de seguridad autorizada en entornos controlados previa a producción. "
    "El uso de esta información es responsabilidad exclusiva de la organización."
)

WAF_SIGNATURES = {
    "Cloudflare": ["cloudflare", "cf-ray", "__cfduid", "cf-cache-status"],
    "AWS WAF / CloudFront": ["awselb", "cloudfront", "x-amz-cf-id", "x-amzn-waf"],
    "FortiWeb": ["fortiweb", "fortigate", "fortinet"],
    "F5 BIG-IP / ASM": ["bigip", "f5", "x-wa-info", "asm"],
    "Akamai": ["akamai", "akamai-ghost", "x-akamai"],
    "Imperva / Incapsula": ["incap_ses", "visid_incap", "imperva", "incapsula"],
    "Sucuri": ["sucuri", "x-sucuri-id", "x-sucuri-cache"],
    "Barracuda WAF": ["barra", "barracuda"],
    "ModSecurity": ["mod_security", "modsecurity", "not acceptable", "request rejected"],
    "Azure Front Door / WAF": ["azurefdid", "x-azure-ref", "azure front door"],
}

REVERSE_PROXY_SIGNATURES = {
    "Nginx": ["nginx"],
    "HAProxy": ["haproxy"],
    "Envoy": ["envoy"],
    "Traefik": ["traefik"],
    "Varnish": ["varnish", "x-varnish"],
    "Apache Traffic Server": ["trafficserver", "ats"],
}

WEAK_TLS_TOKENS = ["RC4", "3DES", "DES-CBC", "_CBC_", " CBC", "NULL", "EXPORT", "MD5"]

DEFAULT_ROUTES = [
    "/admin",
    "/administrator",
    "/login",
    "/panel",
    "/dashboard",
    "/wp-admin",
    "/phpmyadmin",
    "/server-status",
    "/.env",
    "/.git/config",
    "/backup",
    "/backup.zip",
    "/db.sql",
    "/config.php.bak",
    "/robots.txt",
    "/sitemap.xml",
]

DEFAULT_BYPASS_PAYLOADS = [
    "X-Forwarded-For: 127.0.0.1",
    "X-Originating-IP: 127.0.0.1",
    "X-Remote-IP: 127.0.0.1",
    "X-Client-IP: 127.0.0.1",
    "X-Custom-IP-Authorization: 127.0.0.1",
    "X-Forwarded-Host: 127.0.0.1",
    "X-Host: 127.0.0.1",
    "URI /%2e{path}",
    "URI {path}/.",
    "URI {path}%20",
    "URI {path}?",
    "URI {path}/..;/",
]


@dataclass(slots=True)
class Finding:
    severity: str
    title: str
    protocol: str
    port: str
    description: str
    evidence: str
    recommendation: str
    category: str = "General"
    penalty: int = field(init=False)

    def __post_init__(self) -> None:
        normalized = self.severity.upper()
        if normalized not in SEVERITY_PENALTY:
            normalized = "INFO"
        self.severity = normalized
        self.penalty = SEVERITY_PENALTY[normalized]

    @property
    def severity_es(self) -> str:
        return SEVERITY_ES[self.severity]


@dataclass(slots=True)
class PortResult:
    protocol: str
    port: int
    state: str
    service: str
    evidence: str = ""
    banner: str = ""

    @property
    def label(self) -> str:
        return f"{self.protocol.upper()}/{self.port} {self.service}"


@dataclass(slots=True)
class HttpObservation:
    url: str
    status: int
    headers: dict[str, str]
    body_sample: str
    elapsed_ms: int
    error: str = ""


@dataclass(slots=True)
class WafResult:
    technologies: list[str]
    reverse_proxies: list[str]
    protected: bool
    confidence: str
    evidence: list[str]
    observations: list[HttpObservation]


@dataclass(slots=True)
class WebResource:
    url: str
    status: int
    size: int
    note: str
    location: str = ""
    fingerprint: str = ""
    suppressed: bool = False


@dataclass(slots=True)
class FuzzRecord:
    scheme: str
    port: int
    route: str
    url: str
    observation: HttpObservation
    size: int
    location: str
    signature: str


@dataclass(slots=True)
class BypassPayload:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    uri_template: str = ""


@dataclass(slots=True)
class ScanConfig:
    targets_file: Path
    routes_file: Path
    bypass_file: Path
    reports_dir: Path
    timeout: float
    tcp_ports: list[int]
    udp_ports: list[int]
    target_concurrency: int
    port_concurrency: int
    http_concurrency: int
    max_cidr_hosts: int
    fuzz_limit: int
    skip_udp: bool
    skip_fuzz: bool
    skip_nmap: bool
    nmap_timeout: int
    user_agent: str
    sni: Optional[str]


@dataclass(slots=True)
class CommandResult:
    ok: bool
    stdout: str
    stderr: str
    returncode: int
    command: str


@dataclass(slots=True)
class TargetReport:
    target: str
    started_at: dt.datetime
    finished_at: dt.datetime
    score: int
    verdict: str
    findings: list[Finding]
    tcp_results: list[PortResult]
    udp_results: list[PortResult]
    waf: WafResult
    web_resources: list[WebResource]
    suppressed_web_resources: list[WebResource]
    report_path: Path


def parse_args() -> ScanConfig:
    parser = argparse.ArgumentParser(
        description="Auditor de linea base de seguridad externa con reportes HTML Go/No-Go."
    )
    parser.add_argument("--targets", default="targets.txt", help="Archivo con IPs/subredes autorizadas.")
    parser.add_argument("--routes", default="wordlist/rutas.txt", help="Wordlist de rutas web.")
    parser.add_argument("--bypass", default="wordlist/403bypass.txt", help="Payloads de bypass 403.")
    parser.add_argument("--reports", default="reports", help="Directorio de reportes HTML.")
    parser.add_argument("--timeout", type=float, default=3.0, help="Timeout de red por operacion.")
    parser.add_argument("--target-concurrency", type=int, default=2, help="Objetivos auditados en paralelo.")
    parser.add_argument("--port-concurrency", type=int, default=128, help="Conexiones TCP concurrentes por objetivo.")
    parser.add_argument("--http-concurrency", type=int, default=24, help="Peticiones HTTP concurrentes por objetivo.")
    parser.add_argument("--max-cidr-hosts", type=int, default=256, help="Maximo de hosts a expandir por subred.")
    parser.add_argument("--fuzz-limit", type=int, default=0, help="Limite de rutas a probar; 0 usa toda la wordlist.")
    parser.add_argument("--skip-udp", action="store_true", help="Omitir pruebas UDP.")
    parser.add_argument("--skip-fuzz", action="store_true", help="Omitir fuzzing web y bypass 403.")
    parser.add_argument("--skip-nmap", action="store_true", help="No usar nmap aunque este instalado.")
    parser.add_argument("--nmap-timeout", type=int, default=90, help="Timeout por ejecucion de nmap.")
    parser.add_argument(
        "--user-agent",
        default="SecurityBaselineAudit/1.0 (+authorized-internal-audit)",
        help="User-Agent para solicitudes HTTP.",
    )
    parser.add_argument("--sni", default=None, help="SNI opcional para validaciones TLS contra IPs.")
    args = parser.parse_args()

    return ScanConfig(
        targets_file=Path(args.targets),
        routes_file=Path(args.routes),
        bypass_file=Path(args.bypass),
        reports_dir=Path(args.reports),
        timeout=max(0.5, args.timeout),
        tcp_ports=DEFAULT_TCP_PORTS,
        udp_ports=DEFAULT_UDP_PORTS,
        target_concurrency=max(1, args.target_concurrency),
        port_concurrency=max(1, args.port_concurrency),
        http_concurrency=max(1, args.http_concurrency),
        max_cidr_hosts=max(1, args.max_cidr_hosts),
        fuzz_limit=max(0, args.fuzz_limit),
        skip_udp=args.skip_udp,
        skip_fuzz=args.skip_fuzz,
        skip_nmap=args.skip_nmap,
        nmap_timeout=max(10, args.nmap_timeout),
        user_agent=args.user_agent,
        sni=args.sni,
    )


def ensure_runtime_layout(config: ScanConfig) -> None:
    config.reports_dir.mkdir(parents=True, exist_ok=True)
    config.routes_file.parent.mkdir(parents=True, exist_ok=True)
    if not config.routes_file.exists():
        config.routes_file.write_text("\n".join(DEFAULT_ROUTES) + "\n", encoding="utf-8")
    if not config.bypass_file.exists():
        config.bypass_file.write_text("\n".join(DEFAULT_BYPASS_PAYLOADS) + "\n", encoding="utf-8")


def read_clean_lines(path: Path, defaults: Sequence[str] | None = None) -> list[str]:
    if path.exists():
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    else:
        lines = list(defaults or [])
    cleaned: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cleaned.append(line)
    return cleaned


def load_targets(path: Path, max_cidr_hosts: int) -> list[str]:
    if not path.exists():
        raise FileNotFoundError(
            f"No existe {path}. Cree el archivo con una IP o subred autorizada por linea."
        )

    targets: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if "/" in line:
            network = ipaddress.ip_network(line, strict=False)
            hosts = [str(host) for host in network.hosts()]
            if not hosts and network.num_addresses == 1:
                hosts = [str(network.network_address)]
            if len(hosts) > max_cidr_hosts:
                raise ValueError(
                    f"La subred {line} contiene {len(hosts)} hosts. "
                    f"Reduzca el rango o aumente --max-cidr-hosts si esta autorizado."
                )
            targets.extend(hosts)
        else:
            targets.append(line)

    unique_targets = list(dict.fromkeys(targets))
    if not unique_targets:
        raise ValueError(f"{path} no contiene objetivos activos.")
    return unique_targets


def parse_bypass_payloads(path: Path) -> list[BypassPayload]:
    payloads: list[BypassPayload] = []
    for line in read_clean_lines(path, DEFAULT_BYPASS_PAYLOADS):
        if line.upper().startswith("URI "):
            payloads.append(BypassPayload(name=line, uri_template=line[4:].strip()))
            continue
        if ":" in line and not line.startswith("/"):
            key, value = line.split(":", 1)
            header = key.strip()
            if header:
                payloads.append(BypassPayload(name=f"{header}: {value.strip()}", headers={header: value.strip()}))
            continue
        payloads.append(BypassPayload(name=f"URI {line}", uri_template=line))
    return payloads


def normalize_route(route: str) -> str:
    route = route.strip()
    if not route.startswith("/"):
        route = "/" + route
    return route


def safe_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "target"


def host_for_url(target: str) -> str:
    with contextlib.suppress(ValueError):
        if ipaddress.ip_address(target).version == 6:
            return f"[{target}]"
    return target


def build_url(scheme: str, target: str, port: int, path: str = "/") -> str:
    host = host_for_url(target)
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    authority = host if default_port else f"{host}:{port}"
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{authority}{path}"


def host_header(target: str, port: int, scheme: str) -> str:
    host = host_for_url(target)
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    return host if default_port else f"{host}:{port}"


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def short_text(value: str, max_len: int = 260) -> str:
    compact = re.sub(r"\s+", " ", value or "").strip()
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3] + "..."


def get_header(headers: dict[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


def http_body_size(observation: HttpObservation) -> int:
    content_length = get_header(observation.headers, "Content-Length")
    if content_length.isdigit():
        return int(content_length)
    return len(observation.body_sample.encode("utf-8", errors="ignore"))


def normalized_redirect_location(location: str) -> str:
    if not location:
        return ""
    split = urlsplit(location)
    if split.scheme or split.netloc:
        return urlunsplit((split.scheme.lower(), split.netloc.lower(), split.path or "/", "", ""))
    path = location.split("?", 1)[0].split("#", 1)[0]
    return path or location


def redirect_signature(scheme: str, port: int, observation: HttpObservation) -> str:
    location = normalized_redirect_location(get_header(observation.headers, "Location"))
    size = http_body_size(observation)
    return f"{scheme}:{port}:{observation.status}:{location}:{size}"


def is_probable_auth_redirect(location: str) -> bool:
    return bool(re.search(r"(login|signin|auth|account|session|sso|oauth)", location, re.IGNORECASE))


async def run_command(args: Sequence[str], timeout: int) -> CommandResult:
    command_text = " ".join(args)
    try:
        process = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(process.communicate(), timeout=timeout)
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        return CommandResult(process.returncode == 0, stdout, stderr, process.returncode, command_text)
    except asyncio.TimeoutError:
        with contextlib.suppress(Exception):
            process.kill()  # type: ignore[name-defined]
        return CommandResult(False, "", f"Timeout despues de {timeout}s", 124, command_text)
    except FileNotFoundError:
        return CommandResult(False, "", "Ejecutable no encontrado", 127, command_text)
    except Exception as exc:
        return CommandResult(False, "", repr(exc), 1, command_text)


def nmap_path(config: ScanConfig) -> Optional[str]:
    if config.skip_nmap:
        return None
    return shutil.which("nmap")


async def run_nmap(config: ScanConfig, args: Sequence[str]) -> Optional[CommandResult]:
    executable = nmap_path(config)
    if not executable:
        return None
    return await run_command([executable, *args], config.nmap_timeout)


async def scan_tcp_port(target: str, port: int, config: ScanConfig, semaphore: asyncio.Semaphore) -> PortResult:
    async with semaphore:
        started = time.perf_counter()
        service = TCP_SERVICES.get(port, "TCP")
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port),
                timeout=config.timeout,
            )
            banner = await grab_tcp_banner(target, port, reader, writer, config)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return PortResult(
                protocol="tcp",
                port=port,
                state="open",
                service=service,
                evidence=f"Conexion TCP establecida en {elapsed_ms} ms.",
                banner=banner,
            )
        except ConnectionRefusedError:
            return PortResult("tcp", port, "closed", service, "Conexion rechazada.")
        except asyncio.TimeoutError:
            return PortResult("tcp", port, "filtered", service, "Timeout durante la conexion.")
        except OSError as exc:
            text = str(exc)
            if any(token in text for token in ["10061", "111", "refused", "actively refused"]):
                state = "closed"
            else:
                state = "filtered"
            return PortResult("tcp", port, state, service, short_text(text))
        except Exception as exc:
            return PortResult("tcp", port, "filtered", service, short_text(repr(exc)))


async def grab_tcp_banner(
    target: str,
    port: int,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    config: ScanConfig,
) -> str:
    banner = ""
    try:
        if port in {21, 22, 25}:
            data = await asyncio.wait_for(reader.read(240), timeout=min(1.5, config.timeout))
            banner = data.decode("utf-8", errors="replace")
        elif port in {80, 8080}:
            host = host_header(target, port, "http")
            request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            writer.write(request.encode("ascii", errors="ignore"))
            await writer.drain()
            data = await asyncio.wait_for(reader.read(512), timeout=min(1.5, config.timeout))
            banner = data.decode("utf-8", errors="replace")
    except Exception:
        banner = ""
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    return short_text(banner, 500)


async def scan_tcp_ports(target: str, config: ScanConfig) -> list[PortResult]:
    semaphore = asyncio.Semaphore(config.port_concurrency)
    tasks = [scan_tcp_port(target, port, config, semaphore) for port in config.tcp_ports]
    results = await asyncio.gather(*tasks)
    return sorted(results, key=lambda item: item.port)


def udp_probe_for_port(port: int) -> bytes:
    if port == 123:
        return b"\x1b" + (b"\x00" * 47)
    if port == 161:
        return bytes.fromhex(
            "302902010104067075626c6963a01c02046a2f3900020100020100300e300c06082b060102010101000500"
        )
    if port == 623:
        return b"\x06\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\x20\x18\xc8\x81\x00\x38\x8e\x04\xb5"
    return b"\x00"


def udp_probe_sync(target: str, port: int, timeout: float) -> PortResult:
    service = UDP_SERVICES.get(port, "UDP")
    probe = udp_probe_for_port(port)
    try:
        addrinfo = socket.getaddrinfo(target, port, type=socket.SOCK_DGRAM)
        family, socktype, proto, _, sockaddr = addrinfo[0]
        with socket.socket(family, socktype, proto) as sock:
            sock.settimeout(timeout)
            sock.sendto(probe, sockaddr)
            data, _ = sock.recvfrom(4096)
            return PortResult(
                protocol="udp",
                port=port,
                state="open",
                service=service,
                evidence=f"Respuesta UDP recibida ({len(data)} bytes).",
                banner=short_text(data.hex(" "), 300),
            )
    except socket.timeout:
        return PortResult(
            protocol="udp",
            port=port,
            state="open|filtered",
            service=service,
            evidence="Sin respuesta UDP; el puerto puede estar filtrado o silencioso.",
        )
    except OSError as exc:
        text = str(exc)
        if any(token in text for token in ["10054", "111", "refused"]):
            state = "closed"
        else:
            state = "filtered"
        return PortResult("udp", port, state, service, short_text(text))


async def scan_udp_ports(target: str, config: ScanConfig) -> list[PortResult]:
    if config.skip_udp:
        return []
    tasks = [asyncio.to_thread(udp_probe_sync, target, port, config.timeout) for port in config.udp_ports]
    results = await asyncio.gather(*tasks)
    return sorted(results, key=lambda item: item.port)


async def fetch_http(
    session: "aiohttp.ClientSession",
    url: str,
    headers: dict[str, str] | None = None,
    timeout_hint: float = 0.0,
    method: str = "GET",
) -> HttpObservation:
    started = time.perf_counter()
    try:
        request_timeout = aiohttp.ClientTimeout(total=timeout_hint) if timeout_hint else None
        async with session.request(
            method,
            url,
            headers=headers or {},
            allow_redirects=False,
            ssl=False,
            timeout=request_timeout,
        ) as response:
            body = await response.content.read(2048)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return HttpObservation(
                url=url,
                status=response.status,
                headers={str(k): str(v) for k, v in response.headers.items()},
                body_sample=body.decode("utf-8", errors="replace"),
                elapsed_ms=elapsed_ms,
            )
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return HttpObservation(url=url, status=0, headers={}, body_sample="", elapsed_ms=elapsed_ms, error=short_text(repr(exc)))


def analyze_waf_observations(observations: list[HttpObservation]) -> WafResult:
    technologies: set[str] = set()
    proxies: set[str] = set()
    evidence: list[str] = []

    for obs in observations:
        if obs.error or obs.status == 0:
            continue
        header_blob = " ".join(f"{key}: {value}" for key, value in obs.headers.items()).lower()
        sample_blob = (header_blob + " " + obs.body_sample[:1200].lower()).lower()
        for name, tokens in WAF_SIGNATURES.items():
            if any(token in sample_blob for token in tokens):
                technologies.add(name)
                evidence.append(f"{obs.url} mostro firma compatible con {name} (HTTP {obs.status}).")
        for name, tokens in REVERSE_PROXY_SIGNATURES.items():
            if any(token in sample_blob for token in tokens):
                proxies.add(name)
                evidence.append(f"{obs.url} expuso indicio de proxy/reverse proxy {name}.")
        if any(header.lower() in {"via", "x-cache", "x-forwarded-server", "x-served-by"} for header in obs.headers):
            proxies.add("Proxy intermedio")
            evidence.append(f"{obs.url} devolvio cabeceras de intermediario.")
        if obs.status in {403, 406, 429, 501} and re.search(
            r"(blocked|forbidden|firewall|waf|not acceptable|request rejected|access denied)",
            obs.body_sample,
            re.IGNORECASE,
        ):
            technologies.add("WAF generico")
            evidence.append(f"{obs.url} bloqueo una solicitud anomala con HTTP {obs.status}.")

    protected = bool(technologies)
    if technologies:
        confidence = "Alta"
    elif proxies:
        confidence = "Media"
    else:
        confidence = "Baja"
        evidence.append("No se observaron firmas concluyentes de WAF o proxy inverso en las respuestas HTTP/S.")

    return WafResult(
        technologies=sorted(technologies),
        reverse_proxies=sorted(proxies),
        protected=protected,
        confidence=confidence,
        evidence=list(dict.fromkeys(evidence)),
        observations=observations,
    )


async def detect_waf(target: str, session: "aiohttp.ClientSession", config: ScanConfig) -> WafResult:
    candidates = [
        build_url("http", target, 80, "/"),
        build_url("https", target, 443, "/"),
        build_url("http", target, 8080, "/"),
        build_url("https", target, 8443, "/"),
    ]
    anomalous_paths = [
        "/?baseline_audit=%27%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
        "/../../../../etc/passwd",
    ]
    observations: list[HttpObservation] = []
    for url in candidates:
        observations.append(await fetch_http(session, url, timeout_hint=config.timeout + 1.0))
        split = urlsplit(url)
        for path in anomalous_paths:
            anomalous_url = urlunsplit((split.scheme, split.netloc, path, "", ""))
            observations.append(await fetch_http(session, anomalous_url, timeout_hint=config.timeout + 1.0))
    return analyze_waf_observations(observations)


def findings_from_waf(waf: WafResult) -> list[Finding]:
    findings: list[Finding] = []
    seen_headers: set[str] = set()
    for obs in waf.observations:
        if obs.error or obs.status == 0:
            continue
        for header in ("Server", "X-Powered-By"):
            value = obs.headers.get(header)
            if not value:
                continue
            key = f"{header}:{value}"
            if key in seen_headers:
                continue
            seen_headers.add(key)
            if re.search(r"\d+\.\d+|Ubuntu|Debian|CentOS|Windows|PHP/|OpenSSL|ASP\.NET", value, re.IGNORECASE):
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        title="Fuga de informacion en cabeceras HTTP",
                        protocol="HTTP/S",
                        port="80/443/8080/8443",
                        category="Reconocimiento",
                        description=(
                            "El servidor revela versiones o tecnologia de plataforma en cabeceras HTTP. "
                            "Esta informacion facilita fingerprinting y seleccion de exploits conocidos."
                        ),
                        evidence=f"{header}: {value}",
                        recommendation=(
                            "Reducir banners en el servidor web y framework. En Nginx use 'server_tokens off;'. "
                            "En Apache use 'ServerTokens Prod' y 'ServerSignature Off'. Elimine o sobrescriba X-Powered-By."
                        ),
                    )
                )
    return findings


def surface_findings(tcp_results: list[PortResult], udp_results: list[PortResult]) -> list[Finding]:
    findings: list[Finding] = []
    open_tcp = {result.port: result for result in tcp_results if result.state == "open"}
    open_udp = {result.port: result for result in udp_results if result.state == "open"}

    if 21 in open_tcp:
        findings.append(
            Finding(
                "MEDIUM",
                "Servicio FTP expuesto",
                "TCP",
                "21",
                "FTP transmite credenciales en claro salvo que se fuerce FTPS y suele ser innecesario en produccion.",
                open_tcp[21].evidence,
                "Deshabilitar FTP publico. Sustituir por SFTP/SSH con llaves, FTPS endurecido o transferencia privada por VPN.",
                "Superficie",
            )
        )
    if 23 in open_tcp:
        findings.append(
            Finding(
                "CRITICAL",
                "Telnet expuesto publicamente",
                "TCP",
                "23",
                "Telnet no cifra credenciales ni sesion. Su exposicion publica es incompatible con una linea base moderna.",
                open_tcp[23].evidence,
                "Deshabilitar Telnet. Usar SSH con autenticacion por llave, MFA cuando aplique y acceso restringido por VPN o allowlist.",
                "Superficie",
            )
        )
    if 25 in open_tcp:
        findings.append(
            Finding(
                "MEDIUM",
                "SMTP expuesto requiere validacion de relay",
                "TCP",
                "25",
                "SMTP expuesto puede ampliar superficie de abuso, enumeracion y relay si no esta restringido.",
                open_tcp[25].evidence,
                "Permitir SMTP solo si el rol del servidor lo requiere. Validar que no exista open relay, aplicar SPF/DKIM/DMARC y limitar origenes.",
                "Superficie",
            )
        )
    for db_port, name in ((1433, "Microsoft SQL Server"), (3306, "MySQL/MariaDB")):
        if db_port in open_tcp:
            findings.append(
                Finding(
                    "HIGH",
                    f"Base de datos {name} expuesta",
                    "TCP",
                    str(db_port),
                    "Los motores de base de datos no deben estar accesibles directamente desde redes publicas salvo arquitectura excepcional controlada.",
                    open_tcp[db_port].evidence,
                    "Cerrar el puerto a Internet. Publicar la base de datos solo en red privada, VPN, bastion o reglas allowlist estrictas.",
                    "Superficie",
                )
            )
    for smb_port in (139, 445):
        if smb_port in open_tcp:
            findings.append(
                Finding(
                    "HIGH",
                    "SMB/NetBIOS expuesto",
                    "TCP",
                    str(smb_port),
                    "SMB expuesto publicamente incrementa el riesgo de movimiento lateral, enumeracion y explotacion de vulnerabilidades historicas.",
                    open_tcp[smb_port].evidence,
                    "Bloquear TCP/139 y TCP/445 desde redes no confiables. Permitir SMB solo en segmentos internos o por VPN con politicas de firewall.",
                    "Superficie",
                )
            )
    if 3389 in open_tcp:
        findings.append(
            Finding(
                "MEDIUM",
                "RDP expuesto",
                "TCP",
                "3389",
                "RDP publico aumenta exposicion a fuerza bruta, enumeracion y fallos de configuracion de cifrado o NLA.",
                open_tcp[3389].evidence,
                "Evitar RDP directo a Internet. Usar VPN, RD Gateway con MFA, allowlist de origenes y politicas de bloqueo por intentos fallidos.",
                "Superficie",
            )
        )
    for web_alt in (8080, 8443):
        if web_alt in open_tcp:
            findings.append(
                Finding(
                    "MEDIUM",
                    "Puerto web alternativo expuesto",
                    "TCP",
                    str(web_alt),
                    "Los puertos web alternativos suelen alojar consolas, aplicaciones de soporte o servicios menos endurecidos.",
                    open_tcp[web_alt].evidence,
                    "Confirmar que el servicio es requerido. Proteger paneles con autenticacion fuerte, WAF, allowlist y TLS robusto.",
                    "Superficie",
                )
            )

    if 123 in open_udp:
        findings.append(
            Finding(
                "LOW",
                "NTP responde por UDP",
                "UDP",
                "123",
                "NTP expuesto puede participar en abuso de amplificacion si no esta endurecido.",
                open_udp[123].evidence,
                "Restringir NTP a clientes autorizados y deshabilitar consultas de monitoreo heredadas como monlist en implementaciones antiguas.",
                "Superficie",
            )
        )
    if 161 in open_udp:
        findings.append(
            Finding(
                "HIGH",
                "SNMP responde con comunidad publica",
                "UDP",
                "161",
                "El objetivo respondio a una consulta SNMP con comunidad 'public', lo que puede revelar inventario, interfaces y configuracion.",
                open_udp[161].evidence,
                "Deshabilitar SNMP publico. Usar SNMPv3 con autenticacion y cifrado, comunidades no triviales y allowlist de gestores.",
                "Superficie",
            )
        )
    if 623 in open_udp:
        findings.append(
            Finding(
                "CRITICAL",
                "Interfaz IPMI/RMCP expuesta",
                "UDP",
                "623",
                "IPMI expuesto permite interaccion con gestion fuera de banda y ha tenido debilidades criticas de autenticacion y cifrado.",
                open_udp[623].evidence,
                "Aislar IPMI en red de administracion dedicada. Bloquear UDP/623 desde redes no confiables y rotar credenciales BMC.",
                "Superficie",
            )
        )
    return findings


def tls_server_hostname(target: str, config: ScanConfig) -> Optional[str]:
    if config.sni:
        return config.sni
    if is_ip_literal(target):
        return None
    return target


def tls_handshake_sync(target: str, port: int, version: ssl.TLSVersion, config: ScanConfig) -> tuple[bool, str, str, bytes, str]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = version
        context.maximum_version = version
        with contextlib.suppress(Exception):
            context.set_ciphers("ALL:@SECLEVEL=0")
        try:
            with socket.create_connection((target, port), timeout=config.timeout) as raw_sock:
                with context.wrap_socket(raw_sock, server_hostname=tls_server_hostname(target, config)) as tls_sock:
                    cipher = tls_sock.cipher()
                    cert = tls_sock.getpeercert(binary_form=True) or b""
                    return True, tls_sock.version() or "", cipher[0] if cipher else "", cert, ""
        except Exception as exc:
            return False, "", "", b"", short_text(repr(exc), 180)


def certificate_findings(cert_der: bytes, target: str, port: int) -> list[Finding]:
    findings: list[Finding] = []
    if not cert_der or x509 is None:
        return findings
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        now = dt.datetime.now(dt.timezone.utc)
        not_before = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=dt.timezone.utc))
        not_after = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=dt.timezone.utc))
        issuer = cert.issuer.rfc4514_string()
        subject = cert.subject.rfc4514_string()
        if now < not_before:
            findings.append(
                Finding(
                    "HIGH",
                    "Certificado TLS aun no valido",
                    "TLS",
                    str(port),
                    "El certificado presentado no ha iniciado su periodo de validez.",
                    f"Valido desde {not_before.isoformat()} para subject {subject}.",
                    "Emitir e instalar un certificado valido para el entorno productivo antes de publicar el servicio.",
                    "Criptografia",
                )
            )
        if now > not_after:
            findings.append(
                Finding(
                    "HIGH",
                    "Certificado TLS expirado",
                    "TLS",
                    str(port),
                    "El certificado presentado esta vencido y provoca errores de confianza en clientes.",
                    f"Expiracion {not_after.isoformat()} para subject {subject}.",
                    "Renovar el certificado con una CA confiable y automatizar renovacion y monitoreo de expiracion.",
                    "Criptografia",
                )
            )
        elif not_after - now <= dt.timedelta(days=30):
            findings.append(
                Finding(
                    "LOW",
                    "Certificado TLS proximo a expirar",
                    "TLS",
                    str(port),
                    "El certificado vence en menos de 30 dias.",
                    f"Expiracion {not_after.isoformat()} para subject {subject}.",
                    "Renovar el certificado antes de la ventana de expiracion y validar automatizacion de renovacion.",
                    "Criptografia",
                )
            )
        if issuer == subject:
            findings.append(
                Finding(
                    "HIGH",
                    "Certificado TLS autofirmado",
                    "TLS",
                    str(port),
                    "El certificado esta autofirmado. Para produccion publica debe encadenar a una CA confiable.",
                    f"Issuer y Subject coinciden: {subject}.",
                    "Instalar certificado emitido por una CA confiable o por la PKI corporativa aceptada por los clientes esperados.",
                    "Criptografia",
                )
            )
    except Exception:
        return findings
    return findings


def parse_nmap_tls(output: str, port: int) -> list[Finding]:
    findings: list[Finding] = []
    current_protocol = ""
    weak_ciphers: set[str] = set()
    deprecated_protocols: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        match = re.search(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1\.2|TLSv1\.3)\b:?", line, re.IGNORECASE)
        if match:
            current_protocol = match.group(1).replace("TLSv1.0", "TLSv1.0").replace("TLSv1.1", "TLSv1.1")
            if current_protocol in {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}:
                deprecated_protocols.add(current_protocol)
        upper = line.upper()
        if current_protocol == "TLSv1.2" and any(token in upper for token in WEAK_TLS_TOKENS) and "TLS_" in upper:
            weak_ciphers.add(short_text(line, 180))

    for protocol in sorted(deprecated_protocols):
        findings.append(
            Finding(
                "CRITICAL",
                f"Protocolo criptografico obsoleto habilitado: {protocol}",
                "TLS",
                str(port),
                f"{protocol} esta habilitado. Estos protocolos no cumplen una linea base moderna para exposicion publica.",
                f"nmap ssl-enum-ciphers reporto soporte para {protocol}.",
                "Deshabilitar SSLv2, SSLv3, TLS 1.0 y TLS 1.1. Mantener TLS 1.3 y TLS 1.2 con suites AEAD y PFS.",
                "Criptografia",
            )
        )
    if weak_ciphers:
        severity = "HIGH" if any("RC4" in item.upper() or "3DES" in item.upper() for item in weak_ciphers) else "MEDIUM"
        findings.append(
            Finding(
                severity,
                "Cipher suites debiles en TLS 1.2",
                "TLS",
                str(port),
                "Se observaron suites TLS 1.2 con algoritmos debiles o modos CBC que no son recomendables para produccion.",
                "; ".join(sorted(weak_ciphers)[:8]),
                (
                    "Restringir TLS 1.2 a ECDHE con AES-GCM o ChaCha20-Poly1305. En Nginx use una lista moderna de "
                    "ssl_ciphers y preferiblemente TLS 1.3; en Apache revise SSLCipherSuite y SSLProtocol."
                ),
                "Criptografia",
            )
        )
    return findings


async def check_hsts(
    target: str,
    port: int,
    session: "aiohttp.ClientSession",
    config: ScanConfig,
) -> Optional[Finding]:
    url = build_url("https", target, port, "/")
    observation = await fetch_http(session, url, timeout_hint=config.timeout + 1.0)
    if observation.status == 0:
        return None
    if not any(header.lower() == "strict-transport-security" for header in observation.headers):
        return Finding(
            "MEDIUM",
            "Cabecera HSTS ausente",
            "HTTPS",
            str(port),
            "El servicio HTTPS no devuelve Strict-Transport-Security, por lo que clientes pueden ser degradados a HTTP en ciertos escenarios.",
            f"{url} respondio HTTP {observation.status} sin Strict-Transport-Security.",
            "Agregar Strict-Transport-Security con max-age adecuado, includeSubDomains y preload cuando la cobertura de HTTPS este validada.",
            "Criptografia",
        )
    return None


async def evaluate_tls(
    target: str,
    tcp_results: list[PortResult],
    session: "aiohttp.ClientSession",
    config: ScanConfig,
) -> list[Finding]:
    open_ports = {result.port for result in tcp_results if result.state == "open"}
    tls_ports = sorted(port for port in open_ports if port in {443, 8443})
    findings: list[Finding] = []
    for port in tls_ports:
        nmap_result = await run_nmap(
            config,
            ["-Pn", "-p", str(port), "--script", "ssl-enum-ciphers,ssl-cert", target],
        )
        if nmap_result and nmap_result.stdout:
            findings.extend(parse_nmap_tls(nmap_result.stdout, port))

        versions: list[tuple[str, ssl.TLSVersion]] = []
        for attr in ("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"):
            if hasattr(ssl.TLSVersion, attr):
                versions.append((attr.replace("_", "."), getattr(ssl.TLSVersion, attr)))

        cert_der = b""
        tls12_cipher = ""
        supported_versions: list[str] = []
        for label, version in versions:
            ok, negotiated, cipher, cert, _ = await asyncio.to_thread(tls_handshake_sync, target, port, version, config)
            if ok:
                supported_versions.append(negotiated or label)
                if cert and not cert_der:
                    cert_der = cert
                if "1.2" in (negotiated or label):
                    tls12_cipher = cipher
                    upper_cipher = cipher.upper()
                    if any(token in upper_cipher for token in WEAK_TLS_TOKENS):
                        findings.append(
                            Finding(
                                "MEDIUM",
                                "Cipher seleccionado en TLS 1.2 requiere revision",
                                "TLS",
                                str(port),
                                "La negociacion TLS 1.2 selecciono un cipher con indicadores de debilidad o modo no AEAD.",
                                f"Cipher negociado: {cipher}.",
                                "Priorizar ECDHE con AES-GCM o ChaCha20-Poly1305 y remover suites CBC/3DES/RC4.",
                                "Criptografia",
                            )
                        )

        for deprecated in [version for version in supported_versions if version in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}]:
            findings.append(
                Finding(
                    "CRITICAL",
                    f"Protocolo criptografico obsoleto habilitado: {deprecated}",
                    "TLS",
                    str(port),
                    "La prueba de handshake confirmo soporte de un protocolo criptografico obsoleto.",
                    f"Handshake exitoso usando {deprecated}.",
                    "Deshabilitar protocolos heredados y permitir solo TLS 1.2 fuerte y TLS 1.3.",
                    "Criptografia",
                )
            )

        if not cert_der:
            ok, _, _, cert, _ = await asyncio.to_thread(
                tls_handshake_sync,
                target,
                port,
                getattr(ssl.TLSVersion, "TLSv1_2"),
                config,
            )
            if ok:
                cert_der = cert
        findings.extend(certificate_findings(cert_der, target, port))

        hsts_finding = await check_hsts(target, port, session, config)
        if hsts_finding:
            findings.append(hsts_finding)

        if supported_versions and "TLSv1.3" not in supported_versions and tls12_cipher:
            upper = tls12_cipher.upper()
            if not any(token in upper for token in ["GCM", "CHACHA20"]):
                findings.append(
                    Finding(
                        "MEDIUM",
                        "TLS sin evidencia de AEAD moderno",
                        "TLS",
                        str(port),
                        "No se confirmo TLS 1.3 y el cipher TLS 1.2 observado no demuestra uso de AEAD moderno.",
                        f"Versiones negociadas: {', '.join(supported_versions)}; cipher TLS 1.2: {tls12_cipher}.",
                        "Habilitar TLS 1.3 o restringir TLS 1.2 a ECDHE con AES-GCM o ChaCha20-Poly1305.",
                        "Criptografia",
                    )
                )
    return findings


def missing_security_headers(observation: HttpObservation) -> list[str]:
    headers = observation.headers
    missing: list[str] = []
    csp = get_header(headers, "Content-Security-Policy")
    x_frame = get_header(headers, "X-Frame-Options")
    if not csp:
        missing.append("Content-Security-Policy")
    if not x_frame and "frame-ancestors" not in csp.lower():
        missing.append("X-Frame-Options o frame-ancestors")
    if get_header(headers, "X-Content-Type-Options").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if not get_header(headers, "Referrer-Policy"):
        missing.append("Referrer-Policy")
    if not get_header(headers, "Permissions-Policy"):
        missing.append("Permissions-Policy")
    return missing


async def evaluate_http_security_headers(
    target: str,
    tcp_results: list[PortResult],
    waf: WafResult,
    session: "aiohttp.ClientSession",
    config: ScanConfig,
) -> list[Finding]:
    findings: list[Finding] = []
    services = web_services_from_results(target, tcp_results, waf)
    unsafe_methods_seen: set[tuple[str, int]] = set()
    for scheme, port in services:
        root_url = build_url(scheme, target, port, "/")
        observation = await fetch_http(session, root_url, timeout_hint=config.timeout + 1.0)
        if observation.status == 0:
            continue

        if scheme == "http":
            location = get_header(observation.headers, "Location")
            redirects_to_https = observation.status in REDIRECT_STATUSES and location.lower().startswith("https://")
            if not redirects_to_https:
                findings.append(
                    Finding(
                        "MEDIUM",
                        "HTTP no fuerza redireccion a HTTPS",
                        "HTTP",
                        str(port),
                        "El servicio HTTP no redirige de forma clara hacia HTTPS, lo que permite trafico no cifrado o degradacion del canal.",
                        f"{root_url} respondio HTTP {observation.status}; Location: {location or 'sin cabecera Location'}.",
                        "Configurar redireccion permanente de HTTP a HTTPS y publicar aplicaciones productivas solo por canales cifrados.",
                        "HTTP Hardening",
                    )
                )

        if scheme == "https":
            missing = missing_security_headers(observation)
            if missing:
                findings.append(
                    Finding(
                        "LOW",
                        "Cabeceras de seguridad HTTP incompletas",
                        "HTTPS",
                        str(port),
                        "Faltan cabeceras defensivas que reducen riesgos de clickjacking, MIME sniffing, fuga de referer o abuso de APIs del navegador.",
                        f"{root_url} no presenta: {', '.join(missing)}.",
                        (
                            "Agregar una politica CSP acorde a la aplicacion, X-Content-Type-Options: nosniff, "
                            "Referrer-Policy, Permissions-Policy y proteccion anti-frame mediante CSP frame-ancestors o X-Frame-Options."
                        ),
                        "HTTP Hardening",
                    )
                )

        options = await fetch_http(session, root_url, timeout_hint=config.timeout + 1.0, method="OPTIONS")
        allow = f"{get_header(options.headers, 'Allow')} {get_header(options.headers, 'Public')}"
        unsafe_methods = sorted(
            method for method in {"PUT", "DELETE", "TRACE", "CONNECT"} if re.search(rf"\b{method}\b", allow, re.IGNORECASE)
        )
        if unsafe_methods:
            unsafe_methods_seen.add((scheme, port))
            findings.append(
                Finding(
                    "HIGH",
                    "Metodos HTTP peligrosos anunciados",
                    "HTTP/S",
                    str(port),
                    "El servicio anuncia metodos HTTP que suelen ser innecesarios y peligrosos en produccion.",
                    f"OPTIONS {root_url} devolvio Allow/Public: {short_text(allow, 260)}.",
                    "Deshabilitar PUT, DELETE, TRACE y CONNECT salvo requerimiento explicito controlado. Restringirlos por autenticacion, origen y capa de aplicacion.",
                    "HTTP Hardening",
                )
            )

        trace = await fetch_http(session, root_url, timeout_hint=config.timeout + 1.0, method="TRACE")
        if (scheme, port) not in unsafe_methods_seen and trace.status in {200, 201, 202}:
            findings.append(
                Finding(
                    "HIGH",
                    "Metodo HTTP TRACE habilitado",
                    "HTTP/S",
                    str(port),
                    "TRACE habilitado puede exponer cabeceras y facilitar ataques de Cross-Site Tracing en configuraciones vulnerables.",
                    f"TRACE {root_url} respondio HTTP {trace.status}.",
                    "Deshabilitar TRACE en el servidor web. En Apache use 'TraceEnable off'; en Nginx bloquear metodos no permitidos.",
                    "HTTP Hardening",
                )
            )
    return findings


async def evaluate_smb(target: str, tcp_results: list[PortResult], config: ScanConfig) -> list[Finding]:
    open_smb_ports = [result.port for result in tcp_results if result.state == "open" and result.port in {139, 445}]
    if not open_smb_ports:
        return []
    findings: list[Finding] = []
    nmap_result = await run_nmap(
        config,
        [
            "-Pn",
            "-p",
            ",".join(str(port) for port in open_smb_ports),
            "--script",
            "smb-protocols,smb-security-mode,smb2-security-mode,smb-enum-shares",
            target,
        ],
    )
    if not nmap_result or not nmap_result.stdout:
        findings.append(
            Finding(
                "MEDIUM",
                "SMB expuesto sin validacion avanzada",
                "SMB",
                ",".join(str(port) for port in open_smb_ports),
                "No se pudo ejecutar validacion SMB avanzada. La exposicion ya fue registrada y requiere revision manual.",
                "nmap no disponible o no devolvio salida para scripts SMB.",
                "Instalar nmap para validar dialectos SMB, firmado y acceso anonimo. Mantener SMB bloqueado desde redes no confiables.",
                "SMB",
            )
        )
        return findings

    output = nmap_result.stdout
    lower = output.lower()
    ports = ",".join(str(port) for port in open_smb_ports)
    if "smbv1" in lower or "nt lm 0.12" in lower:
        findings.append(
            Finding(
                "CRITICAL",
                "SMBv1 habilitado",
                "SMB",
                ports,
                "SMBv1 es un protocolo obsoleto asociado a vulnerabilidades criticas como EternalBlue.",
                "nmap smb-protocols reporto soporte SMBv1/NT LM 0.12.",
                (
                    "Deshabilitar SMBv1. En Windows: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; "
                    "validar que clientes legacy no dependan del protocolo."
                ),
                "SMB",
            )
        )
    if re.search(r"message signing.*(disabled|not required|not\s+required)", lower, re.DOTALL):
        findings.append(
            Finding(
                "HIGH",
                "SMB message signing no requerido",
                "SMB",
                ports,
                "SMB sin firmado obligatorio permite ataques de relay o manipulacion en ciertos escenarios.",
                "nmap smb-security-mode/smb2-security-mode reporto firmado deshabilitado o no requerido.",
                (
                    "Requerir firmado SMB. En Windows configure 'Microsoft network server: Digitally sign communications "
                    "(always)' y politicas equivalentes para clientes."
                ),
                "SMB",
            )
        )
    if re.search(r"(anonymous|guest).*(read|write|share|access|allowed)", lower, re.DOTALL):
        findings.append(
            Finding(
                "CRITICAL",
                "Acceso SMB anonimo o invitado detectado",
                "SMB",
                ports,
                "El acceso anonimo a SMB permite enumeracion o acceso a recursos sin credenciales validas.",
                "La salida de nmap smb-enum-shares contiene indicios de acceso anonymous/guest.",
                "Deshabilitar sesiones nulas e invitado, revisar permisos de shares y aplicar autenticacion obligatoria.",
                "SMB",
            )
        )
    return findings


def ssh_password_auth_paramiko(target: str, port: int, timeout: float) -> Optional[set[str]]:
    try:
        import paramiko
    except Exception:
        return None

    usernames = ["root", "admin", "administrator", "user"]
    discovered: set[str] = set()
    for username in usernames:
        try:
            sock = socket.create_connection((target, port), timeout=timeout)
            transport = paramiko.Transport(sock)
            transport.banner_timeout = timeout
            transport.auth_timeout = timeout
            transport.start_client(timeout=timeout)
            try:
                transport.auth_none(username)
            except paramiko.BadAuthenticationType as exc:
                discovered.update(str(item) for item in exc.allowed_types)
            except paramiko.AuthenticationException:
                pass
            finally:
                transport.close()
            if discovered:
                break
        except Exception:
            continue
    return discovered if discovered else None


async def evaluate_ssh(target: str, tcp_results: list[PortResult], config: ScanConfig) -> list[Finding]:
    ssh_result = next((result for result in tcp_results if result.port == 22 and result.state == "open"), None)
    if not ssh_result:
        return []

    findings: list[Finding] = []
    if ssh_result.banner and re.search(r"OpenSSH[_ -]?\d|Ubuntu|Debian|FreeBSD|CentOS|Windows|protocol", ssh_result.banner, re.IGNORECASE):
        findings.append(
            Finding(
                "MEDIUM",
                "Banner SSH informativo",
                "SSH",
                "22",
                "El banner SSH revela implementacion, version o plataforma del sistema.",
                ssh_result.banner,
                "Reducir informacion en Banner y VersionAddendum de sshd_config. Mantener OpenSSH actualizado.",
                "SSH",
            )
        )

    methods = await asyncio.to_thread(ssh_password_auth_paramiko, target, 22, config.timeout)
    if methods is None:
        nmap_result = await run_nmap(
            config,
            ["-Pn", "-p", "22", "--script", "ssh-auth-methods", "--script-args", "ssh.user=root", target],
        )
        if nmap_result and nmap_result.stdout:
            found = set(re.findall(r"\b(publickey|password|keyboard-interactive|gssapi-[\w-]+)\b", nmap_result.stdout, re.IGNORECASE))
            methods = {item.lower() for item in found}

    if methods and ({"password", "keyboard-interactive"} & {item.lower() for item in methods}):
        findings.append(
            Finding(
                "HIGH",
                "SSH permite autenticacion por contraseña",
                "SSH",
                "22",
                "La linea base de administracion segura requiere llaves criptograficas y controles adicionales; las contraseñas expuestas elevan riesgo de fuerza bruta.",
                f"Metodos anunciados: {', '.join(sorted(methods))}.",
                (
                    "En sshd_config use 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', "
                    "'PubkeyAuthentication yes' y 'PermitRootLogin no'. Reinicie sshd tras validar acceso por llave."
                ),
                "SSH",
            )
        )
    return findings


async def evaluate_rdp(target: str, tcp_results: list[PortResult], config: ScanConfig) -> list[Finding]:
    if not any(result.port == 3389 and result.state == "open" for result in tcp_results):
        return []
    findings: list[Finding] = []
    nmap_result = await run_nmap(config, ["-Pn", "-p", "3389", "--script", "rdp-enum-encryption", target])
    if not nmap_result or not nmap_result.stdout:
        findings.append(
            Finding(
                "MEDIUM",
                "RDP requiere validacion manual de NLA",
                "RDP",
                "3389",
                "No se pudo confirmar si NLA es obligatorio. RDP publico debe validarse antes de produccion.",
                "nmap rdp-enum-encryption no disponible o sin salida.",
                "Ejecutar validacion con nmap rdp-enum-encryption. Requerir NLA, TLS y acceso por VPN/RD Gateway con MFA.",
                "RDP",
            )
        )
        return findings

    output = nmap_result.stdout
    if re.search(r"Native RDP:\s*SUCCESS", output, re.IGNORECASE):
        findings.append(
            Finding(
                "HIGH",
                "RDP permite conexion sin NLA obligatorio",
                "RDP",
                "3389",
                "El servidor acepta seguridad RDP nativa, lo que indica que NLA no es estrictamente obligatorio.",
                "nmap rdp-enum-encryption reporto Native RDP: SUCCESS.",
                "Habilitar 'Require user authentication for remote connections by using Network Level Authentication' y restringir origenes.",
                "RDP",
            )
        )
    if re.search(r"(Encryption level:\s*(Low|Client Compatible)|40-bit|56-bit)", output, re.IGNORECASE):
        findings.append(
            Finding(
                "HIGH",
                "RDP acepta cifrado debil",
                "RDP",
                "3389",
                "La configuracion RDP permite niveles de cifrado debiles o compatibles con cliente.",
                short_text(output, 600),
                "Forzar nivel de cifrado alto/FIPS segun politica corporativa y usar TLS con certificados confiables.",
                "RDP",
            )
        )
    return findings


def web_services_from_results(target: str, tcp_results: list[PortResult], waf: WafResult) -> list[tuple[str, int]]:
    services: set[tuple[str, int]] = set()
    for result in tcp_results:
        if result.state != "open":
            continue
        if result.port in {80, 8080}:
            services.add(("http", result.port))
        if result.port in {443, 8443}:
            services.add(("https", result.port))
    for obs in waf.observations:
        if obs.status == 0:
            continue
        split = urlsplit(obs.url)
        if split.scheme in {"http", "https"}:
            port = split.port or (443 if split.scheme == "https" else 80)
            services.add((split.scheme, port))
    return sorted(services, key=lambda item: (item[1], item[0]))


def sensitive_route_finding(url: str, status: int, size: int) -> Optional[Finding]:
    lower = url.lower()
    sensitive_map = [
        ("/.env", "Archivo .env expuesto", "HIGH", "Puede contener secretos, credenciales o variables de entorno."),
        ("/.git", "Repositorio Git expuesto", "HIGH", "Puede permitir recuperacion de codigo fuente e historial."),
        (".bak", "Archivo de respaldo expuesto", "MEDIUM", "Puede revelar codigo o configuracion historica."),
        (".sql", "Dump SQL expuesto", "HIGH", "Puede contener datos sensibles o credenciales."),
        ("backup", "Recurso de respaldo expuesto", "MEDIUM", "Los respaldos web suelen incluir configuracion o datos internos."),
    ]
    for token, title, severity, impact in sensitive_map:
        if token in lower and status in {200, 206}:
            return Finding(
                severity,
                title,
                "HTTP/S",
                "-",
                impact,
                f"{url} respondio HTTP {status} con {size} bytes.",
                "Retirar archivos sensibles del webroot, bloquear dotfiles, mover respaldos a almacenamiento privado y rotar secretos expuestos.",
                "Fuzzing",
            )
    admin_tokens = ["/admin", "/administrator", "/wp-admin", "/phpmyadmin", "/panel", "/dashboard"]
    if any(token in lower for token in admin_tokens) and status in {200, 401, 403}:
        return Finding(
            "MEDIUM",
            "Panel administrativo descubierto",
            "HTTP/S",
            "-",
            "Se identifico una ruta administrativa o de autenticacion expuesta.",
            f"{url} respondio HTTP {status} con {size} bytes.",
            "Restringir paneles por VPN/allowlist, aplicar MFA, rate limiting, alertas de autenticacion y WAF con reglas especificas.",
            "Fuzzing",
        )
    return None


def mutate_uri(template: str, original_path: str) -> str:
    path = original_path if original_path.startswith("/") else "/" + original_path
    if "{path}" in template:
        mutated = template.replace("{path}", path)
    elif template.startswith("/"):
        mutated = template.rstrip("/") + path
    else:
        mutated = path + template
    if not mutated.startswith("/"):
        mutated = "/" + mutated
    return mutated


async def attempt_403_bypass(
    session: "aiohttp.ClientSession",
    base_url: str,
    original_path: str,
    payloads: list[BypassPayload],
    config: ScanConfig,
) -> Optional[Finding]:
    split = urlsplit(base_url)
    for payload in payloads:
        test_headers = dict(payload.headers)
        test_path = original_path
        if payload.uri_template:
            test_path = mutate_uri(payload.uri_template, original_path)
        test_url = urlunsplit((split.scheme, split.netloc, test_path, "", ""))
        observation = await fetch_http(session, test_url, headers=test_headers, timeout_hint=config.timeout + 1.0)
        if observation.status in {200, 204, 206}:
            return Finding(
                "CRITICAL",
                "Bypass 403 exitoso",
                "HTTP/S",
                "-",
                "Un recurso que respondia 403 fue accesible mediante mutacion elemental de cabecera o URI.",
                f"Base {base_url} devolvio 403; payload '{payload.name}' devolvio HTTP {observation.status} en {test_url}.",
                (
                    "Aplicar controles de autorizacion en la aplicacion y servidor de origen, no solo en proxy. "
                    "Normalizar rutas antes de autorizar y no confiar en cabeceras X-Forwarded-* salvo desde proxies confiables."
                ),
                "Fuzzing",
            )
    return None


async def collect_soft_redirect_signatures(
    target: str,
    services: list[tuple[str, int]],
    session: "aiohttp.ClientSession",
    config: ScanConfig,
) -> set[str]:
    signatures: set[str] = set()
    probes: list[tuple[str, int, str]] = []
    marker = uuid.uuid4().hex[:12]
    for scheme, port in services:
        probes.extend(
            [
                (scheme, port, f"/__baseline_audit_missing_{marker}"),
                (scheme, port, f"/__baseline_audit_missing_{marker}.txt"),
                (scheme, port, f"/__baseline_audit_missing_{marker}/admin"),
            ]
        )

    async def probe(scheme: str, port: int, path: str) -> None:
        url = build_url(scheme, target, port, path)
        observation = await fetch_http(session, url, timeout_hint=config.timeout + 1.0)
        if observation.status in REDIRECT_STATUSES:
            signatures.add(redirect_signature(scheme, port, observation))

    await asyncio.gather(*(probe(scheme, port, path) for scheme, port, path in probes))
    return signatures


async def fuzz_web(
    target: str,
    tcp_results: list[PortResult],
    waf: WafResult,
    routes: list[str],
    payloads: list[BypassPayload],
    session: "aiohttp.ClientSession",
    config: ScanConfig,
) -> tuple[list[Finding], list[WebResource], list[WebResource]]:
    services = web_services_from_results(target, tcp_results, waf)
    if not services or config.skip_fuzz:
        return [], [], []

    selected_routes = [normalize_route(route) for route in routes]
    if config.fuzz_limit:
        selected_routes = selected_routes[: config.fuzz_limit]

    findings: list[Finding] = []
    records: list[FuzzRecord] = []
    semaphore = asyncio.Semaphore(config.http_concurrency)
    finding_keys: set[str] = set()
    soft_redirect_signatures = await collect_soft_redirect_signatures(target, services, session, config)

    async def probe_route(scheme: str, port: int, route: str) -> None:
        async with semaphore:
            url = build_url(scheme, target, port, route)
            observation = await fetch_http(session, url, timeout_hint=config.timeout + 1.0)
            if observation.status == 0:
                return
            size = http_body_size(observation)
            location = get_header(observation.headers, "Location")
            signature = redirect_signature(scheme, port, observation) if observation.status in REDIRECT_STATUSES else ""
            records.append(
                FuzzRecord(
                    scheme=scheme,
                    port=port,
                    route=route,
                    url=url,
                    observation=observation,
                    size=size,
                    location=location,
                    signature=signature,
                )
            )
            if observation.status == 403:
                bypass = await attempt_403_bypass(session, url, route, payloads, config)
                if bypass:
                    key = f"{bypass.title}:{url}"
                    if key not in finding_keys:
                        finding_keys.add(key)
                        findings.append(bypass)

    tasks = [probe_route(scheme, port, route) for scheme, port in services for route in selected_routes]
    await asyncio.gather(*tasks)

    redirect_counts: dict[str, int] = {}
    for record in records:
        if record.signature:
            redirect_counts[record.signature] = redirect_counts.get(record.signature, 0) + 1

    noisy_redirects = {
        signature
        for signature, count in redirect_counts.items()
        if count >= SOFT_REDIRECT_THRESHOLD
    } | soft_redirect_signatures

    resources: list[WebResource] = []
    suppressed: list[WebResource] = []
    for record in records:
        observation = record.observation
        if observation.status in REDIRECT_STATUSES and record.signature in noisy_redirects:
            location = normalized_redirect_location(record.location)
            note = "Redireccion repetitiva filtrada"
            if is_probable_auth_redirect(location):
                note = "Redireccion comun a login filtrada"
            suppressed.append(
                WebResource(
                    url=record.url,
                    status=observation.status,
                    size=record.size,
                    note=note,
                    location=location,
                    fingerprint=record.signature,
                    suppressed=True,
                )
            )
            continue

        if observation.status in {200, 204, 206, 301, 302, 303, 307, 308, 401, 403}:
            if observation.status == 403:
                note = "Forbidden; bypass evaluado"
            elif observation.status in REDIRECT_STATUSES:
                location = normalized_redirect_location(record.location)
                note = f"Redireccion unica a {location or 'destino no informado'}"
            elif observation.status == 401:
                note = "Autenticacion requerida"
            else:
                note = "Recurso accesible"
            resources.append(
                WebResource(
                    url=record.url,
                    status=observation.status,
                    size=record.size,
                    note=note,
                    location=normalized_redirect_location(record.location),
                    fingerprint=record.signature,
                )
            )

        route_finding = sensitive_route_finding(record.url, observation.status, record.size)
        if route_finding:
            key = f"{route_finding.title}:{record.url}:{observation.status}"
            if key not in finding_keys:
                finding_keys.add(key)
                findings.append(route_finding)

    resources.sort(key=lambda item: (item.status, item.url))
    suppressed.sort(key=lambda item: (item.status, item.fingerprint, item.url))
    return findings, resources[:200], suppressed[:200]


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    deduped: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.severity, finding.title, finding.protocol, finding.port)
        if key not in deduped:
            deduped[key] = finding
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    return sorted(deduped.values(), key=lambda item: (order[item.severity], item.title))


def calculate_score_and_verdict(findings: list[Finding]) -> tuple[int, str]:
    score = max(0, 100 - sum(finding.penalty for finding in findings))
    has_blocking = any(finding.severity in {"CRITICAL", "HIGH"} for finding in findings)
    verdict = "PASSED (GO)" if score >= 85 and not has_blocking else "FAILED (NO-GO)"
    return score, verdict


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    return {severity: sum(1 for finding in findings if finding.severity == severity) for severity in SEVERITY_PENALTY}


def render_port_list(results: list[PortResult]) -> str:
    open_or_interesting = [result for result in results if result.state in {"open", "open|filtered"}]
    if not open_or_interesting:
        return "<p class='muted'>No se detectaron puertos abiertos en el conjunto evaluado.</p>"
    items = []
    for result in open_or_interesting:
        state_class = "open" if result.state == "open" else "filtered"
        items.append(
            "<li>"
            f"<span class='port'>{html.escape(result.protocol.upper())}/{result.port}</span>"
            f"<span>{html.escape(result.service)}</span>"
            f"<span class='state {state_class}'>{html.escape(result.state)}</span>"
            "</li>"
        )
    return "<ul class='ports'>" + "\n".join(items) + "</ul>"


def render_findings_table(findings: list[Finding]) -> str:
    if not findings:
        return "<p class='ok-text'>No se registraron hallazgos penalizables durante la auditoria.</p>"
    rows = []
    for finding in findings:
        rows.append(
            f"<tr class='sev-{finding.severity.lower()}'>"
            f"<td><span class='badge {finding.severity.lower()}'>{html.escape(finding.severity_es)}</span></td>"
            f"<td>{html.escape(finding.title)}</td>"
            f"<td>{html.escape(finding.protocol)} {html.escape(str(finding.port))}</td>"
            f"<td>{html.escape(finding.description)}</td>"
            f"<td><code>{html.escape(short_text(finding.evidence, 420))}</code></td>"
            f"<td>{finding.penalty}</td>"
            "</tr>"
        )
    return (
        "<div class='table-wrap'><table id='findingsTable'>"
        "<thead><tr>"
        "<th>Severidad</th><th>Riesgo</th><th>Protocolo/Puerto</th><th>Impacto tecnico</th><th>Evidencia</th><th>Penalizacion</th>"
        "</tr></thead><tbody>"
        + "\n".join(rows)
        + "</tbody></table></div>"
    )


def render_recommendations(findings: list[Finding]) -> str:
    if not findings:
        return "<p class='ok-text'>Mantener monitoreo continuo, gestion de parches y revision periodica de la exposicion externa.</p>"
    seen: set[str] = set()
    items = []
    for finding in findings:
        key = f"{finding.title}:{finding.recommendation}"
        if key in seen:
            continue
        seen.add(key)
        items.append(
            "<li>"
            f"<strong>{html.escape(finding.title)}:</strong> {html.escape(finding.recommendation)}"
            "</li>"
        )
    return "<ol class='recommendations'>" + "\n".join(items) + "</ol>"


def render_waf_summary(waf: WafResult) -> str:
    tech = ", ".join(waf.technologies) if waf.technologies else "Sin WAF identificado"
    proxies = ", ".join(waf.reverse_proxies) if waf.reverse_proxies else "Sin proxy inverso concluyente"
    evidence = "".join(f"<li>{html.escape(item)}</li>" for item in waf.evidence[:8])
    return (
        "<div class='summary-grid'>"
        f"<div><span class='label'>WAF</span><strong>{html.escape(tech)}</strong></div>"
        f"<div><span class='label'>Proxy</span><strong>{html.escape(proxies)}</strong></div>"
        f"<div><span class='label'>Confianza</span><strong>{html.escape(waf.confidence)}</strong></div>"
        "</div>"
        f"<ul class='evidence-list'>{evidence}</ul>"
    )


def render_web_resources(resources: list[WebResource], suppressed: list[WebResource]) -> str:
    if not resources:
        base = "<p class='muted'>No se registraron recursos web relevantes durante el fuzzing.</p>"
    else:
        rows = []
        for resource in resources[:80]:
            destination = resource.location or "-"
            rows.append(
                "<tr>"
                f"<td>{html.escape(str(resource.status))}</td>"
                f"<td><code>{html.escape(resource.url)}</code></td>"
                f"<td>{html.escape(destination)}</td>"
                f"<td>{resource.size}</td>"
                f"<td>{html.escape(resource.note)}</td>"
                "</tr>"
            )
        base = (
            "<div class='table-wrap compact'><table>"
            "<thead><tr><th>HTTP</th><th>URL</th><th>Destino</th><th>Bytes</th><th>Nota</th></tr></thead>"
            "<tbody>"
            + "\n".join(rows)
            + "</tbody></table></div>"
        )
    if not suppressed:
        return base

    grouped: dict[str, tuple[int, WebResource]] = {}
    for resource in suppressed:
        fingerprint = resource.fingerprint or f"{resource.status}:{resource.location}:{resource.size}"
        count, sample = grouped.get(fingerprint, (0, resource))
        grouped[fingerprint] = (count + 1, sample)

    rows = []
    for _, (count, sample) in sorted(grouped.items(), key=lambda item: (-item[1][0], item[1][1].location))[:12]:
        rows.append(
            "<tr>"
            f"<td>{count}</td>"
            f"<td>{html.escape(str(sample.status))}</td>"
            f"<td>{html.escape(sample.location or '-')}</td>"
            f"<td>{sample.size}</td>"
            f"<td><code>{html.escape(sample.url)}</code></td>"
            f"<td>{html.escape(sample.note)}</td>"
            "</tr>"
        )
    noise = (
        "<details class='noise-panel'>"
        f"<summary>{len(suppressed)} redirecciones repetitivas filtradas del reporte principal</summary>"
        "<p class='muted'>Se agruparon respuestas con el mismo codigo HTTP, destino, tamano y huella de cuerpo. Esto evita falsos positivos cuando el sitio redirige rutas inexistentes al login.</p>"
        "<div class='table-wrap compact'><table>"
        "<thead><tr><th>Coincidencias</th><th>HTTP</th><th>Destino</th><th>Bytes</th><th>Ejemplo</th><th>Clasificacion</th></tr></thead>"
        "<tbody>"
        + "\n".join(rows)
        + "</tbody></table></div></details>"
    )
    return base + noise


def category_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.category] = counts.get(finding.category, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def executive_narrative(report: TargetReport) -> str:
    blockers = [finding for finding in report.findings if finding.severity in {"CRITICAL", "HIGH"}]
    if report.verdict.startswith("PASSED"):
        return (
            "El objetivo cumple la linea base evaluada para exposicion publica. No se detectaron hallazgos "
            "criticos o altos y el puntaje residual se mantiene dentro del umbral de aprobacion."
        )
    if blockers:
        top = ", ".join(finding.title for finding in blockers[:3])
        return (
            "El objetivo no debe publicarse hasta remediar los hallazgos bloqueantes. "
            f"Los principales riesgos detectados son: {top}."
        )
    return (
        "El objetivo no alcanza el puntaje minimo de aprobacion. Aunque no hay hallazgos criticos o altos, "
        "la acumulacion de desviaciones requiere remediacion antes de produccion."
    )


def render_executive_summary(report: TargetReport) -> str:
    counts = severity_counts(report.findings)
    blockers = counts["CRITICAL"] + counts["HIGH"]
    return (
        "<section class='executive'>"
        "<h2>Resumen Ejecutivo</h2>"
        f"<p>{html.escape(executive_narrative(report))}</p>"
        "<div class='decision-grid'>"
        f"<div><span class='label'>Decision</span><strong>{html.escape(report.verdict)}</strong></div>"
        f"<div><span class='label'>Score</span><strong>{report.score}/100</strong></div>"
        f"<div><span class='label'>Hallazgos bloqueantes</span><strong>{blockers}</strong></div>"
        f"<div><span class='label'>Ruido web filtrado</span><strong>{len(report.suppressed_web_resources)}</strong></div>"
        "</div>"
        "</section>"
    )


def render_control_coverage(report: TargetReport) -> str:
    categories = category_counts(report.findings)
    rows = []
    controls = [
        ("Reconocimiento", "WAF, proxy inverso y fugas de banners"),
        ("Superficie", "Puertos TCP/UDP criticos expuestos"),
        ("Criptografia", "TLS, certificados, HSTS y cipher suites"),
        ("HTTP Hardening", "Redireccion HTTPS, cabeceras y metodos HTTP"),
        ("SMB", "Dialectos SMB, firmado y acceso anonimo"),
        ("SSH", "Banner y metodos de autenticacion"),
        ("RDP", "NLA y cifrado RDP"),
        ("Fuzzing", "Recursos ocultos y bypass 403"),
    ]
    for category, description in controls:
        count = categories.get(category, 0)
        status = "Con hallazgos" if count else "Sin hallazgos penalizables"
        cls = "warn" if count else "pass"
        rows.append(
            "<tr>"
            f"<td>{html.escape(category)}</td>"
            f"<td>{html.escape(description)}</td>"
            f"<td><span class='control {cls}'>{html.escape(status)}</span></td>"
            f"<td>{count}</td>"
            "</tr>"
        )
    return (
        "<section>"
        "<h2>Cobertura de Controles</h2>"
        "<div class='table-wrap compact'><table>"
        "<thead><tr><th>Control</th><th>Validacion</th><th>Estado</th><th>Hallazgos</th></tr></thead>"
        "<tbody>"
        + "\n".join(rows)
        + "</tbody></table></div>"
        "</section>"
    )


def render_scope_details(report: TargetReport) -> str:
    tcp_ports = ", ".join(str(result.port) for result in report.tcp_results if result.state == "open") or "Ninguno"
    udp_ports = ", ".join(str(result.port) for result in report.udp_results if result.state == "open") or "Ninguno"
    web_count = len(report.web_resources)
    return (
        "<section>"
        "<h2>Alcance Tecnico Ejecutado</h2>"
        "<div class='summary-grid scope-grid'>"
        f"<div><span class='label'>Objetivo</span><strong>{html.escape(report.target)}</strong></div>"
        f"<div><span class='label'>TCP abiertos</span><strong>{html.escape(tcp_ports)}</strong></div>"
        f"<div><span class='label'>UDP confirmados</span><strong>{html.escape(udp_ports)}</strong></div>"
        f"<div><span class='label'>Recursos web relevantes</span><strong>{web_count}</strong></div>"
        "</div>"
        "</section>"
    )


def write_html_report(report: TargetReport) -> None:
    counts = severity_counts(report.findings)
    verdict_class = "go" if report.verdict.startswith("PASSED") else "nogo"
    generated = report.finished_at.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    started = report.started_at.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    open_ports = [result for result in [*report.tcp_results, *report.udp_results] if result.state == "open"]
    css = """
    :root {
      --bg: #f4f6f8;
      --panel: #ffffff;
      --ink: #111827;
      --muted: #667085;
      --line: #d9dee7;
      --critical: #a61b1b;
      --high: #c2410c;
      --medium: #b7791f;
      --low: #28745d;
      --info: #475569;
      --good: #147a54;
      --bad: #a61b1b;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--ink); font-family: Inter, Segoe UI, Roboto, Arial, sans-serif; line-height: 1.45; }
    header { background: #111827; color: #fff; padding: 34px 42px; }
    header .topline { display: flex; justify-content: space-between; gap: 20px; align-items: flex-start; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 30px; letter-spacing: 0; }
    h2 { margin: 0 0 16px; font-size: 20px; letter-spacing: 0; }
    h3 { margin: 0 0 10px; font-size: 16px; letter-spacing: 0; }
    .subtitle { color: #cbd5e1; margin-top: 6px; }
    .verdict { min-width: 210px; padding: 18px 20px; border: 1px solid rgba(255,255,255,.25); border-radius: 8px; text-align: right; }
    .verdict.go { background: rgba(20, 122, 84, .22); }
    .verdict.nogo { background: rgba(166, 27, 27, .22); }
    .verdict .score { display: block; font-size: 42px; font-weight: 800; line-height: 1; }
    .verdict .label { color: #e5e7eb; font-size: 14px; text-transform: uppercase; letter-spacing: .08em; }
    main { padding: 28px 42px 42px; max-width: 1280px; margin: 0 auto; }
    section { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 22px; margin-bottom: 20px; box-shadow: 0 8px 22px rgba(17,24,39,.05); }
    .executive { border-left: 6px solid #334155; }
    .executive p { max-width: 980px; margin: 0 0 18px; color: #344054; font-size: 15px; }
    .metrics { display: grid; grid-template-columns: repeat(5, minmax(130px, 1fr)); gap: 12px; margin-top: 22px; }
    .metric { background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.14); border-radius: 8px; padding: 14px; }
    .metric span { display: block; color: #cbd5e1; font-size: 12px; text-transform: uppercase; letter-spacing: .08em; }
    .metric strong { display: block; margin-top: 5px; color: #fff; font-size: 22px; }
    .summary-grid, .decision-grid { display: grid; grid-template-columns: repeat(3, minmax(180px, 1fr)); gap: 14px; margin-bottom: 14px; }
    .summary-grid > div { border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
    .decision-grid { grid-template-columns: repeat(4, minmax(150px, 1fr)); }
    .decision-grid > div { border: 1px solid var(--line); border-radius: 8px; padding: 14px; background: #f8fafc; }
    .decision-grid strong, .summary-grid strong { overflow-wrap: anywhere; }
    .scope-grid { grid-template-columns: repeat(4, minmax(150px, 1fr)); }
    .label { display: block; color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .08em; margin-bottom: 4px; }
    .ports { list-style: none; padding: 0; margin: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; }
    .ports li { display: flex; justify-content: space-between; align-items: center; gap: 8px; border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
    .port { font-weight: 700; }
    .state { border-radius: 999px; padding: 2px 8px; font-size: 12px; font-weight: 700; }
    .state.open { color: #fff; background: var(--bad); }
    .state.filtered { color: #111827; background: #f6d365; }
    .table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }
    table { width: 100%; border-collapse: collapse; background: #fff; }
    th, td { padding: 12px 14px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
    th { background: #eef2f7; color: #344054; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; white-space: nowrap; cursor: pointer; }
    td code { white-space: pre-wrap; color: #344054; font-family: Consolas, Menlo, monospace; font-size: 12px; }
    .compact th, .compact td { padding: 9px 11px; }
    .badge { display: inline-block; border-radius: 999px; color: #fff; padding: 4px 9px; font-size: 12px; font-weight: 800; min-width: 78px; text-align: center; }
    .badge.critical { background: var(--critical); }
    .badge.high { background: var(--high); }
    .badge.medium { background: var(--medium); }
    .badge.low { background: var(--low); }
    .badge.info { background: var(--info); }
    tr.sev-critical { border-left: 5px solid var(--critical); }
    tr.sev-high { border-left: 5px solid var(--high); }
    tr.sev-medium { border-left: 5px solid var(--medium); }
    tr.sev-low { border-left: 5px solid var(--low); }
    .recommendations { margin: 0; padding-left: 22px; }
    .recommendations li { margin: 0 0 12px; }
    .evidence-list { margin: 8px 0 0; padding-left: 20px; color: #344054; }
    .control { display: inline-block; border-radius: 999px; padding: 4px 9px; font-size: 12px; font-weight: 800; white-space: nowrap; }
    .control.pass { color: #116149; background: #dff3ea; }
    .control.warn { color: #8a4b10; background: #fff1cc; }
    .noise-panel { margin-top: 14px; border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; background: #f8fafc; }
    .noise-panel summary { cursor: pointer; font-weight: 800; color: #334155; }
    .muted { color: var(--muted); }
    .ok-text { color: var(--good); font-weight: 700; }
    footer { max-width: 1280px; margin: 0 auto 34px; padding: 0 42px; color: #475569; font-size: 13px; }
    @media (max-width: 820px) {
      header, main, footer { padding-left: 18px; padding-right: 18px; }
      .metrics, .summary-grid, .decision-grid, .scope-grid { grid-template-columns: 1fr; }
      .verdict { text-align: left; width: 100%; }
    }
    """
    script = """
    document.querySelectorAll('th').forEach(function(th, index) {
      th.addEventListener('click', function() {
        var table = th.closest('table');
        var tbody = table.querySelector('tbody');
        var rows = Array.from(tbody.querySelectorAll('tr'));
        var asc = th.dataset.asc !== 'true';
        rows.sort(function(a, b) {
          var av = a.children[index].innerText.trim();
          var bv = b.children[index].innerText.trim();
          var an = Number(av), bn = Number(bv);
          if (!Number.isNaN(an) && !Number.isNaN(bn)) return asc ? an - bn : bn - an;
          return asc ? av.localeCompare(bv) : bv.localeCompare(av);
        });
        th.dataset.asc = String(asc);
        rows.forEach(function(row) { tbody.appendChild(row); });
      });
    });
    """
    body = f"""<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Security Baseline Audit - {html.escape(report.target)}</title>
  <style>{css}</style>
</head>
<body>
  <header>
    <div class="topline">
      <div>
        <h1>Security Baseline Audit</h1>
        <div class="subtitle">Objetivo: <strong>{html.escape(report.target)}</strong> | Inicio: {html.escape(started)} | Generado: {html.escape(generated)}</div>
      </div>
      <div class="verdict {verdict_class}">
        <span class="label">{html.escape(report.verdict)}</span>
        <span class="score">{report.score}</span>
      </div>
    </div>
    <div class="metrics">
      <div class="metric"><span>Criticos</span><strong>{counts["CRITICAL"]}</strong></div>
      <div class="metric"><span>Altos</span><strong>{counts["HIGH"]}</strong></div>
      <div class="metric"><span>Medios</span><strong>{counts["MEDIUM"]}</strong></div>
      <div class="metric"><span>Bajos</span><strong>{counts["LOW"]}</strong></div>
      <div class="metric"><span>Puertos abiertos</span><strong>{len(open_ports)}</strong></div>
    </div>
  </header>
  <main>
    {render_executive_summary(report)}
    {render_scope_details(report)}
    <section>
      <h2>Resumen de Superficie</h2>
      {render_waf_summary(report.waf)}
      <h3>Puertos TCP/UDP detectados</h3>
      {render_port_list([*report.tcp_results, *report.udp_results])}
    </section>
    {render_control_coverage(report)}
    <section>
      <h2>Desglose Tecnico de Hallazgos</h2>
      {render_findings_table(report.findings)}
    </section>
    <section>
      <h2>Recursos Web Relevantes</h2>
      {render_web_resources(report.web_resources, report.suppressed_web_resources)}
    </section>
    <section>
      <h2>Plan de Accion y Recomendaciones</h2>
      {render_recommendations(report.findings)}
    </section>
  </main>
  <footer>
    <strong>Descargo de responsabilidad:</strong> {html.escape(DISCLAIMER)}
  </footer>
  <script>{script}</script>
</body>
</html>
"""
    report.report_path.write_text(body, encoding="utf-8")


async def audit_target(
    target: str,
    routes: list[str],
    payloads: list[BypassPayload],
    config: ScanConfig,
) -> TargetReport:
    started_at = dt.datetime.now(dt.timezone.utc)
    print(f"[+] Auditando {target}")

    if aiohttp is None:
        raise RuntimeError("aiohttp no esta instalado. Ejecute: pip install aiohttp")

    timeout = aiohttp.ClientTimeout(total=max(config.timeout + 2.0, 5.0))
    connector = aiohttp.TCPConnector(ssl=False, limit=0)
    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers={"User-Agent": config.user_agent, "Accept": "*/*"},
    ) as session:
        tcp_task = asyncio.create_task(scan_tcp_ports(target, config))
        udp_task = asyncio.create_task(scan_udp_ports(target, config))
        waf_task = asyncio.create_task(detect_waf(target, session, config))

        tcp_results = await tcp_task
        udp_results = await udp_task
        waf = await waf_task

        findings: list[Finding] = []
        findings.extend(surface_findings(tcp_results, udp_results))
        findings.extend(findings_from_waf(waf))
        findings.extend(await evaluate_tls(target, tcp_results, session, config))
        findings.extend(await evaluate_http_security_headers(target, tcp_results, waf, session, config))
        findings.extend(await evaluate_smb(target, tcp_results, config))
        findings.extend(await evaluate_ssh(target, tcp_results, config))
        findings.extend(await evaluate_rdp(target, tcp_results, config))
        fuzz_findings, web_resources, suppressed_web_resources = await fuzz_web(
            target,
            tcp_results,
            waf,
            routes,
            payloads,
            session,
            config,
        )
        findings.extend(fuzz_findings)

    findings = dedupe_findings(findings)
    score, verdict = calculate_score_and_verdict(findings)
    finished_at = dt.datetime.now(dt.timezone.utc)
    timestamp = finished_at.astimezone().strftime("%Y%m%d_%H%M%S")
    report_path = config.reports_dir / f"security_baseline_{safe_filename(target)}_{timestamp}.html"
    report = TargetReport(
        target=target,
        started_at=started_at,
        finished_at=finished_at,
        score=score,
        verdict=verdict,
        findings=findings,
        tcp_results=tcp_results,
        udp_results=udp_results,
        waf=waf,
        web_resources=web_resources,
        suppressed_web_resources=suppressed_web_resources,
        report_path=report_path,
    )
    write_html_report(report)
    print(f"[+] {target}: {verdict} score={score} reporte={report_path}")
    return report


async def run_audit(config: ScanConfig) -> list[TargetReport]:
    ensure_runtime_layout(config)
    targets = load_targets(config.targets_file, config.max_cidr_hosts)
    routes = read_clean_lines(config.routes_file, DEFAULT_ROUTES)
    payloads = parse_bypass_payloads(config.bypass_file)

    if not nmap_path(config):
        print("[i] nmap no disponible o deshabilitado; se usaran validaciones nativas con menor profundidad.")
    if x509 is None:
        print("[i] cryptography no disponible; la inspeccion de certificados sera limitada.")

    reports: list[TargetReport] = []
    semaphore = asyncio.Semaphore(config.target_concurrency)

    async def guarded(target: str) -> None:
        async with semaphore:
            try:
                reports.append(await audit_target(target, routes, payloads, config))
            except Exception as exc:
                print(f"[!] Error auditando {target}: {exc}", file=sys.stderr)

    await asyncio.gather(*(guarded(target) for target in targets))
    return reports


def print_summary(reports: list[TargetReport]) -> None:
    if not reports:
        print("[!] No se generaron reportes.")
        return
    print("\nResumen final")
    print("=============")
    for report in reports:
        blockers = sum(1 for finding in report.findings if finding.severity in {"CRITICAL", "HIGH"})
        print(f"- {report.target}: {report.verdict} | score={report.score} | bloqueantes={blockers} | {report.report_path}")


def main() -> int:
    config = parse_args()
    try:
        reports = asyncio.run(run_audit(config))
        print_summary(reports)
        return 0 if all(report.verdict.startswith("PASSED") for report in reports) else 2
    except KeyboardInterrupt:
        print("\n[!] Ejecucion interrumpida por el usuario.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
