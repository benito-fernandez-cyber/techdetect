"""TechDetect - Modulo ampliado de escaneo activo con Nmap.
Incluye soporte automatico IPv4/IPv6, deteccion de SO (-O), versiones de
servicios (-sV) y reporte de puertos abiertos y filtrados.
Requiere Nmap instalado en el sistema. Usar solo con autorizacion explicita."""
import shutil
import socket
import subprocess
from urllib.parse import urlparse
import xml.etree.ElementTree as ET


PERFILES_NMAP = {
    "Comunes (Top 100 + Versiones + SO)": {
        "flags": ["-Pn", "-sV", "-O", "--osscan-guess", "--top-ports", "100", "-T4"],
        "timeout": 120,
    },
    "Estandar (Top 1000 + Scripts NSE + SO)": {
        "flags": ["-Pn", "-sV", "-sC", "-O", "--osscan-guess", "--top-ports", "1000", "-T4"],
        "timeout": 240,
    },
    "Profundo (65535 puertos + Scripts NSE)": {
        "flags": ["-Pn", "-sV", "-sC", "-p-", "-T4"],
        "timeout": 600,
    },
}


def extraer_host(url):
    """Convierte 'https://ejemplo.com/ruta' o '10.10.10.10' en el hostname limpio."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    return parsed.hostname or url


def _es_solo_ipv6(host):
    """Comprueba si el host solo tiene registro IPv6 (AAAA) y no IPv4 (A)."""
    try:
        socket.getaddrinfo(host, None, socket.AF_INET)
        return False
    except socket.gaierror:
        try:
            socket.getaddrinfo(host, None, socket.AF_INET6)
            return True
        except socket.gaierror:
            return False


def ejecutar_nmap(url, perfil="Comunes (Top 100 + Versiones + SO)"):
    """Ejecuta Nmap segun el perfil elegido y devuelve el resultado estructurado."""
    if not shutil.which("nmap"):
        return (
            "--- Escaneo Nmap ---\n"
            "[No disponible: Nmap no esta instalado o 'nmap.exe' no esta en el PATH de Windows.]"
        )

    config = PERFILES_NMAP.get(perfil, PERFILES_NMAP["Comunes (Top 100 + Versiones + SO)"])
    host = extraer_host(url)
    flags_ip = ["-6"] if _es_solo_ipv6(host) else []

    comando = (
        ["nmap"]
        + flags_ip
        + config["flags"]
        + ["--dns-servers", "8.8.8.8,1.1.1.1", "-oX", "-", host]
    )

    try:
        creationflags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        proc = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            timeout=config["timeout"],
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired:
        return f"--- Escaneo Nmap ({host}) ---\n[Tiempo de espera agotado ({config['timeout']}s).]"
    except Exception as e:
        return f"--- Escaneo Nmap ({host}) ---\n[Error ejecutando Nmap: {e}]"

    if proc.returncode != 0 and not proc.stdout.strip():
        err = (proc.stderr or "Error desconocido").strip()
        return f"--- Escaneo Nmap ({host}) ---\n[Fallo de ejecucion: {err}]"

    return _parsear_xml(proc.stdout, host, perfil)


def _parsear_xml(xml_texto, host, perfil):
    try:
        root = ET.fromstring(xml_texto)
    except ET.ParseError:
        return f"--- Escaneo Nmap ({host}) ---\n[No se pudo interpretar la salida XML de Nmap.]"

    lineas = [f"--- Escaneo Activo Nmap ({host}) | Perfil: {perfil} ---"]

    # 1. Deteccion de Sistema Operativo (-O)
    os_matches = root.findall(".//osmatch")
    if os_matches:
        mejor_os = os_matches[0]
        nombre_os = mejor_os.get("name", "Desconocido")
        precision = mejor_os.get("accuracy", "?")
        lineas.append(f"  Sistema Operativo estimado: {nombre_os} (precision: {precision}%)")
    else:
        lineas.append("  Sistema Operativo estimado: no determinado (requiere permisos de Administrador o puertos abiertos/cerrados visibles)")

    # 2. Puertos (OPEN y FILTERED), versiones de servicios y scripts NSE
    puertos_encontrados = []
    for port in root.findall(".//port"):
        state = port.find("state")
        estado = state.get("state") if state is not None else ""
        if estado not in ("open", "filtered"):
            continue

        num = port.get("portid", "?")
        proto = port.get("protocol", "tcp")
        service = port.find("service")
        if service is not None:
            nombre = service.get("name", "desconocido")
            producto = service.get("product", "")
            version = service.get("version", "")
            extra = service.get("extrainfo", "")
            detalle = " ".join(x for x in (producto, version, f"({extra})" if extra else "") if x).strip()
            info_srv = f"{nombre} -> {detalle}" if detalle else nombre
        else:
            info_srv = "desconocido"

        puertos_encontrados.append(f"  - {num}/{proto}  {estado.upper()}  | {info_srv}")

        for script in port.findall("script"):
            sid = script.get("id", "")
            salida_script = (script.get("output") or "").strip()
            if salida_script:
                resumen_script = " | ".join(l.strip() for l in salida_script.splitlines() if l.strip())
                if len(resumen_script) > 220:
                    resumen_script = resumen_script[:217] + "..."
                puertos_encontrados.append(f"      [NSE {sid}]: {resumen_script}")

    if not puertos_encontrados:
        lineas.append("  No se detectaron puertos abiertos ni filtrados en el rango analizado.")
    else:
        lineas.extend(puertos_encontrados)

    return "\n".join(lineas)