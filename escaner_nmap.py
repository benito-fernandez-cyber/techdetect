"""TechDetect - Modulo ampliado de escaneo activo con Nmap.
Soporta distintos perfiles (Top 100, Top 1000 + scripts NSE + SO, o Todos los puertos).
Requiere Nmap instalado en el sistema. Usar solo con autorizacion explicita."""
import shutil
import subprocess
from urllib.parse import urlparse
import xml.etree.ElementTree as ET


PERFILES_NMAP = {
    "Rapido (Top 100 puertos)": {
        "flags": ["-Pn", "-sV", "--version-light", "--top-ports", "100", "-T4"],
        "timeout": 90,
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


def ejecutar_nmap(url, perfil="Estandar (Top 1000 + Scripts NSE + SO)"):
    """Ejecuta Nmap segun el perfil elegido y devuelve el resultado estructurado."""
    if not shutil.which("nmap"):
        return (
            "--- Escaneo Nmap ---\n"
            "[No disponible: Nmap no esta instalado o 'nmap.exe' no esta en el PATH de Windows.]"
        )

    config = PERFILES_NMAP.get(perfil, PERFILES_NMAP["Rapido (Top 100 puertos)"])
    host = extraer_host(url)

    comando = (
        ["nmap"]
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
        return f"--- Escaneo Nmap ({host}) ---\n[Tiempo de espera agotado ({config['timeout']}s). Prueba un perfil mas rapido.]"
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

    # 1. Deteccion de Sistema Operativo (si se ejecuto con -O)
    os_matches = root.findall(".//osmatch")
    if os_matches:
        mejor_os = os_matches[0]
        nombre_os = mejor_os.get("name", "Desconocido")
        precision = mejor_os.get("accuracy", "?")
        lineas.append(f"  Sistema Operativo estimado: {nombre_os} (precision: {precision}%)")

    # 2. Puertos, servicios y salida de scripts NSE
    puertos_abiertos = []
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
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

        puertos_abiertos.append(f"  - {num}/{proto}  ABIERTO  | {info_srv}")

        # Capturar resultados relevantes de scripts NSE (-sC)
        for script in port.findall("script"):
            sid = script.get("id", "")
            salida_script = (script.get("output") or "").strip()
            if salida_script:
                # Limpiamos saltos de linea excesivos para mantener legibilidad
                resumen_script = " | ".join(l.strip() for l in salida_script.splitlines() if l.strip())
                if len(resumen_script) > 220:
                    resumen_script = resumen_script[:217] + "..."
                puertos_abiertos.append(f"      [NSE {sid}]: {resumen_script}")

    if not puertos_abiertos:
        lineas.append("  No se detectaron puertos abiertos en el rango analizado (o estan filtrados).")
    else:
        lineas.extend(puertos_abiertos)

    return "\n".join(lineas)