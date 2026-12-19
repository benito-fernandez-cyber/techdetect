"""TechDetect - Modulo OSINT pasivo completo (soporte para Dominio, URL e IP).
Incluye: GeoIP/ASN (con deteccion de IP privada/loopback), Certificado SSL/TLS,
Subdominios (crt.sh), Registros DNS (A, AAAA, MX, NS, TXT/SPF, DMARC) o PTR
inverso si es IP, y archivos publicos (robots.txt, security.txt)."""
import ipaddress
import socket
import ssl
from urllib.parse import urlparse

import requests

try:
    import dns.resolver
    import dns.reversename
    TIENE_DNS = True
except ImportError:
    TIENE_DNS = False


def es_ip(valor):
    """Devuelve True si el texto es una direccion IPv4 o IPv6 valida."""
    limpio = valor.strip().strip("[]")
    try:
        ipaddress.ip_address(limpio)
        return True
    except ValueError:
        return False


def extraer_objetivo(entrada):
    """Devuelve (host, dominio_limpio, es_direccion_ip)."""
    texto = entrada.strip()
    if "://" not in texto:
        texto = "http://" + texto
    host = (urlparse(texto).hostname or entrada.strip()).strip("[]")
    if es_ip(host):
        return host, host, True
    return host, host.lower().removeprefix("www."), False


def osint_geo_asn(host):
    """Obtiene IP, pais, ISP y organizacion mediante ip-api.com (gratuito),
    o avisa limpiamente si es una IP privada/local (RFC 1918)."""
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if ip_obj.is_private:
            return f"  IP: {ip_obj} | IP privada de red local (RFC 1918) - no geolocalizable."
        if ip_obj.is_loopback:
            return f"  IP: {ip_obj} | Direccion de loopback (localhost)."
    except ValueError:
        pass

    try:
        r = requests.get(
            f"http://ip-api.com/json/{host}?fields=status,query,country,city,isp,org,as",
            timeout=10,
        )
        datos = r.json()
        if datos.get("status") == "success":
            return (
                f"  IP: {datos.get('query')} | Ubicacion: {datos.get('city')}, {datos.get('country')}\n"
                f"  ISP / Org: {datos.get('isp')} / {datos.get('org')} ({datos.get('as')})"
            )
    except Exception:
        pass
    return "  No se pudo obtener informacion de geolocalizacion/ASN."


def osint_ssl(host):
    """Lee el emisor, fecha de expiracion y nombres alternativos (SAN) del certificado SSL/TLS."""
    try:
        ctx = ssl.create_default_context()
        # Si conectamos por IP, no siempre coincide el CN/SAN con la IP
        if es_ip(host):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=None if es_ip(host) else host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return "  Puerto 443/TLS activo (certificado sin validar por conexion directa a IP)."
                emisor = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "Desconocido")
                expira = cert.get("notAfter", "Desconocida")
                sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                linea = f"  Emisor: {emisor} | Expira: {expira}"
                if sans:
                    muestra = ", ".join(sans[:6])
                    if len(sans) > 6:
                        muestra += f" ... (+{len(sans) - 6})"
                    linea += f"\n  SANs: {muestra}"
                return linea
    except Exception as e:
        return f"  No disponible ({type(e).__name__})"


def osint_dns_correo(objetivo, es_direccion_ip):
    """Consulta DNS completo para dominios o PTR inverso para direcciones IP."""
    if not TIENE_DNS:
        if es_direccion_ip:
            try:
                ptr = socket.gethostbyaddr(objetivo)[0]
                return [f"  PTR (DNS inverso): {ptr}"]
            except Exception:
                return ["  PTR (DNS inverso): No configurado."]
        return ["  [No disponible: instala 'dnspython' con 'pip install dnspython' para habilitar DNS/SPF/DMARC.]"]

    lineas = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 8

    if es_direccion_ip:
        try:
            rev = dns.reversename.from_address(objetivo)
            respuestas = resolver.resolve(rev, "PTR")
            valores = [str(r).rstrip(".") for r in respuestas]
            lineas.append(f"  PTR (DNS inverso): {', '.join(valores)}")
        except Exception:
            lineas.append("  PTR (DNS inverso): No configurado para esta IP.")
        return lineas

    for tipo in ("A", "AAAA", "NS", "MX"):
        try:
            respuestas = resolver.resolve(objetivo, tipo)
            valores = [str(r).rstrip(".") for r in respuestas]
            lineas.append(f"  {tipo}: {', '.join(valores[:6])}")
        except Exception:
            pass

    spf_encontrado = None
    try:
        respuestas = resolver.resolve(objetivo, "TXT")
        for r in respuestas:
            txt = r.to_text().strip('"')
            if "v=spf1" in txt.lower():
                spf_encontrado = txt
                break
    except Exception:
        pass
    lineas.append(f"  SPF: {spf_encontrado if spf_encontrado else 'NO DETECTADO (posible riesgo de spoofing)'}")

    dmarc_encontrado = None
    try:
        respuestas = resolver.resolve(f"_dmarc.{objetivo}", "TXT")
        for r in respuestas:
            txt = r.to_text().strip('"')
            if "v=dmarc1" in txt.lower():
                dmarc_encontrado = txt
                break
    except Exception:
        pass
    lineas.append(f"  DMARC: {dmarc_encontrado if dmarc_encontrado else 'NO DETECTADO (posible riesgo de phishing/spoofing)'}")

    return lineas if lineas else ["  Sin registros DNS accesibles."]


def osint_subdominios_crtsh(dominio, es_direccion_ip, limite=15):
    """Consulta Certificate Transparency (crt.sh) para listar subdominios publicos."""
    if es_direccion_ip:
        return ["  (Omitido: no aplica busqueda de subdominios sobre una direccion IP directa.)"]
    try:
        r = requests.get(
            f"https://crt.sh/?q=%25.{dominio}&output=json",
            timeout=15,
            headers={"User-Agent": "TechDetect-OSINT/1.0"},
        )
        if r.status_code != 200:
            return [f"  No disponible (crt.sh devolvio HTTP {r.status_code})"]
        subs = set()
        for entry in r.json():
            for nombre in entry.get("name_value", "").splitlines():
                nombre = nombre.strip().lower().lstrip("*.")
                if nombre.endswith(dominio) and nombre != dominio:
                    subs.add(nombre)
        if not subs:
            return ["  No se encontraron subdominios en crt.sh."]
        ordenados = sorted(subs)
        salida = [f"  - {s}" for s in ordenados[:limite]]
        if len(ordenados) > limite:
            salida.append(f"  ... y {len(ordenados) - limite} subdominios mas.")
        return salida
    except Exception as e:
        return [f"  Error consultando crt.sh: {type(e).__name__}"]


def osint_archivos_publicos(url):
    """Comprueba la existencia de robots.txt y /.well-known/security.txt."""
    base_url = url if "://" in url else f"http://{url}"
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    lineas = []

    for ruta in ("/robots.txt", "/.well-known/security.txt"):
        try:
            r = requests.get(base + ruta, timeout=8, headers={"User-Agent": "TechDetect-OSINT/1.0"})
            if r.status_code == 200 and r.text.strip():
                primera_info = [l.strip() for l in r.text.splitlines() if l.strip() and not l.strip().startswith("#")][:4]
                resumen = " | ".join(primera_info)
                if len(resumen) > 120:
                    resumen = resumen[:117] + "..."
                lineas.append(f"  {ruta}: PRESENTE ({resumen})")
            else:
                lineas.append(f"  {ruta}: No encontrado (HTTP {r.status_code})")
        except Exception:
            lineas.append(f"  {ruta}: No accesible")

    return lineas


def ejecutar_osint(url):
    """Ejecuta todas las comprobaciones OSINT pasivas para una IP, dominio o URL."""
    host, dominio, es_direccion_ip = extraer_objetivo(url)
    etiqueta = "IP" if es_direccion_ip else "Dominio"

    lineas = [f"--- Inteligencia OSINT Pasiva ({etiqueta}: {dominio}) ---"]
    lineas.append(" [GeoIP / Hosting]")
    lineas.append(osint_geo_asn(host))
    lineas.append(" [Certificado SSL/TLS]")
    lineas.append(osint_ssl(host))
    lineas.append(" [DNS / Correo / PTR]")
    lineas.extend(osint_dns_correo(dominio, es_direccion_ip))
    lineas.append(" [Archivos publicos de reconocimiento]")
    lineas.extend(osint_archivos_publicos(url))
    lineas.append(" [Subdominios publicos (crt.sh)]")
    lineas.extend(osint_subdominios_crtsh(dominio, es_direccion_ip))
    return "\n".join(lineas)