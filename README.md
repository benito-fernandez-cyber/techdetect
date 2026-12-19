# TechDetect

> **Detector de tecnologías web, reconocimiento OSINT pasivo, correlación de CVEs (NVD), escaneo activo configurable con Nmap, mapa de activos interactivo offline (SVG/HTML) e informes SOC con Gemini.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![UI](https://img.shields.io/badge/GUI-CustomTkinter-1f6feb)](https://github.com/TomSchimansky/CustomTkinter)
[![AI](https://img.shields.io/badge/IA-Google%20GenAI-8E75B2)](https://ai.google.dev/)
[![License](https://img.shields.io/badge/Licencia-MIT-green.svg)](LICENSE)

> **Aviso legal y uso responsable:** Esta herramienta está diseñada para auditoría defensiva, aprendizaje en laboratorios (Blue Team / SOC) y evaluaciones autorizadas. Úsala únicamente en infraestructuras propias o con permiso explícito por escrito.
> 
<img width="775" height="705" alt="Captura de pantalla 2026-12-19 141937" src="https://github.com/user-attachments/assets/b5e0ce06-0c29-4b8f-91e4-502ec2fdaa07" />

---

## Tabla de contenidos

- [Características principales](#características-principales)
- [Arquitectura y módulos](#arquitectura-y-módulos)
- [Requisitos e instalación](#requisitos-e-instalación)
- [Configuración de variables de entorno](#configuración-de-variables-de-entorno)
- [Guía de uso](#guía-de-uso)
- [Mapa de activos interactivo (Grafo)](#mapa-de-activos-interactivo-grafo)
- [Informes técnicos en Markdown](#informes-técnicos-en-markdown)
- [Laboratorio local (ejemplo con VirtualBox y Nmap)](#laboratorio-local-ejemplo-con-virtualbox-y-nmap)
- [Seguridad y buenas prácticas en el repositorio](#seguridad-y-buenas-prácticas-en-el-repositorio)
- [Solución de problemas comunes](#solución-de-problemas-comunes)

---

## Características principales

- **Entrada flexible:** Acepta URLs (`https://...`), dominios o direcciones IP (públicas o privadas RFC 1918).
- **Detección HTTP pasiva:** Cruza cabeceras, rutas, huellas y patrones contra `rules.json` (servidores web, frameworks, CMS, WAF/CDN, proxies, paneles DevOps y dispositivos embebidos).
- **Enriquecimiento de CVEs:** Consulta orientativa contra la base NVD para versiones detectadas, con formateo legible para triaje.
- **OSINT pasivo (`osint.py`):**
  - GeoIP y ASN con detección explícita de rangos privados (RFC 1918).
  - Inspección de certificados SSL/TLS y SANs.
  - Registros DNS, PTR, SPF y DMARC.
  - Comprobación de ficheros públicos (`robots.txt`, `security.txt`, etc.) y enumeración de subdominios vía `crt.sh`.
- **Escaneo activo con Nmap (`escaner_nmap.py`):** Perfiles seleccionables desde la GUI (incluyendo detección de versiones y estimación de SO cuando se ejecuta con privilegios).
- **Grafo de activos 100 % offline (`grafo.py`):** Genera un HTML con SVG nativo sin dependencias externas ni CDN, con agrupación por categorías, etiquetas ocultas por defecto, filtro de CVEs (`Top N` o todos), zoom con rueda, paneo y arrastre de nodos.
- **Resumen e informe con IA (`ia_resumen.py`):** Síntesis rápida en la interfaz y exportación de informe técnico/ejecutivo en `.md` con la fecha real del sistema.

---

## Arquitectura y módulos

| Archivo | Responsabilidad |
| :--- | :--- |
| `gui.py` | Interfaz gráfica en CustomTkinter, control de hilos (`threading`), exportación `.md` y lanzamiento del grafo. |
| `detector.py` | Motor de detección HTTP y carga de firmas. |
| `rules.json` | Base de reglas y firmas de tecnologías/dispositivos. |
| `cves.py` | Consulta, enriquecimiento y formateo de vulnerabilidades CVE. |
| `osint.py` | Recolección pasiva (GeoIP/ASN, TLS, DNS/correo, subdominios). |
| `escaner_nmap.py` | Catálogo de perfiles Nmap y ejecución controlada. |
| `grafo.py` | Construcción del layout por categorías y renderizado SVG/HTML offline. |
| `ia_resumen.py` | Integración con `google-genai`, fecha dinámica en español y generación del informe Markdown. |

---

## Requisitos e instalación

1. **Clonar el repositorio:**
   ```bash
   git clone [https://github.com/benito-fernandez-cyber/techdetect.git](https://github.com/benito-fernandez-cyber/techdetect.git)
   cd techdetect
Crear y activar un entorno virtual (recomendado):

Bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate
Instalar dependencias de Python:

Bash
pip install -r requirements.txt
Si aún no tienes requirements.txt actualizado, las librerías base son:

Bash
pip install customtkinter requests google-genai dnspython
Instalar Nmap: Asegúrate de que nmap esté disponible en el PATH del sistema. En Windows, para detección de SO (-O) o ciertos sondeos, abre PowerShell como Administrador.

Configuración de variables de entorno
Para activar el resumen de riesgo y la exportación de informes con Gemini:

PowerShell
# PowerShell (sesión actual)
$env:GEMINI_API_KEY="tu_api_key_aqui"
Bash
# Bash / Zsh
export GEMINI_API_KEY="tu_api_key_aqui"
Nunca escribas tu clave API dentro de ia_resumen.py ni la subas a GitHub.

Guía de uso
Bash
python gui.py
Introduce una URL, dominio o IP en el campo principal.

Marca los módulos que necesites (CVEs, OSINT pasivo, Nmap + perfil, IA).

Pulsa Analizar y espera a que finalice el hilo de trabajo.

Al terminar:

Haz clic en Ver Mapa de Activos (Grafo) para abrir el HTML interactivo en tu navegador.

Haz clic en Exportar Informe Completo (.md) para guardar el reporte con marca de tiempo.

Mapa de activos interactivo (Grafo)
Distribución por categorías: Objetivo al centro, puertos a la izquierda, datos OSINT/SO arriba, tecnologías en arco inferior y CVEs en rejilla para evitar colapsos en objetivos con muchos servicios.

<img width="1913" height="870" alt="Captura de pantalla 2026-12-19 142014" src="https://github.com/user-attachments/assets/d9a49cc3-95f1-4d28-b46c-7ad1e73b0955" />

Controles en cabecera:

Etiquetas: OFF/ON para mostrar u ocultar etiquetas de relación.

CVEs: Top N/tech para alternar entre vista resumida y listado completo.

Reset zoom para volver a la vista inicial.

Interacción: Rueda del ratón para zoom, arrastrar el fondo para mover el lienzo, arrastrar nodos para reorganizar y pasar el cursor para ver el detalle completo en el tooltip.

Informes técnicos en Markdown
Los informes exportados (informe_soc_AAAAMMDD_HHMM.md) incluyen:

Portada / Metadatos (activo, fecha real de análisis en español, clasificación de riesgo global).

Resumen Ejecutivo.

Inventario de Tecnologías Detectadas.

Análisis Detallado de Vulnerabilidades (CVEs).

Plan de Remediación Priorizado (24–48 h, corto plazo y hardening).

Recomendaciones de Monitorización (SOC / SIEM).

Laboratorio local (ejemplo con VirtualBox y Nmap)
Si pruebas contra una VM aislada (por ejemplo, 10.10.10.40):

Configura el adaptador Host-Only en la misma subred (10.10.10.0/24) y verifica alcance antes de abrir la GUI:

PowerShell
ping 10.10.10.40
Test-NetConnection -ComputerName 10.10.10.40 -Port 80
Ejecuta gui.py desde una consola con los permisos adecuados para el perfil Nmap elegido.

Seguridad y buenas prácticas en el repositorio
Mantén excluidos en .gitignore: __pycache__/, *.py[cod], *.bak, .env, entornos virtuales y reportes generados con datos sensibles.

Revisa git status y git diff --cached antes de cada push.

Solución de problemas comunes
El grafo abre con un diseño viejo: Cierra gui.py, limpia __pycache__ y verifica que no exista un grafo.py duplicado en otra carpeta.

Falla la detección de SO en Nmap (Windows): Abre PowerShell como Administrador y comprueba que nmap responde en el PATH.

Error de IA al resumir o exportar: Confirma que GEMINI_API_KEY está definida en el mismo entorno donde lanzaste python gui.py.

## Licencia

MIT. Consulta el archivo `LICENSE`.
