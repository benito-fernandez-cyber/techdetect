"""TechDetect - Fase 3: resumen de riesgo e informe completo con IA (Gemini).
Requiere: pip install google-genai
Usa la variable de entorno GEMINI_API_KEY (nunca pongas la clave en el codigo
ni la subas al repositorio de GitHub)."""
from datetime import datetime
import os
import re

from google import genai
from google.genai import types

MODELO = "gemini-3.5-flash-lite"

MESES_ES = (
    "enero", "febrero", "marzo", "abril", "mayo", "junio",
    "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre",
)

_cliente = None


def fecha_analisis_actual(dt: datetime | None = None) -> str:
    """Devuelve la fecha actual en formato legible en espanol, p.ej. '19 de diciembre de 2026'."""
    ahora = dt or datetime.now()
    return f"{ahora.day} de {MESES_ES[ahora.month - 1]} de {ahora.year}"


def _get_cliente():
    global _cliente
    if _cliente is None:
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError(
                "No se encontro GEMINI_API_KEY en las variables de entorno. "
                "Define la variable antes de lanzar la app, p.ej. en PowerShell: "
                "$env:GEMINI_API_KEY='tu-clave'"
            )
        _cliente = genai.Client(api_key=api_key)
    return _cliente


def resumir_con_ia(texto_resultado, url):
    """Pide a Gemini un resumen breve de riesgo en espanol a partir del resultado
    ya formateado que se muestra en el textbox de la app."""
    if not texto_resultado.strip():
        return "No hay resultados que resumir."

    cliente = _get_cliente()
    prompt = (
        "Eres un analista de seguridad junior en un SOC. A partir de este resultado "
        f"de deteccion de tecnologias web para la URL {url}, escribe un resumen breve "
        "en espanol (maximo 8 lineas, en formato de lista) pensado para decidir que "
        "parchear primero. Si hay CVEs, ordena por severidad aproximada. Si la "
        "informacion es insuficiente para priorizar, dilo claramente en vez de "
        "inventar datos.\n\n"
        f"Resultado:\n{texto_resultado}"
    )
    respuesta = cliente.models.generate_content(
        model=MODELO,
        contents=prompt,
        config=types.GenerateContentConfig(
            max_output_tokens=500,
            temperature=0.2,
        ),
    )
    return (respuesta.text or "").strip() or "La IA no devolvio texto."


def _forzar_fecha_informe(informe: str, fecha_texto: str) -> str:
    """Asegura que la portada del informe muestre la fecha real de ejecucion."""
    patron = re.compile(r"(-\s*\*\*Fecha de An[aá]lisis:\*\*\s*).+", re.IGNORECASE)
    if patron.search(informe):
        return patron.sub(rf"\g<1>{fecha_texto}", informe, count=1)
    return informe


def generar_informe_completo(texto_resultado, url, fecha_analisis: str | None = None):
    """Genera un informe tecnico y ejecutivo completo en Markdown usando Gemini
    para poder exportarlo a archivo."""
    if not texto_resultado.strip():
        return "No hay resultados para generar el informe."

    fecha_texto = fecha_analisis or fecha_analisis_actual()
    cliente = _get_cliente()
    prompt = (
        "Eres un analista senior de ciberseguridad en un SOC. A partir de los "
        f"resultados del escaneo pasivo realizado sobre la URL {url}, redacta un "
        "INFORME TECNICO DE EVALUACION DE VULNERABILIDADES completo, formal y bien "
        "estructurado en espanol usando formato Markdown.\n\n"
        f"Fecha oficial del analisis (usa exactamente esta fecha en Portada / Metadatos): {fecha_texto}\n\n"
        "El informe debe incluir obligatoriamente estas secciones:\n"
        f"1. **Portada / Metadatos** (Activo analizado, fecha de analisis: {fecha_texto}, clasificacion de riesgo global).\n"
        "2. **Resumen Ejecutivo** (explicacion clara del nivel de riesgo y el impacto para el negocio).\n"
        "3. **Inventario de Tecnologias Detectadas** (tabla Markdown con Tecnologia, Version, Estado y Riesgo).\n"
        "4. **Analisis Detallado de Vulnerabilidades (CVEs)** (tabla con ID CVE, puntuacion CVSS, severidad, descripcion tecnica del fallo e impacto potencial; si no hay CVEs, indicarlo).\n"
        "5. **Plan de Remediacion Priorizado** (dividido en Acciones Inmediatas 24-48h, Corto Plazo y Endurecimiento / Hardening).\n"
        "6. **Recomendaciones de Monitorizacion (SOC / SIEM)** (que logs revisar o reglas activar para detectar intentos de explotacion).\n\n"
        "Regla estricta: basate unicamente en los datos proporcionados; si una tecnologia no muestra version, indica que requiere auditoria interna sin inventar CVEs. "
        f"No cambies ni inventes la fecha; debe figurar exactamente {fecha_texto}.\n\n"
        f"Datos del escaneo:\n{texto_resultado}"
    )

    respuesta = cliente.models.generate_content(
        model=MODELO,
        contents=prompt,
        config=types.GenerateContentConfig(
            max_output_tokens=10000,
            temperature=0.2,
        ),
    )
    texto_informe = (respuesta.text or "").strip() or "La IA no pudo generar el informe."
    return _forzar_fecha_informe(texto_informe, fecha_texto)