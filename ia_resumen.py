"""TechDetect - Fase 3: resumen de riesgo e informe completo con IA (Gemini).
Requiere: pip install google-genai
Usa la variable de entorno GEMINI_API_KEY (nunca pongas la clave en el codigo
ni la subas al repositorio de GitHub)."""
import os

from google import genai
from google.genai import types

MODELO = "gemini-3.5-flash-lite"

_cliente = None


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


def generar_informe_completo(texto_resultado, url):
    """Genera un informe tecnico y ejecutivo completo en Markdown usando Gemini
    para poder exportarlo a archivo."""
    if not texto_resultado.strip():
        return "No hay resultados para generar el informe."

    cliente = _get_cliente()
    prompt = (
        "Eres un analista senior de ciberseguridad en un SOC. A partir de los "
        f"resultados del escaneo pasivo realizado sobre la URL {url}, redacta un "
        "INFORME TECNICO DE EVALUACION DE VULNERABILIDADES completo, formal y bien "
        "estructurado en espanol usando formato Markdown.\n\n"
        "El informe debe incluir obligatoriamente estas secciones:\n"
        "1. **Portada / Metadatos** (Activo analizado, fecha de analisis, clasificacion de riesgo global).\n"
        "2. **Resumen Ejecutivo** (explicacion clara del nivel de riesgo y el impacto para el negocio).\n"
        "3. **Inventario de Tecnologias Detectadas** (tabla Markdown con Tecnologia, Version, Estado y Riesgo).\n"
        "4. **Analisis Detallado de Vulnerabilidades (CVEs)** (tabla con ID CVE, puntuacion CVSS, severidad, descripcion tecnica del fallo e impacto potencial; si no hay CVEs, indicarlo).\n"
        "5. **Plan de Remediacion Priorizado** (dividido en Acciones Inmediatas 24-48h, Corto Plazo y Endurecimiento / Hardening).\n"
        "6. **Recomendaciones de Monitorizacion (SOC / SIEM)** (que logs revisar o reglas activar para detectar intentos de explotacion).\n\n"
        "Regla estricta: basate unicamente en los datos proporcionados; si una tecnologia no muestra version, indica que requiere auditoria interna sin inventar CVEs.\n\n"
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
    return (respuesta.text or "").strip() or "La IA no pudo generar el informe."