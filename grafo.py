"""TechDetect - Generador de Mapa de Activos / Grafo Interactivo (estilo Maltego).
Genera el SVG directamente desde Python para garantizar visibilidad inmediata,
con agrupación por categorías, etiquetas ocultas por defecto, zoom, paneo y arrastre."""
from html import escape
import json
import math
import re
import tempfile
import webbrowser


MAX_CVE_POR_DEFECTO = 12


def _extraer_nodos_y_aristas(objetivo, texto):
    """Parsea la salida de TechDetect y construye nodos y relaciones."""
    nodos = []
    aristas = []
    ids_usados = set()
    cve_por_tech = {}

    def agregar_nodo(node_id, label, grupo, titulo=""):
        if node_id in ids_usados:
            return node_id
        ids_usados.add(node_id)
        nodos.append({
            "id": node_id,
            "label": label,
            "group": grupo,
            "title": titulo or label,
        })
        return node_id

    def agregar_arista(origen, destino, etiqueta="", extra=None):
        if origen == destino:
            return
        arista = {"from": origen, "to": destino, "label": etiqueta}
        if extra:
            arista.update(extra)
        aristas.append(arista)

    raiz_id = agregar_nodo("ROOT", objetivo, "objetivo", f"Objetivo: {objetivo}")

    seccion = "TECH"
    tech_actual_id = None

    for raw in texto.splitlines():
        linea = raw.strip()
        if not linea:
            continue

        if linea.startswith("--- Inteligencia OSINT"):
            seccion = "OSINT"
            continue
        if linea.startswith("--- Escaneo Activo Nmap"):
            seccion = "NMAP"
            continue
        if linea.startswith("--- Resumen de riesgo"):
            seccion = "IA"
            continue

        if seccion == "IA":
            continue

        if seccion == "TECH":
            if (
                linea.startswith("[Aviso")
                or linea.startswith("No se detect")
                or linea.startswith("(")
                or linea.startswith("Sin CVEs")
                or linea.startswith("version no detectada")
            ):
                continue

            cve_match = re.search(r"(CVE-\d{4}-\d+)", linea)
            if cve_match and tech_actual_id:
                cve = cve_match.group(1)
                cve_id = agregar_nodo(f"CVE:{cve}", cve, "cve", linea)
                orden = cve_por_tech.get(tech_actual_id, 0)
                cve_por_tech[tech_actual_id] = orden + 1
                agregar_arista(
                    tech_actual_id,
                    cve_id,
                    "CVE",
                    {"is_cve": True, "cve_rank": orden},
                )
            elif not raw.startswith((" ", "\t", "-")):
                # Evita que descripciones largas o frases se cuelen como nodos de tecnología
                candidato = linea.split("(")[0].strip()
                if candidato and len(candidato) <= 60 and not candidato.lower().startswith((
                    "users are recommended",
                    "if mod_",
                    "only ",
                    "this ",
                    "the ",
                )):
                    tech_actual_id = agregar_nodo(
                        f"TECH:{candidato}",
                        candidato[:32] + ("..." if len(candidato) > 32 else ""),
                        "tecnologia",
                        linea,
                    )
                    agregar_arista(raiz_id, tech_actual_id, "usa")

        elif seccion == "OSINT":
            if linea.startswith("IP:"):
                m_ip = re.search(r"IP:\s*([^\s|]+)", linea)
                if m_ip:
                    ip_val = m_ip.group(1)
                    ip_id = agregar_nodo(f"IP:{ip_val}", ip_val, "ip", linea)
                    agregar_arista(raiz_id, ip_id, "resuelve a")
            elif linea.startswith("ISP / Org:"):
                org = linea.replace("ISP / Org:", "").strip()
                if org:
                    org_id = agregar_nodo(
                        f"ORG:{org[:40]}",
                        org[:26] + ("..." if len(org) > 26 else ""),
                        "hosting",
                        org,
                    )
                    agregar_arista(raiz_id, org_id, "hosting")
            elif linea.startswith("- "):
                sub = linea[2:].strip()
                if sub and "." in sub and " " not in sub:
                    sub_id = agregar_nodo(f"SUB:{sub}", sub, "subdominio", f"Subdominio: {sub}")
                    agregar_arista(raiz_id, sub_id, "subdominio")

        elif seccion == "NMAP":
            if linea.startswith("Sistema Operativo estimado:") and "no determinado" not in linea.lower():
                so = linea.replace("Sistema Operativo estimado:", "").strip()
                so_id = agregar_nodo(
                    f"SO:{so[:30]}",
                    so[:24] + ("..." if len(so) > 24 else ""),
                    "so",
                    so,
                )
                agregar_arista(raiz_id, so_id, "SO")
            elif linea.startswith("- ") and ("/tcp" in linea or "/udp" in linea):
                puerto_txt = linea.lstrip("- ").strip()
                p_match = re.match(r"(\d+/(?:tcp|udp))", puerto_txt)
                if p_match:
                    p_label = p_match.group(1)
                    p_id = agregar_nodo(f"PORT:{p_label}", p_label, "puerto", puerto_txt)
                    agregar_arista(raiz_id, p_id, "puerto")

    return nodos, aristas


def _distribuir_en_columna(ids, x, y_inicio, y_fin):
    pos = {}
    n = len(ids)
    if n == 0:
        return pos
    if n == 1:
        pos[ids[0]] = (x, (y_inicio + y_fin) / 2)
        return pos
    paso = (y_fin - y_inicio) / (n - 1)
    for i, nid in enumerate(ids):
        pos[nid] = (x, y_inicio + i * paso)
    return pos


def _calcular_posiciones(nodos, aristas, ancho=2200, alto=1400):
    """Distribuye nodos por categorías para evitar colapsos en objetivos con muchos CVEs."""
    pos = {"ROOT": (ancho * 0.42, alto * 0.52)}

    puertos = [n["id"] for n in nodos if n["group"] == "puerto"]
    osint = [n["id"] for n in nodos if n["group"] in ("ip", "hosting", "subdominio", "so")]
    techs = [n["id"] for n in nodos if n["group"] == "tecnologia"]
    cves = [n["id"] for n in nodos if n["group"] == "cve"]

    # Puertos a la izquierda
    pos.update(_distribuir_en_columna(puertos, ancho * 0.10, 120, alto - 120))

    # OSINT / IP / Hosting / SO arriba
    pos.update(_distribuir_en_columna(osint, ancho * 0.42, 110, 310))

    # Tecnologías en arco inferior-central
    if techs:
        cx_t, cy_t = ancho * 0.44, alto * 0.68
        radio_t = min(280, 90 + len(techs) * 18)
        for i, nid in enumerate(techs):
            ang = math.pi * (0.15 + 0.70 * (i / max(len(techs) - 1, 1)))
            pos[nid] = (cx_t + radio_t * math.cos(ang), cy_t + radio_t * math.sin(ang) * 0.65)

    # CVEs en rejilla organizada a la derecha para evitar superposición
    if cves:
        x_start = ancho * 0.68
        x_end = ancho - 110
        y_start = 110
        y_end = alto - 110
        cols = max(1, int((x_end - x_start) // 130))
        rows = max(1, math.ceil(len(cves) / cols))
        dx = (x_end - x_start) / max(cols - 1, 1)
        dy = (y_end - y_start) / max(rows - 1, 1)
        for idx, nid in enumerate(cves):
            r = idx // cols
            c = idx % cols
            pos[nid] = (x_start + c * dx, y_start + r * dy)

    return pos


def generar_y_abrir_grafo(objetivo, texto):
    """Genera un HTML con SVG renderizado en Python y lo abre en el navegador."""
    nodos, aristas = _extraer_nodos_y_aristas(objetivo, texto)
    pos = _calcular_posiciones(nodos, aristas)

    by_id = {}
    for n in nodos:
        x, y = pos.get(n["id"], (1100, 700))
        n["x"] = round(x, 1)
        n["y"] = round(y, 1)
        by_id[n["id"]] = n

    colores = {
        "objetivo": "#2563eb",
        "tecnologia": "#16a34a",
        "cve": "#dc2626",
        "ip": "#0891b2",
        "hosting": "#0e7490",
        "subdominio": "#7c3aed",
        "puerto": "#d97706",
        "so": "#ea580c",
    }

    # Marcar nodos CVE ocultos por defecto si superan el umbral por tecnología
    cve_ocultos_defecto = set()
    for e in aristas:
        if e.get("is_cve") and e.get("cve_rank", 0) >= MAX_CVE_POR_DEFECTO:
            cve_ocultos_defecto.add(e["to"])

    svg_aristas = []
    for idx, e in enumerate(aristas):
        a = by_id.get(e["from"])
        b = by_id.get(e["to"])
        if not a or not b:
            continue
        mx = (a["x"] + b["x"]) / 2
        my = (a["y"] + b["y"]) / 2 - 6
        oculto_cls = ' class="cve-extra oculto"' if (e.get("is_cve") and e.get("cve_rank", 0) >= MAX_CVE_POR_DEFECTO) else ""
        svg_aristas.append(
            f'<line id="e-line-{idx}"{oculto_cls} x1="{a["x"]}" y1="{a["y"]}" x2="{b["x"]}" y2="{b["y"]}" '
            f'stroke="#475569" stroke-width="1.5" stroke-opacity="0.75" />'
            f'<text id="e-lbl-{idx}" class="edge-label oculto" x="{mx}" y="{my}" fill="#cbd5e1" font-size="11" '
            f'text-anchor="middle">{escape(e.get("label", ""))}</text>'
        )

    svg_nodos = []
    for idx, n in enumerate(nodos):
        r = 32 if n["group"] == "objetivo" else (18 if n["group"] == "cve" else 21)
        fill = colores.get(n["group"], "#475569")
        stroke_w = 3 if n["group"] == "objetivo" else 1.5
        font_size = 14 if n["group"] == "objetivo" else 11
        font_weight = 700 if n["group"] == "objetivo" else 500
        clases = ["nodo"]
        if n["id"] in cve_ocultos_defecto:
            clases.append("cve-extra")
            clases.append("oculto")
        svg_nodos.append(
            f'<g class="{" ".join(clases)}" data-idx="{idx}" transform="translate({n["x"]},{n["y"]})">'
            f'<circle r="{r}" fill="{fill}" stroke="#f8fafc" stroke-width="{stroke_w}" />'
            f'<text y="{r + 15}" fill="#f8fafc" font-size="{font_size}" font-weight="{font_weight}" '
            f'text-anchor="middle">{escape(n["label"])}</text>'
            f'</g>'
        )

    titulo = escape(f"TechDetect - Mapa de Activos: {objetivo}")
    total_cves = sum(1 for n in nodos if n["group"] == "cve")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>{titulo}</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: #0f172a;
      color: #e2e8f0;
      font-family: system-ui, -apple-system, sans-serif;
      display: flex;
      flex-direction: column;
      height: 100vh;
      overflow: hidden;
    }}
    header {{
      padding: 10px 18px;
      background: #1e293b;
      border-bottom: 1px solid #334155;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
    }}
    header h1 {{ margin: 0; font-size: 15px; }}
    .controles {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
    button {{
      background: #334155;
      color: #f8fafc;
      border: 1px solid #475569;
      border-radius: 5px;
      padding: 5px 10px;
      font-size: 12px;
      cursor: pointer;
    }}
    button:hover {{ background: #475569; }}
    button.activo {{ background: #2563eb; border-color: #3b82f6; }}
    .leyenda span {{
      font-size: 11px;
      margin-left: 4px;
      padding: 3px 7px;
      border-radius: 4px;
      font-weight: 600;
      display: inline-block;
    }}
    #lienzo {{ flex: 1; width: 100%; height: 100%; display: block; cursor: grab; }}
    #lienzo.panning {{ cursor: grabbing; }}
    .nodo {{ cursor: move; }}
    .oculto {{ display: none; }}
    #tooltip {{
      position: fixed;
      background: #020617;
      border: 1px solid #475569;
      color: #f8fafc;
      padding: 8px 12px;
      border-radius: 6px;
      font-size: 12px;
      pointer-events: none;
      display: none;
      max-width: 420px;
      box-shadow: 0 10px 25px rgba(0,0,0,0.45);
      z-index: 50;
    }}
  </style>
</head>
<body>
  <header>
    <h1>{titulo} ({len(nodos)} nodos, {len(aristas)} relaciones)</h1>
    <div class="controles">
      <button id="btn-labels" type="button">Etiquetas: OFF</button>
      <button id="btn-cves" type="button">CVEs: Top {MAX_CVE_POR_DEFECTO}/tech ({total_cves} total)</button>
      <button id="btn-reset" type="button">Reset zoom</button>
      <div class="leyenda">
        <span style="background:#2563eb;color:#fff;">Objetivo</span>
        <span style="background:#16a34a;color:#fff;">Tecnología</span>
        <span style="background:#dc2626;color:#fff;">CVE</span>
        <span style="background:#0891b2;color:#fff;">IP / Hosting</span>
        <span style="background:#7c3aed;color:#fff;">Subdominio</span>
        <span style="background:#d97706;color:#fff;">Puerto / SO</span>
      </div>
    </div>
  </header>
  <svg id="lienzo" viewBox="0 0 2200 1400" xmlns="http://www.w3.org/2000/svg">
    <g id="viewport">
      <g id="aristas">{"".join(svg_aristas)}</g>
      <g id="nodos">{"".join(svg_nodos)}</g>
    </g>
  </svg>
  <div id="tooltip"></div>
  <script>
    try {{
      const nodes = {json.dumps(nodos, ensure_ascii=False)};
      const edges = {json.dumps(aristas, ensure_ascii=False)};
      const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
      const svg = document.getElementById("lienzo");
      const viewport = document.getElementById("viewport");
      const tip = document.getElementById("tooltip");

      let dragNode = null;
      let panState = null;
      let scale = 1;
      let tx = 0, ty = 0;
      let labelsVisible = false;
      let showAllCves = false;

      function applyTransform() {{
        viewport.setAttribute("transform", `translate(${{tx}}, ${{ty}}) scale(${{scale}})`);
      }}

      function updateEdges() {{
        edges.forEach((e, idx) => {{
          const a = byId[e.from], b = byId[e.to];
          const line = document.getElementById("e-line-" + idx);
          const lbl = document.getElementById("e-lbl-" + idx);
          if (!a || !b || !line || !lbl) return;
          line.setAttribute("x1", a.x); line.setAttribute("y1", a.y);
          line.setAttribute("x2", b.x); line.setAttribute("y2", b.y);
          lbl.setAttribute("x", (a.x + b.x) / 2);
          lbl.setAttribute("y", (a.y + b.y) / 2 - 6);
        }});
      }}

      document.getElementById("btn-labels").addEventListener("click", (ev) => {{
        labelsVisible = !labelsVisible;
        ev.target.textContent = "Etiquetas: " + (labelsVisible ? "ON" : "OFF");
        ev.target.classList.toggle("activo", labelsVisible);
        document.querySelectorAll(".edge-label").forEach(el => {{
          el.classList.toggle("oculto", !labelsVisible);
        }});
      }});

      document.getElementById("btn-cves").addEventListener("click", (ev) => {{
        showAllCves = !showAllCves;
        ev.target.textContent = showAllCves
          ? "CVEs: Todos ({total_cves})"
          : "CVEs: Top {MAX_CVE_POR_DEFECTO}/tech ({total_cves} total)";
        ev.target.classList.toggle("activo", showAllCves);
        document.querySelectorAll(".cve-extra").forEach(el => {{
          el.classList.toggle("oculto", !showAllCves);
        }});
      }});

      document.getElementById("btn-reset").addEventListener("click", () => {{
        scale = 1; tx = 0; ty = 0;
        applyTransform();
      }});

      svg.addEventListener("wheel", (ev) => {{
        ev.preventDefault();
        const factor = ev.deltaY < 0 ? 1.12 : 0.89;
        scale = Math.min(4, Math.max(0.25, scale * factor));
        applyTransform();
      }}, {{ passive: false }});

      svg.addEventListener("mousedown", (ev) => {{
        if (ev.target.closest(".nodo")) return;
        panState = {{ x: ev.clientX - tx, y: ev.clientY - ty }};
        svg.classList.add("panning");
      }});

      document.querySelectorAll(".nodo").forEach(g => {{
        const idx = Number(g.dataset.idx);
        const n = nodes[idx];
        if (!n) return;
        g.addEventListener("mouseenter", () => {{
          tip.textContent = n.title;
          tip.style.display = "block";
        }});
        g.addEventListener("mousemove", ev => {{
          tip.style.left = (ev.clientX + 14) + "px";
          tip.style.top = (ev.clientY + 14) + "px";
        }});
        g.addEventListener("mouseleave", () => {{ tip.style.display = "none"; }});
        g.addEventListener("mousedown", (ev) => {{
          ev.stopPropagation();
          dragNode = {{ n, g }};
        }});
      }});

      window.addEventListener("mousemove", ev => {{
        if (dragNode) {{
          const pt = svg.createSVGPoint();
          pt.x = ev.clientX; pt.y = ev.clientY;
          const ctm = viewport.getScreenCTM();
          if (!ctm) return;
          const p = pt.matrixTransform(ctm.inverse());
          dragNode.n.x = p.x; dragNode.n.y = p.y;
          dragNode.g.setAttribute("transform", `translate(${{p.x}},${{p.y}})`);
          updateEdges();
        }} else if (panState) {{
          tx = ev.clientX - panState.x;
          ty = ev.clientY - panState.y;
          applyTransform();
        }}
      }});

      window.addEventListener("mouseup", () => {{
        dragNode = null;
        panState = null;
        svg.classList.remove("panning");
      }});
    }} catch (_err) {{}}
  </script>
</body>
</html>
"""
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".html", mode="w", encoding="utf-8")
    tmp.write(html)
    tmp.close()
    webbrowser.open(f"file://{tmp.name}")
    return tmp.name