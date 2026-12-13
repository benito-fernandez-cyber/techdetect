"""TechDetect - Fase 2 y 3: interfaz grafica con CustomTkinter, Nmap ampliado e IA (Gemini).
Requiere: pip install customtkinter requests google-genai
Uso: python gui.py   (detector.py, cves.py, escaner_nmap.py, ia_resumen.py y rules.json en la misma carpeta)
Usar solo en sitios propios o con permiso."""
from datetime import datetime
import threading
from tkinter import filedialog

import customtkinter as ctk
import requests

from cves import enriquecer, formatear
from detector import cargar_reglas, detectar
from escaner_nmap import PERFILES_NMAP, ejecutar_nmap
from ia_resumen import generar_informe_completo, resumir_con_ia

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("TechDetect - Detector de tecnologias web")
        self.geometry("780x660")
        self.minsize(580, 500)

        self.ultimo_resultado = ""
        self.ultima_url = ""

        try:
            self.reglas = cargar_reglas()
        except (OSError, ValueError) as e:
            self.reglas = {}
            self._aviso = f"No se pudo cargar rules.json: {e}"
        else:
            self._aviso = f"{len(self.reglas)} tecnologias en la base de reglas."

        ctk.CTkLabel(self, text="TechDetect", font=ctk.CTkFont(size=24, weight="bold")).pack(pady=(18, 2))
        ctk.CTkLabel(
            self,
            text="Analisis pasivo HTTP y escaneo activo configurable con Nmap.",
            text_color="gray",
        ).pack()

        marco = ctk.CTkFrame(self, fg_color="transparent")
        marco.pack(fill="x", padx=20, pady=14)
        self.entrada = ctk.CTkEntry(marco, placeholder_text="https://tu-sitio.com")
        self.entrada.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.entrada.bind("<Return>", lambda _e: self.iniciar())
        self.boton = ctk.CTkButton(marco, text="Analizar", width=110, command=self.iniciar)
        self.boton.pack(side="right")

        self.chk_cves = ctk.CTkCheckBox(self, text="Buscar CVEs en la NVD (mas lento, orientativo)")
        self.chk_cves.pack(anchor="w", padx=22, pady=(0, 8))

        # Fila para Nmap + selector de perfil
        marco_nmap = ctk.CTkFrame(self, fg_color="transparent")
        marco_nmap.pack(fill="x", padx=22, pady=(0, 8))
        self.chk_nmap = ctk.CTkCheckBox(
            marco_nmap,
            text="Escaneo activo Nmap:",
        )
        self.chk_nmap.pack(side="left")

        self.combo_nmap = ctk.CTkOptionMenu(
            marco_nmap,
            values=list(PERFILES_NMAP.keys()),
            width=280,
        )
        self.combo_nmap.set("Estandar (Top 1000 + Scripts NSE + SO)")
        self.combo_nmap.pack(side="left", padx=(10, 0))

        self.chk_ia = ctk.CTkCheckBox(self, text="Resumen de riesgo con IA (requiere GEMINI_API_KEY)")
        self.chk_ia.pack(anchor="w", padx=22, pady=(0, 8))

        self.salida = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=14))
        self.salida.pack(fill="both", expand=True, padx=20, pady=(0, 8))
        self.salida.configure(state="disabled")

        self.boton_exportar = ctk.CTkButton(
            self,
            text="Exportar Informe Completo (.md)",
            state="disabled",
            command=self.exportar_informe,
        )
        self.boton_exportar.pack(pady=(0, 8))

        self.estado = ctk.CTkLabel(self, text=self._aviso, text_color="gray", anchor="w")
        self.estado.pack(fill="x", padx=22, pady=(0, 12))

    # --- UI helpers ---
    def _mostrar(self, texto):
        self.salida.configure(state="normal")
        self.salida.delete("1.0", "end")
        self.salida.insert("end", texto)
        self.salida.configure(state="disabled")

    def _terminar(self, texto, estado):
        self._mostrar(texto)
        self.estado.configure(text=estado)
        self.boton.configure(state="normal")

    # --- Logica de analisis ---
    def iniciar(self):
        url = self.entrada.get().strip()
        if not url:
            self.estado.configure(text="Escribe una URL primero.")
            return
        if not self.reglas:
            self.estado.configure(text=self._aviso)
            return
        self.boton.configure(state="disabled")
        self.boton_exportar.configure(state="disabled")
        self.ultimo_resultado = ""
        self.estado.configure(text=f"Analizando {url} ...")
        self._mostrar("")

        con_cves = bool(self.chk_cves.get())
        con_nmap = bool(self.chk_nmap.get())
        perfil_nmap = self.combo_nmap.get()
        con_ia = bool(self.chk_ia.get())
        threading.Thread(
            target=self._trabajo,
            args=(url, con_cves, con_nmap, perfil_nmap, con_ia),
            daemon=True,
        ).start()

    def _trabajo(self, url, con_cves, con_nmap, perfil_nmap, con_ia):
        try:
            res = detectar(url, self.reglas)
        except requests.exceptions.RequestException as e:
            self.after(0, self._terminar, "", f"Error de conexion: {type(e).__name__}")
            return

        if not res and not con_nmap:
            self.after(
                0,
                self._terminar,
                "No se detecto ninguna tecnologia con las reglas actuales.",
                "Sin resultados.",
            )
            return

        if not res:
            texto = "No se detectaron tecnologias web con las reglas HTTP actuales."
        elif con_cves:
            enr = enriquecer(
                res,
                self.reglas,
                progreso=lambda m: self.after(0, self.estado.configure, {"text": m}),
            )
            texto = formatear(enr)
        else:
            texto = "\n".join(f"{t}" + (f"  {v}" if v else "") for t, v in sorted(res.items()))

        if con_nmap:
            self.after(0, self.estado.configure, {"text": f"Ejecutando Nmap [{perfil_nmap}]..."})
            resultado_nmap = ejecutar_nmap(url, perfil=perfil_nmap)
            texto = texto + "\n\n" + resultado_nmap

        self.ultimo_resultado = texto
        self.ultima_url = url
        self.after(0, lambda: self.boton_exportar.configure(state="normal"))

        if con_ia:
            self.after(0, self.estado.configure, {"text": "Generando resumen de riesgo con IA..."})
            try:
                resumen = resumir_con_ia(texto, url)
                texto = texto + "\n\n--- Resumen de riesgo (IA) ---\n" + resumen
            except Exception as e:
                texto = texto + f"\n\n--- Resumen de riesgo (IA) ---\n[No disponible: {type(e).__name__}: {e}]"

        self.after(0, self._terminar, texto, f"{len(res)} tecnologias detectadas.")

    # --- Logica de exportacion de informe completo ---
    def exportar_informe(self):
        if not self.ultimo_resultado:
            return
        fecha = datetime.now().strftime("%Y%m%d_%H%M")
        ruta = filedialog.asksaveasfilename(
            defaultextension=".md",
            filetypes=[("Markdown (*.md)", "*.md"), ("Texto plano (*.txt)", "*.txt")],
            initialfile=f"informe_soc_{fecha}.md",
            title="Guardar informe completo",
        )
        if not ruta:
            return

        self.boton_exportar.configure(state="disabled")
        self.boton.configure(state="disabled")
        self.estado.configure(text="Generando informe completo con Gemini (puede tardar unos segundos)...")
        threading.Thread(target=self._trabajo_exportar, args=(ruta,), daemon=True).start()

    def _trabajo_exportar(self, ruta):
        try:
            informe = generar_informe_completo(self.ultimo_resultado, self.ultima_url)
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(informe)
            self.after(0, lambda: self.estado.configure(text=f"Informe exportado correctamente en: {ruta}"))
        except Exception as e:
            self.after(0, lambda: self.estado.configure(text=f"Error al exportar informe: {type(e).__name__}: {e}"))
        finally:
            self.after(0, lambda: self.boton_exportar.configure(state="normal"))
            self.after(0, lambda: self.boton.configure(state="normal"))


if __name__ == "__main__":
    App().mainloop()