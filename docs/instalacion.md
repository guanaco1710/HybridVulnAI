# Instalación paso a paso

Guía para dejar hybridVuln AI funcionando desde cero (probada en Kali Linux). El núcleo solo usa la biblioteca estándar de Python 3.10+; lo demás son herramientas externas y dos paquetes opcionales.

## 1. Herramientas del sistema

```bash
sudo apt install nmap python3-venv
sudo apt install nuclei          # en Kali está en los repositorios; en otras distribuciones, ver la documentación de ProjectDiscovery
```

- **nmap** es obligatorio. Nuclei es opcional: si no está instalado, se avisa y se escanea sin él.
- Algunos modos de nmap (`--so`) necesitan `sudo`.

## 2. Dependencias de Python

Las del [requirements.txt](../requirements.txt): WeasyPrint (para el PDF, opcional) y `coverage` (solo para los tests).

```bash
python3 -m venv --system-site-packages .venv
. .venv/bin/activate
pip install -r requirements.txt
```

- En Kali, `pip install` fuera de un entorno virtual falla con `externally-managed-environment`; por eso el venv.
- `--system-site-packages` permite reutilizar el WeasyPrint que ya tengas instalado con `sudo apt install python3-weasyprint`.
- Si te saltas este paso, la herramienta funciona igual pero sin PDF (solo Markdown).

## 3. Plantillas de nuclei

```bash
nuclei -ut
```

Se hace **una vez** y después cuando quieras actualizarlas. Descarga las plantillas oficiales (unos 88 MB medidos con la v10.5). El escaneo nunca descarga nada por su cuenta.

## 4. Una IA (elige una; sin ninguna no hay análisis de IA)

**IA online**, con una API key en el `.env`:

```bash
cp .env.example .env
chmod 600 .env
# edita .env: API_KEY_IA=..., y opcionalmente PROVEEDOR_IA y MODELO_IA
```

El `.env` está en `.gitignore`: nunca lo subas a GitHub. Proveedores soportados: Anthropic, OpenAI, Gemini y Groq; si no pones `PROVEEDOR_IA`, se deduce del prefijo de la clave.

**Ollama local** (sin enviar nada fuera de tu máquina):

```bash
ollama pull llama3.1:8b
ollama serve
```

Si hay API key se usa la IA online y Ollama queda como respaldo.

## 5. Comprobar que todo funciona

```bash
python3 -m unittest discover -s tests -t .                                   # tests
coverage run -m unittest discover -s tests -t . && coverage report           # cobertura (debe ser 100 %)
python3 -m escaner_ia 127.0.0.1 --sin-ia --sin-nuclei --perfil rapido --salida /tmp/prueba.md   # escaneo de prueba
```

La última línea escanea tu propia máquina sin IA y sin nuclei (rápido: unos segundos) y genera `/tmp/prueba.md` y `/tmp/prueba.pdf`. Sin `--sin-nuclei`, nuclei se ejecutaría por defecto sobre cada puerto abierto de tu máquina y añadiría unos 2,7 minutos por puerto.

## 6. Uso y escaneos programados

Las opciones están en el [README](../README.md#opciones). Para un escaneo diario con cron, mira `scripts/escaneo_nocturno.sh` (las subredes que escanea son las de tu laboratorio: **ajústalas**). Guarda los informes fuera del repositorio, en `~/informes-escaner/`.

## Problemas habituales

| Síntoma | Causa y solución |
|---|---|
| `externally-managed-environment` al hacer `pip install` | Usa el entorno virtual del paso 2 |
| Solo se genera el Markdown, sin PDF | Falta WeasyPrint (paso 2) |
| `nuclei terminó con código … ¿Plantillas sin descargar?` | Ejecuta `nuclei -ut` (paso 3) |
| `no se pudo conectar con Ollama` y no hay API key | Arranca `ollama serve` o define `API_KEY_IA` en el `.env` |
| `es una IP pública. Usa --permitir-externos…` | Solo para sistemas tuyos o con autorización; ver el README |
