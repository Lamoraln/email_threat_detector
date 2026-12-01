# Email Threat Detector

Panel local para el análisis de correos sospechosos en un laboratorio de redes. Acepta mensajes EML y correos recibidos por SMTP. Presenta un puntaje de riesgo con sus evidencias y permite registrar una revisión manual.

## Inicio rápido

Requiere Python 3.12. Desde la carpeta del repositorio, crea un entorno e instala las dependencias.

**Linux**

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Abre [el panel local](http://127.0.0.1:8000). Puedes elegir una demostración o cargar varios EML. El panel permite comparar el puntaje híbrido con el de solo reglas, filtrar el historial, exportar los registros filtrados a CSV y guardar el resultado de una revisión manual.

El receptor SMTP es opcional. Ejecuta `python run_smtp_server.py` en una segunda terminal con el mismo entorno. Escucha en `127.0.0.1:1025` y guarda los análisis en la misma base de datos que consulta el panel. Para una práctica desde otro equipo, configura `ETD_SMTP_HOST` con la IP de la WLAN y envía el mensaje a esa IP y puerto desde el cliente.

La consola también admite análisis sin guardar historial.

```bash
python main.py
python main.py correo.eml --solo-reglas
python main.py correo.eml --json
```

## Cómo se calcula el riesgo

| Componente | Señales |
| --- | --- |
| Remitente | Dominios de From, Reply-To y Return-Path o MAIL FROM de SMTP, indicios de suplantación de marca y resultados declarados de SPF, DKIM y DMARC. |
| Enlaces | Destino diferente al texto visible, direcciones IP, acortadores, Punycode y otras características de la URL. Un clasificador léxico agrega evidencia cuando supera su umbral. |
| Contenido | Expresiones de urgencia, solicitud de datos y acciones en español e inglés. El modelo textual usa TF-IDF de unigramas y bigramas con regresión logística. |
| Adjuntos | Extensión, extensión doble, tipo MIME, firma de formato, SHA-256, entropía y coincidencias con un catálogo local de hashes. |

El motor toma el mayor puntaje entre los componentes y suma hasta 0,18 cuando coinciden señales de fuentes distintas. El nivel bajo cubre puntajes inferiores a 0,35, el medio empieza en 0,35 y el alto en 0,70. El puntaje orienta la revisión y expresa la combinación de evidencias. El estado de revisión manual queda guardado por separado.

La autenticación se interpreta a partir de `Authentication-Results`. Dichos resultados son declaraciones de un servidor de correo previo y su confianza depende de cómo se recibieron. La herramienta analiza URLs sin visitarlas y procesa adjuntos de forma estática, sin abrirlos en aplicaciones ni ejecutar su contenido. La verificación DNS o criptográfica de SPF, DKIM y DMARC queda fuera del alcance. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)

El historial SQLite guarda metadatos y evidencias, incluida la ruta de URLs analizadas sin credenciales, parámetros ni fragmentos. Los cuerpos completos, los adjuntos y los EML originales quedan fuera del historial. El panel está pensado para uso local o para un laboratorio de confianza.

| Variable | Uso |
| --- | --- |
| `ETD_DB_PATH` | Ruta de la base de datos. Por defecto es `phishing_detector.db` junto a `app.py`. |
| `ETD_SMTP_HOST` / `ETD_SMTP_PORT` | Dirección y puerto del receptor SMTP. |
| `ETD_WEB_HOSTS` | Lista de nombres o IP adicionales del panel, separados por comas. El enlace de red del servidor se configura en Uvicorn. |
| `ETD_KNOWN_HASHES` | Ruta opcional a un objeto JSON con pares SHA-256 y etiqueta. Reinicia el servicio después de cambiarlo. |

Si ya tienes un historial, guarda una copia de `phishing_detector.db` antes de actualizar desde la versión original, que lo incluía en Git. Al iniciar la aplicación con tu base existente, se agregan los campos de origen y revisión sin borrar los registros.

## Resultados reproducibles

Con los 12 EML sintéticos de `data/evaluacion` y el mismo umbral de alerta de 0,35 se obtuvieron los siguientes resultados.

| Detector | VP | FP | VN | FN | Precisión | Sensibilidad | F1 de phishing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Versión original (reglas e híbrido) | 3 | 5 | 2 | 2 | 37,5 % | 60,0 % | 0,462 |
| Versión actual (solo reglas) | 3 | 1 | 6 | 2 | 75,0 % | 60,0 % | 0,667 |
| Versión actual (híbrido) | 3 | 1 | 6 | 2 | 75,0 % | 60,0 % | 0,667 |

Los casos sintéticos permitieron comprobar el flujo y el comportamiento de las reglas. En esa muestra, los modelos modificaron puntajes sin cambiar cuáles correos dispararon una alerta. La muestra es pequeña y se conoce durante el desarrollo, por lo que no permite estimar el rendimiento en correo real.

Los dos clasificadores también se evaluaron por separado.

| Clasificador | Tamaño de prueba | Umbral | Exactitud | F1 de phishing |
| --- | ---: | ---: | ---: | ---: |
| Texto | 3.503 correos | 0,50 | 97,8 % | 0,970 |
| URLs | 47.074 URLs | 0,80 | 99,4 % | 0,992 |

El corpus textual es predominantemente inglés. Para URLs se deduplicaron los registros y se separaron los dominios entre entrenamiento y evaluación. El modelo usa exclusivamente la estructura de la URL, sin consultar sitios ni aprovechar las columnas del corpus derivadas del contenido de las páginas. Los resultados corresponden a particiones de sus respectivos corpus y pueden reflejar diferencias de recolección entre clases.

```bash
python -m pip install -r requirements-training.txt
python entrenar_modelo.py
python entrenar_modelo_url.py ruta/PhiUSIIL_Phishing_URL_Dataset.csv
python evaluar_hibrido.py
python -m pip install httpx
python -m unittest discover -s tests -v
```

El conjunto para entrenamiento de URLs es *PhiUSIIL Phishing URL (Website)*, de Arvind Prasad y Shalini Chandra (2024), con licencia CC BY 4.0. El script espera su CSV original con las columnas `URL` y `label`. [Dataset de UCI](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

Los artefactos de ambos modelos están en `models/`. Si falta un modelo, el sistema mantiene las reglas de su componente. Los archivos Joblib deben provenir del repositorio o de entrenamientos de confianza.
