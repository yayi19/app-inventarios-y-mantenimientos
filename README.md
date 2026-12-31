# Inventario y mantenimiento de equipos

Aplicativo web interno inicial para registrar activos de tecnología y mantener el historial de sus intervenciones.

## Qué contiene

- **Resumen estadístico**: indicadores generales, cobertura de mantenimientos reales (`Preventivo` y `Correctivo`) sobre equipos de cómputo activos (excluyendo `Inventario y HV` y periféricos como teléfonos o televisores de las gráficas), cuadro de avance con porcentajes por técnico, distribución por tipo de mantenimiento, avance por área (Top 10) y filtro por periodo.
- **Registro de mantenimientos**: listado basado en el archivo de mantenimientos con columnas separadas de **Hostname** y **Placa**, columna de **Técnico mantenimiento** (última intervención registrada), búsqueda por hostname, placa, serial, área o técnico, y alta/edición de equipos.
- **Inventario** e **Inventario de bajas**: apartados independientes preparados para integrarse con el archivo maestro de inventario y la macro de bajas.
- **Mantenimientos**: registro de mantenimientos preventivos, correctivos e inventario/hoja de vida asociados a cada equipo.
- **Informes**: consulta filtrable por fecha y tipo, imprimible o guardable como PDF desde el navegador.
- **Exportación CSV**: descarga del registro de mantenimientos y del historial de intervenciones.
- **Seguridad y acceso**: inicio de sesión con contraseñas cifradas (`bcrypt`), sesiones firmadas y roles de administrador, operador y consulta.
- **Base de datos**: MySQL compartida; SQLite se conserva como respaldo local y no se elimina automáticamente.
- **Importador Excel**: carga de la hoja `Invent Mantenimiento Equipos` del registro histórico.

La ficha del equipo conserva datos de inventario y configuración. Cada mantenimiento se guarda aparte y queda enlazado con el equipo. Las hojas de vida y formatos de mantenimiento que compartiste sirven como referencia para esos campos; el importador solo carga los registros del archivo de registro.

## Requisitos

- Windows 10/11 o Windows Server en la PC dedicada.
- Python 3.11 o posterior instalado en la PC dedicada.
- Los equipos clientes solo necesitan navegador en la red interna.

El servidor de la aplicación usa la biblioteca estándar de Python. `openpyxl` se requiere solo para importar archivos Excel.

## Primera configuración en la PC dedicada

1. En MySQL Workbench ejecuta crear_bd_mysql.sql. La app verifica las tablas y no crea ni altera el esquema.
2. Crea un usuario dedicado de MySQL con permisos SELECT, INSERT y UPDATE sobre inventario_mantenimiento.*.
3. En PowerShell, desde la carpeta del proyecto, instala dependencias y configura la conexión. Mantén la contraseña en la sesión de PowerShell, no en archivos del repositorio:
   - .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   - $env:DB_HOST = "127.0.0.1"
   - $env:DB_PORT = "3306"
   - $env:DB_NAME = "inventario_mantenimiento"
   - $env:DB_USER = "inventario_app"
   - $env:DB_PASSWORD = "CONTRASEÑA_DE_MYSQL"
4. Crea el administrador con .\.venv\Scripts\python.exe app.py create-user admin admin.
5. Inicia la app con .\.venv\Scripts\python.exe app.py. Para abrirla en la red interna, configura APP_HOST, APP_PORT, APP_CERTFILE y APP_KEYFILE como ya se indica más abajo en el README.
6. Los computadores autorizados abren https://IP-DE-LA-PC-DEDICADA:8080.

SQLite se conserva como respaldo local. Sus registros no se copian automáticamente a MySQL; la app mostrará los registros existentes en MySQL. No borres el respaldo hasta migrar y verificar los datos.

## Importar el registro Excel

Primero haz una copia de seguridad de `data/inventario.sqlite3` si ya contiene información. Detén el servidor. El importador de Excel necesita `openpyxl`; instálalo en un entorno virtual para no cambiar el Python administrado del sistema:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe importar_excel.py "C:\ruta\Registro de Mantenimientos.xlsx"
```

El importador usa el serial del equipo para enlazar registros repetidos. No une equipos solo porque compartan hostname. En el archivo recibido hay hostnames asociados con seriales diferentes; por eso se mantienen separados para revisión. Las filas sin serial reciben una clave basada en su fila de origen. Las fechas que no se puedan interpretar quedan sin fecha y con una observación para corregir.

La base incluida ya tiene cargadas las 187 filas del registro compartido. Si vuelves a ejecutar el importador con ese mismo archivo, reconocerá las actividades ya cargadas. La importación registra filas con tipo `Preventivo`, `Correctivo` e `Inventario y HV` como actividades. Crea los activos a partir de los datos de equipo en la misma fila. No inventa listas de verificación ni detalles del trabajo que no estén en el registro.

## Copias de seguridad y uso interno

- Detén el servidor antes de copiar `data/inventario.sqlite3` para una copia de seguridad consistente.
- Mantén las copias en un destino institucional autorizado y con acceso restringido.
- Limita el acceso al puerto 8080 a la red interna mediante el Firewall de Windows. No configures reenvío de puertos del router hacia Internet.
- Esta primera versión sirve como base de piloto interno. Coordina con sistemas las copias automáticas, las políticas de acceso y el servidor aprobado.

## Alcance de esta versión

No incluye firma digital, adjuntos de fotos, mantenimiento de impresoras/otros dispositivos con listas específicas, ni sincronización con otros sistemas. El historial se consulta y exporta; las correcciones de una fila histórica se hacen agregando una intervención con la información correcta. Los cambios al inventario y las intervenciones guardan la cuenta que los registró.


## Conexión MySQL

La aplicación usa la base creada manualmente con `crear_bd_mysql.sql`; al iniciar solo verifica que existan las tablas `users`, `sessions`, `assets` y `maintenance`. Instala las dependencias con `python -m pip install -r requirements.txt` y configura en PowerShell `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` y `DB_PASSWORD`. No guardes la contraseña en el repositorio. Usa un usuario de MySQL dedicado con permisos SELECT, INSERT y UPDATE sobre esa base.

Las cookies se firman con una clave local ignorada por Git (`data/session-secret.key`); MySQL guarda solo el identificador de sesión y sus metadatos. El acceso vence en 15 minutos y se renueva hasta el vencimiento absoluto de 8 horas. SQLite se conserva como copia de respaldo; no la elimines hasta migrar y verificar sus registros.


## Migrar el respaldo SQLite

Con la app detenida y las variables DB_* configuradas, ejecuta .\.venv\Scripts\python.exe migrar_sqlite_mysql.py. El script abre data\inventario.sqlite3 en solo lectura, requiere que MySQL no tenga activos ni mantenimientos, asocia usuarios por username (conserva el admin creado en MySQL), copia activos e intervenciones, y no migra sesiones. El respaldo SQLite no se elimina.

## Cambios recientes

- **Panel Resumen con estadísticas de avance**:
  - Se amplió `GET /api/summary` (`app.py`) para calcular estadísticas reales basadas únicamente en mantenimientos (`Preventivo` y `Correctivo`), dejando `Inventario y HV` como tarjeta informativa aparte y evitando porcentajes especulativos mientras no se cargue el inventario maestro completo.
  - Se reemplazaron las tarjetas de *Avance de mantenimientos (%)* y *En mantenimiento* por **Mantenimientos realizados** (Preventivos vs. Correctivos), **Mantenimientos del mes** e **Inventario y HV**.
  - En **Mantenimientos por área** (Top 10) se unificó la leyenda de colores con el resto del panel (**Azul = Preventivo**, **Naranja = Correctivo**) mostrando `100%` sobre los mantenimientos registrados en cada área y su participación relativa.
  - Se agregaron gráficas y barras en SVG puro en `static/index.html`, `static/app.js` y `static/app.css` para mantener compatibilidad con la cabecera CSP `style-src 'self'`.
  - Se protegió el servidor en Windows (`LocalHTTPServer` con `allow_reuse_address = os.name != "nt"`) para evitar instancias duplicadas en el puerto `8080`.
- **Reorganización de módulos y Registro de mantenimientos**:
  - Se renombró el módulo basado en el historial a **Registro de mantenimientos** y se crearon los apartados independientes **Inventario** e **Inventario de bajas** en la barra lateral.
  - En **Registro de mantenimientos** se separaron las columnas **Hostname** y **Placa** (renombrando *Código de activo* a *Placa*), se agregó la columna **Técnico mantenimiento** consultando la última intervención en `maintenance`, y se habilitó el filtro de búsqueda y la exportación CSV con estos campos.

