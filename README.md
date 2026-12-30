# Inventario y mantenimiento de equipos

Aplicativo web interno inicial para registrar activos de tecnología y mantener el historial de sus intervenciones.

## Qué contiene

- Inventario independiente de mantenimientos, con alta y edición de equipos.
- Búsqueda por hostname, serial, código de activo, marca, modelo y área.
- Registro de mantenimientos preventivos, correctivos e inventario/hoja de vida.
- Informe filtrable por fecha y tipo, imprimible o guardable como PDF desde el navegador.
- Exportación CSV del inventario y del historial.
- Inicio de sesión, permisos de administrador, operador y consulta.
- Base SQLite guardada localmente en `data/inventario.sqlite3`.
- Importador de la hoja `Invent Mantenimiento Equipos` del registro histórico.

La ficha del equipo conserva datos de inventario y configuración. Cada mantenimiento se guarda aparte y queda enlazado con el equipo. Las hojas de vida y formatos de mantenimiento que compartiste sirven como referencia para esos campos; el importador solo carga los registros del archivo de registro.

## Requisitos

- Windows 10/11 o Windows Server en la PC dedicada.
- Python 3.11 o posterior instalado en la PC dedicada.
- Los equipos clientes solo necesitan navegador en la red interna.

El servidor de la aplicación usa la biblioteca estándar de Python. `openpyxl` se requiere solo para importar archivos Excel.

## Primera configuración en la PC dedicada

1. Copia esta carpeta a una ubicación local de la PC dedicada. No guardes la base SQLite en una carpeta de red compartida.
2. La base incluida ya contiene los registros del Excel y el servidor usa solo bibliotecas estándar de Python. No necesitas instalar `requirements.txt` para arrancar.

3. Crea el usuario administrador. La contraseña se solicita sin mostrarla en pantalla:

   ```powershell
   py app.py create-user admin admin
   ```

4. Para cada compañero autorizado, crea una cuenta individual:

   ```powershell
   py app.py create-user usuario operator
   ```

   Roles disponibles: `admin` administra cuentas, `operator` registra y edita, `reader` consulta.

5. Inicia el servidor para que escuche en la red privada:

   ```powershell
   $env:APP_HOST = "0.0.0.0"
   $env:APP_PORT = "8080"
   $env:APP_CERTFILE = "C:\certificados\inventario.crt"
   $env:APP_KEYFILE = "C:\certificados\inventario.key"
   py app.py
   ```

   Solicita el certificado TLS al equipo de sistemas. La aplicación no inicia escuchando en la red si no se configuran el certificado y su clave.

6. En los computadores autorizados, abre `https://IP-DE-LA-PC-DEDICADA:8080`. Para consultar la IP del servidor, ejecuta `ipconfig` en la PC dedicada.

La ventana de PowerShell debe permanecer abierta mientras se use la aplicación. Para detenerla, presiona `Ctrl+C`.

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
