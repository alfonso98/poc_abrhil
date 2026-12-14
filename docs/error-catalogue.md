# Error catalogue

Generated from `app/domain/errors.py` by `python -m app.export_docs`. Do not edit by hand.

Every error response is `{"error": {"code": "...", "message": "..."}}`.
Match on `code`, never on the message.
Codes never change or get reused after the pilot starts.

| Code | HTTP | Message shown to the user | What to do |
| --- | --- | --- | --- |
| `AUTH_MISSING_TOKEN` | 401 | Falta el token de acceso. | Inicia sesión de nuevo. |
| `AUTH_INVALID_TOKEN` | 401 | Tu sesión no es válida o ya venció. | Inicia sesión de nuevo. |
| `TENANT_MISSING` | 400 | Falta indicar la empresa (x-tenant-id). | El sistema que llama debe enviar el encabezado. |
| `TENANT_MISMATCH` | 403 | No tienes acceso a esa empresa. | Elige una de tus empresas o pide acceso. |
| `FORBIDDEN` | 403 | No tienes permiso para esta operación. | Pide acceso a un administrador. |
| `IDEMPOTENCY_KEY_MISSING` | 400 | Falta el encabezado Idempotency-Key. | El sistema que llama debe enviar una clave única por archivo. |
| `IDEMPOTENCY_KEY_REUSED` | 409 | Esa clave ya se usó para otro archivo. | Genera una clave nueva para cada archivo distinto. |
| `UPLOAD_IN_PROGRESS` | 409 | Ya hay una carga en curso con esa clave. | Espera unos minutos y consulta el estado antes de reintentar. |
| `PURPOSE_NOT_ALLOWED` | 400 | El propósito '{purpose}' no se puede usar con el módulo '{module}'. | Usa un propósito permitido para ese módulo. |
| `MODULE_REQUIRED` | 400 | Falta indicar el módulo. | Envía el campo module con uno de los valores permitidos. |
| `MODULE_UNKNOWN` | 400 | El módulo indicado no existe. Valores permitidos: {modules}. | Usa uno de los módulos permitidos. |
| `PURPOSE_UNKNOWN` | 400 | El propósito indicado no existe. Valores permitidos: {allowed}. | Usa uno de los propósitos permitidos. |
| `EXTENSION_NOT_ALLOWED` | 415 | No se aceptan archivos con extensión '{ext}'. | Convierte el archivo a un formato permitido. |
| `FILE_TOO_LARGE` | 413 | El archivo supera el límite de {limit_mb} MB para este tipo de carga. | Reduce el tamaño del archivo e inténtalo de nuevo. |
| `INVALID_ARCHIVE` | 422 | El archivo comprimido está dañado o no es un archivo válido. | Vuelve a comprimirlo y súbelo de nuevo. |
| `EMPTY_FILE` | 422 | El archivo está vacío. | Selecciona un archivo con contenido. |
| `ENCRYPTED_ARCHIVE` | 422 | No se aceptan archivos comprimidos con contraseña. | Súbelo de nuevo sin contraseña. |
| `STORAGE_ERROR` | 500 | No pudimos guardar el archivo. | Inténtalo de nuevo en unos minutos. |
| `GRANT_NOT_FOUND` | 404 | No encontramos el permiso. | Revisa el identificador del permiso. |
| `GRANT_EXISTS` | 409 | Esa persona ya tiene ese permiso activo. | Revoca el permiso actual si quieres cambiarlo. |
| `GRANT_EXPIRY_IN_PAST` | 400 | La fecha de vencimiento ya pasó. | Indica una fecha futura o déjala vacía para que no venza. |
| `FILE_NOT_FOUND` | 404 | No encontramos el archivo. | Revisa el identificador o pide acceso. |
| `FILE_NOT_USABLE` | 409 | El archivo todavía no se puede usar ({reason}). | Espera a que termine la revisión o sube otro archivo. |
| `UPLOADS_DISABLED` | 503 | Las cargas están pausadas por mantenimiento. | Inténtalo más tarde. Los archivos ya cargados siguen disponibles. |
| `STORAGE_UNAVAILABLE` | 503 | El almacenamiento no está disponible en este momento. | Inténtalo de nuevo en unos minutos. |
| `CONTENT_CHANGED` | 409 | No pudimos confirmar que el archivo sea el original. | Sube el archivo de nuevo. |
| `VERIFY_EMPTY` | 400 | La lista de archivos está vacía. | Envía al menos un file_id. |
| `VERIFY_TOO_MANY` | 400 | Se pueden verificar máximo {max} archivos por llamada. | Divide la lista en varias llamadas. |
| `VALIDATION_ERROR` | 400 | La solicitud no es válida: {fields}. | Corrige los campos indicados y vuelve a enviar. |
| `NOT_FOUND` | 404 | La dirección solicitada no existe. | Revisa la dirección del servicio. |
| `METHOD_NOT_ALLOWED` | 405 | Ese método no está permitido en esta dirección. | Revisa la documentación de la API. |
| `INTERNAL_ERROR` | 500 | Ocurrió un error inesperado. | Inténtalo de nuevo; si sigue, comparte la hora del error con soporte. |
