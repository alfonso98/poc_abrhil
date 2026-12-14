"""Every error has a stable code (BR-12). Messages may change, codes may not.

The catalogue below is the single source of truth: HTTP status, the Spanish message shown to the user and the
action they can take. `docs/error-catalogue.md` is generated from it and a test fails when the two differ.
Codes are frozen once the pilot starts (story 04): add new ones, never rename or reuse one.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ErrorSpec:
    status: int
    message: str  # Spanish, shown to the end user. May use {placeholders} filled by ApiError(**params).
    action: str  # what the user (or the calling system) can do about it


ERRORS: dict[str, ErrorSpec] = {
    # Authentication and tenancy
    "AUTH_MISSING_TOKEN": ErrorSpec(401, "Falta el token de acceso.", "Inicia sesión de nuevo."),
    "AUTH_INVALID_TOKEN": ErrorSpec(401, "Tu sesión no es válida o ya venció.", "Inicia sesión de nuevo."),
    "TENANT_MISSING": ErrorSpec(
        400, "Falta indicar la empresa (x-tenant-id).", "El sistema que llama debe enviar el encabezado."
    ),
    "TENANT_MISMATCH": ErrorSpec(403, "No tienes acceso a esa empresa.", "Elige una de tus empresas o pide acceso."),
    "FORBIDDEN": ErrorSpec(403, "No tienes permiso para esta operación.", "Pide acceso a un administrador."),
    # Upload
    "IDEMPOTENCY_KEY_MISSING": ErrorSpec(
        400, "Falta el encabezado Idempotency-Key.", "El sistema que llama debe enviar una clave única por archivo."
    ),
    "IDEMPOTENCY_KEY_REUSED": ErrorSpec(
        409, "Esa clave ya se usó para otro archivo.", "Genera una clave nueva para cada archivo distinto."
    ),
    "UPLOAD_IN_PROGRESS": ErrorSpec(
        409, "Ya hay una carga en curso con esa clave.", "Espera unos minutos y consulta el estado antes de reintentar."
    ),
    "PURPOSE_NOT_ALLOWED": ErrorSpec(
        400,
        "El propósito '{purpose}' no se puede usar con el módulo '{module}'.",
        "Usa un propósito permitido para ese módulo.",
    ),
    "MODULE_REQUIRED": ErrorSpec(
        400, "Falta indicar el módulo.", "Envía el campo module con uno de los valores permitidos."
    ),
    "MODULE_UNKNOWN": ErrorSpec(
        400, "El módulo indicado no existe. Valores permitidos: {modules}.", "Usa uno de los módulos permitidos."
    ),
    "PURPOSE_UNKNOWN": ErrorSpec(
        400, "El propósito indicado no existe. Valores permitidos: {allowed}.", "Usa uno de los propósitos permitidos."
    ),
    "EXTENSION_NOT_ALLOWED": ErrorSpec(
        415, "No se aceptan archivos con extensión '{ext}'.", "Convierte el archivo a un formato permitido."
    ),
    "FILE_TOO_LARGE": ErrorSpec(
        413,
        "El archivo supera el límite de {limit_mb} MB para este tipo de carga.",
        "Reduce el tamaño del archivo e inténtalo de nuevo.",
    ),
    "INVALID_ARCHIVE": ErrorSpec(
        422, "El archivo comprimido está dañado o no es un archivo válido.", "Vuelve a comprimirlo y súbelo de nuevo."
    ),
    "EMPTY_FILE": ErrorSpec(422, "El archivo está vacío.", "Selecciona un archivo con contenido."),
    "ENCRYPTED_ARCHIVE": ErrorSpec(
        422, "No se aceptan archivos comprimidos con contraseña.", "Súbelo de nuevo sin contraseña."
    ),
    "STORAGE_ERROR": ErrorSpec(500, "No pudimos guardar el archivo.", "Inténtalo de nuevo en unos minutos."),
    # Access grants (story 11)
    "GRANT_NOT_FOUND": ErrorSpec(404, "No encontramos el permiso.", "Revisa el identificador del permiso."),
    "GRANT_EXISTS": ErrorSpec(
        409, "Esa persona ya tiene ese permiso activo.", "Revoca el permiso actual si quieres cambiarlo."
    ),
    "GRANT_EXPIRY_IN_PAST": ErrorSpec(
        400, "La fecha de vencimiento ya pasó.", "Indica una fecha futura o déjala vacía para que no venza."
    ),
    # Status, verify, download
    "FILE_NOT_FOUND": ErrorSpec(404, "No encontramos el archivo.", "Revisa el identificador o pide acceso."),
    "FILE_NOT_USABLE": ErrorSpec(
        409, "El archivo todavía no se puede usar ({reason}).", "Espera a que termine la revisión o sube otro archivo."
    ),
    "UPLOADS_DISABLED": ErrorSpec(
        503,
        "Las cargas están pausadas por mantenimiento.",
        "Inténtalo más tarde. Los archivos ya cargados siguen disponibles.",
    ),
    "STORAGE_UNAVAILABLE": ErrorSpec(
        503, "El almacenamiento no está disponible en este momento.", "Inténtalo de nuevo en unos minutos."
    ),
    "CONTENT_CHANGED": ErrorSpec(
        409, "No pudimos confirmar que el archivo sea el original.", "Sube el archivo de nuevo."
    ),
    "VERIFY_EMPTY": ErrorSpec(400, "La lista de archivos está vacía.", "Envía al menos un file_id."),
    "VERIFY_TOO_MANY": ErrorSpec(
        400, "Se pueden verificar máximo {max} archivos por llamada.", "Divide la lista en varias llamadas."
    ),
    # Generic (framework and unexpected)
    "VALIDATION_ERROR": ErrorSpec(
        400, "La solicitud no es válida: {fields}.", "Corrige los campos indicados y vuelve a enviar."
    ),
    "NOT_FOUND": ErrorSpec(404, "La dirección solicitada no existe.", "Revisa la dirección del servicio."),
    "METHOD_NOT_ALLOWED": ErrorSpec(
        405, "Ese método no está permitido en esta dirección.", "Revisa la documentación de la API."
    ),
    "INTERNAL_ERROR": ErrorSpec(
        500, "Ocurrió un error inesperado.", "Inténtalo de nuevo; si sigue, comparte la hora del error con soporte."
    ),
}


class ApiError(Exception):
    """Raise with a catalogue code. Status and message come from the catalogue, never from the call site."""

    def __init__(self, code: str, **params: object) -> None:
        spec = ERRORS[code]  # an unknown code is a bug, caught by the first test that raises it
        super().__init__(code)
        self.code = code
        self.status = spec.status
        self.message = spec.message.format(**params)


class StartupError(RuntimeError):
    """The service refuses to start with this configuration."""
