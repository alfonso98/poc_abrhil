"""Every error has a stable code (BR-12). Messages may change, codes may not."""


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.status, self.code, self.message = status, code, message


class StartupError(RuntimeError):
    """The service refuses to start with this configuration."""
