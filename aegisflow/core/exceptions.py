"""Domain exceptions for AegisFlow."""


class AegisFlowError(Exception):
    """Base exception for AegisFlow."""


class ValidationError(AegisFlowError):
    """Raised when flow, IP, CIDR, or file input validation fails."""


class IngestionError(AegisFlowError):
    """Raised when importing or decoding a flow dataset fails."""


class AuthorizationError(AegisFlowError):
    """Raised when an action violates RBAC or collection authorization."""
