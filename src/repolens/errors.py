"""Shared exceptions for RepoLens."""


class RepoLensError(Exception):
    """Base exception for expected RepoLens failures."""


class ConfigError(RepoLensError):
    """Invalid application configuration."""


class RepositoryNotFound(RepoLensError):
    """Requested repository is not configured."""


class PolicyDenied(RepoLensError, PermissionError):
    """Requested path or action is blocked by policy."""


class FileTooLarge(RepoLensError):
    """Requested file exceeds the configured safe read limit."""
