# Security Policy

## Reporting a Vulnerability
If you discover a security vulnerability in AegisFlow, please report it responsibly by opening a private security advisory on GitHub or emailing the maintainers directly rather than filing a public issue.

## Security Design Principles
- All uploaded flow filenames are sanitized against path traversal.
- JWT authentication and RBAC protect API endpoints.
- Firewall rule proposals are strictly review-only and are never auto-pushed to network devices.
- Production deployments should override `SECRET_KEY`, `DEFAULT_ADMIN_PASSWORD`, and `CORS_ORIGINS` via environment variables.
