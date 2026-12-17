# Security Policy
## Development status
JARVIS AI is an experimental local assistant and portfolio project.
It is not a certified or production-ready security product.
Use an isolated development environment and synthetic test data.
## Security principles
- Require explicit authorization for protected operations.
- Read the local Flutter API credential at runtime.
- Restrict authenticated requests to the local loopback endpoint.
- Reject missing or malformed credentials.
- Disable HTTP redirect following.
- Do not automatically replay interrupted recovery actions.
- Validate filesystem paths and recorded object identities.
- Preserve auditable transaction and permission state.
- Keep advanced recovery endpoints disabled until reviewed.
## Sensitive information
Never commit:
- API keys or access tokens.
- Personal assistant memory or conversation records.
- Runtime databases or transaction journals.
- Private files, backups or authentication material.
- Local environment files containing credentials.
## Known limitations
- File identity verification does not guarantee unchanged file content.
- Independent-process race conditions require further review.
- Authenticated UI integration for the advanced recovery service
  remains pending.
- Android and Linux runtime security validation is incomplete.
- Local test results are not an independent security audit.
Do not expose the development service directly to an untrusted network.
## Reporting security issues
Report vulnerabilities privately through GitHub private vulnerability
reporting if enabled. Do not publish credentials, private data or
reproducible sensitive material in public issues.
