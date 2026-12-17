# JARVIS AI
### Personal Intelligent Assistant | AI Engineering Portfolio
**Python - FastAPI - Flutter - Dart - SQLite - OpenAI API**
JARVIS AI is a local intelligent assistant prototype exploring practical
AI integration, persistent memory, controlled computer automation and
human-in-the-loop authorization.
Developed by **Rogerio Batista de Oliveira** as an engineering portfolio
project.
## Project status
This is a development prototype, not a production-ready autonomous agent.
- Windows desktop development and testing.
- Android and Linux platform scaffolding.
- Python backend and Flutter client.
- Persistent memory management.
- Explicit user confirmation for protected operations.
- Transaction journaling and internal interrupted-action recovery.
## Architecture
```mermaid
flowchart TD
    U[User] --> C[Flutter client]
    C --> A[FastAPI backend]
    A --> L[OpenAI API]
    A --> M[Persistent memory]
    A --> P[Permission manager]
    P --> H[Explicit user confirmation]
    H --> S[Controlled local actions]
    S --> J[Transaction journal]
    J --> R[Internal recovery components]
```
## Engineering highlights
| Component | Purpose |
| --- | --- |
| FastAPI backend | REST API and application orchestration |
| Flutter client | Cross-platform interface |
| Persistent memory | Local information storage and retrieval |
| Permission manager | Confirmation and cancellation of protected actions |
| Path security | Validation of filesystem access |
| Transaction journal | Persistent state tracking for protected operations |
| Recovery authorization | Internal recovery permission lifecycle |
| Atomic unlock | Transactional resolution of interrupted actions |
## Validation results
Local Windows development validation:
| Test category | Result |
| --- | --- |
| Permanent backend regression suite | 1309 / 1309 passed |
| Additional isolated end-to-end unlock tests | 8 / 8 passed |
| Flutter regression suite | 6 / 6 passed |
| Authenticated HTTP transport | 5 / 5 passed |
| Unauthorized HTTP requests blocked | 2 / 2 |
| Targeted Flutter static analysis | No issues found |
| Errors in the final end-to-end run | 0 |
| Protected files unchanged in that run | 85 / 85 |
The eight additional integration tests were temporary validation tests,
not additional permanent tests in the repository.
These results describe local development validation, not an independent
security certification or remote CI result.
## Repository structure
```text
jarvis-ai/
|-- lib/              Flutter application
|-- android/          Android platform scaffolding
|-- windows/          Windows runner
|-- linux/            Linux platform scaffolding
|-- server/
|   |-- server.py     FastAPI application
|   |-- security/     Security controls
|   |-- permissions/  Authorization management
|   |-- system_tools/ Controlled local operations
|   |-- memory/       Persistent memory components
|   |-- tools/        Assistant tools
|   |-- tests/        Backend test suite
|   `-- requirements.txt
|-- test/             Flutter tests
`-- pubspec.yaml
```
## Local development
Requirements:
- Python 3.13 development environment.
- Flutter SDK and Dart.
- Windows desktop build prerequisites for Windows development.
- An OpenAI API key configured locally for live AI requests.
Prepare the backend from the repository root:
```powershell
cd server
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```
Configure `OPENAI_API_KEY` and `JARVIS_LOCAL_API_TOKEN` privately
in the local environment. Never store their real values in Git.
The local backend development entry point is:
```powershell
.\.venv\Scripts\python.exe -m uvicorn server:app --host 127.0.0.1 --port 8000
```
Prepare Flutter dependencies from the repository root:
```powershell
flutter pub get
```
### Local client authentication
The native Flutter client reads JARVIS_LOCAL_API_TOKEN
from the runtime environment and attaches it as a bearer credential
to all five local API requests.
Start the backend and Flutter with the same locally configured token.
Never embed the token in source code or build-time configuration.
The client restricts requests to loopback and disables redirects.
The isolated HTTP validation used the real authentication middleware
with synthetic routes and no production actions.
Android credential provisioning and web compatibility remain pending.
A clean-checkout setup and platform-specific deployment verification remain
release milestones.
## Security model
- Human approval for protected actions.
- Local filesystem access validation.
- Persistent permission and transaction state.
- Recovery authorization and atomic audit recording.
- No automatic replay of interrupted recovery operations.
Advanced recovery components are internal. Their recovery API is not
enabled in this portfolio prototype.
The current filesystem verification checks recorded file identity, not
cryptographic content integrity. Independent-process race protection and
end-to-end authenticated UI integration require further validation.
Do not expose the development backend directly to the internet.
See [Security policy](SECURITY.md) for additional limitations.
## Roadmap
- Reproducible clean-checkout installation.
- Continuous integration and automated regression reporting.
- Authenticated recovery integration.
- Content-integrity verification and concurrency hardening.
- Android and Linux runtime validation.
- Packaging and distribution.
## Author
**Rogerio Batista de Oliveira**
Computer Science | Software Engineering | Artificial Intelligence
[GitHub Profile](https://github.com/Rogerio-batista-de-oliveira)
## Resumen en castellano
JARVIS AI es un prototipo de asistente inteligente con backend Python y
FastAPI, interfaz Flutter, memoria persistente y automatizacion controlada
mediante autorizacion explicita del usuario.
El proyecto prioriza la seguridad, la trazabilidad y la recuperacion de
operaciones interrumpidas. Actualmente se encuentra en desarrollo y no
debe utilizarse como sistema autonomo de produccion.
