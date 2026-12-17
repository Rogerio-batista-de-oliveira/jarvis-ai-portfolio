# Safe source import

1. Keep this repository private.
2. Inspect the local Git status and remotes before changing anything.
3. Import only reviewed source files and dependency manifests into a separate clone. Do not copy .git, virtual environments, generated builds, backups or local runtime state.
4. Inspect Python, Dart, JSON, YAML and other configuration files for credentials, personal memories, action records and absolute private paths. Ignore rules are not a secret scanner.
5. Review the staged file list and staged diff locally before committing. Never paste secrets into chat.
6. Push only after review. Validate tests with synthetic data and mocked external services.
7. Review the permission boundary, path handling, confirmation lifecycle and failure recovery before any public release.

Reviewed source has been imported. Local runtime state remains excluded.
