import os
import platform
from pathlib import Path


def get_system_info() -> dict:
    """
    Retorna informações básicas do sistema.

    Esta ferramenta é somente leitura.
    Não expõe hostname, diretório pessoal ou variáveis de ambiente.
    Não cria, altera, move ou exclui arquivos.
    Não executa comandos externos.
    """

    return {
        "success": True,
        "tool_name": "system_info",
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor(),
        "python_version": platform.python_version(),
        "current_directory": str(Path.cwd()),
        "cpu_count": os.cpu_count(),
    }
