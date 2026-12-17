import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from system_tools.path_policy import ALLOWED_ROOTS, is_path_allowed, is_safe_path_syntax

MAX_CREATE_FILE_BYTES = 65_536
MAX_EDIT_FILE_BYTES = 65_536
QUARANTINE_METADATA_FILENAME = "quarantine_metadata.json"
_QUARANTINE_METADATA_LOCK = threading.RLock()

def _synchronized_quarantine(function):
    """Serialize quarantine transactions within this process."""
    from functools import wraps
    @wraps(function)
    def synchronized(*args, **kwargs):
        with _QUARANTINE_METADATA_LOCK:
            return function(*args, **kwargs)
    return synchronized




def _is_internal_artifact(path: Path) -> bool:
    """Identify reserved internal file names."""
    name = path.name.casefold()
    return (
        name.endswith(".jarvis.bak")
        or (
            name.startswith(".jarvis-")
            and name.endswith(".tmp")
        )
    )
def _inspect_visible_entry(path: Path) -> str | None:
    """Inspect an entry without following its final link."""
    import stat
    if not is_safe_path_syntax(str(path)):
        return None
    if _is_internal_artifact(path):
        return None
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    attributes = getattr(
        info, "st_file_attributes", 0
    )
    reparse_flag = getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    )
    if attributes & reparse_flag:
        return None
    if stat.S_ISLNK(info.st_mode):
        return None
    if stat.S_ISREG(info.st_mode):
        if info.st_nlink != 1:
            return None
        return "file"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    return None
@_synchronized_quarantine
def path_exists(path: str) -> dict:
    """
    Verifica se um caminho autorizado existe.

    Esta ferramenta ÃƒÂ© somente leitura.
    O caminho precisa estar dentro da allowlist.
    """

    try:
        if not isinstance(path, str) or not path.strip():
            return {
                "success": False,
                "tool_name": "path_exists",
                "path": path if isinstance(path, str) else "",
                "error": "invalid_path",
            }

        requested_target = _validated_input_path(path)
        _validate_internal_path(requested_target)
        target = requested_target.resolve(strict=False)

        if not is_path_allowed(str(target)):
            return {
                "success": False,
                "tool_name": "path_exists",
                "path": str(target),
                "error": "path_not_allowed",
            }

        _validate_internal_path(requested_target)
        if not is_path_allowed(str(target)):
            raise RuntimeError("path_not_allowed")
        if any(
            _is_internal_artifact(part)
            for part in (target, *target.parents)
        ):
            raise RuntimeError("internal_artifact_not_allowed")
        path_type = _inspect_visible_entry(target)
        exists = path_type is not None
        if not exists:
            path_type = "not_found"

        return {
            "success": True,
            "tool_name": "path_exists",
            "path": str(target),
            "exists": exists,
            "type": path_type,
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "path_exists",
            "path": path,
            "error": str(error),
        }


@_synchronized_quarantine
def list_directory(path: str, limit: int = 100) -> dict:
    """
    Lista o conteÃƒÂºdo de um diretÃƒÂ³rio autorizado.

    Esta ferramenta ÃƒÂ© somente leitura.
    O caminho precisa estar dentro da allowlist.

    O nÃƒÂºmero de itens retornados ÃƒÂ© limitado para evitar
    respostas excessivamente grandes.
    """

    try:
        if not isinstance(path, str) or not path.strip():
            return {
                "success": False,
                "tool_name": "list_directory",
                "path": path if isinstance(path, str) else "",
                "error": "invalid_path",
            }

        if not isinstance(limit, int) or isinstance(limit, bool):
            return {
                "success": False,
                "tool_name": "list_directory",
                "path": path,
                "error": "invalid_limit",
            }

        limit = max(1, min(limit, 200))

        requested_target = _validated_input_path(path)
        _validate_internal_path(requested_target)
        target = requested_target.resolve(strict=False)

        if not is_path_allowed(str(target)):
            return {
                "success": False,
                "tool_name": "list_directory",
                "path": str(target),
                "error": "path_not_allowed",
            }

        if not target.exists():
            return {
                "success": False,
                "tool_name": "list_directory",
                "path": str(target),
                "error": "path_not_found",
            }

        if not target.is_dir():
            return {
                "success": False,
                "tool_name": "list_directory",
                "path": str(target),
                "error": "not_a_directory",
            }

        import heapq
        _validate_internal_path(requested_target)
        if not is_path_allowed(str(target)):
            raise RuntimeError("path_not_allowed")
        if any(
            _is_internal_artifact(part)
            for part in (target, *target.parents)
        ):
            raise RuntimeError("internal_artifact_not_allowed")
        def visible_entries():
            for item in target.iterdir():
                item_type = _inspect_visible_entry(item)
                if item_type is None:
                    continue
                yield {
                    "name": item.name,
                    "type": item_type,
                    "path": str(item),
                }
        items = heapq.nsmallest(
            limit + 1,
            visible_entries(),
            key=lambda entry: (
                entry["name"].casefold(),
                entry["name"]
            )
        )
        _validate_internal_path(requested_target)
        if not is_path_allowed(str(target)):
            raise RuntimeError("path_not_allowed")
        entries = items[:limit]

        return {
            "success": True,
            "tool_name": "list_directory",
            "path": str(target),
            "count": len(entries),
            "limit": limit,
            "truncated": len(items) > limit,
            "entries": entries,
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "list_directory",
            "path": path,
            "error": str(error),
        }



def _atomic_write_bytes(
    destination: Path,
    content: bytes,
    replace: bool = False,
    expected_content: bytes | None = None
) -> None:
    """Write complete content before publishing a file."""
    import os
    _validate_internal_path(destination)
    if not is_path_allowed(str(destination)):
        raise RuntimeError("path_not_allowed")
    temporary = destination.with_name(
        f".jarvis-{uuid4().hex}.tmp"
    )
    created = False
    try:
        _validate_internal_path(temporary)
        if not is_path_allowed(str(temporary)):
            raise RuntimeError("temporary_path_not_allowed")
        with temporary.open("xb") as file:
            created = True
            written = file.write(content)
            if written != len(content):
                raise OSError("incomplete_write")
            file.flush()
            os.fsync(file.fileno())
        _validate_internal_path(temporary)
        _validate_internal_path(destination)
        if not is_path_allowed(str(temporary)):
            raise RuntimeError("temporary_path_not_allowed")
        if not is_path_allowed(str(destination)):
            raise RuntimeError("path_not_allowed")
        if replace:
            if not destination.is_file():
                raise RuntimeError("destination_not_a_file")
            if expected_content is not None:
                with destination.open("rb") as file:
                    current = file.read(
                        len(expected_content) + 1
                    )
                if current != expected_content:
                    raise RuntimeError("file_changed")
            os.replace(temporary, destination)
            created = False
        else:
            os.link(temporary, destination)
    finally:
        if created:
            try:
                _validate_internal_path(temporary.parent)
                temporary.unlink(missing_ok=True)
            except (OSError, RuntimeError, ValueError):
                pass
@_synchronized_quarantine
def create_file(path: str, content: str = "") -> dict:
    """
    Cria um novo arquivo dentro das raÃƒÂ­zes autorizadas.

    Esta ferramenta modifica o sistema de arquivos e deve ser usada
    somente apÃƒÂ³s autorizaÃƒÂ§ÃƒÂ£o explÃƒÂ­cita do usuÃƒÂ¡rio.

    Por seguranÃƒÂ§a:
    - arquivos existentes nunca sÃƒÂ£o sobrescritos;
    - o diretÃƒÂ³rio-pai precisa existir;
    - o conteÃƒÂºdo ÃƒÂ© limitado a MAX_CREATE_FILE_BYTES.
    """

    try:
        if not isinstance(path, str) or not path.strip():
            return {
                "success": False,
                "tool_name": "create_file",
                "path": path if isinstance(path, str) else "",
                "error": "invalid_path",
            }

        if not isinstance(content, str):
            return {
                "success": False,
                "tool_name": "create_file",
                "path": path,
                "error": "invalid_content",
            }

        content_bytes = len(content.encode("utf-8"))

        if content_bytes > MAX_CREATE_FILE_BYTES:
            return {
                "success": False,
                "tool_name": "create_file",
                "path": path,
                "error": "content_too_large",
                "content_bytes": content_bytes,
                "max_bytes": MAX_CREATE_FILE_BYTES,
            }

        requested_target = _validated_input_path(path)
        _validate_internal_path(requested_target)
        target = requested_target.resolve(strict=False)

        if not is_path_allowed(str(target)):
            return {
                "success": False,
                "tool_name": "create_file",
                "path": str(target),
                "error": "path_not_allowed",
            }

        if target.exists():
            return {
                "success": False,
                "tool_name": "create_file",
                "path": str(target),
                "error": "file_already_exists",
            }

        parent = target.parent

        if parent.is_symlink():
            return {
                "success": False,
                "tool_name": "create_file",
                "path": str(target),
                "error": "parent_is_symlink",
            }

        if not parent.exists():
            return {
                "success": False,
                "tool_name": "create_file",
                "path": str(target),
                "error": "parent_directory_not_found",
            }

        if not parent.is_dir():
            return {
                "success": False,
                "tool_name": "create_file",
                "path": str(target),
                "error": "parent_not_directory",
            }

        _validate_internal_path(requested_target)
        if not is_path_allowed(str(target)):
            raise RuntimeError("path_not_allowed")

        _atomic_write_bytes(
            target,
            content.encode("utf-8")
        )

        return {
            "success": True,
            "tool_name": "create_file",
            "path": str(target),
            "created": True,
            "bytes_written": content_bytes,
        }

    except FileExistsError:
        return {
            "success": False,
            "tool_name": "create_file",
            "path": str(target),
            "error": "file_already_exists",
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "create_file",
            "path": path,
            "error": str(error),
        }


@_synchronized_quarantine
def edit_file(path: str, content: str) -> dict:
    """
    Substitui o conteÃƒÂºdo de um arquivo existente dentro das raÃƒÂ­zes autorizadas.

    Esta ferramenta modifica o sistema de arquivos e deve ser usada
    somente apÃƒÂ³s autorizaÃƒÂ§ÃƒÂ£o explÃƒÂ­cita do usuÃƒÂ¡rio.

    Por seguranÃƒÂ§a:
    - o arquivo precisa existir;
    - diretÃƒÂ³rios e symlinks nÃƒÂ£o podem ser editados;
    - o conteÃƒÂºdo novo e o arquivo existente sÃƒÂ£o limitados;
    - um backup ÃƒÂ© criado antes da alteraÃƒÂ§ÃƒÂ£o;
    - um backup existente nunca ÃƒÂ© sobrescrito.
    """

    try:
        if not isinstance(path, str) or not path.strip():
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": path if isinstance(path, str) else "",
                "error": "invalid_path",
            }

        if not isinstance(content, str):
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": path,
                "error": "invalid_content",
            }

        content_bytes = len(content.encode("utf-8"))

        if content_bytes > MAX_EDIT_FILE_BYTES:
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": path,
                "error": "content_too_large",
                "content_bytes": content_bytes,
                "max_bytes": MAX_EDIT_FILE_BYTES,
            }

        requested_target = _validated_input_path(path)

        if requested_target.is_symlink():
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": str(requested_target),
                "error": "target_is_symlink",
            }

        _validate_internal_path(requested_target)
        target = requested_target.resolve(strict=False)

        if not is_path_allowed(str(target)):
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": str(target),
                "error": "path_not_allowed",
            }

        if not target.exists():
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": str(target),
                "error": "file_not_found",
            }

        if not target.is_file():
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": str(target),
                "error": "not_a_file",
            }

        current_size = target.stat().st_size

        if current_size > MAX_EDIT_FILE_BYTES:
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": str(target),
                "error": "existing_file_too_large",
                "file_bytes": current_size,
                "max_bytes": MAX_EDIT_FILE_BYTES,
            }

        backup = target.with_name(f"{target.name}.jarvis.bak")

        if backup.exists():
            return {
                "success": False,
                "tool_name": "edit_file",
                "path": str(target),
                "backup_path": str(backup),
                "error": "backup_already_exists",
            }

        _validate_internal_path(requested_target)
        _validate_internal_path(backup)
        if not is_path_allowed(str(target)):
            raise RuntimeError("path_not_allowed")
        if not is_path_allowed(str(backup)):
            raise RuntimeError("backup_path_not_allowed")

        with target.open("rb") as original_file:
            original_content = original_file.read(
                MAX_EDIT_FILE_BYTES + 1
            )
        if len(original_content) > MAX_EDIT_FILE_BYTES:
            raise RuntimeError("existing_file_too_large")
        _atomic_write_bytes(
            backup,
            original_content
        )
        _validate_internal_path(requested_target)
        _atomic_write_bytes(
            target,
            content.encode("utf-8"),
            replace=True,
            expected_content=original_content
        )

        return {
            "success": True,
            "tool_name": "edit_file",
            "path": str(target),
            "edited": True,
            "bytes_written": content_bytes,
            "backup_path": str(backup),
            "backup_created": True,
        }

    except FileExistsError:
        return {
            "success": False,
            "tool_name": "edit_file",
            "path": path,
            "error": "backup_already_exists",
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "edit_file",
            "path": path,
            "error": str(error),
        }


@_synchronized_quarantine
def create_directory(path: str) -> dict:
    """
    Cria um novo diretÃƒÂ³rio dentro das raÃƒÂ­zes autorizadas.

    Esta ferramenta modifica o sistema de arquivos e deve ser usada
    somente apÃƒÂ³s autorizaÃƒÂ§ÃƒÂ£o explÃƒÂ­cita do usuÃƒÂ¡rio.

    Por seguranÃƒÂ§a:
    - o caminho precisa estar dentro da allowlist;
    - caminhos existentes nunca sÃƒÂ£o reutilizados ou sobrescritos;
    - o diretÃƒÂ³rio-pai precisa existir;
    - cria somente um diretÃƒÂ³rio por chamada, sem criar pais ausentes.
    """

    try:
        if not isinstance(path, str) or not path.strip():
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": path if isinstance(path, str) else "",
                "error": "invalid_path",
            }

        requested_target = _validated_input_path(path)

        if requested_target.is_symlink():
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": str(requested_target),
                "error": "target_is_symlink",
            }

        _validate_internal_path(requested_target)
        target = requested_target.resolve(strict=False)

        if not is_path_allowed(str(target)):
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": str(target),
                "error": "path_not_allowed",
            }

        if target.exists():
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": str(target),
                "error": "path_already_exists",
            }

        parent = target.parent

        if parent.is_symlink():
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": str(target),
                "error": "parent_is_symlink",
            }

        if not parent.exists():
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": str(target),
                "error": "parent_directory_not_found",
            }

        if not parent.is_dir():
            return {
                "success": False,
                "tool_name": "create_directory",
                "path": str(target),
                "error": "parent_not_directory",
            }

        _validate_internal_path(requested_target)
        if not is_path_allowed(str(target)):
            raise RuntimeError("path_not_allowed")

        target.mkdir(exist_ok=False)

        return {
            "success": True,
            "tool_name": "create_directory",
            "path": str(target),
            "created": True,
        }

    except FileExistsError:
        return {
            "success": False,
            "tool_name": "create_directory",
            "path": path,
            "error": "path_already_exists",
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "create_directory",
            "path": path,
            "error": str(error),
        }


@_synchronized_quarantine
def move_path(source_path: str, destination_path: str) -> dict:
    """
    Move ou renomeia um arquivo ou diretÃƒÂ³rio dentro das raÃƒÂ­zes autorizadas.

    Esta ferramenta modifica o sistema de arquivos e deve ser usada
    somente apÃƒÂ³s autorizaÃƒÂ§ÃƒÂ£o explÃƒÂ­cita do usuÃƒÂ¡rio.

    Por seguranÃƒÂ§a:
    - origem e destino precisam estar dentro da allowlist;
    - a origem precisa existir;
    - symlinks nÃƒÂ£o podem ser movidos;
    - o destino nunca ÃƒÂ© sobrescrito;
    - o diretÃƒÂ³rio-pai do destino precisa existir;
    - o diretÃƒÂ³rio-pai do destino nÃƒÂ£o pode ser symlink.
    """

    try:
        if not isinstance(source_path, str) or not source_path.strip():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": source_path if isinstance(source_path, str) else "",
                "destination_path": (
                    destination_path if isinstance(destination_path, str) else ""
                ),
                "error": "invalid_source_path",
            }

        if not isinstance(destination_path, str) or not destination_path.strip():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": source_path,
                "destination_path": (
                    destination_path if isinstance(destination_path, str) else ""
                ),
                "error": "invalid_destination_path",
            }

        requested_source = _validated_input_path(source_path)
        requested_destination = _validated_input_path(destination_path)

        if requested_source.is_symlink():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(requested_source),
                "destination_path": str(requested_destination),
                "error": "source_is_symlink",
            }

        if requested_destination.is_symlink():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(requested_source),
                "destination_path": str(requested_destination),
                "error": "destination_is_symlink",
            }

        _validate_internal_path(requested_source)
        _validate_internal_path(requested_destination)

        source = requested_source.resolve(strict=False)
        destination = requested_destination.resolve(strict=False)

        if not is_path_allowed(str(source)):
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "source_path_not_allowed",
            }

        if not is_path_allowed(str(destination)):
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "destination_path_not_allowed",
            }

        allowed_roots = tuple(
            root.resolve(strict=False)
            for root in ALLOWED_ROOTS
        )

        if source in allowed_roots:
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "protected_root",
            }

        if not source.exists():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "source_not_found",
            }

        if destination.exists():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "destination_already_exists",
            }

        destination_parent = destination.parent

        if destination_parent.is_symlink():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "destination_parent_is_symlink",
            }

        if not destination_parent.exists():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "destination_parent_not_found",
            }

        if not destination_parent.is_dir():
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "destination_parent_not_directory",
            }

        if source.is_dir() and source in destination.parents:
            return {
                "success": False,
                "tool_name": "move_path",
                "source_path": str(source),
                "destination_path": str(destination),
                "error": "destination_inside_source",
            }

        path_type = (
            "directory" if source.is_dir() else "file" if source.is_file() else "other"
        )

        _validate_safe_tree(source)
        _validate_internal_path(requested_source)
        _validate_internal_path(requested_destination)

        if not is_path_allowed(str(source)):
            raise RuntimeError("source_path_not_allowed")

        if not is_path_allowed(str(destination)):
            raise RuntimeError("destination_path_not_allowed")

        if destination.exists() or destination.is_symlink():
            raise FileExistsError("destination_already_exists")

        source.rename(destination)

        return {
            "success": True,
            "tool_name": "move_path",
            "source_path": str(source),
            "destination_path": str(destination),
            "moved": True,
            "type": path_type,
        }

    except FileExistsError:
        return {
            "success": False,
            "tool_name": "move_path",
            "source_path": source_path,
            "destination_path": destination_path,
            "error": "destination_already_exists",
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "move_path",
            "source_path": source_path,
            "destination_path": destination_path,
            "error": str(error),
        }




def _validated_input_path(value: str) -> Path:
    """Reject unsafe syntax before constructing a path."""
    if not is_safe_path_syntax(value):
        raise ValueError("unsafe_path_syntax")
    return Path(value)
def _validate_internal_path(path: Path) -> None:
    """Reject redirected internal storage paths."""
    import stat
    if not is_safe_path_syntax(str(path)):
        raise ValueError("unsafe_internal_path_syntax")
    current = path.absolute()
    while True:
        try:
            info = current.lstat()
        except FileNotFoundError:
            info = None
        if info is not None:
            attributes = getattr(
                info, "st_file_attributes", 0
            )
            reparse_flag = getattr(
                stat,
                "FILE_ATTRIBUTE_REPARSE_POINT",
                0x400
            )
            if attributes & reparse_flag:
                raise RuntimeError(
                    "internal_reparse_point_not_allowed"
                )
            if stat.S_ISLNK(info.st_mode):
                raise RuntimeError(
                    "internal_symlink_not_allowed"
                )
            if current == path.absolute():
                if stat.S_ISREG(info.st_mode):
                    if info.st_nlink != 1:
                        raise RuntimeError(
                            "internal_hardlink_not_allowed"
                        )
                elif not stat.S_ISDIR(info.st_mode):
                    raise RuntimeError(
                        "internal_special_file_not_allowed"
                    )
            elif not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(
                    "invalid_internal_parent"
                )
        if current == current.parent:
            break
        current = current.parent

def _diagnostic_entry_type(path: Path) -> str:
    """Classify an entry without following its final link."""
    import stat
    if not is_safe_path_syntax(str(path)):
        return "unsafe_item"
    info = path.lstat()
    attributes = getattr(
        info, "st_file_attributes", 0
    )
    reparse_flag = getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    )
    if attributes & reparse_flag:
        return "unsafe_item"
    if stat.S_ISLNK(info.st_mode):
        return "unsafe_item"
    if stat.S_ISREG(info.st_mode):
        if info.st_nlink != 1:
            return "unsafe_hardlink"
        return "file"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    return "unsafe_item"
@_synchronized_quarantine
def diagnose_quarantine(limit: int = 100) -> dict:
    """Read-only consistency diagnostic for quarantine storage."""
    import os
    import re
    tool_name = "diagnose_quarantine"
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not 1 <= limit <= 1000
    ):
        return {
            "success": False,
            "tool_name": tool_name,
            "error": "invalid_limit"
        }
    issues = []
    counts = {}
    total_issues = 0
    error_count = 0
    warning_count = 0
    complete = True
    metadata_count = None
    physical_count = None
    def add_issue(code, name=None, severity="error"):
        nonlocal total_issues
        nonlocal error_count
        nonlocal warning_count
        total_issues += 1
        counts[code] = counts.get(code, 0) + 1
        if severity == "error":
            error_count += 1
        else:
            warning_count += 1
        if len(issues) < limit:
            issues.append({
                "code": code,
                "name": name,
                "severity": severity
            })
    def report():
        return {
            "success": complete,
            "tool_name": tool_name,
            "read_only": True,
            "complete": complete,
            "consistent": (
                error_count == 0
                if complete
                else None
            ),
            "metadata_count": metadata_count,
            "physical_count": physical_count,
            "issue_count": total_issues,
            "error_count": error_count,
            "warning_count": warning_count,
            "counts": counts,
            "limit": limit,
            "truncated": total_issues > limit,
            "issues": issues
        }
    def checked_type(path):
        # Validate ancestors from the root downward.
        # Never inspect a child of a known redirected path.
        for parent in reversed(path.parents):
            _validate_internal_path(parent)
        return _diagnostic_entry_type(path)
    try:
        metadata_path = _get_quarantine_metadata_path()
        quarantine_root = (
            metadata_path.parent / "quarantine"
        )
        for parent in reversed(metadata_path.parents):
            _validate_internal_path(parent)
    except (OSError, RuntimeError, ValueError):
        complete = False
        add_issue("unsafe_storage")
        return report()
    # 1. Load raw metadata, allowing individual
    #    invalid records to be diagnosed.
    metadata = None
    try:
        metadata = _load_quarantine_metadata()
        metadata_count = len(metadata)
    except (OSError, RuntimeError, ValueError):
        complete = False
        add_issue("metadata_unreadable")
    valid_records = {}
    registered_names = set()
    seen_paths = set()
    if metadata is not None:
        for key, record in metadata.items():
            if isinstance(key, str):
                registered_names.add(key)
            try:
                _validate_quarantine_record(
                    key,
                    record,
                    quarantine_root
                )
            except (ValueError, TypeError):
                # Do not expose arbitrary malformed keys.
                add_issue("invalid_record")
                continue
            stored_path = Path(
                record["quarantine_path"]
            )
            if stored_path in seen_paths:
                add_issue(
                    "duplicate_metadata_path",
                    key
                )
                continue
            seen_paths.add(stored_path)
            valid_records[key] = record
    # 2. Inspect the quarantine root.
    root_available = False
    try:
        root_type = checked_type(quarantine_root)
        if root_type != "directory":
            complete = False
            add_issue("unsafe_quarantine_root")
            return report()
        root_available = True
    except FileNotFoundError:
        physical_count = 0
    except (OSError, RuntimeError, ValueError):
        complete = False
        add_issue("quarantine_unreadable")
        return report()
    # 3. Inspect physical entries.
    #    Do not open files or traverse their contents.
    observed_names = set()
    physical_count = 0
    scan_complete = True
    if root_available:
        try:
            with os.scandir(quarantine_root) as directory:
                for entry in directory:
                    name = entry.name
                    observed_names.add(name)
                    physical_count += 1
                    item = quarantine_root / name
                    try:
                        _validate_internal_path(
                            quarantine_root
                        )
                        item_type = (
                            _diagnostic_entry_type(item)
                        )
                    except FileNotFoundError:
                        complete = False
                        add_issue(
                            "item_disappeared",
                            name
                        )
                        continue
                    except (OSError, RuntimeError, ValueError):
                        complete = False
                        add_issue(
                            "item_unreadable",
                            name
                        )
                        continue
                    if item_type in (
                        "unsafe_item",
                        "unsafe_hardlink"
                    ):
                        add_issue(item_type, name)
                        continue
                    if (
                        metadata is not None
                        and name not in registered_names
                    ):
                        add_issue(
                            "orphaned_item",
                            name
                        )
                    record = valid_records.get(name)
                    if record is None:
                        continue
                    if record["type"] != item_type:
                        add_issue(
                            "type_mismatch",
                            name
                        )
                        continue
                    # 4. Check the original destination.
                    #    Only structurally validated paths
                    #    are inspected.
                    destination = Path(
                        record["original_path"]
                    )
                    try:
                        destination_type = checked_type(
                            destination
                        )
                        if destination_type in (
                            "unsafe_item",
                            "unsafe_hardlink"
                        ):
                            add_issue(
                                "unsafe_destination",
                                name
                            )
                        else:
                            add_issue(
                                "restore_conflict",
                                name,
                                severity="warning"
                            )
                    except FileNotFoundError:
                        pass
                    except (OSError, RuntimeError, ValueError):
                        add_issue(
                            "destination_unavailable",
                            name,
                            severity="warning"
                        )
        except (OSError, RuntimeError, ValueError):
            complete = False
            scan_complete = False
            add_issue("quarantine_scan_failed")
    # 5. Find registered items that are missing.
    if metadata is not None and scan_complete:
        for name in valid_records:
            if name not in observed_names:
                add_issue(
                    "missing_item",
                    name
                )
    # 6. Detect abandoned metadata temporary files.
    try:
        parent = metadata_path.parent
        _validate_internal_path(parent)
        pattern = (
            re.escape(metadata_path.name)
            + r"[.][0-9a-f]{32}[.]tmp"
        )
        with os.scandir(parent) as directory:
            for entry in directory:
                if re.fullmatch(pattern, entry.name):
                    temporary = parent / entry.name
                    try:
                        _validate_internal_path(parent)
                        temporary_type = (
                            _diagnostic_entry_type(
                                temporary
                            )
                        )
                        if temporary_type == "file":
                            add_issue(
                                "abandoned_temporary",
                                entry.name,
                                severity="warning"
                            )
                        else:
                            add_issue(
                                "unsafe_temporary",
                                entry.name
                            )
                    except (OSError, RuntimeError, ValueError):
                        complete = False
                        add_issue(
                            "temporary_unreadable",
                            entry.name
                        )
    except FileNotFoundError:
        pass
    except (OSError, RuntimeError, ValueError):
        complete = False
        add_issue("temporary_scan_failed")
    return report()
def _get_quarantine_metadata_path() -> Path:
    """
    Retorna o caminho interno do arquivo de metadados da quarentena.
    """
    server_root = Path(__file__).resolve().parent.parent
    return server_root / "data" / QUARANTINE_METADATA_FILENAME



MAX_QUARANTINE_METADATA_BYTES = 8 * 1024 * 1024
def _reject_duplicate_json_keys(pairs):
    """Reject ambiguous JSON objects."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(
                "duplicate_quarantine_metadata_key"
            )
        result[key] = value
    return result
def _reject_invalid_json_constant(value):
    """Reject non-standard JSON numeric constants."""
    raise ValueError(
        "invalid_quarantine_metadata_constant"
    )

def _validate_quarantine_record(
    key,
    record,
    quarantine_root: Path
) -> None:
    """Validate metadata without accessing file contents."""
    import re
    if not isinstance(key, str) or not key.strip():
        raise ValueError("invalid_metadata_identifier")
    if (
        "/" in key
        or chr(92) in key
        or key in (".", "..")
        or ":" in key
    ):
        raise ValueError("invalid_metadata_identifier")
    if not isinstance(record, dict):
        raise ValueError("invalid_metadata_record")
    required_fields = {
        "original_path",
        "quarantine_path",
        "type",
        "deleted_at"
    }
    if set(record) != required_fields:
        raise ValueError("invalid_metadata_fields")
    for field in required_fields:
        value = record[field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError("invalid_metadata_field_type")
    if record["type"] not in ("file", "directory"):
        raise ValueError("invalid_metadata_path_type")
    original_value = record["original_path"]
    stored_value = record["quarantine_path"]
    if not is_safe_path_syntax(original_value):
        raise ValueError("invalid_metadata_original_path")
    if not is_safe_path_syntax(stored_value):
        raise ValueError("invalid_metadata_quarantine_path")
    original_path = Path(original_value)
    stored_path = Path(stored_value)
    if not original_path.is_absolute():
        raise ValueError("invalid_metadata_original_path")
    if not stored_path.is_absolute():
        raise ValueError("invalid_metadata_quarantine_path")
    allowed_roots = tuple(
        Path(root) for root in ALLOWED_ROOTS
    )
    if not any(
        root in original_path.parents
        for root in allowed_roots
    ):
        raise ValueError("metadata_original_outside_workspace")
    if stored_path.parent != quarantine_root:
        raise ValueError("metadata_quarantine_outside_root")
    if stored_path.name != key:
        raise ValueError("metadata_identifier_mismatch")
    if not key.endswith("_" + original_path.name):
        raise ValueError("metadata_original_name_mismatch")
    prefix = key[:-(len(original_path.name) + 1)]
    timestamp, separator, identifier = prefix.rpartition("_")
    if not separator or not timestamp:
        raise ValueError("invalid_metadata_identifier")
    if re.fullmatch(r"[0-9a-f]{32}", identifier) is None:
        raise ValueError("invalid_metadata_uuid")
    if re.fullmatch(
        r"[0-9]{8}T[0-9]{12}Z",
        timestamp
    ) is None:
        raise ValueError("invalid_metadata_timestamp")
    try:
        datetime.strptime(
            timestamp,
            "%Y%m%dT%H%M%S%fZ"
        )
    except ValueError as error:
        raise ValueError(
            "invalid_metadata_timestamp"
        ) from error
    try:
        deleted_at = datetime.fromisoformat(
            record["deleted_at"]
        )
    except ValueError as error:
        raise ValueError(
            "invalid_metadata_deleted_at"
        ) from error
    if (
        deleted_at.tzinfo is None
        or deleted_at.utcoffset() is None
    ):
        raise ValueError("metadata_timezone_required")
def _validate_quarantine_index(
    metadata: dict,
    quarantine_root: Path
) -> None:
    """Validate all records without changing the index."""
    if not isinstance(metadata, dict):
        raise ValueError("invalid_quarantine_metadata")
    if not isinstance(quarantine_root, Path):
        raise ValueError("invalid_quarantine_root")
    if not is_safe_path_syntax(str(quarantine_root)):
        raise ValueError("invalid_quarantine_root")
    if not quarantine_root.is_absolute():
        raise ValueError("invalid_quarantine_root")
    seen_paths = set()
    for key, record in metadata.items():
        _validate_quarantine_record(
            key,
            record,
            quarantine_root
        )
        stored_path = Path(record["quarantine_path"])
        if stored_path in seen_paths:
            raise ValueError("duplicate_metadata_path")
        seen_paths.add(stored_path)

def _load_validated_quarantine_metadata() -> dict:
    """Load metadata and reject structurally invalid records."""
    with _QUARANTINE_METADATA_LOCK:
        metadata = _load_quarantine_metadata()
        quarantine_root = (
            _get_quarantine_metadata_path().parent
            / "quarantine"
        )
        _validate_quarantine_index(
            metadata,
            quarantine_root
        )
        return metadata
def _save_validated_quarantine_metadata(
    metadata: dict
) -> None:
    """Validate metadata before atomic persistence."""
    with _QUARANTINE_METADATA_LOCK:
        quarantine_root = (
            _get_quarantine_metadata_path().parent
            / "quarantine"
        )
        _validate_quarantine_index(
            metadata,
            quarantine_root
        )
        _save_quarantine_metadata(metadata)
def _load_quarantine_metadata() -> dict:
    """
    Carrega o indice interno de metadados da quarentena.
    Se o arquivo ainda nao existir, retorna um indice vazio.
    """
    metadata_path = _get_quarantine_metadata_path()
    _validate_internal_path(metadata_path)
    if not metadata_path.exists():
        return {}
    if metadata_path.is_symlink():
        raise RuntimeError("quarantine_metadata_is_symlink")
    if not metadata_path.is_file():
        raise RuntimeError("quarantine_metadata_not_file")
    if metadata_path.stat().st_size > MAX_QUARANTINE_METADATA_BYTES:
        raise ValueError("quarantine_metadata_too_large")
    _validate_internal_path(metadata_path)
    with metadata_path.open("rb") as metadata_file:
        raw = metadata_file.read(
            MAX_QUARANTINE_METADATA_BYTES + 1
        )
    if len(raw) > MAX_QUARANTINE_METADATA_BYTES:
        raise ValueError("quarantine_metadata_too_large")
    try:
        metadata = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_invalid_json_constant
        )
    except RecursionError as error:
        raise ValueError(
            "quarantine_metadata_too_deep"
        ) from error
    if not isinstance(metadata, dict):
        raise ValueError("invalid_quarantine_metadata")
    return metadata


def _save_quarantine_metadata(metadata: dict) -> None:
    """
    Grava o indice interno de metadados da quarentena de forma atomica.
    """
    if not isinstance(metadata, dict):
        raise ValueError("invalid_quarantine_metadata")
    try:
        serialized = json.dumps(
            metadata,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False
        ).encode("utf-8")
    except (TypeError, RecursionError) as error:
        raise ValueError(
            "invalid_quarantine_metadata"
        ) from error
    if len(serialized) > MAX_QUARANTINE_METADATA_BYTES:
        raise ValueError("quarantine_metadata_too_large")
    json.loads(
        serialized.decode("utf-8"),
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_invalid_json_constant
    )
    metadata_path = _get_quarantine_metadata_path()
    _validate_internal_path(metadata_path)
    metadata_parent = metadata_path.parent
    if metadata_parent.is_symlink():
        raise RuntimeError("quarantine_metadata_parent_is_symlink")
    metadata_parent.mkdir(parents=True, exist_ok=True)
    if metadata_path.is_symlink():
        raise RuntimeError("quarantine_metadata_is_symlink")
    import os
    temporary_path = metadata_path.with_name(
        metadata_path.name + f".{uuid4().hex}.tmp"
    )
    created = False
    try:
        _validate_internal_path(metadata_path)
        _validate_internal_path(temporary_path)
        with temporary_path.open("xb") as metadata_file:
            created = True
            written = metadata_file.write(serialized)
            if written != len(serialized):
                raise OSError("incomplete_metadata_write")
            metadata_file.flush()
            os.fsync(metadata_file.fileno())
        _validate_internal_path(temporary_path)
        _validate_internal_path(metadata_path)
        temporary_path.replace(metadata_path)
        created = False
    finally:
        if created:
            try:
                _validate_internal_path(temporary_path)
                temporary_path.unlink(missing_ok=True)
            except (OSError, RuntimeError, ValueError):
                pass




def _validate_safe_tree(path: Path) -> None:
    """Reject links and special files before moving an item."""
    import stat
    pending = [path]
    while pending:
        current = pending.pop()
        if not is_safe_path_syntax(str(current)):
            raise ValueError("unsafe_tree_path_syntax")
        info = current.lstat()
        attributes = getattr(
            info, "st_file_attributes", 0
        )
        reparse_flag = getattr(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
        )
        if attributes & reparse_flag:
            raise RuntimeError("reparse_point_not_allowed")
        if stat.S_ISLNK(info.st_mode):
            raise RuntimeError("symlink_not_allowed")
        if stat.S_ISREG(info.st_mode):
            if info.st_nlink != 1:
                raise RuntimeError("hardlink_not_allowed")
        elif stat.S_ISDIR(info.st_mode):
            pending.extend(current.iterdir())
        else:
            raise RuntimeError("special_file_not_allowed")

def _require_clean_transaction_journal() -> None:
    """Reject new deletions while journal recovery is pending."""
    import re
    from system_tools import transaction_journal as journal
    with journal._JOURNAL_LOCK:
        root = journal._journal_root()
        journal._validate_storage_path(root)
        if not root.exists():
            return
        if not root.is_dir():
            raise RuntimeError("invalid_transaction_journal")
        for item in root.iterdir():
            journal._validate_storage_path(item)
            if not item.is_file():
                raise RuntimeError("unexpected_journal_item")
            if re.fullmatch(
                r"[0-9a-f]{32}[.]json",
                item.name
            ) is None:
                raise RuntimeError(
                    "unresolved_journal_artifact"
                )
            record = journal.load_transaction(item.stem)
            if record["state"] not in journal.TERMINAL_STATES:
                raise RuntimeError(
                    "pending_transaction_recovery_required"
                )
def _assert_transaction_identity(
    path: Path,
    record: dict
) -> None:
    """Check that the current item matches the journal identity."""
    from system_tools import transaction_journal as journal
    _validate_internal_path(path)
    _validate_safe_tree(path)
    current = journal._capture_identity(path)
    if current != record["identity"]:
        raise RuntimeError("transaction_identity_changed")
def _mark_transaction_recovery_required(
    record: dict
) -> bool:
    """Best-effort persistent recovery marker."""
    from system_tools import transaction_journal as journal
    try:
        current = journal.load_transaction(
            record["transaction_id"]
        )
        state = current["state"]
        if state == "RECOVERY_REQUIRED":
            return True
        if state in journal.TERMINAL_STATES:
            return False
        journal.transition_transaction(
            current["transaction_id"],
            state,
            "RECOVERY_REQUIRED"
        )
        return True
    except Exception:
        # The previous persistent state remains relevant.
        return False
@_synchronized_quarantine
def delete_path(path: str) -> dict:
    """
    Remove logicamente um arquivo ou diretÃƒÂ³rio autorizado movendo-o
    para a quarentena interna do JARVIS.

    Esta ferramenta modifica o sistema de arquivos e deve ser usada
    somente apÃƒÂ³s autorizaÃƒÂ§ÃƒÂ£o explÃƒÂ­cita do usuÃƒÂ¡rio pelo backend.

    Por seguranÃƒÂ§a:
    - o caminho precisa estar dentro da allowlist;
    - o caminho precisa existir;
    - symlinks nÃƒÂ£o podem ser enviados para quarentena;
    - nenhuma raiz autorizada pode ser enviada para quarentena;
    - um diretÃƒÂ³rio que contenha a quarentena nÃƒÂ£o pode ser movido;
    - a quarentena e seu diretÃƒÂ³rio-pai nÃƒÂ£o podem ser symlinks;
    - nada ÃƒÂ© apagado permanentemente;
    - cada item recebe um nome ÃƒÂºnico na quarentena;
    - itens existentes na quarentena nunca sÃƒÂ£o sobrescritos.
    """

    try:
        if not isinstance(path, str) or not path.strip():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": path if isinstance(path, str) else "",
                "error": "invalid_path",
            }

        requested_target = _validated_input_path(path)
        _validate_internal_path(requested_target)

        if requested_target.is_symlink():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(requested_target),
                "error": "target_is_symlink",
            }

        target = requested_target.resolve(strict=False)

        if not is_path_allowed(str(target)):
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "path_not_allowed",
            }

        if not target.exists():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "path_not_found",
            }

        allowed_roots = tuple(root.resolve(strict=False) for root in ALLOWED_ROOTS)

        if target in allowed_roots:
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "cannot_quarantine_authorized_root",
            }

        server_root = Path(__file__).resolve().parent.parent
        quarantine_parent = server_root / "data"
        quarantine_requested = quarantine_parent / "quarantine"
        _validate_internal_path(quarantine_requested)

        if quarantine_parent.is_symlink():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "quarantine_parent_is_symlink",
            }

        if quarantine_requested.is_symlink():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "quarantine_is_symlink",
            }

        quarantine_root = quarantine_requested.resolve(strict=False)

        if target == quarantine_root or quarantine_root in target.parents:
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "path_already_in_quarantine",
            }

        if target.is_dir() and target in quarantine_root.parents:
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "target_contains_quarantine",
            }

        quarantine_root.mkdir(parents=True, exist_ok=True)

        if quarantine_root.is_symlink():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "quarantine_is_symlink",
            }

        quarantine_root = quarantine_root.resolve(strict=True)

        path_type = (
            "directory" if target.is_dir() else "file" if target.is_file() else "other"
        )

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        unique_id = uuid4().hex
        quarantine_name = f"{timestamp}_{unique_id}_{target.name}"
        quarantine_path = quarantine_root / quarantine_name

        if quarantine_path.exists() or quarantine_path.is_symlink():
            return {
                "success": False,
                "tool_name": "delete_path",
                "path": str(target),
                "error": "quarantine_destination_already_exists",
            }

        with _QUARANTINE_METADATA_LOCK:
            from system_tools import transaction_journal as journal
            _require_clean_transaction_journal()
            metadata = _load_validated_quarantine_metadata()
            _validate_internal_path(requested_target)
            _validate_internal_path(quarantine_requested)
            if not is_path_allowed(str(target)):
                raise RuntimeError("path_not_allowed")
            if requested_target.resolve(strict=True) != target:
                raise RuntimeError("source_path_changed")
            if quarantine_requested.resolve(strict=True) != quarantine_root:
                raise RuntimeError("quarantine_path_changed")
            _validate_safe_tree(target)
            _validate_internal_path(requested_target)
            _validate_internal_path(quarantine_path)
            if not is_path_allowed(str(target)):
                raise RuntimeError("path_not_allowed")
            if quarantine_path.exists() or quarantine_path.is_symlink():
                raise FileExistsError(
                    "quarantine_destination_already_exists"
                )
            if quarantine_name in metadata:
                raise RuntimeError(
                    "quarantine_metadata_key_collision"
                )
            entry = {
                "original_path": str(target),
                "quarantine_path": str(quarantine_path),
                "type": path_type,
                "deleted_at": datetime.now(
                    timezone.utc
                ).isoformat(),
            }
            previous_metadata = dict(metadata)
            updated_metadata = dict(metadata)
            updated_metadata[quarantine_name] = entry
            _validate_quarantine_index(
                updated_metadata,
                quarantine_root
            )
            record = journal.prepare_transaction(
                "delete",
                str(target),
                str(quarantine_path),
                recovery={
                    "metadata_key": quarantine_name,
                    "metadata_before": None,
                    "metadata_after": entry,
                }
            )
            transaction_id = record["transaction_id"]
            def recovery_result(error):
                marked = _mark_transaction_recovery_required(
                    record
                )
                return {
                    "success": False,
                    "tool_name": "delete_path",
                    "path": str(target),
                    "error": "transaction_recovery_required",
                    "transaction_error": str(error),
                    "transaction_id": transaction_id,
                    "recovery_required": True,
                    "recovery_marker_persisted": marked,
                    "original_path": str(target),
                    "quarantine_path": str(quarantine_path),
                    "permanently_deleted": False,
                }
            # PREPARED -> FILE_MOVED
            try:
                _validate_internal_path(requested_target)
                _validate_internal_path(quarantine_path)
                if requested_target.resolve(
                    strict=True
                ) != target:
                    raise RuntimeError(
                        "source_path_changed"
                    )
                if quarantine_requested.resolve(
                    strict=True
                ) != quarantine_root:
                    raise RuntimeError(
                        "quarantine_path_changed"
                    )
                if not is_path_allowed(str(target)):
                    raise RuntimeError("path_not_allowed")
                _assert_transaction_identity(
                    target,
                    record
                )
                if quarantine_path.exists():
                    raise FileExistsError(
                        "quarantine_destination_already_exists"
                    )
                target.rename(quarantine_path)
                _assert_transaction_identity(
                    quarantine_path,
                    record
                )
                record = journal.transition_transaction(
                    transaction_id,
                    "PREPARED",
                    "FILE_MOVED"
                )
            except Exception as error:
                return recovery_result(error)
            # FILE_MOVED -> METADATA_COMMITTED
            try:
                if (
                    _load_validated_quarantine_metadata()
                    != previous_metadata
                ):
                    raise RuntimeError(
                        "quarantine_metadata_changed"
                    )
                _save_validated_quarantine_metadata(
                    updated_metadata
                )
            except (OSError, RuntimeError, ValueError) as metadata_error:
                # Never rollback blindly: the metadata write
                # may already have reached persistent storage.
                try:
                    current_metadata = (
                        _load_validated_quarantine_metadata()
                    )
                except Exception as inspection_error:
                    return recovery_result(inspection_error)
                if current_metadata != previous_metadata:
                    return recovery_result(metadata_error)
                try:
                    _validate_internal_path(quarantine_path)
                    _validate_internal_path(requested_target)
                    _validate_internal_path(target)
                    if not is_path_allowed(str(target)):
                        raise RuntimeError(
                            "rollback_destination_not_allowed"
                        )
                    if target.exists() or target.is_symlink():
                        raise FileExistsError(
                            "rollback_destination_already_exists"
                        )
                    _assert_transaction_identity(
                        quarantine_path,
                        record
                    )
                    quarantine_path.rename(target)
                    _assert_transaction_identity(
                        target,
                        record
                    )
                except (OSError, RuntimeError, ValueError) as rollback_error:
                    marked = (
                        _mark_transaction_recovery_required(
                            record
                        )
                    )
                    return {
                        "success": False,
                        "tool_name": "delete_path",
                        "path": str(target),
                        "error": "metadata_save_failed_rollback_failed",
                        "metadata_error": str(metadata_error),
                        "rollback_error": str(rollback_error),
                        "original_path": str(target),
                        "quarantine_path": str(quarantine_path),
                        "quarantined": quarantine_path.exists(),
                        "permanently_deleted": False,
                        "transaction_id": transaction_id,
                        "recovery_required": True,
                        "recovery_marker_persisted": marked,
                    }
                try:
                    record = journal.transition_transaction(
                        transaction_id,
                        "FILE_MOVED",
                        "ROLLED_BACK"
                    )
                except Exception as journal_error:
                    return recovery_result(journal_error)
                return {
                    "success": False,
                    "tool_name": "delete_path",
                    "path": str(target),
                    "error": str(metadata_error),
                    "transaction_id": transaction_id,
                    "transaction_state": "ROLLED_BACK",
                    "recovery_required": False,
                    "permanently_deleted": False,
                }
            # Metadata has been committed.
            # Do not rollback after this point.
            try:
                record = journal.transition_transaction(
                    transaction_id,
                    "FILE_MOVED",
                    "METADATA_COMMITTED"
                )
                record = journal.transition_transaction(
                    transaction_id,
                    "METADATA_COMMITTED",
                    "COMPLETED"
                )
            except Exception as journal_error:
                return recovery_result(journal_error)
        return {
            "success": True,
            "tool_name": "delete_path",
            "path": str(target),
            "quarantined": True,
            "permanently_deleted": False,
            "type": path_type,
            "quarantine_path": str(quarantine_path),
            "transaction_id": transaction_id,
            "transaction_state": "COMPLETED",
            "recovery_required": False,
        }

    except FileExistsError:
        return {
            "success": False,
            "tool_name": "delete_path",
            "path": path,
            "error": "quarantine_destination_already_exists",
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "delete_path",
            "path": path,
            "error": str(error),
        }



def _quarantine_original_candidate(value) -> str | None:
    """Validate an original path before exposing it."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        if not is_safe_path_syntax(value):
            return None
        path = Path(value)
        if not path.is_absolute():
            return None
        _validate_internal_path(path)
        resolved = path.resolve(strict=False)
        if path != resolved:
            return None
        if not is_path_allowed(str(resolved)):
            return None
        return str(resolved)
    except (OSError, RuntimeError, ValueError):
        return None
def _quarantine_restore_candidate(
    item: Path,
    original_path: str
) -> bool:
    """Check current restoration eligibility."""
    try:
        candidate = _quarantine_original_candidate(
            original_path
        )
        if candidate is None:
            return False
        destination = Path(candidate)
        if destination.exists():
            return False
        if not destination.parent.is_dir():
            return False
        _validate_internal_path(destination)
        _validate_safe_tree(item)
        return True
    except (OSError, RuntimeError, ValueError):
        return False
@_synchronized_quarantine
def list_quarantine(limit: int = 100) -> dict:
    """
    Lista itens diretamente existentes na quarentena interna.
    Inclui metadados validados quando disponiveis.
    Somente leitura; nao percorre diretorios nem segue symlinks.
    """
    try:
        if not isinstance(limit, int) or isinstance(limit, bool):
            return {
                "success": False,
                "tool_name": "list_quarantine",
                "error": "invalid_limit",
            }
        limit = max(1, min(limit, 200))
        server_root = Path(__file__).resolve().parent.parent
        quarantine_parent = server_root / "data"
        quarantine_requested = quarantine_parent / "quarantine"
        _validate_internal_path(quarantine_requested)
        if quarantine_parent.is_symlink() or quarantine_requested.is_symlink():
            return {
                "success": False,
                "tool_name": "list_quarantine",
                "error": "quarantine_is_symlink",
            }
        if not quarantine_requested.exists():
            return {
                "success": True,
                "tool_name": "list_quarantine",
                "count": 0,
                "limit": limit,
                "truncated": False,
                "entries": [],
            }
        if not quarantine_requested.is_dir():
            return {
                "success": False,
                "tool_name": "list_quarantine",
                "error": "quarantine_not_directory",
            }
        quarantine_root = quarantine_requested.resolve(strict=True)
        metadata = _load_validated_quarantine_metadata()
        import heapq
        import os
        def visible_items():
            with os.scandir(quarantine_root) as directory:
                for entry in directory:
                    item = Path(entry.path)
                    item_type = _inspect_visible_entry(item)
                    if item_type is not None:
                        yield item
        items = heapq.nsmallest(
            limit + 1,
            visible_items(),
            key=lambda item: (
                item.name.casefold(),
                item.name
            )
        )
        entries = []
        for item in items[:limit]:
            try:
                _validate_internal_path(item)
                item_type = _inspect_visible_entry(item)
                if item_type is None:
                    continue
                info = item.lstat()
            except FileNotFoundError:
                continue
            item_size = (
                info.st_size
                if item_type == "file"
                else None
            )
            modified_at = info.st_mtime
            metadata_entry = metadata.get(item.name)
            original_path = None
            deleted_at = None
            can_restore_original = False
            if isinstance(metadata_entry, dict):
                stored_path = metadata_entry.get("quarantine_path")
                stored_type = metadata_entry.get("type")
                candidate_original = metadata_entry.get("original_path")
                candidate_deleted_at = metadata_entry.get("deleted_at")
                if stored_path == str(item) and stored_type == item_type:
                    if (
                        isinstance(candidate_original, str)
                        and candidate_original.strip()
                    ):
                        original_path = (
                            _quarantine_original_candidate(
                                candidate_original
                            )
                        )
                        if original_path is not None:
                            can_restore_original = (
                                _quarantine_restore_candidate(
                                    item, original_path
                                )
                            )
                    if isinstance(candidate_deleted_at, str):
                        deleted_at = candidate_deleted_at
            entries.append(
                {
                    "name": item.name,
                    "type": item_type,
                    "size": item_size,
                    "modified_at": modified_at,
                    "quarantine_path": str(item),
                    "original_path": original_path,
                    "deleted_at": deleted_at,
                    "can_restore_original": can_restore_original,
                }
            )
        _validate_internal_path(quarantine_requested)
        return {
            "success": True,
            "tool_name": "list_quarantine",
            "count": len(entries),
            "limit": limit,
            "truncated": len(items) > limit,
            "entries": entries,
        }
    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "list_quarantine",
            "error": str(error),
        }


@_synchronized_quarantine
def quarantine_info(quarantine_path: str) -> dict:
    """
    Consulta informacoes de um item diretamente existente na quarentena interna
    do JARVIS.
    Esta ferramenta e somente leitura.
    Symlinks sao rejeitados e diretorios nao sao percorridos.
    """
    try:
        if not isinstance(quarantine_path, str) or not quarantine_path.strip():
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "invalid_quarantine_path",
            }
        item = _validated_input_path(quarantine_path)
        server_root = Path(__file__).resolve().parent.parent
        quarantine_parent = server_root / "data"
        quarantine_root = quarantine_parent / "quarantine"
        _validate_internal_path(quarantine_root)
        if quarantine_parent.is_symlink() or quarantine_root.is_symlink():
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "quarantine_is_symlink",
            }
        if not quarantine_root.exists():
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "quarantine_not_found",
            }
        if not quarantine_root.is_dir():
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "quarantine_not_directory",
            }
        quarantine_root = quarantine_root.resolve(strict=True)
        _validate_internal_path(item)
        if item.is_symlink():
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "source_is_symlink",
            }
        item = item.resolve(strict=False)
        if item.parent != quarantine_root:
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "source_not_in_quarantine",
            }
        if not item.exists():
            return {
                "success": False,
                "tool_name": "quarantine_info",
                "error": "source_not_found",
            }
        _validate_internal_path(item)
        item_type = _inspect_visible_entry(item)
        if item_type is None:
            raise RuntimeError("unsafe_quarantine_item")
        info = item.lstat()
        item_size = (
            info.st_size
            if item_type == "file"
            else None
        )
        modified_at = info.st_mtime
        metadata = _load_validated_quarantine_metadata()
        metadata_entry = metadata.get(item.name, {})
        if not isinstance(metadata_entry, dict):
            metadata_entry = {}
        elif metadata_entry:
            stored_quarantine_path = metadata_entry.get("quarantine_path")
            stored_type = metadata_entry.get("type")
            if stored_quarantine_path != str(item) or stored_type != item_type:
                metadata_entry = {}
        return {
            "success": True,
            "tool_name": "quarantine_info",
            "name": item.name,
            "type": item_type,
            "size": item_size,
            "modified_at": modified_at,
            "quarantine_path": str(item),
            "original_path": _quarantine_original_candidate(
                metadata_entry.get("original_path")
            ),
            "deleted_at": (
                metadata_entry.get("deleted_at")
                if isinstance(
                    metadata_entry.get("deleted_at"), str
                )
                else None
            ),
        }
    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "quarantine_info",
            "error": str(error),
        }


@_synchronized_quarantine
def restore_path(quarantine_path: str, destination_path: str) -> dict:
    """
    Restaura um arquivo ou diretÃƒÂ³rio existente da quarentena interna do JARVIS
    para um destino autorizado.

    Esta ferramenta modifica o sistema de arquivos e deve ser usada
    somente apÃƒÂ³s autorizaÃƒÂ§ÃƒÂ£o explÃƒÂ­cita do usuÃƒÂ¡rio pelo backend.

    Por seguranÃƒÂ§a:
    - a origem precisa existir e estar dentro da quarentena interna;
    - a origem nÃƒÂ£o pode ser a prÃƒÂ³pria raiz da quarentena;
    - symlinks nÃƒÂ£o podem ser restaurados;
    - o destino precisa estar dentro da allowlist;
    - o destino nunca ÃƒÂ© sobrescrito;
    - o diretÃƒÂ³rio-pai do destino precisa existir e nÃƒÂ£o pode ser symlink;
    - nÃƒÂ£o cria diretÃƒÂ³rios-pai ausentes;
    - a restauraÃƒÂ§ÃƒÂ£o move o item para fora da quarentena.
    """

    try:
        if not isinstance(quarantine_path, str) or not quarantine_path.strip():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": (
                    quarantine_path if isinstance(quarantine_path, str) else ""
                ),
                "destination_path": (
                    destination_path if isinstance(destination_path, str) else ""
                ),
                "error": "invalid_quarantine_path",
            }

        if not isinstance(destination_path, str) or not destination_path.strip():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": quarantine_path,
                "destination_path": (
                    destination_path if isinstance(destination_path, str) else ""
                ),
                "error": "invalid_destination_path",
            }

        requested_source = _validated_input_path(quarantine_path)
        requested_destination = _validated_input_path(destination_path)
        _validate_internal_path(requested_source)

        if has_symlink_ancestor(requested_source):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(requested_source),
                "destination_path": str(destination_path),
                "error": "source_ancestor_is_symlink",
            }

        _validate_internal_path(requested_destination)

        if has_symlink_ancestor(requested_destination):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(requested_source),
                "destination_path": str(requested_destination),
                "error": "destination_ancestor_is_symlink",
            }


        if (requested_source.is_symlink() or (hasattr(requested_source, 'is_junction') and requested_source.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(requested_source),
                "destination_path": str(requested_destination),
                "error": "source_is_symlink",
            }

        if (requested_destination.is_symlink() or (hasattr(requested_destination, 'is_junction') and requested_destination.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(requested_source),
                "destination_path": str(requested_destination),
                "error": "destination_is_symlink",
            }

        source = requested_source.resolve(strict=False)
        destination = requested_destination.resolve(strict=False)

        server_root = Path(__file__).resolve().parent.parent
        quarantine_parent = server_root / "data"
        quarantine_requested = quarantine_parent / "quarantine"
        _validate_internal_path(quarantine_requested)

        if (quarantine_parent.is_symlink() or (hasattr(quarantine_parent, 'is_junction') and quarantine_parent.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "quarantine_parent_is_symlink",
            }

        if (quarantine_requested.is_symlink() or (hasattr(quarantine_requested, 'is_junction') and quarantine_requested.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "quarantine_is_symlink",
            }

        if not quarantine_requested.exists():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "quarantine_not_found",
            }

        if not quarantine_requested.is_dir():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "quarantine_not_directory",
            }

        quarantine_root = quarantine_requested.resolve(strict=True)

        if source.parent != quarantine_root:
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "source_not_in_quarantine",
            }

        if not source.exists():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "source_not_found",
            }

        if not is_path_allowed(str(destination)):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "destination_path_not_allowed",
            }

        if destination == quarantine_root or quarantine_root in destination.parents:
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "destination_inside_quarantine",
            }

        if destination.exists():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "destination_already_exists",
            }

        destination_parent = destination.parent

        if (destination_parent.is_symlink() or (hasattr(destination_parent, 'is_junction') and destination_parent.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "destination_parent_is_symlink",
            }

        if not destination_parent.exists():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "destination_parent_not_found",
            }

        if not destination_parent.is_dir():
            return {
                "success": False,
                "tool_name": "restore_path",
                "quarantine_path": str(source),
                "destination_path": str(destination),
                "error": "destination_parent_not_directory",
            }

        path_type = (
            "directory" if source.is_dir() else "file" if source.is_file() else "other"
        )

        with _QUARANTINE_METADATA_LOCK:
            from system_tools import transaction_journal as journal
            _require_clean_transaction_journal()
            metadata = _load_validated_quarantine_metadata()

            _validate_internal_path(requested_source)
            _validate_internal_path(requested_destination)
            _validate_internal_path(quarantine_requested)
            if quarantine_requested.resolve(strict=True) != quarantine_root:
                raise RuntimeError("quarantine_path_changed")
            if requested_source.resolve(strict=True) != source:
                raise RuntimeError("source_path_changed")
            if requested_destination.resolve(strict=False) != destination:
                raise RuntimeError("destination_path_changed")
            if source.parent != quarantine_root:
                raise RuntimeError("source_not_in_quarantine")
            if not is_path_allowed(str(destination)):
                raise RuntimeError("destination_path_not_allowed")
            _validate_safe_tree(source)
            _validate_internal_path(requested_source)
            _validate_internal_path(requested_destination)
            if not is_path_allowed(str(destination)):
                raise RuntimeError("destination_path_not_allowed")
            if destination.exists() or destination.is_symlink():
                raise FileExistsError(
                    "destination_already_exists"
                )
            metadata_entry = metadata.get(source.name)
            if metadata_entry is not None:
                if (
                    metadata_entry.get("quarantine_path")
                    != str(source)
                    or metadata_entry.get("type")
                    != path_type
                ):
                    raise RuntimeError(
                        "quarantine_metadata_mismatch"
                    )
            previous_metadata = dict(metadata)
            updated_metadata = dict(metadata)
            if metadata_entry is not None:
                updated_metadata.pop(source.name)
            _validate_quarantine_index(
                updated_metadata,
                quarantine_root
            )
            record = journal.prepare_transaction(
                "restore",
                str(source),
                str(destination),
                recovery={
                    "metadata_key": source.name,
                    "metadata_before": metadata_entry,
                    "metadata_after": None,
                }
            )
            transaction_id = record["transaction_id"]
            def recovery_result(error):
                marked = (
                    _mark_transaction_recovery_required(
                        record
                    )
                )
                return {
                    "success": False,
                    "tool_name": "restore_path",
                    "quarantine_path": str(source),
                    "destination_path": str(destination),
                    "error": "transaction_recovery_required",
                    "transaction_error": str(error),
                    "transaction_id": transaction_id,
                    "recovery_required": True,
                    "recovery_marker_persisted": marked,
                    "type": path_type,
                }
            # ======================================
            # PREPARED -> FILE_MOVED
            # ======================================
            try:
                _validate_internal_path(
                    requested_source
                )
                _validate_internal_path(
                    requested_destination
                )
                _validate_internal_path(
                    quarantine_requested
                )
                if quarantine_requested.resolve(
                    strict=True
                ) != quarantine_root:
                    raise RuntimeError(
                        "quarantine_path_changed"
                    )
                if requested_source.resolve(
                    strict=True
                ) != source:
                    raise RuntimeError(
                        "source_path_changed"
                    )
                if requested_destination.resolve(
                    strict=False
                ) != destination:
                    raise RuntimeError(
                        "destination_path_changed"
                    )
                if source.parent != quarantine_root:
                    raise RuntimeError(
                        "source_not_in_quarantine"
                    )
                if not is_path_allowed(
                    str(destination)
                ):
                    raise RuntimeError(
                        "destination_path_not_allowed"
                    )
                _assert_transaction_identity(
                    source,
                    record
                )
                _validate_internal_path(
                    requested_destination
                )
                if (
                    destination.exists()
                    or destination.is_symlink()
                ):
                    raise FileExistsError(
                        "destination_already_exists"
                    )
                if not destination.parent.is_dir():
                    raise RuntimeError(
                        "destination_parent_not_directory"
                    )
                source.rename(destination)
                _assert_transaction_identity(
                    destination,
                    record
                )
                record = journal.transition_transaction(
                    transaction_id,
                    "PREPARED",
                    "FILE_MOVED"
                )
            except Exception as error:
                return recovery_result(error)
            # ======================================
            # FILE_MOVED -> METADATA_COMMITTED
            # ======================================
            try:
                current_metadata = (
                    _load_validated_quarantine_metadata()
                )
                if current_metadata != previous_metadata:
                    raise RuntimeError(
                        "quarantine_metadata_changed"
                    )
                if metadata_entry is not None:
                    _save_validated_quarantine_metadata(
                        updated_metadata
                    )
            except (OSError, RuntimeError, ValueError) as metadata_error:
                # Inspect persistent metadata before rollback.
                try:
                    current_metadata = (
                        _load_validated_quarantine_metadata()
                    )
                except Exception as inspection_error:
                    return recovery_result(
                        inspection_error
                    )
                if current_metadata != previous_metadata:
                    return recovery_result(
                        metadata_error
                    )
                # ==================================
                # VALIDATED ROLLBACK
                # ==================================
                try:
                    _validate_internal_path(
                        requested_destination
                    )
                    _validate_internal_path(
                        destination
                    )
                    _validate_internal_path(
                        quarantine_requested
                    )
                    _validate_internal_path(
                        source
                    )
                    if not is_path_allowed(
                        str(destination)
                    ):
                        raise RuntimeError(
                            "rollback_source_not_allowed"
                        )
                    if requested_destination.resolve(
                        strict=True
                    ) != destination:
                        raise RuntimeError(
                            "rollback_source_path_changed"
                        )
                    if quarantine_requested.resolve(
                        strict=True
                    ) != quarantine_root:
                        raise RuntimeError(
                            "quarantine_path_changed"
                        )
                    if source.parent != quarantine_root:
                        raise RuntimeError(
                            "rollback_destination_not_allowed"
                        )
                    _assert_transaction_identity(
                        destination,
                        record
                    )
                    _validate_internal_path(source)
                    if (
                        source.exists()
                        or source.is_symlink()
                    ):
                        raise FileExistsError(
                            "rollback_destination_already_exists"
                        )
                    destination.rename(source)
                    _assert_transaction_identity(
                        source,
                        record
                    )
                except (OSError, RuntimeError, ValueError) as rollback_error:
                    marked = (
                        _mark_transaction_recovery_required(
                            record
                        )
                    )
                    return {
                        "success": False,
                        "tool_name": "restore_path",
                        "quarantine_path": str(source),
                        "destination_path": str(destination),
                        "error": "metadata_save_failed_rollback_failed",
                        "metadata_error": str(metadata_error),
                        "rollback_error": str(rollback_error),
                        "restored": destination.exists(),
                        "type": path_type,
                        "transaction_id": transaction_id,
                        "recovery_required": True,
                        "recovery_marker_persisted": marked,
                    }
                try:
                    record = journal.transition_transaction(
                        transaction_id,
                        "FILE_MOVED",
                        "ROLLED_BACK"
                    )
                except Exception as journal_error:
                    return recovery_result(
                        journal_error
                    )
                return {
                    "success": False,
                    "tool_name": "restore_path",
                    "quarantine_path": str(source),
                    "destination_path": str(destination),
                    "error": str(metadata_error),
                    "transaction_id": transaction_id,
                    "transaction_state": "ROLLED_BACK",
                    "recovery_required": False,
                    "restored": False,
                    "type": path_type,
                }
            # ======================================
            # METADATA_COMMITTED -> COMPLETED
            # ======================================
            # Never rollback after metadata commit.
            try:
                record = journal.transition_transaction(
                    transaction_id,
                    "FILE_MOVED",
                    "METADATA_COMMITTED"
                )
                record = journal.transition_transaction(
                    transaction_id,
                    "METADATA_COMMITTED",
                    "COMPLETED"
                )
            except Exception as journal_error:
                return recovery_result(journal_error)
        return {
            "success": True,
            "tool_name": "restore_path",
            "quarantine_path": str(source),
            "destination_path": str(destination),
            "restored": True,
            "type": path_type,
            "transaction_id": transaction_id,
            "transaction_state": "COMPLETED",
            "recovery_required": False,
        }

    except FileExistsError:
        return {
            "success": False,
            "tool_name": "restore_path",
            "quarantine_path": quarantine_path,
            "destination_path": destination_path,
            "error": "destination_already_exists",
        }

    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "restore_path",
            "quarantine_path": quarantine_path,
            "destination_path": destination_path,
            "error": str(error),
        }


@_synchronized_quarantine
def restore_original_path(quarantine_path: str) -> dict:
    """
    Restaura um item da quarentena para o caminho original registrado
    nos metadados internos do JARVIS.
    O caminho original nunca e inferido a partir do nome do item.
    A restauracao final e delegada a restore_path(), preservando suas
    validacoes de seguranca e a politica de nao sobrescrita.
    """
    try:
        if not isinstance(quarantine_path, str) or not quarantine_path.strip():
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": (
                    quarantine_path if isinstance(quarantine_path, str) else ""
                ),
                "error": "invalid_quarantine_path",
            }
        requested_source = _validated_input_path(quarantine_path)
        _validate_internal_path(requested_source)
        if (requested_source.is_symlink() or (hasattr(requested_source, 'is_junction') and requested_source.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": str(requested_source),
                "error": "source_is_symlink",
            }
        source = requested_source.resolve(strict=False)
        server_root = Path(__file__).resolve().parent.parent
        quarantine_requested = server_root / "data" / "quarantine"
        _validate_internal_path(quarantine_requested)
        if (quarantine_requested.is_symlink() or (hasattr(quarantine_requested, 'is_junction') and quarantine_requested.is_junction())):
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": str(source),
                "error": "quarantine_is_symlink",
            }
        if not quarantine_requested.exists():
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": str(source),
                "error": "quarantine_not_found",
            }
        if not quarantine_requested.is_dir():
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": str(source),
                "error": "quarantine_not_directory",
            }
        quarantine_root = quarantine_requested.resolve(strict=True)
        if source.parent != quarantine_root:
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": str(source),
                "error": "source_not_in_quarantine",
            }
        if not source.exists():
            return {
                "success": False,
                "tool_name": "restore_original_path",
                "quarantine_path": str(source),
                "error": "source_not_found",
            }
        path_type = _inspect_visible_entry(source)
        if path_type is None:
            raise RuntimeError("unsafe_quarantine_item")
        _validate_safe_tree(source)
        with _QUARANTINE_METADATA_LOCK:
            metadata = _load_validated_quarantine_metadata()
            metadata_entry = metadata.get(source.name)
            if not isinstance(metadata_entry, dict):
                return {
                    "success": False,
                    "tool_name": "restore_original_path",
                    "quarantine_path": str(source),
                    "error": "original_path_metadata_not_found",
                }
            stored_quarantine_path = metadata_entry.get("quarantine_path")
            stored_type = metadata_entry.get("type")
            original_path = metadata_entry.get("original_path")
            if stored_quarantine_path != str(source) or stored_type != path_type:
                return {
                    "success": False,
                    "tool_name": "restore_original_path",
                    "quarantine_path": str(source),
                    "error": "quarantine_metadata_mismatch",
                }
            if not isinstance(original_path, str) or not original_path.strip():
                return {
                    "success": False,
                    "tool_name": "restore_original_path",
                    "quarantine_path": str(source),
                    "error": "original_path_metadata_not_found",
                }
        candidate = _quarantine_original_candidate(
            original_path
        )
        if candidate is None:
            raise RuntimeError(
                "invalid_original_path_metadata"
            )
        _validate_internal_path(requested_source)
        _validate_internal_path(Path(candidate))
        if not _quarantine_restore_candidate(
            source, candidate
        ):
            raise RuntimeError(
                "restoration_conditions_not_met"
            )
        result = restore_path(str(source), candidate)
        result["tool_name"] = "restore_original_path"
        result["original_path"] = original_path
        return result
    except (OSError, RuntimeError, ValueError) as error:
        return {
            "success": False,
            "tool_name": "restore_original_path",
            "quarantine_path": quarantine_path,
            "error": str(error),
        }

@_synchronized_quarantine
def preview_restore_original(quarantine_path: str) -> dict:
    """
    Pre-visualiza uma restauracao para o caminho original.
    Somente leitura. Nao reserva o destino nem garante sucesso.
    """
    tool_name = "preview_restore_original"
    def result(can_restore=False, reason=None, original_path=None):
        return {
            "success": reason is None,
            "tool_name": tool_name,
            "quarantine_path": quarantine_path,
            "original_path": original_path,
            "can_restore": can_restore,
            "reason": reason,
            "requires_confirmation_to_restore": True,
        }
    try:
        if not isinstance(quarantine_path, str) or not quarantine_path.strip():
            return result(reason="invalid_quarantine_path")
        requested_source = _validated_input_path(quarantine_path)
        _validate_internal_path(requested_source)

        if has_symlink_ancestor(requested_source):
            return result(reason="source_ancestor_is_symlink")

        if (requested_source.is_symlink() or (hasattr(requested_source, 'is_junction') and requested_source.is_junction())):
            return result(reason="source_is_symlink")
        server_root = Path(__file__).resolve().parent.parent
        quarantine_parent = server_root / "data"
        quarantine_requested = quarantine_parent / "quarantine"
        _validate_internal_path(quarantine_requested)
        if (quarantine_parent.is_symlink() or (hasattr(quarantine_parent, 'is_junction') and quarantine_parent.is_junction())):
            return result(reason="quarantine_parent_is_symlink")
        if (quarantine_requested.is_symlink() or (hasattr(quarantine_requested, 'is_junction') and quarantine_requested.is_junction())):
            return result(reason="quarantine_is_symlink")
        if not quarantine_requested.is_dir():
            return result(reason="quarantine_not_available")
        quarantine_root = quarantine_requested.resolve(strict=True)
        source = requested_source.resolve(strict=False)
        if source.parent != quarantine_root:
            return result(reason="source_not_in_quarantine")
        if not source.exists():
            return result(reason="source_not_found")
        path_type = _inspect_visible_entry(source)
        if path_type is None:
            return result(reason="unsafe_quarantine_item")
        _validate_safe_tree(source)
        with _QUARANTINE_METADATA_LOCK:
            metadata = _load_validated_quarantine_metadata()
            entry = metadata.get(source.name)
        if not isinstance(entry, dict):
            return result(reason="original_path_metadata_not_found")
        if (
            entry.get("quarantine_path") != str(source)
            or entry.get("type") != path_type
        ):
            return result(reason="quarantine_metadata_mismatch")
        original_path = entry.get("original_path")
        if not isinstance(original_path, str) or not original_path.strip():
            return result(reason="original_path_metadata_not_found")
        if _quarantine_original_candidate(original_path) is None:
            return result(reason="invalid_original_path_metadata")
        requested_destination = _validated_input_path(original_path)
        _validate_internal_path(requested_destination)
        if has_symlink_ancestor(requested_destination):
            return result(
                reason="destination_ancestor_is_symlink",
                original_path=original_path,
            )
        if (requested_destination.is_symlink() or (hasattr(requested_destination, 'is_junction') and requested_destination.is_junction())):
            return result(
                reason="destination_is_symlink",
                original_path=original_path,
            )
        destination = requested_destination.resolve(strict=False)
        if not is_path_allowed(str(destination)):
            return result(
                reason="destination_path_not_allowed",
                original_path=original_path,
            )
        if (
            destination == quarantine_root
            or quarantine_root in destination.parents
        ):
            return result(
                reason="destination_inside_quarantine",
                original_path=original_path,
            )
        if destination.exists():
            return result(
                reason="destination_already_exists",
                original_path=original_path,
            )
        parent = requested_destination.parent
        if (parent.is_symlink() or (hasattr(parent, 'is_junction') and parent.is_junction())):
            return result(
                reason="destination_parent_is_symlink",
                original_path=original_path,
            )
        if not parent.exists():
            return result(
                reason="destination_parent_not_found",
                original_path=original_path,
            )
        if not parent.is_dir():
            return result(
                reason="destination_parent_not_directory",
                original_path=original_path,
            )
        _validate_internal_path(requested_source)
        _validate_internal_path(requested_destination)
        _validate_safe_tree(source)
        if not _quarantine_restore_candidate(
            source, original_path
        ):
            return result(
                reason="restoration_conditions_changed",
                original_path=original_path
            )
        return result(can_restore=True, original_path=original_path)
    except (OSError, RuntimeError, ValueError) as error:
        return result(reason=str(error))

def has_symlink_ancestor(path: Path) -> bool:
    """
    Verifica se algum diretorio ancestral e um link simbolico.
    Nao modifica o sistema de ficheiros.
    """
    if not isinstance(path, Path):
        raise ValueError("invalid_internal_path_type")
    if not is_safe_path_syntax(str(path)):
        raise ValueError("unsafe_path_syntax")
    current = path.parent
    while True:
        if current.is_symlink():
            return True
        if hasattr(current, "is_junction") and current.is_junction():
            return True
        if current == current.parent:
            break
        current = current.parent
    return False
