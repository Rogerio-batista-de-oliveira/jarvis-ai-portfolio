import os
import ntpath
import re
from pathlib import Path, PureWindowsPath
PROJECT_ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = PROJECT_ROOT / "workspace"
ALLOWED_ROOTS = (WORKSPACE_ROOT,)

def is_safe_path_syntax(
    path: str,
    windows: bool | None = None
) -> bool:
    """Validate path syntax without accessing the filesystem."""
    if not isinstance(path, str) or not path.strip():
        return False
    if any(ord(character) < 32 for character in path):
        return False
    if windows is None:
        windows = os.name == "nt"
    if windows:
        normalized = path.replace("/", "\\")
        # Reject UNC, device and extended namespaces.
        if normalized.startswith("\\\\"):
            return False
        parsed = PureWindowsPath(normalized)
        # Require a conventional absolute drive path.
        if not re.fullmatch(r"[A-Za-z]:", parsed.drive):
            return False
        if parsed.root != "\\":
            return False
        # Inspect raw components before normalization.
        components = normalized[3:].split("\\")
        for component in components:
            if not component:
                continue
            if component in {".", ".."}:
                return False
            if ":" in component:
                return False
            if component.endswith((" ", ".")):
                return False
            if ntpath.isreserved(component):
                return False
            # Conservative policy for additional device names.
            base = component.split(".", 1)[0].rstrip().upper()
            if base in {"COM0", "LPT0"}:
                return False
        return True
    # Native POSIX paths.
    if not path.startswith("/") or path.startswith("//"):
        return False
    if "\\" in path:
        return False
    if any(
        component in {".", ".."}
        for component in path.split("/")
    ):
        return False
    return True
def is_path_allowed(path: str) -> bool:
    """Check whether a path belongs to an authorized workspace."""
    try:
        if not isinstance(path, str) or not path.strip():
            return False
        if not is_safe_path_syntax(path):
            return False
        root = WORKSPACE_ROOT.resolve(strict=True)
        if root != WORKSPACE_ROOT or not root.is_dir():
            return False
        requested = Path(path)
        if requested != root and root not in requested.parents:
            return False
        target = requested.resolve(strict=False)
        if not is_safe_path_syntax(str(target)):
            return False
        if target != root and root not in target.parents:
            return False
        # Reject existing files with multiple hard links.
        try:
            info = target.stat()
        except FileNotFoundError:
            return True
        if not target.is_dir() and info.st_nlink != 1:
            return False
        return True
    except (OSError, RuntimeError, ValueError, TypeError):
        return False
def get_allowed_roots() -> list[str]:
    """Return the configured authorized roots."""
    return [str(root) for root in ALLOWED_ROOTS]
