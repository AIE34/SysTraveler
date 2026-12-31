"""Create new UTF-8 exports without following directory links."""
import os
import stat


def create(path, document, suffix):
    if ".." in path.parts or path.suffix.lower() != suffix or ":" in path.name:
        raise ValueError
    if os.name == "nt":
        reserved = os.path.isreserved(path) if hasattr(os.path, "isreserved") else path.is_reserved()
        if path.drive.startswith("\\\\") or reserved:
            raise ValueError
    path = path.absolute()
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        mode = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(path.anchor, mode)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, mode, dir_fd=parent)
                os.close(parent)
                parent = child
            fd = os.open(path.name, flags, 0o600, dir_fd=parent)
        finally:
            os.close(parent)
    else:
        fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(document.encode("utf-8"))
