"""Private, non-overwriting publication of backup files."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
from uuid import uuid4


DEVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
WINDOWS_RESERVED = re.compile(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", re.I)
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z-[0-9a-f]{32}")


def safe_device_name(name):
    return bool(DEVICE_NAME.fullmatch(name) and not WINDOWS_RESERVED.fullmatch(name))


@dataclass(frozen=True)
class PublishedBackup:
    filename: str
    digest: str
    cleanup_warning: bool


class StagingCleanupError(OSError):
    """Publication failed and the staging file could not be removed."""


class BackupDirectory:
    def __init__(self, path, acknowledge_windows_acl=False):
        self.path = path.absolute()
        self.acknowledge_windows_acl = acknowledge_windows_acl
        self.fd = None

    def __enter__(self):
        if ".." in self.path.parts:
            raise OSError("Use a path without parent references")
        if os.name == "nt":
            if not self.acknowledge_windows_acl:
                raise OSError("A pre-provisioned private ACL must be acknowledged")
            self._check_windows_path()
        else:
            # Walk from the root without following links and hold the directory
            # descriptor for every subsequent file operation.
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            fd = os.open(self.path.anchor, flags)
            try:
                for part in self.path.parts[1:]:
                    child = os.open(part, flags, dir_fd=fd)
                    os.close(fd)
                    fd = child
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise OSError("The backup directory must be owned by this user with mode 0700")
            except BaseException:
                os.close(fd)
                raise
            self.fd = fd
        return self

    def _check_windows_path(self):
        for part in (*reversed(self.path.parents), self.path):
            info = part.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise OSError("The backup path must be a directory without reparse points")

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def store(self, name, run_id, configuration):
        if not safe_device_name(name) or not RUN_ID.fullmatch(run_id):
            raise ValueError("Invalid backup filename")
        filename = f"{name}-{run_id}.running-config.txt"
        temporary = f".netbackup-{uuid4().hex}.tmp"
        if os.name == "nt":
            self._check_windows_path()
            destination, staging = self.path / filename, self.path / temporary
        else:
            if self.fd is None:
                raise OSError("The backup directory is not open")
            destination, staging = filename, temporary

        payload = configuration.encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(staging, flags, 0o600, dir_fd=self.fd)
        published = False
        cleanup_warning = False
        try:
            with os.fdopen(fd, "wb") as stream:
                if stream.write(payload) != len(payload):
                    raise OSError("Short write")
                stream.flush()
                os.fsync(stream.fileno())
            # Windows rename refuses an existing destination. POSIX rename
            # would replace it, so publish via an exclusive hard link instead.
            if self.fd is None:
                os.rename(staging, destination)
            else:
                os.link(staging, destination, src_dir_fd=self.fd, dst_dir_fd=self.fd,
                        follow_symlinks=False)
            published = True
        finally:
            if self.fd is not None or not published:
                try:
                    os.unlink(staging, dir_fd=self.fd)
                except FileNotFoundError:
                    pass
                except OSError as error:
                    if not published:
                        raise StagingCleanupError("Could not remove the unpublished staging file") from error
                    cleanup_warning = True
        return PublishedBackup(filename, hashlib.sha256(payload).hexdigest(), cleanup_warning)
