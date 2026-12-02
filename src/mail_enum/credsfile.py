"""--creds-file: reads this tool's ``mail:`` section of the shared credential
file format used across imhasin's pentest tools (see sharesift/credsfile.py,
snmp-pentest-tool's load_creds_file). Other tools' sections are ignored.

    # creds.yml
    mail:
      username: alice
      password: Summer2024!
    smb:            # another tool's section; ignored here
      username: alice
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Callable, Optional

import yaml


class CredsFileError(Exception):
    pass


@dataclass
class FileCreds:
    username: Optional[str] = None
    password: Optional[str] = None


MAX_CREDS_FILE_BYTES = 64 * 1024


def load_creds_file(path: str, warn: Callable[[str], None] = lambda m: None) -> FileCreds:
    try:
        st = os.stat(path)
    except OSError as e:
        raise CredsFileError(f"cannot read {path}: {e}") from e
    if stat.S_ISDIR(st.st_mode):
        raise CredsFileError(f"{path} is a directory, not a file")
    if not stat.S_ISREG(st.st_mode):
        # a FIFO would block forever, /dev/zero would never end
        raise CredsFileError(f"{path} is not a regular file")
    if st.st_size > MAX_CREDS_FILE_BYTES:
        raise CredsFileError(f"{path} is {st.st_size} bytes; a creds file should be tiny (limit {MAX_CREDS_FILE_BYTES})")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        warn(f"{path} is group/world readable (mode {oct(mode)}); it may hold a plaintext password - chmod 600 it")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read(MAX_CREDS_FILE_BYTES + 1)
    except OSError as e:
        raise CredsFileError(f"cannot read {path}: {e}") from e
    try:
        doc = yaml.safe_load(raw)  # safe_load only - never yaml.load on an untrusted file
    except yaml.YAMLError as e:
        raise CredsFileError(f"{path}: invalid YAML: {e}") from e
    if doc is None:
        return FileCreds()
    if not isinstance(doc, dict):
        raise CredsFileError(f"{path}: expected a YAML mapping at the top level, e.g. 'mail:'")
    section = doc.get("mail")
    if section is None:
        return FileCreds()
    if not isinstance(section, dict):
        raise CredsFileError(f"{path}: 'mail:' section must be a mapping")
    username = section.get("username")
    password = section.get("password")
    return FileCreds(
        username=str(username) if username is not None else None,
        password=str(password) if password is not None else None,
    )
