"""Check the fields consumed by update-users-groups.pl before selecting native boot."""

import json
from pathlib import Path


def check_accounts(path):
    def field(obj, key, kind, where, nullable=False):
        label = f"{where}.{key}"
        if not isinstance(obj, dict) or key not in obj:
            raise ValueError(f"missing {label}")
        value = obj[key]
        if value is None and nullable:
            return None
        # A JSON boolean is not an ID, despite Python's int subclass.
        if type(value) is not kind or (kind is int and not 0 <= value < 2**32):
            raise ValueError(f"unsupported {label}")
        return value

    spec = json.loads(Path(path).read_text())
    field(spec, "mutableUsers", bool, "users-groups")
    for i, group in enumerate(field(spec, "groups", list, "users-groups")):
        where = f"groups[{i}]"
        field(group, "name", str, where)
        field(group, "gid", int, where, nullable=True)
        if not all(isinstance(m, str) for m in field(group, "members", list, where)):
            raise ValueError(f"unsupported {where}.members")
    for i, user in enumerate(field(spec, "users", list, "users-groups")):
        where = f"users[{i}]"
        for key in ("name", "group", "description", "home", "homeMode"):
            field(user, key, str, where)
        for key in ("isSystemUser", "createHome", "autoSubUidGidRange"):
            field(user, key, bool, where)
        field(user, "uid", int, where, nullable=True)
        for key in ("shell", "expires", "hashedPassword", "password", "hashedPasswordFile",
                    "initialHashedPassword", "initialPassword"):
            field(user, key, str, where, nullable=True)
        for kind in ("Uid", "Gid"):
            key = f"sub{kind}Ranges"
            for j, entry in enumerate(field(user, key, list, where)):
                label = f"{where}.{key}[{j}]"
                field(entry, "start" + kind, int, label)
                field(entry, "count", int, label)
    if not any(u["name"] == "root" for u in spec["users"]):
        raise ValueError("missing root account")
    if not any(g["name"] == "shadow" for g in spec["groups"]):
        raise ValueError("missing shadow group")
