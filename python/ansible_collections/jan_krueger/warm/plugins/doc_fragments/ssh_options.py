# SPDX-License-Identifier: GPL-3.0-or-later
import json

from ansible import constants as C
from ansible.plugins.loader import connection_loader


def _plain(value):
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    return str(value)


def _ssh_options_doc():
    connection_loader.get("ssh", class_only=True)
    defs = C.config.get_configuration_definitions("connection", "ssh")
    return json.dumps({"options": _plain(dict(defs))}, ensure_ascii=False, sort_keys=True)


class ModuleDocFragment:
    DOCUMENTATION = _ssh_options_doc()
