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


def ssh_option_definitions():
    connection_loader.get("ssh", class_only=True)
    return _plain(dict(C.config.get_configuration_definitions("connection", "ssh")))


def _mark(entry, field, name_field, collection):
    if isinstance(entry, dict) and field in entry and name_field not in entry:
        entry[name_field] = collection


def _mark_deprecation(deprecation, collection):
    for field in ("removed_at_date", "version"):
        _mark(deprecation, field, "collection_name", collection)


def mark_collection(options, collection):
    for option in options.values():
        if not isinstance(option, dict):
            continue
        _mark(option, "version_added", "version_added_collection", collection)
        for key in ("env", "ini", "vars"):
            if isinstance(option.get(key), list):
                for specifier in option[key]:
                    _mark(specifier, "version_added", "version_added_collection", collection)
                    if isinstance(specifier, dict):
                        _mark_deprecation(specifier.get("deprecated"), collection)
        _mark_deprecation(option.get("deprecated"), collection)
        if isinstance(option.get("suboptions"), dict):
            mark_collection(option["suboptions"], collection)
    return options


def _ssh_options_doc():
    return json.dumps({"options": ssh_option_definitions()}, ensure_ascii=False, sort_keys=True)


class ModuleDocFragment:
    DOCUMENTATION = _ssh_options_doc()
