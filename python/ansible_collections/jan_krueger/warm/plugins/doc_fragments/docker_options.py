# SPDX-License-Identifier: GPL-3.0-or-later
import json

from ansible_collections.jan_krueger.warm.plugins.connection.docker import docker_option_definitions


def _docker_options_doc():
    return json.dumps({"options": docker_option_definitions()}, ensure_ascii=False, sort_keys=True)


class ModuleDocFragment:
    DOCUMENTATION = _docker_options_doc()
