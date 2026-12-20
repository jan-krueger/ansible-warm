# SPDX-License-Identifier: GPL-3.0-or-later
import json

from ansible_collections.jan_krueger.warm.plugins.connection.podman import podman_option_definitions


def _podman_options_doc():
    return json.dumps({"options": podman_option_definitions()}, ensure_ascii=False, sort_keys=True)


class ModuleDocFragment:
    DOCUMENTATION = _podman_options_doc()
