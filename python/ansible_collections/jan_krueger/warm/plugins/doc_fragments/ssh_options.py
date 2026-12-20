# SPDX-License-Identifier: GPL-3.0-or-later
import json

from ansible_collections.jan_krueger.warm.plugins.connection.ssh import ssh_option_definitions


def _ssh_options_doc():
    return json.dumps({"options": ssh_option_definitions()}, ensure_ascii=False, sort_keys=True)


class ModuleDocFragment:
    DOCUMENTATION = _ssh_options_doc()
