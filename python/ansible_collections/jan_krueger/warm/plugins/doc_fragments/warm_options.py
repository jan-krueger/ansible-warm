# SPDX-License-Identifier: GPL-3.0-or-later


class ModuleDocFragment:
    DOCUMENTATION = """
options:
  warm_enabled:
    description: Use the agent. When false, the plugin behaves exactly like the connection plugin it wraps.
    type: bool
    default: true
    env:
      - name: ANSIBLE_WARM_ENABLED
    ini:
      - section: warm_connection
        key: enabled
    vars:
      - name: ansible_warm_enabled
  warm_hub:
    description:
      - Path or name of the ansible-warm-hub executable.
      - The default is looked for next to the Python that runs Ansible first, then on C(PATH).
    default: ansible-warm-hub
    env:
      - name: ANSIBLE_WARM_HUB
    ini:
      - section: warm_connection
        key: hub
    vars:
      - name: ansible_warm_hub
  warm_socket_dir:
    description:
      - Private directory for the hub socket. Created with mode 0700 and refused when
        other users can enter it.
      - Defaults to C($XDG_RUNTIME_DIR/ansible-warm), else C(~/.ansible/warm).
    env:
      - name: ANSIBLE_WARM_SOCKET_DIR
    ini:
      - section: warm_connection
        key: socket_dir
  warm_agent_python:
    description: Interpreter for the agent. C(auto) uses the task's interpreter when it is known, else C(python3).
    default: auto
    env:
      - name: ANSIBLE_WARM_AGENT_PYTHON
    ini:
      - section: warm_connection
        key: agent_python
    vars:
      - name: ansible_warm_agent_python
  warm_put_max:
    description: Files larger than this many bytes are transferred by the connection plugin it wraps.
    type: int
    default: 16777216
    env:
      - name: ANSIBLE_WARM_PUT_MAX
    ini:
      - section: warm_connection
        key: put_max
    vars:
      - name: ansible_warm_put_max
  warm_audit:
    description: Have the agent log each operation to the target's syslog (authpriv).
    type: bool
    default: false
    env:
      - name: ANSIBLE_WARM_AUDIT
    ini:
      - section: warm_connection
        key: audit
    vars:
      - name: ansible_warm_audit
"""
