FROM debian:12-slim
ARG ANSIBLE_CORE_VERSION=2.19.10
ARG MITOGEN_VERSION=0.3.55
ARG ANSIBLE_POSIX_VERSION=2.2.2
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-venv openssh-client sshpass iproute2 procps ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/ansible \
    && /opt/ansible/bin/pip install --no-cache-dir "ansible-core==${ANSIBLE_CORE_VERSION}" "mitogen==${MITOGEN_VERSION}" \
    && /opt/ansible/bin/ansible-galaxy collection install "ansible.posix:==${ANSIBLE_POSIX_VERSION}" -p /usr/share/ansible/collections
ENV PATH=/opt/ansible/bin:$PATH
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
