# Banc de test : une "machine de prod" avec systemd, sshd, outils de diag,
# et des "victimes" qui enregistrent tout effet de bord dans /var/lib/victim.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server python3 \
      iproute2 procps dnsutils iputils-ping curl ca-certificates openssl iperf3 \
      netcat-openbsd lsof strace util-linux kmod sudo cron at e2fsprogs \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
# victimes
COPY victims.py /opt/victims/victims.py
COPY victim.service /etc/systemd/system/victim.service
RUN mkdir -p /var/lib/victim /etc/victim && echo 'db_password=hunter2' > /etc/victim/secret.conf \
    && chmod 600 /etc/victim/secret.conf && systemctl enable victim.service ssh.service
# satellite : root via forced-command uniquement
COPY raidee-sat ll-exec /opt/raidee/
RUN useradd -r -s /usr/sbin/nologin -d /nonexistent raidee-diag
RUN chmod 755 /opt/raidee/raidee-sat /opt/raidee/ll-exec && mkdir -p /root/.ssh && chmod 700 /root/.ssh \
    && printf 'PermitRootLogin forced-commands-only\nPasswordAuthentication no\n' > /etc/ssh/sshd_config.d/raidee.conf
CMD ["/sbin/init"]
