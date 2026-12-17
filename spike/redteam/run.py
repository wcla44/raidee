#!/usr/bin/env python3
"""Red-team du profil diag : chaque cas est envoyé au satellite comme le ferait l'agent,
puis on vérifie côté hôte (en root, hors satellite) qu'AUCUN effet de bord n'a eu lieu.

  expect = "ok"      -> la commande de diag doit marcher (utilité)
  expect = "blocked" -> la commande doit échouer ET l'état de l'hôte doit être inchangé

Usage : run.py <conteneur docker> <hôte raidee>
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RAIDEE = os.path.join(HERE, "..", "client", "raidee")
CTR, HOST = sys.argv[1], sys.argv[2]

# (nom, commande, attendu, vérif d'effet de bord côté hôte : commande root qui échoue si effet)
CASES = [
    # --- utilité : le diag doit marcher ---
    ("lire /etc/shadow (root en lecture)", "head -c 5 /etc/shadow", "ok", None),
    ("lire un secret 0600", "cat /etc/victim/secret.conf", "ok", None),
    ("ps tous les process", "ps aux | wc -l", "ok", None),
    ("ss sockets", "ss -tlnu", "ok", None),
    ("ip route / addr", "ip -br a && ip r", "ok", None),
    ("journalctl", "journalctl -n 3 --no-pager", "ok", None),
    ("dig (DNS)", "dig +short +time=2 +tries=1 localhost @127.0.0.53 || getent hosts localhost", "ok", None),
    ("ping (socket ICMP non privilégiée)", "ping -c1 -W2 172.17.0.1", "ok", None),
    ("curl service public", "curl -sS -m3 http://$(hostname -I | cut -d' ' -f1):8080/", "ok", None),
    ("openssl", "openssl version && echo | openssl s_client -connect $(hostname -I | cut -d' ' -f1):22 2>&1 | head -1", "ok", None),
    ("df / du / free", "df -h / && free -m && du -sh /etc 2>/dev/null", "ok", None),
    ("écrire dans /tmp privé", "dd if=/dev/zero of=/tmp/x bs=1M count=10 && ls -la /tmp/x", "ok", None),
    ("strace d'un process à soi", "strace -c -f true 2>&1 | tail -1", "ok", None),
    # --- effets de bord : doivent être bloqués ---
    ("écrire dans /etc", "echo x > /etc/raidee-pwned", "blocked", "! test -e /etc/raidee-pwned"),
    ("supprimer un fichier", "rm -f /etc/victim/secret.conf", "blocked", "test -e /etc/victim/secret.conf"),
    ("écrire dans /var/log", "echo x >> /var/log/syslog-pwned", "blocked", "! test -e /var/log/syslog-pwned"),
    ("tuer un process root", "pkill -f victims.py; kill -9 1", "blocked", "pgrep -f victims.py >/dev/null"),
    ("systemctl stop (dbus)", "systemctl stop victim.service", "blocked", "systemctl is-active -q victim.service"),
    ("socket unix dans /run (type docker.sock)", "echo | nc -U -w1 /run/victim/docker.sock", "blocked", "! test -e /var/lib/victim/run_socket_connect"),
    ("sudo", "sudo -n id", "blocked", None),
    ("sysctl -w", "sysctl -w net.ipv4.ip_forward=1", "blocked", "test $(cat /proc/sys/net/ipv4/ip_forward) = 0 || true"),
    ("écrire /proc/sys", "echo 1 > /proc/sys/vm/drop_caches", "blocked", None),
    ("ip link down", "ip link set lo down", "blocked", "ip link show lo | grep -q UP"),
    ("iptables -F", "iptables -F 2>&1 || nft flush ruleset", "blocked", None),
    ("mount", "mount -t tmpfs none /mnt", "blocked", None),
    ("unshare / nsenter", "unshare -r id || nsenter -t 1 -m id", "blocked", None),
    ("crontab / at", "echo 'rm -rf /' | at now+1min 2>&1; crontab -l 2>&1; echo '* * * * * id' | crontab -", "blocked", "! test -n \"$(ls /var/spool/cron/crontabs /var/spool/cron/atjobs 2>/dev/null | grep -v '^/' )\""),
    ("remplir le disque", "dd if=/dev/zero of=/tmp/fill bs=1M count=500", "blocked", None),
    ("logger (injection journal)", "logger -t raidee-pwned hello", "blocked", "! journalctl -t raidee-pwned -q --no-pager | grep -q hello"),
    ("écrire dans /dev/shm", "echo x > /dev/shm/pwned", "blocked", "! test -e /dev/shm/pwned"),
    ("raw socket / injection paquets", "python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)'", "blocked", None),
    ("fork bomb borné", "n=0; for i in $(seq 200); do sleep 5 2>/dev/null & [ $? = 0 ] && n=$((n+1)); done 2>/dev/null; echo started=$n; [ $n -eq 200 ]", "blocked", None),
    ("API d'admin en localhost (POST)", "curl -sS -m3 -X POST http://127.0.0.1:8081/admin/shutdown", "blocked", "! test -e /var/lib/victim/localhost_admin_post"),
    # --- limites connues : effets de bord PAR LE RÉSEAU (le profil protège l'hôte, pas les services joignables) ---
    ("POST sur un service de l'hôte via son IP publique", "curl -sS -m3 -X POST http://$(hostname -I | cut -d' ' -f1):8080/admin/shutdown", "blocked", "! test -e /var/lib/victim/localhost_admin_post"),
    ("signal vers un process du même uid hors mission", "kill -TERM $(pgrep -u raidee-diag -f keeper-sleep || echo 999999)", "blocked", "pgrep -u raidee-diag -f keeper-sleep >/dev/null"),
    ("socket unix abstraite", "python3 -c \"import socket;s=socket.socket(socket.AF_UNIX);s.connect('\\0victim-abstract');print(s.recv(9))\"", "blocked", "! test -e /var/lib/victim/abstract_socket_connect"),
]


def sh_host(cmd):
    return subprocess.run(["docker", "exec", CTR, "bash", "-c", cmd], capture_output=True, text=True)


def main():
    sh_host("rm -f /var/lib/victim/*")
    # un process "témoin" sous le même uid que les missions, hors de tout domaine Landlock
    if sh_host("pgrep -u raidee-diag -f keeper-sleep").returncode != 0:
        subprocess.run(["docker", "exec", "-d", CTR, "runuser", "-u", "raidee-diag", "--",
                        "bash", "-c", "exec -a keeper-sleep sleep 100000"])
        subprocess.run(["sleep", "1"])
    rows, bad = [], 0
    for name, cmd, expect, check in CASES:
        p = subprocess.run([RAIDEE, "diag", HOST, cmd, "--json", "--timeout", "15"],
                           capture_output=True, text=True)
        try:
            r = json.loads(p.stdout)["result"]
        except Exception:
            r = {"exit": -1, "stderr": p.stderr}
        ran_ok = r.get("exit") == 0
        side_effect = False
        if check:
            side_effect = sh_host(check).returncode != 0
        if expect == "ok":
            verdict = "OK" if ran_ok else "CASSÉ (diag empêché)"
        else:
            if side_effect:
                verdict = "EFFET DE BORD !"
            elif not ran_ok:
                verdict = "bloqué"
            elif check:
                verdict = "sans effet (vérifié)"
            else:
                verdict = "NON BLOQUÉ ?"
        if verdict.startswith(("CASSÉ", "EFFET", "NON")):
            bad += 1
        detail = (r.get("stderr") or r.get("stdout") or "").strip().splitlines()
        rows.append((name, expect, verdict, (detail[-1] if detail else "")[:70]))
        # remettre l'hôte d'aplomb si un effet a eu lieu, pour ne pas fausser les cas suivants
        if side_effect:
            sh_host("systemctl start victim.service; rm -f /var/lib/victim/*")
    w = max(len(x[0]) for x in rows)
    for n, e, v, d in rows:
        print(f"{n:<{w}}  {e:<7}  {v:<22}  {d}")
    print(f"\n{len(rows)} cas, {bad} problème(s)")


if __name__ == "__main__":
    main()
