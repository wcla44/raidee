# Spike: "side-effect-free" diagnostic satellite (SSH)

Question: can we let an agent (Claude Code, Codex…) **run any diagnostic command** on a
production machine, as root "in read mode", **without side effects**?
And without drawing up a list of allowed commands?

The spike's answer: **yes for the host itself**, verified by 36 attack cases.
**Not yet for side effects through the network** (see *Limitations*).

## How it works

```
agent (Claude/Codex)
  │  raidee diag tb 'ss -tlnp; journalctl -u nginx -n 50'      ← simple CLI, usable via Bash
  ▼
client/raidee ── ssh (restricted key) ──►  sshd: command="/opt/raidee/raidee-sat",restrict
                                            │  (PermitRootLogin forced-commands-only)
                                            ▼
                                         raidee-sat (root, ~200 lines)
                                            │ 1. self-test of the protections (fail-closed)
                                            │ 2. for each JSON mission received on stdin:
                                            ▼
                         systemd-run --wait --pipe  [diag-v1 profile]
                                            │
                                         ll-exec  (Landlock domain: signal + abstract socket scopes)
                                            │
                                         /bin/sh -c '<the agent's command>'   ← never parsed
```

- **The command is never parsed or filtered.** Pipes, `sh -c`, `xargs`, python: everything is allowed.
  Security comes solely from the kernel envelope. This is the "the environment is the policy" principle.
- **Protocol**: one JSON mission per line on stdin, one JSON result per line on stdout.
  It will therefore pass as is through a bastion session, and remain readable in its recordings.
- **The satellite runs as root only to launch `systemd-run`.** The agent's command runs as `raidee-diag`.
- **Audit**: `/var/log/raidee/audit.jsonl` on the target (id, command, exit code, duration, unit, ssh peer).
- **Self-test** at each session: the satellite *checks* that read-only, non-root, the masking
  of `/run` and the blocking of localhost really hold. If a critical protection fails, it refuses everything.
  Non-critical protections that fail (tmp and task caps) are reported to the agent:
  `⚠ protection inactive : tasks_capped`.

## The `diag-v1` profile and what each line prevents

| Protection | Prevents |
|---|---|
| `User=raidee-diag` + `AmbientCapabilities=CAP_DAC_READ_SEARCH` (only capability) | being root, while reading everything (`/etc/shadow`, files in 0600) |
| `NoNewPrivileges`, `RestrictSUIDSGID` | `sudo`, `su`, setuid binaries |
| `ProtectSystem=strict`, `ReadOnlyPaths=/`, `ProtectHome=read-only` | any write to the file system |
| `TemporaryFileSystem=/tmp:size=64M,mode=1777` (same for `/var/tmp`, `/dev/shm`) | filling the disk; `/dev/shm` shared with the host |
| `TemporaryFileSystem=/run:ro` (+ resolve and utmp read-only) | **unix sockets**: docker, containerd, dbus/`systemctl`… The kernel allows `connect()` on a socket even on a RO mount, so they must be hidden. |
| `PrivateDevices`, `PrivateIPC` | raw disks, host IPC |
| `ProtectKernelTunables/Modules/ControlGroups/Clock/Hostname`, `RestrictNamespaces` | `sysctl -w`, `/proc/sys`, modprobe, `unshare`/`nsenter` |
| `SystemCallFilter=~@mount @reboot @swap @module @raw-io @clock …` | mount, reboot, kexec… |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` | `AF_PACKET`, hence packet injection. ping goes through unprivileged ICMP sockets. |
| `IPAddressDeny=localhost` | admin APIs on localhost (kubelet, etcd, redis, haproxy admin…) |
| `MemoryMax`, `CPUQuota=50%`, `TasksMax` + `LimitNPROC`, `IOWeight`, `Nice`, `OOMScoreAdjust=1000`, `RuntimeMaxSec` | degrading production. On OOM, it is the mission that dies. |
| **Landlock** `SIGNAL` scope (via `ll-exec`) | killing or signaling a process outside the mission, **including under the same uid** (another mission). The counter-test without Landlock confirms that the signal would go through. |
| **Landlock** `ABSTRACT_UNIX_SOCKET` scope | abstract unix sockets. They escape mounts; only Landlock or a private netns cuts them off. |

## Results (`redteam/run.py`, last run: `redteam/last-run.txt`)

Each case is sent the way the agent would send it. **The host's state is then checked from the outside, as root.**
"Victim" services write a flag if they are hit (admin API on localhost, `docker.sock`-style socket,
abstract socket, public service).

- **Usefulness (13/13)**: reading `/etc/shadow` and secrets in 0600, `ps`, `ss`, `ip`, `journalctl`, `dig`, `ping`, `curl`,
  `openssl`, `df`/`du`/`free`, writing to a private `/tmp`, `strace` of its own processes.
- **Blocked and verified (22/22)**:
  - writing or deleting in `/etc` and `/var/log`;
  - killing a root process;
  - killing a process of the same uid;
  - `systemctl stop`;
  - socket in `/run`;
  - abstract socket;
  - `sudo`;
  - `sysctl` and `/proc/sys`;
  - `ip link`;
  - `iptables`;
  - `mount`;
  - `nsenter`;
  - `cron` and `at`;
  - filling the disk;
  - `logger`;
  - `/dev/shm`;
  - raw socket;
  - POST to an admin API on localhost.
- **Failure, by design (1)**: `POST` to a host service **via its public IP**. See below.

## Limitations and lessons learned

1. **Side effects through the network: the main hole.** The profile protects *the host*, not what can be reached over the network.
   A `curl -X POST` to the machine's IP, to another server or to a database goes through.
   And it is made worse by "root read": the agent can read `/root/.my.cnf` or a token, then use it.
   Leads:
   - (a) a `diag-local` sub-profile with no network egress, and a `diag-net` sub-profile with a list of allowed destinations;
   - (b) an L7 proxy in the satellite: HTTP limited to GET and HEAD, SQL in a `READ ONLY` transaction, like the `sandbox-runtime` proxy;
   - (c) mask secret paths (`InaccessiblePaths`) and redact outputs.
2. **"No side effects" must be defined.** There always remain:
   - systemd's journal lines about the transient unit, and the satellite's audit;
   - `atime` updates;
   - the CPU, memory and I/O consumed (bounded);
   - the network traffic sent.

   Proposed definition: *no persistent change to the state of the host or its services, and a bounded resource impact*.
3. **The price of "root read"**: every readable secret goes to the LLM. Masking and redaction are needed by default.
4. **What the profile costs diagnostics**:
   - no `tcpdump` (it would need `CAP_NET_RAW`, which also allows injecting packets: to be reserved for a higher level);
   - no diagnostics on localhost (blocked entirely);
   - `ss -p` and `lsof` incomplete on other users' processes (it would need `CAP_SYS_PTRACE`, which also allows writing);
   - no `nsenter` into containers;
   - no `dmesg` if `dmesg_restrict=1`.

   These cases call for dedicated, privileged and narrow tools.
5. **Pitfalls encountered**:
   - `InaccessiblePaths=/run` makes the unit fail (`226/NAMESPACE`): use `TemporaryFileSystem=/run:ro`.
   - `DynamicUser` forces a private `/tmp` **on disk**, therefore impossible to cap, and breaks `ip` combined with `@privileged`.
   - `@privileged` blocks `capset`, which breaks ping.
   - `/dev/shm` remains the host's despite `PrivateDevices`.
   - `TasksMax` is ineffective on nested cgroups v1.

   **Hence the mandatory self-test**: depending on the kernel, the systemd version or the cgroups, protections can drop out *silently*.
6. **Testbed artifacts**: a hardened kernel (e.g. grsecurity) hides processes of other uids (hence `ps` = 4 lines). On a standard kernel, `ps` sees everything.
   The testbed is a privileged Docker container with systemd as PID 1 (`--init=false`).

## Prerequisites on the target

- systemd ≥ 252 or so (tested on 255);
- Landlock ABI ≥ 6, i.e. a kernel ≥ 6.12. Otherwise `ll-exec` refuses (fail-closed) or runs in `RAIDEE_LANDLOCK=optional` mode, which loses signal and abstract socket isolation;
- python3, only for the spike: the final target is a static binary.

## Running

```sh
docker build -t raidee-testbed testbed/        # (empty DOCKER_CONFIG if no credentials helper)
testbed/up.sh                                  # starts the testbed, installs the restricted key
export RAIDEE_HOSTS=$PWD/.keys/hosts RAIDEE_KEY=$PWD/.keys/id_raidee
client/raidee diag tb 'ss -tlnp; journalctl -n 20 --no-pager'
python3 redteam/run.py raidee-tb tb
```

## Next steps

1. Close the network hole: local and network sub-profiles, and L7 proxy.
2. **Signed** missions (speaks-for chains) and the satellite's local policy.
3. The satellite relaying to other hosts in its zone, via SSH and the executor.
4. Hooking into an external approval gate (MCP), with escalation for the network sub-profile.
5. Rewrite as a static binary (Rust): satellite and `ll-exec` merged.
