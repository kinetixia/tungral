# Data flow and decisions

```text
UEFI → signed UKI → initrd → dm-verity → root filesystem
           ↓ TPM measurements                ↓ /proc, /sys
       tpm2_quote → tpm2_checkquote        kernel audit
             ↓                                ↓
         status in /run ─────────────────→ tungrald ← BPF LSM counters
                                              ↑
    dumpcap → tshark → tungral-wids → status.json
                                              ↓
                         D-Bus → GTK4 panel and local clients

    CLI → profile → systemd-run → Bubblewrap → Landlock → seccomp → exec
                               ↘ runsc → sandboxed gVisor process
```

The CLI reads local state. The panel first tries the system bus, then `tungral status --json` if the bus call fails. It queries the optional workload separately through the user's service manager. Changes run with the caller's permissions. The system daemon exposes read-only methods. Any local user can see the summary, including radio availability and the latest anomaly type.

## D-Bus

The name and interface are `io.github.kinetixia.Tungral1`. The object path is `/io/github/kinetixia/Tungral1`. Methods return JSON strings.

| Call | Result |
| --- | --- |
| `Status() → s` | Latest schema 1 measurement or an `error` field. Refreshed every three seconds. Each read also rechecks TPM presence and cache age. |
| `Profile(s) → s` | Expanded embedded profile. Unknown names return InvalidArgs. |
| `Changed()` signal | The service connected or a measurement changed. Read Status again. |

```sh
busctl call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 io.github.kinetixia.Tungral1 Profile s balanced
```

The daemon reads radio switches and the wg0 interface from sysfs. Its only socket family is `AF_UNIX` for D-Bus. On a lost connection or a failed notification it logs the error, reconnects after 1 to 30 seconds of exponential backoff and publishes a fresh snapshot. The service uses `Type=exec` so losing the bus name does not terminate the process. Check the bus method for readiness.

Stunttux can save Status on a staging system before deployment, compare results after reboot and run `tungral attest`. Backtrack records single-rule changes in `/var/lib/tungral/changes.jsonl`. Clients such as bugrook, fpsfit, getaway, looplynx, npcbit and playermind can call `sandbox run --project DIR -- PROGRAM`. Integrations use local commands without application extensions.

## Process boundaries

- A project appears in full at `/work`, read-only. Choose a copy free of secrets. Programs can read `/usr` and use inherited standard streams. Keep those streams away from sensitive descriptors.
- Bubblewrap creates user, mount, PID, IPC, UTS and network namespaces. The private `/tmp` is writable. Landlock ABI 6 restricts filesystem access, TCP ports, signals and abstract Unix sockets. Seccomp denies UDP and Unix socket creation, process creation, mount, ptrace, bpf, userfaultfd, io_uring and namespace changes. Browsers and multithreaded programs may fail.
- gVisor uses a separate OCI bundle, read-only root, private tmpfs, UID 65534 and disabled networking. A runtime or cgroup failure aborts launch. Neither backend silently falls back.
- Both launch paths request memory, swap and task limits from systemd. These limits apply only to the launched unit. Kernel controls explicitly applied through `--sysctl` affect the system.
- BPF LSM counts six hooks and preserves earlier denials. The loader checks argument counts against kernel BTF and freezes the policy map before attachment. Two hooks can issue additional denials in [enforce mode](hardening-guide.md#bpf-lsm-policy). A separate service verifies files against a signed inventory. WIDS observations expire after 30 seconds, LSM after 15 seconds and the last TPM result after 65 minutes.

## Privileged state and recovery

The CLI embeds profile TOML and the sysctl allowlist at compile time. Profile selection replaces `/etc/tungral/active` atomically. Administrative operations serialize on `/var/lib/tungral/audit.jsonl`. Each profile operation records its start and outcome, including an operation ID, boot ID, Unix timestamp, user identifiers where available, reason, profiles and proposed changes. Runtime writes use a boot-specific snapshot in `last-sysctl.json` in the same directory. Check for an incomplete operation after a power failure. Separate files and kernel writes cannot form one atomic transaction.

## Grid and session lock

Grid disables core files and stores two entries in a dedicated locked mapping excluded from core dumps. A private Unix socket under `$XDG_RUNTIME_DIR/tungral` accepts cancellation from the same UID. Panic checks the peer UID and PID. A waiting prompt clears the mapping before acknowledging cancellation. The default client sends the request and disconnects. The panel and `panic --wipe` wait for acknowledgments within a shared five-second deadline. No passphrase travels over the socket. Only the GPG process receives the completed passphrase through a pipe. The synthetic workload runs in its own user unit without input from Grid or the daemon.
