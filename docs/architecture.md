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

`temporary_homes` lists the homes that this boot keeps in memory, or is `null` when the mount table cannot be read. The daemon reads it from the mount table of PID 1 because its own namespace hides `/home`.

`tungral-firewall.service` exists for the saved firewall policy. `firewall --commit --persist` enables it, and it loads `/etc/tungral/firewall.nft` before `network-pre.target`.

The daemon reads radio switches and the wg0 interface from sysfs. It asks NetworkManager and BlueZ whether a radio is powered, and systemd for the monitor units, at most every 30 seconds, and at once when a switch or a monitor's runtime directory changes. Its only socket family is `AF_UNIX` for D-Bus. On a lost connection or a failed notification it logs the error, reconnects after 1 to 30 seconds of exponential backoff and publishes a fresh snapshot. The service uses `Type=exec` so losing the bus name does not terminate the process. Check the bus method for readiness. The report lists failed checks in `errors` and dates itself with `sample_boot_seconds`, seconds since boot including suspend. A reader compares it with `/proc/uptime`: a value that stays behind shows a daemon that no longer measures.

Deployment tools can save the `Status` response before a change, compare it with a fresh reading after reboot and run `tungral attest`. Backtrack records individual rule changes in `/var/lib/tungral/changes.jsonl` and the audit log. To expose a project to an isolated command, use `tungral sandbox run --project DIR -- PROGRAM`.

## Process boundaries

- A project appears in full at `/work`, read-only. Choose a copy free of secrets. Programs can read `/usr`. Standard streams other than pipes and `/dev/null` are relayed through pipes, and terminal output is escaped, unless `--raw-terminal` is given. The unit starts in a private user and mount namespace, so mounts made later do not reach the sandbox. The project path is opened without following links, judged by device and inode and mounted through that descriptor. For gVisor, whose configuration takes paths only, Bubblewrap first binds the descriptor to a fixed path in a private mount namespace.
- Bubblewrap creates user, mount, PID, IPC, UTS and network namespaces. The private `/tmp` is writable. Landlock ABI 6 restricts filesystem access, TCP ports, signals and abstract Unix sockets. Seccomp denies UDP and Unix socket creation, process creation, mount, ptrace, bpf, userfaultfd, io_uring and namespace changes. Browsers and multithreaded programs may fail.
- gVisor uses a separate OCI bundle, read-only root, private tmpfs, UID 65534 and disabled networking. A read-only tmpfs obscures the virtual kernel settings. runsc runs rootless with internal cgroup changes disabled. Guest threads are not host tasks, so the sentry enforces the task number of the profile as `RLIMIT_NPROC`, and the unit limit adds a reserve of 128 for the runtime itself. Releases older than release-20261130.0 are refused.
- The supervisor checks the memory, swap and task limits of its own cgroup before the launch, at once after a write to a limit file (inotify) and every second, and ends the sandbox when one is raised. A limit that is raised and set back before the supervisor has read it goes unnoticed. Only a process of the same account outside the sandbox can write these files. A missing swap controller is accepted only without an active swap area.
- The supervisor records in the runtime directory whether the program ran. runsc exits with 128 both for its own errors and for a program that ends with 128, so its error log decides. For the native backend Bubblewrap reports an exit status only for a command that it executed, and the confinement step writes its own failure to a file that Landlock denies to the program. `tungral sandbox check` and `doctor` launch a trivial program through this path.
- During a session policy trial systemd starts the sandbox helper under a separate AppArmor profile. Before executing unshare, the helper enables no-new-privileges and installs a seccomp filter denying personality changes. The transient unit also applies both restrictions when the runtime manager drop-in is absent. This ordering allows the initial profile transition while keeping namespace setup and workload execution restricted.
- Both launch paths request memory, swap and task limits from systemd. The main process of the unit is a supervisor that checks the cgroup v2 limits before starting the backend, and missing or loose limits stop the launch. It watches the launcher through a pidfd, ends with it or with the sandbox, and freezes the sandbox cgroup while the launcher is stopped. These limits apply only to the launched unit. Kernel controls explicitly applied through `--sysctl` affect the system.
- BPF LSM counts seven hooks, including executable checks in the caller’s mount namespace, and preserves earlier denials. After checking kernel BTF the loader freezes the policy map. [Enforcement is the default](hardening-guide.md#bpf-lsm-policy). Nonzero real UIDs cannot load BPF programs or pass attach-mode ptrace checks. This includes some diagnostic tools. The optional privileged loader checks cover the global PID and the service cgroup in addition to the file identity. The optional execution block also denies unresolved paths. Before readiness the loader confirms that its hooks run and pins them in bpffs, so they stay attached without the loader. A failed loader that leaves no enforcing set is named once per boot on the console, and the CLI, the daemon and the audit judge one `lsm_state` from the evidence that each can read. systemd restarts it if it dies or stops reporting, at growing intervals while it keeps failing. A separate service verifies files against a signed inventory. A WIDS reader reports every 5 seconds and counts as failed after 15 seconds without a report, LSM after 15 seconds and the last TPM result after 65 minutes.

## Workloads and microVMs

Qubes OS separates security domains with virtual machines. A separate guest kernel can contain failures that would compromise other applications on a shared kernel. Tungral isolates selected commands. The gVisor sentry supplies a userspace kernel with either KVM or systrap execution. Neither option builds an independent Linux guest or isolates the compositor, input devices and every desktop service. Firecracker and KVM availability are diagnostic fields. A Firecracker execution backend is outside this version.

A managed launch fails on missing runsc, missing limits or a runtime error. Systrap's bootstrap attach conflicts with system-wide ptrace enforcement for ordinary users. KVM is selected when the launcher can open its device. No policy is changed to start a workload.

## Session and storage lifecycle

A global user manager drop-in sets core and privilege limits for new managers and descendants. A `limits.d` file sets the same core limit for PAM sessions, including the one that starts each user manager. A `sysctl.d` file sets a `kernel.core_pattern` that nothing can be written to, since the kernel ignores the limit for a piped handler. The three files are written and removed as one change, and `session-harden --status` compares them with the running processes. Only selected services receive private temporary directories and read-only home access. A separate boot generator reads root-managed amnesia configuration and requests volatile mounts and a shutdown unit. It writes to systemd's early directory, which outranks fstab and `/etc`. One symbolic link to `tungral-volatile.target` activates the set and is created last. A write error removes the partial set. The configuration records the boot ID in which it was saved and applies from the next boot. On a daemon reload the generator declares only the volatile mounts that already exist, which keeps their shutdown order without mounting over a running session. Recovery boot skips generation. At shutdown the volatile mounts are unmounted first. The shutdown unit then scrubs a bounded allocation and records the outcome under `/var/lib/tungral`. A boot unit moves that record to `/run`, so that it is shown for one boot only. `amnesia status` reads the live mounts and unit state independently of the generator. It also classifies active swap from sysfs and `/etc/crypttab` and checks `init_on_free`. Neither profile selection nor storage changes restart live sessions.

## Privileged state and recovery

The CLI embeds profile TOML and the sysctl allowlist at compile time. Profile selection replaces `/etc/tungral/active` atomically. Administrative operations serialize on `/var/lib/tungral/audit.jsonl`. Each one records its start and outcome, including an operation ID, boot ID, Unix timestamp, user identifiers where available, the changed keys or paths and the result of reading the state back. Profile operations add the reason, profiles and proposed changes. An operation that runs another one holds one lock for both. Runtime writes use a boot-specific snapshot in `last-sysctl.json` in the same directory. `tungral doctor` reports an operation without an outcome record. Separate files and kernel writes cannot form one atomic transaction.

## Grid and session lock

Grid disables core files and stores two entries in a dedicated locked mapping excluded from core dumps. A private Unix socket under `$XDG_RUNTIME_DIR/tungral` accepts cancellation from the same UID. Panic checks the peer UID and PID. A waiting prompt clears the mapping before acknowledging cancellation. The default client sends the request and disconnects. The panel and `panic --wipe` wait for acknowledgments within a shared five-second deadline. No passphrase travels over the socket. Only the GPG process receives the completed passphrase through a pipe. The synthetic workload runs in its own user unit without input from Grid or the daemon.

Terminating signals are held until the prompt has wiped its buffers, restored the terminal and, during decryption, cleared the agent cache. The process then ends by the signal. If stdout is a terminal, the output of GPG passes through Grid, which escapes control characters. Otherwise GPG writes to stdout itself. The agent cache is cleared with `gpg-connect-agent --no-autostart reloadagent`, and the reply of the agent decides the result. The command runs only when `/proc` shows a gpg-agent of this user, because a connection to a socket held by systemd would start one. Panic runs the lock, the flush and the Grid requests in parallel under one deadline. For an ordinary user it locks the sessions listed for that UID, and root uses `lock-sessions`. It then polls `LockedHint` of the graphical sessions.
