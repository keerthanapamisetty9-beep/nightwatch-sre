# UTM adapter for the NightWatch isolated runner (Stage 5/6)

Status: implemented and tested offline only (simulated UTM, simulated guest). Never run against a real VM.
Nothing here is enabled until an operator approves the assumptions in "Operator approval required" and
follows "Operator setup" by hand.

## What it is

The macOS runner driver (`runner/nightwatch-macos-runner.mjs`) speaks `nightwatch-isolated-runner/v1` to the
host and drives a pinned, tart-compatible VM tool with exactly five commands:

```
clone <image> <name>
run <name> --no-graphics --net-softnet
exec -i <name> <argv...>          (stdin forwarded; guest exit code returned)
stop <name>
delete <name>
```

The UTM adapter is two new files. The driver, the host (`isolated-runner.ts`), and every check are unchanged.

| File | Runs on | Role |
|---|---|---|
| `runner/nightwatch-utm-tool.mjs` | host | The pinned `vm.tool`: the five commands above, over `utmctl` and a VirtioFS mailbox |
| `runner/nightwatch-utm-guest-agent.mjs` | guest (root LaunchDaemon) | Executes the driver's three allowed guest commands, delivered through the mailbox |

## Why a VirtioFS mailbox

UTM 5.0.9's `utmctl exec` and `utmctl file push/pull` depend on a guest agent (the QEMU guest agent path); macOS
guests run on the Apple Virtualization backend, which has no such channel. SSH is excluded by requirement (it needs
guest networking, which would break the network-isolation and host-witness checks, and `~/.ssh` in the guest is
flagged as a credential file). The only host-guest channel the Apple backend offers without a network device is a
VirtioFS shared directory, so the adapter uses exactly one dedicated directory as a request/response mailbox.

## Security design

### Trust boundaries

- **Host (trusted):** NightWatch host, the pinned driver, the pinned adapter, the pinned `utmctl` binary, UTM.app.
- **Guest root (trusted until candidate code runs; attested thereafter):** the guest agent daemon in the pinned
  template image.
- **Guest runner user (untrusted):** everything the driver runs in the guest (`/usr/bin/true`, the driver's guest
  agent, `tar`, and through it the candidate's suites) runs as a dedicated non-root user, never as root.
- **Mailbox (untrusted input to the host):** anything in it may have been written by the guest.

### Guarantees and how each is kept

1. **The existing protocol is unchanged.** The adapter implements the tart command set the driver already uses,
   with the exact argument shapes; anything else (for example `--dir`, other verbs, other images) is refused with
   exit 2. The driver's request validation, session state machine, transfer verification, evidence sealing, and
   the host's independent checks all run exactly as before.
2. **No guest command channel beyond three fixed command lines.** Both the adapter (host side) and the guest agent
   (guest side) accept only:
   - `/usr/bin/true` (boot and liveness checks)
   - `/usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin LANG=C LC_ALL=C /usr/local/bin/node --input-type=module -` (the driver's guest agent; its source arrives on stdin)
   - `/usr/bin/tar -x -f - -C /private/var/nightwatch/bundle` (the bundle transfer)

   The driver's private tree is `/private/var/nightwatch`, never a shared temporary directory. At boot, before any
   request, the guest agent (as root) creates it owned by the runner user with mode 0700 inside root-only
   `/private/var`, or refuses every request if it already exists and is not exactly that, or holds anything. The
   driver's guest agent re-checks owner, mode, ACLs, links, and every parent directory before each command. It
   runs `node`, `npm`, and `git` by absolute path (`/usr/local/bin/node`, `/usr/local/bin/npm`, `/usr/bin/git`)
   with the `PATH` above, and refuses to run unless those programs and every `PATH` directory resolve to files and
   directories owned by root and writable by nobody else, so suite code cannot swap them between commands. "Writable"
   includes macOS ACLs: any `allow` entry granting a write, append, add, delete, attribute, ownership, or ACL right
   is refused even when the mode bits look private (`deny` entries are fine); an unreadable ACL is refused too.
3. **The guest cannot reach the host repository, credentials, or unrelated files.**
   - The template has exactly one shared directory, the mailbox. The adapter parses the template's and every
     clone's `config.plist` before cloning and before booting, and refuses unless: backend `Apple`, macOS on the
     host's architecture, **no network devices**, no serial ports, **exactly one** read-write shared directory,
     exactly one disk stored inside the VM bundle, audio, microphone input, clipboard sharing and Rosetta off, and
     no configuration keys it does not know. The clone's share must be byte-identical to the template's.
   - The mailbox is a dedicated, empty, operator-private (0700) directory marked with `.nightwatch-utm-mailbox`,
     not inside the repository, `~/.config/nightwatch-sre`, the driver's state directory, or a credential store.
   - In the guest, the agent unmounts the default automount (`/Volumes/My Shared Files`) and mounts the share
     under a root-only (0700) directory, so the runner user cannot even traverse to it. Every five seconds it
     re-checks that exactly one VirtioFS mount exists, at that path, under a root-owned 0700 parent; otherwise it
     reports itself unsafe and refuses all requests (the adapter turns that into exit 3: blocked).
   - The driver's own probes still check, from inside the guest as the runner user, that every protected host path
     and the host canary are invisible, and that the runner user's home holds no credential files.
4. **The mailbox cannot be used against the host.**
   - The host only ever writes into private directories and moves finished request directories into the mailbox
     root under random 128-bit names; it never writes through a directory the guest could have replaced.
   - To read a response, the host first moves `res-<id>` out of the mailbox into its private state directory
     (`rename` moves a symlink itself, never its target), checks it is a real directory, then opens fixed file
     names with `O_NOFOLLOW | O_NONBLOCK`, requires regular files, and enforces size caps (result 64 KiB, stdout
     64 MiB, stderr 1 MiB). The stdout and stderr hashes and lengths must match the result record.
   - Every response must carry the request id and the boot id the host saw when it sent the request.
   - The host never executes, follows, or interprets anything from the mailbox beyond those fixed JSON records.
5. **Network isolation and the host-witness block are preserved.** The template has no network device at all, so
   the guest has no route to external hosts or to `hostWitnessAddress`. `--net-softnet` is accepted for protocol
   compatibility and is stricter in effect (no network instead of filtered network). The driver's external-network
   probe and the host's independent witness listener still run unchanged.
6. **Each session is a fresh, verified clone, one at a time.** `clone` only clones the configured template, only
   to driver-shaped names (`nwvm-…`), only while the template is stopped, and takes a host-private lease so only
   one NightWatch VM exists at a time (the mailbox is shared by every clone of the template). Each `run` writes a
   fresh random token; the guest must echo it, which proves the guest's share is this host mailbox. Exec requires
   the lease to name the VM, `utmctl status` to say `started`, and a guest heartbeat (by host-side mtime) from the
   current boot.
7. **Timeouts, exit codes, cleanup.** The guest's exit code is returned unchanged (exit 3 still means "the guest
   refused", which the driver treats as blocked). A guest-side signal, output overflow, cancellation or loss maps to
   exit 255 (lost). When the driver interrupts an exec, the adapter leaves a cancel marker and the guest kills the
   command's process group. After every request the guest agent kills every process of the runner user and
   confirms none survive; a survivor is reported and fails the request. A guest that stops or whose heartbeat goes
   stale while a command runs is reported lost. `stop` powers off (escalating to kill) and confirms; `delete`
   confirms the VM is gone and only deletes clones whose share matches the template's. The driver's existing
   `destroyVm` check (`exec` must fail after delete) holds because a deleted VM has no lease.
8. **No weakened check.** No check in `isolated-runner.ts` or the driver is changed. A UTM run is subject to the
   same driver-digest, tool-digest, image-identity, witness, canary, freshness, transfer, and evidence checks.

## Operator approval required

These are deliberate design choices or properties the code cannot prove for itself.

1. **A scoped exception to "no host mounts".** `RUNNER_REQUIREMENT` says the VM must have no host mounts. This
   design has exactly one: the dedicated mailbox, read-write. The driver's probes still pass honestly (the share is
   not at any protected path, and the runner user cannot reach it), but the literal requirement is not met. The
   requirement text is left unchanged; the operator must accept this exception explicitly.
2. **A new template VM, never the original.** The operator clones the existing `macOS` VM (for example to
   `nightwatch-template`), hardens the clone, and pins it. The original VM (which currently has Shared/NAT
   networking, audio input, and clipboard sharing enabled, and no share) is not used and must not be modified.
3. **A root daemon in the guest** (`nightwatch-utm-guest-agent.mjs`, launched by a LaunchDaemon) and a dedicated
   non-root runner user (suggested `_nightwatch`) whose home holds none of `.ssh`, `.aws`, `.gnupg`, `.kube`,
   `.docker`, `.config/gh`, `.config/gcloud`, `.netrc`, `.git-credentials`, `.npmrc`, `.gitconfig`,
   `Library/Keychains`, or `.config/nightwatch-sre` (for example `/var/empty`). The template must not log any user
   in automatically.
4. **UTM.app is trusted but not pinned.** The adapter pins the `utmctl` binary and checks it before every call;
   UTM.app itself (which `utmctl` drives through Apple Events) is not hashed. UTM must be running, and the process
   that runs NightWatch needs macOS Automation permission to control UTM.
5. **The guest can write data into the mailbox** (and so consume host disk). The host reads only fixed names with
   size caps, but cannot prevent writes. Put the mailbox on a volume where that is tolerable.
6. **`hostWitnessAddress`.** With no guest network device there is no address the guest "would use"; choose a
   host address that exists while no VM runs (for example the Mac's LAN address). The witness check still runs and
   still fails closed, but it is evidence of "no route" rather than of a filtered route.
7. **The adapter's own config file is not hashed by the host.** List it in `vm.imageFiles` so the host re-hashes
   it before every operation (see the example below).

## Blockers and unverified facts

These were not verified against a live VM (live validation was out of scope). Each fails closed.

1. **Remounting the share in a macOS guest.** The design assumes the guest agent (as root) can unmount UTM's
   automount (`/Volumes/My Shared Files`) and mount the same tag with
   `mount -t virtiofs -o nosuid,nodev,noexec com.apple.virtio-fs.automount <root-only path>`. If macOS does not
   allow this, or re-automounts the share at login, the agent reports itself unsafe and every request is refused:
   **UTM then cannot satisfy requirement 5 ("the guest cannot access ...") without weakening isolation, and
   validation stays blocked.**
2. **`utmctl status` output.** Assumed to print `stopped`, `starting`, `started`, `pausing`, `paused`, `resuming`,
   or `stopping`, and `Virtual machine not found.` for an unknown VM. Anything else is treated as "not running".
3. **`utmctl clone` placement.** Assumed to create `<Documents>/<name>.utm` with the template's shared-directory
   bookmark, still usable by UTM. If not, the adapter cannot find or verify the clone and refuses to boot it.
4. **Image hashing time.** The existing host and driver re-hash every pinned image file on several operations;
   `describe` has a 30-second timeout. The original VM's disk is 40 GiB (logical), and hashing it may approach that
   limit. Measure `shasum -a 256` on the template's disk before relying on it. This is unchanged existing
   behaviour, not something the adapter alters.
5. **Host paths inside the guest.** The probes treat the host's home (`/Users/<you>`) and the repository path
   as protected; if the guest also has `/Users/<you>` (for example a guest account with that name), preflight is
   blocked. The template must not have that path.
6. **Unknown UTM configuration keys** (for example after a UTM update, or `ConfigurationVersion` other than 4) are
   refused until the adapter is reviewed and updated.

## Mailbox protocol (`nightwatch-utm-mailbox/v1`)

All names are at the mailbox root (no guest-controlled subdirectory is ever written into by the host).

| Entry | Writer | Contents |
|---|---|---|
| `.nightwatch-utm-mailbox` | operator | Marker; the adapter refuses a mailbox without it |
| `lease.json` | host | `{protocol, token, vmName}`; written before every boot |
| `hello.json` | guest | `{protocol, token, bootId, pid, isolation: {ok, problems}}`, rewritten every 2 s |
| `req-<id>/request.json`, `req-<id>/stdin` | host | `{protocol, id, argv, stdinBytes, stdinSha256}` and the stdin bytes |
| `cancel-<id>` | host | Empty; asks the guest to stop request `<id>` |
| `res-<id>/result.json`, `stdout`, `stderr` | guest | `{protocol, id, bootId, status, exitCode, signal, stdoutBytes, stdoutSha256, stderrBytes, stderrSha256, cleanup, reason}` |

`status` is one of `exited`, `signaled`, `overflow`, `cancelled`, `timeout`, `refused`. The guest processes one
request at a time, verifies the stdin length and hash before running anything, and has a seven-hour backstop.

## Operator setup (manual; not performed by NightWatch)

1. In UTM, clone the `macOS` VM to `nightwatch-template`. On the clone only: remove the network device; turn off
   audio, audio input, and clipboard sharing; add one shared directory pointing at a new, empty mailbox directory
   (for example `~/NightWatchRunner/mailbox`, mode 0700, containing an empty `.nightwatch-utm-mailbox`).
2. Before removing the network device (or from a local installer), inside the template: install Node (same major
   version as the host) and npm with the official nodejs.org macOS installer, which puts them in `/usr/local/bin`
   owned by root (Homebrew's `/opt/homebrew` belongs to the installing user and is refused), and the Xcode Command
   Line Tools for `/usr/bin/git`; create the runner user (home `/var/empty`, no login); make sure
   `/private/var/nightwatch` is absent or an empty, runner-owned 0700 directory, and that `/Users/<you>` does not
   exist; copy `nightwatch-utm-guest-agent.mjs` to a root-owned location (for example
   `/Library/NightWatch/nightwatch-utm-guest-agent.mjs`, mode 0644); create `/private/var/nightwatch-agent`
   (root, 0700); install a LaunchDaemon:

   ```xml
   <key>Label</key><string>com.nightwatch.utm-guest-agent</string>
   <key>ProgramArguments</key>
   <array>
     <string>/usr/local/bin/node</string>
     <string>/Library/NightWatch/nightwatch-utm-guest-agent.mjs</string>
     <string>--mailbox</string><string>/private/var/nightwatch-agent/mailbox</string>
     <string>--run-as</string><string>_nightwatch</string>
     <string>--virtiofs-tag</string><string>com.apple.virtio-fs.automount</string>
   </array>
   <key>RunAtLoad</key><true/>
   <key>KeepAlive</key><true/>
   ```

   Disable automatic login. Shut the template down and never boot it again (booting changes the pinned hashes).
3. On the host, copy `runner/nightwatch-utm-tool.mjs` to an operator-private directory (for example
   `~/NightWatchRunner/bin/`), replace its first line with an absolute Node path (for example
   `#!/opt/homebrew/bin/node`; the driver runs the tool with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`), `chmod 0755`,
   and write `nightwatch-utm-tool.json` beside it (mode 0600):

   ```json
   {
     "schema": "nightwatch-utm-tool-config/v1",
     "utmctl": "/Applications/UTM.app/Contents/MacOS/utmctl",
     "utmctlSha256": "<sha256 of utmctl>",
     "template": "nightwatch-template",
     "documentsDirectory": "/Users/<you>/Library/Containers/com.utmapp.UTM/Data/Documents",
     "mailbox": "/Users/<you>/NightWatchRunner/mailbox",
     "stateDirectory": "/Users/<you>/NightWatchRunner/utm-state"
   }
   ```

   `mailbox` and `stateDirectory` must be private (0700) directories on the same volume.
4. Write `~/.config/nightwatch-sre/isolated-runner.json` (mode 0600). `vm.imageFiles` pins the template's disk,
   `AuxiliaryStorage`, `config.plist`, and the adapter's config file:

   ```json
   {
     "schema": "nightwatch-isolated-runner-config/v1",
     "id": "nightwatch-macos-vm",
     "version": "1.0.0",
     "kind": "vm",
     "imageDigest": "sha256:<vmImageDigest(imageFiles)>",
     "command": "/abs/path/runner/nightwatch-macos-runner.mjs",
     "commandSha256": "<sha256>",
     "hostWitnessAddress": "<a host IP>",
     "vm": {
       "tool": "/Users/<you>/NightWatchRunner/bin/nightwatch-utm-tool.mjs",
       "toolSha256": "<sha256 of your installed copy>",
       "image": "nightwatch-template",
       "imageFiles": [
         { "path": ".../nightwatch-template.utm/Data/<uuid>.img", "sha256": "<sha256>" },
         { "path": ".../nightwatch-template.utm/Data/AuxiliaryStorage", "sha256": "<sha256>" },
         { "path": ".../nightwatch-template.utm/config.plist", "sha256": "<sha256>" },
         { "path": "/Users/<you>/NightWatchRunner/bin/nightwatch-utm-tool.json", "sha256": "<sha256>" }
       ],
       "stateDirectory": "/Users/<you>/NightWatchRunner/driver-state"
     }
   }
   ```

5. Run `npm run check:isolated-runner` (preflight only; it transfers no candidate) and review every check.
