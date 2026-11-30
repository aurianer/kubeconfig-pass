# Security model

What `kpass` does:

- **No plaintext on disk.** Credentials travel through pipes and a Unix socket only. The
  socket directory contains nothing but the socket.
- **Locked memory.** The daemon reads each credential straight from the socket into pages
  locked with `mlock`, excluded from core dumps, and overwritten with zeros on expiry, on
  `kpass lock` and on exit. If memory cannot be locked the daemon refuses to cache, and
  `kpass` still serves that one request with a warning.
- **Same user only.** The socket lives in a directory only you can enter, and both ends
  verify through the kernel that the peer runs as the same user.
- **No memory snooping by other programs of yours (Linux).** `kpass` marks itself
  non-dumpable, so other processes of the same user cannot attach a debugger or read its
  memory. macOS uses the equivalent debugger-attach denial.
- **Fixed expiry, no leftovers.** The daemon wipes credentials at their deadline and exits
  when it holds nothing, so there is no permanent background process.
- **Fails closed on conversion.** `kpass pubconfig` refuses to write a kubeconfig if a user has
  a setting it cannot move behind the plugin (for example `password` or `auth-provider`),
  and double-checks that no converted secret appears in its output.
- **Small trusted base.** Three direct dependencies (`libc`, `zeroize`, `yaml-rust2`), no
  async runtime, no network code. Base64, JSON output and the wire protocol are local code
  so that secrets do not pass through third-party crates beyond the YAML parser.

What it does not do:

- **Any program running as you can ask the daemon for a credential**, exactly as with
  `gpg-agent` or `ssh-agent`. The expiry and `kpass lock` bound that window.
- **The path to and from the daemon is ordinary memory.** `pass` and `gpg`, the short-lived
  `kpass` client (whose buffers are wiped on a best-effort basis, the YAML parser's are
  not), and above all `kubectl` itself hold the credential in normal memory.
- **Root** can read everything.
- **Hibernation** (suspend to disk) writes all RAM to disk, locked or not. Use encrypted
  swap if you hibernate.
- **The public kubeconfig is readable.** It reveals server addresses, certificate
  authorities and user and context names.
- **`kpass` is found through `PATH`.** Someone who can change your `PATH` could substitute
  another program, but they could do the same to `kubectl`.
