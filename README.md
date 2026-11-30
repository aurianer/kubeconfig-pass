# kubeconfig-pass

Keep Kubernetes credentials in [pass](https://www.passwordstore.org/) (with a YubiKey) and
use `kubectl`, `helm`, `k9s` and friends as usual, without the secrets ever being written to
disk in plaintext.

![How kpass works: setup once, then kubectl asks kpass for the credential](docs/kpass_flow.svg)

`kpass` is a small Rust program that plugs into kubectl's credential plugin interface. Your
kubeconfig stays in `pass`, encrypted. On disk you keep only a public kubeconfig, a copy
without the secrets, that tells
kubectl to ask `kpass` for the token or client key. `kpass` decrypts once, then keeps the
credential in a short-lived daemon process, in memory that is locked against swapping and
wiped when it expires.

```
 kubectl / helm / k9s
     |  reads ~/.kube/prod.yaml          no secrets inside; says "ask kpass"
     v
 kpass credential work/prod alice  <---->  kpass daemon   (started on demand)
     |        ^      Unix socket,          credentials in locked memory,
     |        |      same user only        wiped after 60 minutes
     |   on a cache miss:
     |   pass show work/prod               GPG decrypts; hardware key PIN if you use one
     v
 credential handed to kubectl through a pipe
```

The daemon is `kpass` itself running as a small background process (`kpass daemon`). It is
started automatically the first time a credential is decrypted, remembers credentials so
you are not asked for your PIN on every command, and exits by itself once everything it
holds has expired. It is the same idea as `ssh-agent` or `gpg-agent`.

GPG is GNU Privacy Guard, the encryption tool behind `pass`.

## Status

| Platform | State |
|---|---|
| Linux | Built and tested, including against a real `kubectl` |
| macOS | Builds and passes the tests in CI; not tried with a real `pass`, YubiKey or `kubectl` |
| Windows | Not supported |

Only `pass` is supported as the secret manager. Token and client-certificate users are
supported; client certificates are covered by tests of the output format but have not been
tried against a real cluster.

## Install

Requires a Rust toolchain, plus `pass` and `kubectl` at run time.

```bash
cargo build --release
install -m 755 target/release/kpass ~/.local/bin/kpass
```

`kpass` must be on the `PATH` that kubectl runs with, because the generated kubeconfig
refers to it by name.

## Usage

Store the original kubeconfig in `pass` (`-m` is multiline)
```bash
pass insert -m work/kubeconfig_prod
```

Generate the public kubeconfig that refers to kpass for the token.
```bash
kpass pubconfig work/prod > ~/.kube/prod.yaml
kubectl --kubeconfig ~/.kube/prod.yaml get pods
```
NB: "Public" is meant as in public key: it holds no secret, while the private part stays in `pass`.
It is not meant for publishing, since it shows which servers you use.

The first call decrypts (and asks for your PIN if your key is on a hardware token); later
calls within the lifetime are served from the daemon. All users of one entry are cached by
a single decryption. Context switches (`kubectl config use-context`) now persist, because
the file on disk is an ordinary kubeconfig.

if you stored the kubeconfig with secret at some point (not the new version we just created), use
  shred to delete it.
```bash
shred -u ~/.kube/kubeconfig_prod
```

See what is cached (names and expiry only, never secrets) and wipe it on demand:

```bash
kpass status
kpass lock
```

When a kubeconfig is renewed, overwrite the entry (`pass insert -m -f work/prod`) and
run `kpass lock`. The public kubeconfig only needs regenerating if servers, users or
contexts changed.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `KPASS_TTL_MINUTES` | `60` | Lifetime of a cached credential, fixed from decryption |
| `KPASS_RUNTIME_DIR` | `$XDG_RUNTIME_DIR` (macOS: `$TMPDIR`) | Parent of the socket directory |

The lifetime is not extended by use. It is measured in wall-clock time, so time spent
suspended counts.

## Security model

Credentials are never written to disk in plaintext; a short-lived daemon holds them in
locked memory. See [docs/security_model.md](docs/security_model.md) for what `kpass` does
and does not protect against.

**Recommended: use `pass` with a YubiKey.** `kpass` is only as strong as the GPG key that
encrypts your password store. Keep the private decryption key on a YubiKey (or another
OpenPGP hardware token) rather than in a file under `~/.gnupg`: the key cannot be copied
off the token, and every decryption needs the token plugged in and its PIN, plus a touch
if you enable the token's touch policy.

## Limitations

- A user with `client-key-data` needs `client-certificate-data` in the same entry.
- Locked memory is limited per user (`ulimit -l`). `kpass` needs one or two pages per
  cached user, far below common defaults.
- Tools that keep running (such as `k9s`) hold the credential themselves until the expiry
  time `kpass` reports to them, then ask again.

## Troubleshooting

**"the server has asked for the client to provide credentials".** The token is expired, or
it is not accepted on the endpoint of the current context. Kubeconfigs from Rancher often
hold two contexts per cluster, one through the Rancher proxy and one direct; a token can
work on the first and be rejected on the second. Try the other with `--context`.

**"exec: executable kpass not found".** `kpass` is not on the `PATH` kubectl sees.

**PIN requested on every call.** Run `kpass status` after a call. If nothing is cached,
the call printed a warning explaining why caching failed.

**Debugging the daemon.** Run `kpass daemon` in a terminal; it stays in the foreground and
prints errors.

## Development

```bash
cargo test
cargo clippy --all-targets
```

The end-to-end tests run the real binary and daemon against a fake `pass` in a temporary
directory. They do not touch your password store or any cluster.

Layout:

| File | Role |
|---|---|
| `src/main.rs` | Command line, `pass` invocation, credential output |
| `src/kubeconfig.rs` | Extracting credentials, producing the public kubeconfig |
| `src/daemon.rs`, `src/store.rs` | Daemon loop and expiring cache |
| `src/client.rs`, `src/proto.rs` | Client side and wire format |
| `src/locked.rs`, `src/harden.rs` | Locked memory and process hardening |
| `src/paths.rs`, `src/encode.rs` | Socket location, small encoders |

## Licence

Copyright (c) 2026 ETH Zurich. Released under the BSD 3-Clause licence; see
[LICENSE](LICENSE).
