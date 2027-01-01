# dinkster-p2p

Current [Dinkster](https://github.com/Kosinkadink/Dinkster) does not use this
package. Dinkster removed peer asset transfers from its backend on 2026-10-23
([#340](https://github.com/Kosinkadink/Dinkster/pull/340)). It no longer
installs, loads or enables this package, and installing the package yourself
does not turn the feature on. To install and use Dinkster, start with the
[Dinkster guide](https://github.com/Kosinkadink/Dinkster/blob/main/README.md).

This repository is parked. It keeps the transport code and its tests, which
build against the last Dinkster revision that hosted it. The
[CI workflow](.github/workflows/ci.yml) pins that revision as
`DINKSTER_CORE_REVISION`.

## What it was for

The package was Dinkster's optional peer-to-peer transport for model files. A
Dinkster server ran it as a private libtorrent sidecar for one asset vault, so
machines could fetch verified model files from each other on a LAN or, when
allowed, over the Internet. The feature was off by default and was not part
of the base installation.

## What the code does

- **Off unless a host turns it on.** Downloads and seeding are separate
  settings and both default to off. A disabled host manager creates no
  directory, process, socket or peer port. The default network scope includes
  the Internet.
- **The host decides, the sidecar obeys.** The sidecar only accepts
  digest-bound download and seed leases from its host over a private IPC
  channel. It cannot grant itself work.
- **Files are verified before they are published.** Only safetensors and GGUF
  files are accepted, and each must match its BitTorrent v2 descriptor, size
  and BLAKE3 digest before it is moved into the vault.
- **LAN first, Internet only with permission.** LAN sessions use local
  discovery behind a default-deny peer filter. DHT, peer exchange and port
  mapping open only while the scope is `lan-and-internet` and a current
  Internet lease is eligible.
- **Bounded storage.** Download reservations share a staging budget that
  defaults to 64 GiB.

The [design reference](docs/design.md) has the full contract:
[network limits](docs/design.md#how-the-host-limits-network-access),
[diagnostics](docs/design.md#reading-transfer-diagnostics),
[grants and settings](docs/design.md#provider-grants-and-transfer-settings),
[storage and recovery](docs/design.md#storage-verification-and-recovery) and
[discovery and fallback](docs/design.md#discovery-and-fallback).

## Check a local change

You need Git, uv and CPython 3.12 or 3.13 on a
[supported platform](#supported-runtimes). The assets and workers packages
come from the pinned Dinkster checkout, not from current Dinkster. From a
fresh clone of this repository, run in a POSIX shell:

```sh
revision=$(awk '/^  DINKSTER_CORE_REVISION:/ {print $2}' .github/workflows/ci.yml)
git clone --no-checkout --depth 1 https://github.com/Kosinkadink/Dinkster.git .dinkster
git -C .dinkster fetch --depth 1 origin "$revision"
git -C .dinkster checkout --detach FETCH_HEAD
uv sync --project .dinkster --python 3.12 --locked --extra p2p
uv pip install --python .dinkster/.venv --no-deps --no-sources --reinstall .
.dinkster/.venv/bin/python -m pytest -q tests/test_p2p_artifact_smoke.py
```

The smoke test checks the wheel metadata against the pinned core lock,
verifies that a disabled host starts nothing, and opens the native session on
loopback. It needs no model files and contacts no public peers. After you
edit this package, repeat the last two commands.

## Supported runtimes

The sidecar is pinned to `libtorrent==2.1.1`. Wheels for Linux x86-64 and
AArch64, Windows AMD64 and macOS ARM64 on CPython 3.12 and 3.13 are recorded
in `dinkster_p2p.artifacts`. Any other runtime fails before a session opens a
listening socket.

## Acknowledgements

- [libtorrent](https://github.com/arvidn/libtorrent) by Arvid Norberg and
  contributors is the BitTorrent engine inside the sidecar. This package
  configures and supervises it; the transfer protocol work is theirs.
- Transfers use BitTorrent v2 ([BEP 52](https://www.bittorrent.org/beps/bep_0052.html))
  and local service discovery ([BEP 14](https://www.bittorrent.org/beps/bep_0014.html)).
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) digests identify every file.
  Accepted formats are [safetensors](https://github.com/huggingface/safetensors)
  and [GGUF](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md).

## License and security

This Dinkster component is licensed under [GPL-3.0](LICENSE). Report suspected
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Third-party dependencies, including libtorrent, keep their own licenses.
