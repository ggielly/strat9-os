# Publishing

## One-command publication script

At repository root:

```bash
./publish-doc.sh
```

This script:

1. builds the docs site (`cargo make docs-site`)
2. stages `docs-site/`, `tools/scripts/build-docs-site.sh`, `.gitlab-ci.yml`, `publish-doc.sh` and `Makefile.toml`
3. commits and pushes the current branch
4. uploads `build/docs-site/` to the remote vhost over SSH (rsync with `--delete`)

Useful flags: `--no-commit`, `--no-push`, `--no-vhost-upload`, `--all-changes` (stage everything with `git add -A` instead of the fixed path list), and `-m "message"`.

### Deployment target

| Variable | Default |
|----------|---------|
| `VHOST_SSH_ALIAS` | `strat9web` |
| `VHOST_SSH_PORT` | `2223` (forwards to the edge-nginx container on `10.10.10.10:22`; the historical `32222` is closed) |
| `VHOST_REMOTE_PATH` | `/var/www/ram_strat9/api.strat9-os.org/public` |
| `REMOTE_NAME` | `origin` |

OVMF firmware images are never uploaded: the script copies `OVMF_VARS.fd` to a scratch path so the packaged file stays pristine.

## Release
Publish a full dual GitHub + GitLab release with one command (after committing):

```sh
python3 scripts/release.py --build
```
Windows:
```powershell
py -3 scripts\release.py --build
```
The script is cross-platform (Linux and Windows, Python 3 standard library only). It requires a clean `main` branch and refuses an existing local or remote tag. Without `--tag`, the tag is derived automatically as `<version>-<build>` from the root `Cargo.toml` `[workspace.package] version` and `git rev-list --count HEAD` (e.g. `0.1.0-1559`); the default title is `Strat9-OS <version> (build <build>)`. Notes default to `Release <tag>`.

Assets default to `build/strat9-os-uefi.iso` and `build/strat9-os-uefi.img`. The script builds them with `--build`, packages each into `build/strat9-os-<version>-<build>-<iso|img>.zip` containing a versioned file name, creates and pushes the annotated tag to both remotes, publishes the GitHub release and uploads the zips there first, then creates the GitLab release via `glab api` with asset links pointing at the GitHub download URLs (no direct file upload, avoiding the GitLab nginx `/uploads`, `PUT`/`/packages` size and method limits). After a successful upload it deletes the temporary versioned zips and generated raw `build/` images (`--keep-assets` keeps them). Both `gh` and `glab` must be installed and authenticated.

| Flag | Effect |
| --- | --- |
| `--tag TAG` | Explicit tag instead of derived `<version>-<build>` |
| `--build` | Run `cargo make iso-uefi-release` before packaging |
| `--title`, `--notes`, `--notes-file` | Override release title or notes |
| `--assets PATH` | Replace default assets (repeatable; `.zip` used as-is) |
| `--keep-assets` | Keep generated zips and raw images after upload |
| `--dry-run` | Validate locally and print planned commands without mutating anything |
| `--allow-dirty` | Allow a dirty working tree |
| `--allow-non-main` | Allow releasing from a branch other than `main` |
| `--gitlab-only`, `--github-only` | Publish to only one host |
| `--github-repo`, `--gitlab-remote` | Override GitHub repo or GitLab remote name |

## What the builder does

`tools/scripts/build-docs-site.sh` (invoked by `cargo make docs-site`, and the `docs-serve` task serves the result on port 8000):

1. **Refreshes the ABI changelog** — reads `ABI_VERSION_MAJOR` / `ABI_VERSION_MINOR` straight out of `workspace/abi/src/lib.rs`, then regenerates the block between `<!-- AUTO-ABI-CHANGELOG:START -->` and `<!-- AUTO-ABI-CHANGELOG:END -->` in `docs-site/src/abi-changelog.md` from the git history of `workspace/abi`, `workspace/components/syscall` and `workspace/kernel/src/syscall` (last 30 commits).
2. **Refreshes the global changelog** — same technique for `docs-site/src/changelog.md`, from the last 50 commits of any path, plus a total-commit count and the latest tag.
3. **Runs `cargo doc` for every workspace package** in *resilient* mode: each package is documented individually with `--no-deps --document-private-items`, and a failure is logged and stepped over rather than aborting the build. Packages that fail are listed at the end.
4. **Builds the mdBook pages** with `mdbook build docs-site`.
5. **Assembles `build/docs-site/`** — the mdBook output at the root, `target/doc` merged into `api/`, and a `.nojekyll` marker. It then writes a generated `api/index.html` listing every crate that produced documentation.
6. **Checks for broken links** with `tools/scripts/check-links.py --site-dir build/docs-site`. This step is best-effort: a failure prints a warning and the build still succeeds.

## Running the pieces by hand

```bash
bash tools/scripts/build-docs-site.sh                              # full build
python3 -m http.server --directory build/docs-site 8000            # serve locally
python3 tools/scripts/check-links.py --site-dir build/docs-site    # link check only
mdbook serve docs-site                                              # live-reload preview
```

## Notes for contributors

- The two auto-generated blocks are **owned by the build script**. Anything you write between the `AUTO-CHANGELOG` / `AUTO-ABI-CHANGELOG` markers will be overwritten on the next run. Put prose outside them.
- Because the changelog blocks are regenerated from `git log`, running the script produces a diff even when no source changed. That is expected.
- Rustdoc is built per package, so a crate that fails to document is simply missing from the `api/` tree. The `abi-matrix.md` and `index.md` pages link to `api/<crate_with_underscores>/index.html`; a link to a crate that failed to build will show up in the link check.
- `workspace/components/strate-fs-xfs` is excluded from the Cargo workspace and therefore has no API page.

## Live demo

`docs-site/src/demo.md` is a noVNC viewer for a real QEMU guest. Its build reference (`build.json`) is generated and published independently of the rest of the site by:

```bash
./publish-demo.sh --vnc-wss wss://demo.example.org/websockify \
  --image-url https://github.com/ggielly/strat9-os/releases/download/demo-0.1.0-819-g157be1b8/strat9-os-uefi.iso
```

Options: `--image PATH`, `--build` (runs `cargo make iso-uefi-release` first), `--image-url URL` (absolute download URL recorded in `build.json`), `--with-image` (copy the image next to the page; only for hosts with space — the vhost is a 250 MiB tmpfs), `--no-upload` (only regenerate `build/demo/`), `--vnc-wss URL` (or `DEMO_VNC_WSS`), `--vnc-password` (or a non-empty `DEMO_VNC_PASSWORD`; sets `live.password_required`), `-m/--message`, `--commit`/`--push` (off by default).

The script writes `build/demo/build.json` (git reference, image/kernel/bootloader hashes, QEMU config, live endpoint), then rsyncs only `docs-site/book/demo.html` and `build/demo/` to `${VHOST_REMOTE_PATH}/demo.html` and `${VHOST_REMOTE_PATH}/demo/`. It never touches the rest of the published site.

Two server-side pieces keep the stream alive:

1. `tools/scripts/demo-vm.sh` runs the guest with OVMF (`-machine q35`, `-cpu qemu64`, VNC bound to `127.0.0.1`) and reports the `wss://` URL to pass as `--vnc-wss`. `--dry-run` prints the exact QEMU and websockify commands; `--detach` leaves both running (`build/demo/qemu.pid`, `build/demo/websockify.pid`).
2. A TLS-terminating WebSocket endpoint in front of websockify — use websockify's own `--cert/--key`, or terminate TLS in nginx and proxy to `127.0.0.1:6080`. Browsers on an HTTPS page only accept `wss://`.

`build/demo/` is the single source of demo assets. `tools/scripts/build-docs-site.sh` re-injects `build/demo/*.json` into `build/docs-site/demo/`, so a later `./publish-doc.sh` (which rsyncs the whole site with `--delete`) does not remove them. Guest images are **not** served from the vhost (its `/var/www/ram_strat9` mount is a 250 MiB tmpfs): upload the ISO as a release asset (GitHub mirror or GitLab package registry) and pass its URL with `--image-url`. Run `./publish-demo.sh` again after each new image to refresh the build reference.

### Demo host

The live guest runs on `strat9-demo` (VM 104, reachable through the edge CT:
`ssh strat9demo` uses `ProxyJump strat9web`). Update the image and restart:

```bash
gzip -1 -c build/strat9-os-uefi.img | \
  ssh strat9demo 'gunzip -c > /var/lib/strat9-demo/strat9-os-uefi.img'
ssh strat9demo 'sudo systemctl restart strat9-demo-qemu'
```

Constraints learned the hard way:

- the unit runs `-smp 1`; this build hangs after the ring-3 validation with 2 vCPUs;
- QEMU's `-vnc 127.0.0.1:0` is the display number, not the port (5900 as expected);
- no VNC password: the port is loopback-only and the only public path is
  `wss://demo.strat9-os.org/websockify` behind the edge nginx (`http/1.1`);
- the guest runs with `-snapshot`, so every restart yields a clean system.
