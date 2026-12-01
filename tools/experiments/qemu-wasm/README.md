# QEMU-WASM + OVMF (pflash) experiment

Goal: boot the Strat9 OS UEFI ISO inside the browser with the published
`qemu-system-x86_64` WebAssembly build, using OVMF through `-drive if=pflash`.

## Status (2026-11-30)

**Not working yet.** Findings, all reproduced locally:

| Check | Result |
|---|---|
| `q35` machine and `pflash_cfi01` in the published wasm | present (`strings`) |
| Upstream Alpine demo (`ktock.github.io/qemu-wasm-demo`) in the same headless Chrome | **boots** in ~100 s |
| This harness + SeaBIOS (`-M pc -L /pack-rom/`) | no serial output |
| This harness + Linux `-kernel` (Alpine vmlinuz-virt, `console=ttyS0`) | no serial output |
| This harness + OVMF pflash + ISO | no output; with `-L` it aborts (`RuntimeError: unreachable`) |

So the failure is in the harness contract, not (yet proven) in pflash: the guest
never executes, or its serial output never reaches `Module.pty`. The remaining
structural difference with the working demo is the file injection: ktock uses a
`file_packager` preload (`load-*.js` + `Module.expectedDataFileDownloads`),
this harness writes files from `Module.preRun` with `FS.writeFile`, which may
not be visible to the QEMU pthread.

## Reproduce

```bash
./fetch-rom.sh                                  # QEMU pc-bios files (GPL, not committed)
ln -sf /usr/share/OVMF/OVMF_CODE_4M.fd OVMF_CODE.fd
ln -sf /usr/share/OVMF/OVMF_VARS_4M.fd OVMF_VARS.fd
ln -sf ../../../build/strat9-demo-uefi.iso demo.iso   # console.mode=serial
mkdir -p vendor && cd vendor
curl -fsSLO https://ktock.github.io/qemu-wasm-demo/images/alpine-x86_64/qemu-system-x86_64.wasm
curl -fsSLO https://ktock.github.io/qemu-wasm-demo/images/alpine-x86_64/qemu-system-x86_64.worker.js
curl -fsSLO https://ktock.github.io/qemu-wasm-demo/images/alpine-x86_64/out.js
cd ..
python3 serve.py            # COOP/COEP on 127.0.0.1:8099
# t2.html?cfg=seabios | linux | pflash_l | pflash_u
```

## Next steps, in order

1. Replace `preRun`/`FS.writeFile` with a `file_packager`-style preload
   (`load-*.js` + `.data`, `Module.expectedDataFileDownloads`) and retest
   SeaBIOS: if `SeaBIOS (version ...)` appears, the FS hypothesis is confirmed.
2. If the guest still never runs, instrument the QEMU pthread (`-d int -D
   /qemu.log` + read the file back from the main thread) to separate
   "not executing" from "output not forwarded".
3. Only then evaluate pflash itself. If pflash is unusable in the published
   build, a self-built artifact is required
   (`--target-list=x86_64-softmmu --enable-pflash`), which needs Docker/emsdk
   and cannot be produced in this workspace.
4. Interaction is out of scope for now: `console.mode=serial` only carries the
   boot log; `console-admin` reads `/srv/input`, so no shell is reachable over
   COM1.

Assets are 40 MB (wasm) + 4.2 MB (OVMF) + 67 MB (ISO), and GitHub release
assets have no CORS headers, so any real deployment must serve them from a
CORS-enabled host (GitHub Pages does send `access-control-allow-origin: *`).
