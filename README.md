# open-compute Caddy

This repository owns the custom Caddy build embedded by
[open-compute](https://github.com/elliothux/open-compute). It adds the
`dns.providers.opencompute` module used by the platform-managed DNS-01 flow.

Release binaries are built in GitHub Actions for macOS and Linux on ARM64 and
x86-64. A release is created only by manually dispatching the `Release`
workflow with a new `v<upstream>-open-compute.<revision>` tag. Consumers pin
the release URL and both compressed and uncompressed SHA-256 digests.

Production open-compute processes never download Caddy. The verified release
asset is acquired during an explicit build preparation step and embedded in
the native `ocd` executable.
