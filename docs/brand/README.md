# Gaslux brand assets

This directory contains the original visual identity for the **Gaslux** project, independent of the Libertix banner. The design combines two connected paths in a G-shaped mark to represent Windows and Linux coexisting on a single computer.

| File | Purpose |
| --- | --- |
| [icon.svg](icon.svg) | Standalone square mark suitable for future icons and favicons |
| [logo.svg](logo.svg) | Horizontal Gaslux wordmark |
| [hero.svg](hero.svg) | README hero and source art for repository social preview |
| [workflow.svg](workflow.svg) | Target flow diagram (not a completed feature claim) |
| [distributions.svg](distributions.svg) | Historical six-distribution roadmap from November 2026; see the [backend index](../distro-backends/README.md) for release status and evidence |
| [metadata.json](metadata.json) | Brand colors, title, description, topics and image references |

## Colors

- Background: `#0B1830`
- Cyan: `#48C7FF`
- Mint: `#57E7C7`
- Amber: `#FFB45A`
- Text: `#F1F9FE`

## GitHub repository metadata

The [public repository's About section](https://github.com/LMhdez/gaslux) was updated on 29 December 2026:

> GASLUX is an open-source, USB-free Linux installer project for dual-booting alongside Windows. Development prereleases only.

The observed topics are `bios`, `dual-boot`, `gpl-3`, `linux`, `linux-installer`, `uefi` and `windows`. [metadata.json](metadata.json) records these values for reference; it does not configure GitHub or override the share-card title.

For the repository **Social preview**, use a 1280 × 640 PNG or JPEG exported from the [hero source](hero.svg), and upload it in GitHub's repository settings. The committed SVG does **not** automatically become the GitHub Open Graph preview image. Do not use a fake installed-system screenshot as a social preview.

## Attribution

Gaslux is based on [Libertix](https://github.com/ekimiateam/libertix), originally developed by Félix (felix068) and Ekimia, with the additional contributors and donors listed in the root [README](../../README.md). Keep the inherited GPL-3.0 license and third-party notices; a new logo does not change code provenance.

The illustrations are new project artwork and depict design intent. They must not be described as screenshots of an existing Gaslux installer.
