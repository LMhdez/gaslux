# Signed-catalogue netstandard2.0 probe (CI-only)

This directory is a **portability probe**, not a Core extraction. It checks whether the
unchanged signed-catalogue and release-origin sources from the WPF application build
for `netstandard2.0` and behave the same on Windows and Linux.

- `Gaslux.SignedCatalogueProbe` links an explicit allowlist of application sources
  without changing them, and embeds `Scripts/config/Libertix.CatalogPublicKey.xml` as
  `Libertix.Resources.CatalogPublicKey.xml`. The only package it pins is
  `System.Text.Json` 8.0.5, the same version the application uses.
- `Gaslux.SignedCatalogueProbe.Tests` (net10.0, MSTest) is the probe's only consumer. It
  checks:
  - the library under test is the `netstandard2.0` artifact;
  - the detached signature verifies with both the file key and the embedded key;
  - tampering is rejected;
  - published-origin enforcement holds;
  - a signed local filepool goes through `DistributionCatalogLoader.LoadAsync`;
    the production loader rejects the signed fixture's development-only archive name.

Neither project is in `Libertix.sln`, the packaging, or the net48 test project. Nothing
in the shipping application references either project. CI runs the probe from the
`signed_catalogue_netstandard_probe` job in
`.github/workflows/gaslux-release-metadata.yml` on `ubuntu-24.04` and `windows-2022`.

Run it locally:

```
dotnet test probes/SignedCatalogue/Gaslux.SignedCatalogueProbe.Tests/Gaslux.SignedCatalogueProbe.Tests.csproj -c Release
```

The probe has these limits:

- It grants no installer, disk, boot or release authority.
- It does not show that the engine, the plan validator or the WPF application is portable.
- `InstallationPolicy` resolves `Scripts\config\...` with a Windows separator. The
  catalogue loader's distribution-size check therefore depends on Windows path semantics,
  and the probe deliberately does not reach that check.
