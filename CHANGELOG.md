# Changelog

## Unreleased

- Crash reports show the memory Haumea was using and what the computer had free (`memory_mb`, sent by
  newer versions of the editor; older reports are taken as before).
- The usage numbers say what they are: installs that said yes to the daily ping, not all users. The
  dashboard, `/stats` and the Discord summary call them opted-in installs and say how many crash reports
  came from installs that aren't counted. Changes from under 10 show the number, not a percentage.
- Downloads per release on the dashboard and `/stats`, from GitHub (`HAUMEA_DOWNLOADS_REPO`).
- Its own repository, moved out of Haumea's `tools/server`, and renamed from haumea-server to
  haumea-telemetry (the multiplayer server is haumea-server now): `haumea_telemetry.py`, the
  `haumea-telemetry` service, user and folders.
- The tests' fake Discord reads multipart posts (an alert with the crash's details attached), as the
  server has sent them for a while: the two alert tests that failed pass again.
- CI: the tests on Python 3.10, 3.12 and 3.14.
- Fixed: Windows crash stacks never got names. llvm-symbolizer won't read a PDB on its own; it now
  reads it through the exe (in the symbols zip from the next release on, or a stand-in exe for older
  zips that have only the PDB), with the report's RVAs relative to the image base.
- Shared prefabs: `POST /haumea/prefabs` takes a prefab from Haumea's Share form (no GitHub account
  needed), keeps it, opens the review issue on Haumea-Team/prefabs with `HAUMEA_PREFABS_TOKEN` and
  posts it to Discord with the `.haumea` file. Rate limited per address and per day; text is plain
  in the issue (no mentions, links or markup).
- Windows reports from the Direct3D 9 build (haumea-d3d9.exe) get names too, from the zip's
  `windows-d3d9/` symbols; the build_id says which Windows build a report is from.
- Fixed: right after the machine booted, the dashboard turned every Cloudflare Access sign-in away for
  up to a minute (the first key fetch waited as if one had been made at boot).
