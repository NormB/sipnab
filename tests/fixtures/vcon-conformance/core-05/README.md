# Conformance vectors for core-05, from vcon-server

These files are vcon-server's conformance vectors for
draft-ietf-vcon-vcon-core-05, copied byte for byte from `conformance/core-05`
of [vcon-server](https://github.com/NormB/vcon-server) at commit
`96a43a44da7185ce8e7004ab0e2c61da2ed18143`, the 0.5.0 release (2026-12-16).

- License: `MIT OR Apache-2.0`, copyright The vcon-server contributors.
  [`LICENSE-vcon-server`](LICENSE-vcon-server) is that repository's
  `DUAL-LICENSE` file. The two license texts it names are the ones at the
  root of this repository.
- [`manifest.json`](manifest.json) is the whole manifest: for each vector the
  section of the draft, the requirement in the draft's words, and whether a
  reader accepts or refuses the file.
- `valid/` and `invalid/` hold all 151 vectors. The report judges the 10
  encrypted ones as vcon-server does, without a key: by the members and
  headers of section 6.3, with a note that the vCon inside was not read.
  `keys/` is not copied.
- [`sipnab.json`](sipnab.json) is sipnab's statement, in the form of
  vcon-server's own `vcon-server.json`. It names the vectors that are not
  copied, and each copied vector where the validate report gives another
  answer than the manifest expects, with the reason.

The unit tests of `src/output/query/vcon_validate.rs` read every copied
vector through `validate_bytes`, the function behind `--vcon-validate`,
`POST /v1/vcon/validate` and `validate_vcon`. A vector passes when the answer
is the one the manifest expects, or the one `sipnab.json` records. An entry of
`sipnab.json` that no longer differs from the manifest fails the test.

To take a newer set, copy the directory again, change the commit above and
run the tests. No build fetches anything here.
