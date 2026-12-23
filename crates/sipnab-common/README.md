# The `sipnab-common` crate

Code that more than one [sipnab](https://sipnab.com) program uses. It holds no
capture code: it links no libpcap, loads no eBPF program, draws no terminal and
changes no privilege.

This crate exists so that the sipnab programs can share it. Its API follows
their needs and can change in any release. To analyze SIP and RTP from Rust,
use the [`sipnab`](https://crates.io/crates/sipnab) crate.

| Module | Feature | Holds |
|---|---|---|
| `private_file` | none | The permission rule for a file that holds a secret, and the function that opens one. |
| `seal` | `fleet` | Encryption at rest for the files of a fleet center and for a member's spool. |
| `positions` | `fleet` | Which records of a fleet member's delivery streams the center accepted. |

The feature `test-support` adds functions that only the tests of the sipnab
programs call.

## License

Licensed under either of the
[Apache License, Version 2.0](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/LICENSE-APACHE)
or [MIT license](https://github.com/NormB/sipnab/blob/main/crates/sipnab-common/LICENSE-MIT),
at your option.
