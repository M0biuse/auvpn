# Third-party components shipped with AUVPN

AUVPN is AGPL-3.0-only (see `LICENSE`). The files below come from other
projects and keep their own licenses. They are shipped as separate files;
none of them is linked into the AUVPN binaries.

| File | Component | Version | License | Source |
|------|-----------|---------|---------|--------|
| `zapret2-LICENSE.txt` | zapret2 (`winws2.exe`, the Lua libraries) | bundle commit `6eb463a6` | MIT, (c) 2016-2026 bol-van | https://github.com/bol-van/zapret2 |
| `WinDivert-LICENSE.txt` | WinDivert (`WinDivert.dll`, `WinDivert64.sys`) | 2.2 | LGPLv3 **or** GPLv2 — AUVPN uses the LGPLv3 option | https://github.com/basil00/WinDivert |
| `cygwin-LICENSE.txt` + `LGPL-3.0.txt` | Cygwin runtime (`cygwin1.dll`) | 3.4.10 | LGPLv3-or-later | https://cygwin.com/licensing.html |

## The zapret2 bundle

`winws2.exe` is the bypass engine of zapret2 and the two Lua files are its
helper and strategy libraries. The binaries themselves are not committed:
`scripts/fetch-zapret2.ps1` downloads the pinned upstream bundle, checks its
SHA-256 against the published manifest and unpacks only the six files AUVPN
uses into `vendor/zapret2/`.

`cygwin1.dll` is not optional: zapret2 is built as a Cygwin program and
`winws2.exe` does not start without it. It is shipped unmodified, next to
`winws2.exe`, and loaded by it at run time.

## WinDivert

WinDivert is the capture driver the bypass needs. Upstream offers a choice of
the LGPL version 3 or the GPL version 2. AUVPN takes the LGPL version 3: the
library is loaded at run time from a separate file, so the user can replace
it with a compatible build, and the driver is shipped as its own file with
this license text next to it.

## The strategy catalogue

The 23 strategies of `crates/auvpn-antidpi/src/strategies.rs` are adapted
from the Igareck AntiDPI catalogue, which is GPL-3.0. They are combined into
the AGPL-3.0 work of AUVPN under the AGPL-3.0 section 13 rule; see
`docs/anti-dpi.md` section 8 for the details.
