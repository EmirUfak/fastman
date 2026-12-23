# Desktop license sources

The [packager](../scripts/package-desktop.py) collects notices from each target's
locked dependencies, including build inputs, into a single deduplicated
`THIRD-PARTY-NOTICES.txt`. Some published crates omit their license or contain
only a relative path. For those versions, the packager includes a reviewed copy
from this directory.

When a dependency changes, check its published archive, license expression,
copyright notices and upstream `NOTICE` files. Prefer the revision recorded in
`.cargo_vcs_info.json`. Update `LICENSE_FALLBACKS` only after review. Remove
obsolete entries once neither target needs them. The filename and length check
catches missing files and short placeholders; it cannot verify legal terms.

## Sources

For the listed Apache-2.0 fallbacks, the crate declares Apache-2.0 as its
license or as an available alternative. The other files preserve upstream
MIT or BSD notices. SeaHash and simd_helpers added missing license texts
after the locked versions were published.

- [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0.txt)
- [alloc-stdlib](https://github.com/dropbox/rust-alloc-no-stdlib/blob/0a81fd6928ea3b33c8cd484aa4575d50ffb98012/LICENSE)
- [harfrust](https://github.com/harfbuzz/harfrust/blob/efdae3142ab76a2f1524d72cff9e3dfdc5afd7ca/LICENSE)
- [plotters](https://github.com/plotters-rs/plotters/blob/cb7791f6814024d85aa6f9968e73051a4b295bf0/LICENSE)
- [rust-i18n](https://github.com/longbridge/rust-i18n/blob/5f3ea5ba03395f2f2908e3587e01788cfdfd3555/LICENSE)
- [seahash](https://gitlab.redox-os.org/redox-os/seahash/-/blob/3088c5c912b70b586d27bf553fbe964e025a2c89/LICENSE)
- [simd_helpers](https://github.com/lu-zero/simd_helpers/blob/1f2abcdd342c33f85d9ccddeabc3e957583caa61/LICENSE)
- [taffy](https://github.com/DioxusLabs/taffy/blob/0064bd54cbe38bf1d8bcd6ec6ab0704d45fb048a/LICENSE)
- [xim](https://github.com/Riey/xim-rs/blob/7300de35a111de2df1a694bf70454532a8419685/LICENSE)
