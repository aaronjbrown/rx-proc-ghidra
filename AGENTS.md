# AGENTS.md

Notes for coding agents working on this repository: a Ghidra processor module for Renesas RX.

## Layout

- `data/languages/`: the processor definition. This is where nearly all changes go.
  - `rx62t.sinc`: the RXv1/RXv2 instruction specification; `rxv3.sinc`: the RXv3 additions. All instruction tokens are `endian=little`. The C/Z/S/O flags are the `CF`/`ZF`/`SF`/`OF` registers, reached through the `$(C_flag)` ... macros.
  - `rx62t.slaspec` and `rxv3.slaspec` (little-endian data), `rx62t_be.slaspec` and `rxv3_be.slaspec` (the same, compiled with `ENDIAN=big`): the entry points of the four languages.
  - `rx62t.cspec` (calling conventions), `rx62t.pspec`, `rx62t.ldefs` (language list), `rx62t.opinion` (ELF), `rx.dwarf`/`rxv3.dwarf`, and `old/` (translation of this fork's pre-0.5.0 `rx62t:LE:32:default`).
- `src/main/java/ghidra/app/plugin/processors/sleigh/`: upstream's word-swapped instruction fetch for the `RX:BE` languages (installed into Ghidra's language provider at startup through internals). `src/main/java/rx/`: upstream's ELF extension and the *RX Vector Tables* and *RX Big-Endian Fetch Check* analyzers.
- `src/main/java/rx62t/`: the *RX Raw Binary* loader (`RX62TLoader`, loads images verbatim), the *RX Platform Setup* analyzer (`RX62TAnalyzer`) and the Ghidra-free scans they share (`RX62TBEUtils`). `test/run_tests.sh` and the install script build all of `src/main/java` into the extension's `lib/RX62T.jar`. The release zip holds the language files and `ghidra_scripts/`, but not the jar; only `build_release.sh --with-jar` adds it, to a `-local` zip for the builder's own machine that must never be published.
- `ghidra_scripts/`: the RX scripts (`RxOrphanFunctions.java`, `RxFixSignatures.java`, `RxUnlockSignatures.java`), shipped in the release zip and copied by the install script.
- `src/test/java/rx62t/`: dependency-free test mains for the scans (`test/run_java_tests.sh`), and `RealisticImage.java`, the committed synthetic big-endian test image. `test/ghidra_scripts/RxLoaderTest.java`: headless loader and analyzer cases. `test/ghidra_scripts/RxBigEndianTest.java`: `RX:BE` end-to-end checks (decode, save and reopen, auto-analysis, emulators), also in upstream; keep it free of this fork's loader and analyzer.
- `test/run_tests.sh`, `test/ghidra_scripts/RxVectorTest.java` and `test/vectors/*.vec`: the p-code vector suite. The `.vec` format is documented at the top of `RxVectorTest.java`.
- `tools/`: install, release and self-test scripts.

## Languages

- `RX:LE:32:RXv2`, `RX:LE:32:RXv3`: RX in little-endian mode, the usual case.
- `RX:BE:32:RXv2`, `RX:BE:32:RXv3`: RX in big-endian data mode. Memory is as stored: each code word is byte-reversed (instruction byte A at address A ^ 3), and the language class from `RxBigEndianLanguageInitializer` fetches instructions through that mapping. These need `lib/RX62T.jar`; without it they silently decode wrong. They use their own `.sla` files, because SLEIGH fixes register truncation offsets at compile time.

This fork tracks `upstream-redballoonsecurity` (merge it, do not rebase onto it). Keep changes to upstream's files small so that later merges stay easy.

## Commands

```
test/run_tests.sh                    # compile all four languages, run all vectors under each, then the loader suite
test/run_tests.sh test/vectors/X.vec # one vector file (no loader suite)
test/run_java_tests.sh               # build the jar, run the src/test/java test mains
tools/build_release.sh               # dist/ghidra_<ver>_PUBLIC_<date>_RX62T.zip
tools/build_release.sh --with-jar    # dist/..._RX62T-local.zip with lib/RX62T.jar (local install only; never publish)
tools/install_extension.sh           # copy and compile into an installed extension (Ghidra closed)
tools/test_install.sh                # self-test for the install script
tools/test_release.sh                # self-test for build_release.sh (plain and --with-jar zips)
```

The scripts use `GHIDRA_INSTALL_DIR` for a native Ghidra; otherwise they use the Flatpak
`org.ghidra_sre.Ghidra`. With the Flatpak, scratch paths must be under `$HOME` with no `.`-prefixed
elements, and `/tmp` is not visible. Every test needs only a checkout and Ghidra: tests read only
tracked files or build their inputs in code (the realistic big-endian image is
`src/test/java/rx62t/RealisticImage.java`); no environment variable points at test data. The only
external dependency is the Ghidra install.

## Rules

- Keep all four languages green: `test/run_tests.sh` must end with `fail=0`. Add or extend a vector for
  every semantics change. Check semantics against the RXv1 software manual and encodings against
  binutils `opcodes/rx-decode.opc`.
- Never put backups or copies under `data/` of an extension or of this repo. Ghidra loads every
  `.ldefs` below `data/`, and a second copy gives "previously defined" and can override the fixes.
- Never touch a user's installed extension or Ghidra projects during tests. Run Ghidra headless
  with `-Dapplication.settingsdir=<scratch dir>`, as `test/run_tests.sh` does.
- Do not commit `dist/`, `build/` or compiled `.sla` files.
