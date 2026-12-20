# rx-proc-ghidra

This Ghidra module adds support for disassembling and decompiling Renesas RX architecture binaries: the RXv1/RXv2 and RXv3 instruction sets, in little-endian and big-endian data mode.

It started as James Chambers' 2019 RX62T module. This fork builds on Tim---/rx-proc-ghidra and tracks redballoonsecurity/rx-proc-ghidra, whose RXv3 support, language IDs and big-endian instruction fetch it uses. On top of that it adds instruction fixes checked by a p-code test suite, big-endian `.sla` files, a raw-binary loader, a platform analyzer and some scripts.

## Languages

| Language ID | Instruction set | Data byte order | Example devices |
|---|---|---|---|
| `RX:LE:32:RXv2` | RXv1 / RXv2 | little-endian | RX62T, RX63N, RX65N, RX66T, ... |
| `RX:LE:32:RXv3` | RXv3 | little-endian | RX72N, RX72M, RX66N, RX671, ... |
| `RX:BE:32:RXv2` | RXv1 / RXv2 | big-endian (MDE = big endian) | as above |
| `RX:BE:32:RXv3` | RXv3 | big-endian (MDE = big endian) | as above |

RXv3 is a superset of RXv2, so ELF files with `e_machine == EM_RX` (173) are imported as `RX:LE:32:RXv3`, or `RX:BE:32:RXv3` for big-endian ELF files, by default. Choose the RXv2 variant manually to restrict decoding to RXv2.

All four languages share one compiler spec (Renesas CC-RX ABI: arguments in R1–R4 then the stack, R15 = address for a returned structure, return value in R1, R6–R13 preserved, caller removes stack arguments). A `cdecl` prototype (all arguments on the stack) is also available.

Source files (`data/languages`):

- `rx62t.slaspec` / `rx62t.sinc`: registers and the RXv1/RXv2 instruction set, including the DSP/accumulator instructions (`MULHI`, `MACLO`, `EMACA`, `MSBHI`, `MVFACGU`, `RACL`, ...). The condition flags C/Z/S/O are kept in their own registers (`CF`, `ZF`, `SF`, `OF`) so that the decompiler can follow comparisons into branches; PSW is packed from and unpacked to them where it is read or written whole.
- `rxv3.slaspec` / `rxv3.sinc`: RXv3 additions: the double-precision FPU (`DR0`–`DR15`, `DPSW`/`DCMR`/`DECNT`/`DEPC`, `DMOV`, `DADD`..`DDIV`, `DCMPcm`, `DTOI`, `ITOD`, `DPUSHM`, ...), three-operand `XOR`, `BFMOV`/`BFMOVZ` and `SAVE`/`RSTR`.
- `rx62t_be.slaspec` / `rxv3_be.slaspec`: the same specifications compiled for big-endian data (see below).
- `rx.dwarf` / `rxv3.dwarf`: DWARF register mappings (0 = SP, 1–15 = R1–R15, 16 = PC, and for RXv3 32–47 = DR0–DR15) used by Ghidra's DWARF importer.
- `old/rx62t-LE.lang`, `old/rx62t-LE.trans`: open programs saved with this fork's earlier language ID (see [Programs from earlier versions](#programs-from-earlier-versions)).

Java sources (`src/main/java`):

- `ghidra/app/plugin/processors/sleigh/RxWordSwapped*.java`, `RxBigEndianLanguageInitializer.java`: the word-swapped instruction fetch of the `RX:BE` languages.
- `rx/elf/RX_ElfExtension.java`: ELF loading. Gives memory blocks the execute permission of their section (big-endian builds put `.text`, the vector table and `.rodata` in one RWX segment).
- `rx/analysis/RxVectorTableAnalyzer.java`, `rx/analysis/RxBigEndianFetchCheckAnalyzer.java`, `rx62t/RX62TAnalyzer.java`: analyzers (see [Analyzers](#analyzers)).
- `rx62t/RX62TLoader.java`: the *RX Raw Binary* loader (see [Raw images](#raw-images)).

Reference: *RX Family RXv3 Instruction Set Architecture User's Manual: Software* (R01US0316EJ); *RXv1 Software Manual* (R01US0032EJ).

### Big-endian data (MDE = big endian)

RX instructions are always little-endian. The MDE setting (e.g. GCC `-mbig-endian-data`) only changes the byte order of data (RX72N hardware manual, section 2.5). The CPU fetches an aligned 32-bit word and consumes its bytes from the least significant one up, while with big-endian data byte address A is the most significant byte of its word. So in the memory image (what is flashed, what a debugger shows, the big-endian ELF file) each instruction word appears byte-reversed: the instruction byte at address A is stored at address A ^ 3.

- Memory is loaded unchanged, for ELF files, `.mot` / S-record files and raw images. The `RX:BE` languages fetch instruction bytes through the A ^ 3 mapping. Data is read as plain big-endian, so no code/data boundaries are needed, and *Export > Original File* reproduces the input.
- The listing's byte column shows the stored bytes, like IDA's `rxb` processor: e.g. `AC 02 73 FD FD 00 00  MVTC #0x64ac,USP` (decoded from `FD 73 02 AC 64 00 00`).
- The `RX:BE` languages use their own `.sla` files, compiled with `define endian=big` and all instruction tokens declared `endian=little`. SLEIGH fixes the byte offset of register truncations (`R1:1`, `R1:2`) when it compiles a `.sla`. A little-endian `.sla` on a big-endian register file would read and write the high bytes, for example in `MOV.B R2,R1`. The accumulator halves `A0LO`/`A0HI` (and `A1LO`/`A1HI`) are defined per byte order too, since register offsets are absolute.
- Import `.mot` files with the *Motorola Hex* loader and language `RX:BE:32:RXv3`; the *RX Vector Tables* analyzer creates the entry points. Big-endian RX ELF files are imported as `RX:BE:32:RXv3` automatically. Raw images can use the *RX Raw Binary* loader.
- Producing `.mot` files with GNU binutils: use `objcopy -I elf32-rx-be-ns -O srec ...`. Without `-I elf32-rx-be-ns`, binutils converts the code to fetch order when reading the ELF, and the resulting `.mot` does not match the device (and does not disassemble with these languages).
- Ghidra has no supported hook for this kind of instruction fetch, so the extension installs its own language class at startup (`RxBigEndianLanguageInitializer`) using Ghidra internals; the 11.3.2 and 12.2 layouts are handled, and Ghidra 12.1.3 uses the 11.3.2 one. If that fails, an error is shown at startup, and the *RX Big-Endian Fetch Check* analyzer flags affected programs. Instructions restored from a saved program are also re-decoded from program memory through Ghidra internals (`PrototypeManager`); if that fails, "Bad Instruction Prototype" errors appear in the log when the program is reopened. Re-test the `RX:BE` languages after upgrading Ghidra, including saving, closing and reopening a program.
- All of this is Java in `lib/RX62T.jar`. Without the jar the `RX:BE` languages decode big-endian images incorrectly and nothing warns about it, since the fetch-check analyzer is in the jar too. The release zip has no jar (see [Install](#install)).
- Emulation (`EmulatorHelper`, `PcodeEmulator`, the Debugger's emulator): emulators decode each instruction without program memory, keeping only its own bytes, which is not enough for the word-swapped fetch. The `RX:BE` languages therefore name their own disassembler through the `customDisassemblerClass` language property (`RxWordSwappedDisassembler`, a public Ghidra extension point). It saves the stored 32-bit words each emulated instruction spans, and the instruction is decoded from those. This relies on Ghidra loading the class from the extension, which it does by default but not with `ghidra.extensions.classpath.restricted=true`.
- Ghidra 11.3.2 only: its native decompiler crashes on newlib's `_svfprintf_r` in a big-endian build ("Decompiler process died"). The same function decompiles in Ghidra 12.2 and in an equivalent little-endian image on 11.3.2. Instruction decoding is not affected.
- *Patch Instruction* writes the assembled bytes in instruction order; on `RX:BE` programs they have to be stored word-swapped instead, so patch bytes manually.

### Programs from earlier versions

Up to 0.4.0 this fork had its own language IDs, `rx62t:LE:32:default` and `rx62t:BE:32:default`.

- Programs saved with `rx62t:LE:32:default` open as `RX:LE:32:RXv2`. Ghidra asks to upgrade them. The register layout is the same, except that the 64-bit accumulator `ACC` is now `A0`.
- Programs saved with `rx62t:BE:32:default` cannot be translated. The old loader un-swapped code into fetch order in program memory, and the `RX:BE` languages expect memory as stored. Import those images again.
- The loader and analyzer were renamed from *RX62T Raw Binary* and *RX62T Platform Setup* to *RX Raw Binary* and *RX Platform Setup*. Headless scripts that pass `-loader` options by name need the new names.

## Raw images

The *RX Raw Binary* loader imports a raw RX flash image as one `flash` block at a chosen base address. Both byte orders are loaded verbatim. You need the image and its base address (the address its first byte is mapped to):

1. In *File → Import File*, pick the file, set *Format* to **RX Raw Binary** and pick a language.
2. Under *Options…*, set *Base address* to the image's base address (for example `0xFFF80000`). For a big-endian language it must be 4-byte aligned, because code is stored word-swapped per aligned word. *Add RX RAM and peripheral I/O blocks* is on by default (see below).
3. Run auto-analysis.

All four RX languages are offered. When the file starts with reset code that sets INTB or EXTB, the import dialog preselects RXv3 in the byte order that makes that code decode; otherwise no language is preselected.

The loader adds the entry point `reset`. It is read from the reset vector at `0xFFFFFFFC` if the image covers it and the vector points into the image. Otherwise it is the image base. The program's file bytes are the input file.

With *Add RX RAM and peripheral I/O blocks* on (headless: `-loader-rxMemoryMap true|false`), the loader also adds two uninitialized read/write blocks from the RX memory map, so references to RAM and I/O registers resolve:

| Block | Range | Notes |
|-------|-------|-------|
| `RAM` | `0x00000000`–`0x0007FFFF` | the on-chip RAM area; how much of it is populated varies by chip (see the memory map in the device's datasheet) |
| `PERIPH` | `0x00080000`–`0x000FFFFF` | peripheral I/O registers, marked volatile |

A block that would overlap the image (or any other existing block) is skipped whole, and the import log says so.

Ghidra turns its *Scalar Operand References* analyzer (which makes references from immediates such as `MOV.L #imm32,Rn`) off by default for a program whose minimum address is 0, and the `RAM` block makes it 0. So when the image itself is not at 0, the loader turns that analyzer on, as it would be without the blocks. Blocks added later, for example by a pre-script, do not change the default, because Ghidra picks the defaults when the program is opened for analysis.

The loader also turns on the *Decompiler Parameter ID* analyzer for the program (Ghidra enables it by default only for PE files), which gives better function signatures. Programs from other loaders (ELF, *Raw Binary*) are left as Ghidra sets them: enable it by hand in the auto-analysis options, or headless in a pre-script.

With *File → Add To Program*, the loader adds only the image: *Add RX RAM and peripheral I/O blocks* defaults to off there, and the program's analysis options (*Decompiler Parameter ID*, *Scalar Operand References*) are left unchanged.

## Analyzers

- *RX Big-Endian Fetch Check* (before format analysis, `RX:BE` programs): reports an error if the word-swapped instruction fetch is not active.
- *RX Vector Tables* (format analysis, on by default for non-ELF programs): when the program holds the reset vector at `0xFFFFFFFC`, creates functions for the fixed vector table (`0xFFFFFF80`–`0xFFFFFFFF`) and for the relocatable interrupt vector table that the reset code loads into INTB (`MVTC #imm,INTB` or `MOV.L #imm,Rn` … `MVTC Rn,INTB`), labelling the table `RX_relocatable_vectors`.
- *RX Platform Setup* (just after format analysis, all RX programs): described below.

The *RX Platform Setup* analyzer finds the reset entry from the reset vector, else the `reset` symbol, else the image base, and makes a function there. It reads INTB and EXTB from the reset code at that entry (word-swapped on the `RX:BE` languages, as the CPU fetches it), lays them down as labelled pointer arrays in whichever blocks hold them, and makes functions at their handlers. INTB is `pointer[256]`. EXTB is `pointer[31]` (ExtBase+00h to +78h), or `pointer[32]` at `0xFFFFFF80`, where the last slot is the reset vector. These arrays replace the single pointers that *RX Vector Tables* makes. Every INTB slot is labelled `int_vect_NNN` (vector number, NULL slots included) and every EXTB slot `exc_vect_NN`. EXTB slots 20, 21, 23, 24, 25 and 30 (and 31 at `0xFFFFFF80`) get the manual's name as an EOL comment, such as `Non-maskable interrupt`; a slot that already has an EOL comment keeps it, and a user's label stays primary.

For raw images (*RX Raw Binary* and *Raw Binary*) it also marks the other pointer runs, one `pointer` per slot and never as an array, so typing any entry later keeps its neighbours and their references. A pointer may target any initialized block. Runs that overlap code are skipped, and slots that already hold data are left alone. For a run in a **non-executable** block of at least 4 slots pointing into executable code, with at least 2 distinct targets, it makes functions at those targets (dispatch tables). One dword of any value may sit between two such slots, so tables of {handler, flag} entries count; two in a row end the run. A raw image imported as one block is executable everywhere, so it gets no such functions until the image is split into code and data blocks with correct execute flags, by hand in the Memory Map or in a pre-analysis script. Splitting blocks does not re-run the analyzer: after a split by hand, run *Analysis → One Shot → RX Platform Setup*.

## DWARF notes

- Set *Analysis > DWARF > Default Calling Convention* to `__fastcall` before analyzing (CC-RX and GCC). Otherwise Ghidra leaves functions without parameters at an `unknown` calling convention (decompiler warning "Unknown calling convention -- yet parameter storage is locked").
- CC-RX: local variables are not imported from the debug info: CC-RX's location lists for locals start after the function prologue, and Ghidra's DWARF importer only looks up locals at the function entry address. Function names, signatures, parameters, types and globals are imported.

## Install

### From the release zip

A release zip installs only into the Ghidra version in its name. For example, `ghidra_12.1.3_PUBLIC_<date>_RX62T.zip` is for Ghidra 12.1.3, native or Flatpak.

1. In Ghidra, open *File → Install Extensions*.
2. Click `+` and pick the zip.
3. Restart Ghidra.

If an older RX62T is listed, uninstall it and restart Ghidra first.

The release zip holds the language files and `ghidra_scripts/`, but not `lib/RX62T.jar`: none of the upstream projects states a licence. Without the jar, the `RX:LE` languages and the scripts work, but there is no loader and no analyzers, and the `RX:BE` languages decode big-endian images incorrectly. For big-endian work, use a local zip with the jar or install from source.

To build the zip yourself, run `tools/build_release.sh`. It writes the zip to `dist/`. It compiles the `.sla` files with the SLEIGH compiler of the Ghidra in `GHIDRA_INSTALL_DIR`. If that is unset, it uses the Flatpak (`GHIDRA_FLATPAK=org.ghidra_sre.Ghidra`).

### From a local zip with the jar

To get the Java parts while working only in the Ghidra GUI, build a zip that includes `lib/RX62T.jar`:

1. Clone this repository.
2. Run `tools/build_release.sh --with-jar` (prefix it with `GHIDRA_INSTALL_DIR=<ghidra install>` for a native Ghidra; without it, the Flatpak is used). It writes `dist/ghidra_<version>_PUBLIC_<date>_RX62T-local.zip`, built from the committed sources of `HEAD` or of the revision given after the flag.
3. In Ghidra, open *File → Install Extensions*, click `+` and pick the `-local` zip.
4. Restart Ghidra.

The `-local` zip is for your own machine only. Upstream states no licence, so do not publish or share it; the script prints a notice saying so.

### From source

To try changes from a checkout:

1. Install the zip once.
2. Start Ghidra, then quit it.
3. Run the install script:

```
GHIDRA_INSTALL_DIR=<ghidra install> tools/install_extension.sh    # native Ghidra
tools/install_extension.sh --flatpak                              # Flatpak Ghidra
```

The script replaces the installed extension's `data/languages` with the checkout's language files and compiles them. It copies the scripts from `ghidra_scripts/` into the extension's `ghidra_scripts/`, and builds `src/main/java` into the extension's `lib/RX62T.jar`. The jar is built locally only: it is not in the release zip and not in git (`lib/*.jar` is ignored). It uses these defaults:

- Native: `~/.config/ghidra/ghidra_<version>_PUBLIC/Extensions/RX62T`.
- Flatpak: `~/.var/app/<app id>/config/ghidra/ghidra_<version>_FLATPAK/Extensions/RX62T`.
- `GHIDRA_VERSION` defaults to `12.1.3`, and `EXT` overrides the extension directory.

The script first backs up the old `data/languages`, `lib/RX62T.jar` and `ghidra_scripts/` to `~/ghidra_extension_backups`, or to `BACKUP_ROOT` if set. If the jar build or a SLEIGH compile fails, it puts the backups back (a jar or scripts directory that did not exist before is removed again). It refuses to run while Ghidra is open. `tools/test_install.sh` tests it in scratch directories.

**Never keep backups under `Extensions/RX62T/data/`.** Ghidra loads every `.ldefs` file below `data/`. So a copy such as `data/languages.bak/rx62t.ldefs` defines the languages a second time, and the old definition can win. The log then shows `Language RX:LE:32:RXv2 previously defined`.

### With Gradle

Upstream's Gradle build is kept (this fork's own tests use the scripts above, not Gradle):

```
gradle clean buildExtension -PGHIDRA_INSTALL_DIR=<ghidra install>
```

It compiles every `data/languages/*.slaspec` with that Ghidra's SLEIGH compiler (`compileSleigh` task) and writes an extension zip, with the jar, to `dist/`. Ghidra only installs an extension built for its exact version, so build once per Ghidra version. Ghidra 11.3.2 cannot run Java scripts on JDK 25 (`osgi.ee=UNKNOWN` script errors), so run it on JDK 21.

## Scripts

Three scripts ship in `ghidra_scripts/` (Script Manager, category `RX`). All are self-contained and do not need the jar.

- `RxOrphanFunctions.java`: run after auto-analysis. Creates functions for disassembled code that analysis left outside any function (code reached only through tail jumps or pointer tables).
- `RxFixSignatures.java`: run after auto-analysis, once Decompiler Parameter ID has finished (the RX Raw Binary loader turns it on). Gives functions still on the `unknown` calling convention the cspec default and sets returns with no found value to `void`. User-defined signatures are left alone. It refuses programs whose processor is not `RX`.
- `RxUnlockSignatures.java`: run when `RxFixSignatures` ran before Decompiler Parameter ID had finished (mainly in the GUI), so functions were left with locked, parameterless signatures. It sets each function whose signature source is ANALYSIS and that has no parameters back to DEFAULT; user-defined and imported signatures are left alone. Then run *Analysis → One Shot → Decompiler Parameter ID*, and `RxFixSignatures` again. It refuses programs whose processor is not `RX`.

## Known gaps

- **Unreachable-block warnings in dispatcher-style functions.** Some functions test RAM bytes with chains of `CMP`/`BNE`. These can still give many "Removing unreachable block" warnings. No branches inside instructions are involved. The cause is not yet known.
- **Leftover `in_stack_*` parameters.** These remain mostly where data tables were disassembled as code. That is mainly a seeding problem in the analysed image. A calling-convention cause has not been ruled out.
- **Pointer-run detection is heuristic.** It runs only for raw-image imports (*RX Raw Binary* and *Raw Binary*); for other formats, such as ELF, the analyzer lays only the reset entry, the INTB/EXTB vector tables and their handlers. A run only marks its slots as pointers (one `pointer` per slot); it does not say where a table starts or ends, so the analyzer never types runs as arrays. The analyzer marks pointer runs before it disassembles the reset code and handlers, so a false-positive run over real code would stop disassembly at that point. For raw images based at 0, zeros and small integers look like pointers, so runs can be over-detected. The same happens in any image when an *initialized* block sits at address 0, such as RAM added through the Memory Map dialog with its default of initialized: tables of small integers then read as pointers into it and are marked one pointer per slot.
- **Ghidra internals.** The `RX:BE` languages depend on Ghidra internals (see [Big-endian data](#big-endian-data-mde--big-endian)); re-test them after every Ghidra upgrade.

## Testing

`test/run_tests.sh` compiles the SLEIGH specs into a private staging directory and runs every vector in `test/vectors/*.vec` headlessly under each language ID in `rx62t.ldefs`: the bytes are disassembled, the listing text checked, the instruction single-stepped in Ghidra's emulator and registers, flags and memory compared. For the `RX:BE` languages the harness stores each vector's code word-swapped, as a big-endian RX holds it, so the same vectors run under all four languages through the word-swapped fetch. It also checks the register layout and the calling conventions. The installed extension is not touched.

```
test/run_tests.sh                       # all vectors, all languages, then the loader suite
test/run_tests.sh test/vectors/minmax.vec
```

With `GHIDRA_INSTALL_DIR=<ghidra install>` it uses that installation's `support/sleigh` and `support/analyzeHeadless`; otherwise it uses the Flatpak (`GHIDRA_FLATPAK=org.ghidra_sre.Ghidra`, `GHIDRA_VERSION=12.1.3`), in which case `STAGE` (default `$HOME/rx-proc-test`) must be under `$HOME`. Only the files the script creates inside `STAGE` are removed. The vector format is documented at the top of `test/ghidra_scripts/RxVectorTest.java`. Semantics are checked against the RXv1 software manual (R01US0032EJ) and encodings against binutils `opcodes/rx-decode.opc`.

With no vector-file arguments, `test/run_tests.sh` also builds `lib/RX62T.jar` into the staged extension and runs the loader/analyzer suite (`test/ghidra_scripts/RxLoaderTest.java`) on synthetic images, among them a committed realistic big-endian image built in code (`src/test/java/rx62t/RealisticImage.java`), and then the `RX:BE` end-to-end checks (`test/ghidra_scripts/RxBigEndianTest.java`, shared with upstream): stored code decodes in both variants, the listing and p-code survive saving and reopening, auto-analysis finds the handlers, and `EmulatorHelper` and `PcodeEmulator` run the reset code. The final `RXTEST TOTAL` line covers all suites. For the loader suite, `test/run_tests.sh` also compiles `src/test/java` into `lib/RX62T-tests.jar` of the staged extension only; that jar is never installed or released. `test/run_java_tests.sh` runs the pure-Java tests of the scan helpers under `src/test/java` (no Ghidra headless run). Every test needs only a checkout and Ghidra: no other files or environment variables.

`tools/test_install.sh` tests the install script, and `tools/test_release.sh` tests `tools/build_release.sh`: the plain and `--with-jar` zips, a jar built from a given revision, a failed jar build, and a headless Ghidra run that loads the loader and the analyzer from the installed `-local` zip. Both work in scratch directories under `$HOME` only.
