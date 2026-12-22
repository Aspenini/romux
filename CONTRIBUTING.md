# Contributing to Romux

## Ground rules

- **Write your own format code.** Do not copy, fork or transplant format-handling code from
  other projects. Public documentation and other projects' observable behavior can tell you
  what a format looks like. The implementation has to be written independently. If you
  discover something unusual about a format, record where it came from in
  `docs/formats/<platform>.md`.
- **No external ROM tools.** Nothing may install, link, shell out to or vendor NSC_Builder,
  hactool, chdman, Dolphin, ffmpeg, Python scripts or similar.
- **No proprietary material.** Never commit keys, certificates, tickets, firmware, retail
  images or copyrighted assets. Build test fixtures in-process (see
  `tests/integration/fixtures.rs`) or from material you created yourself. Synthetic keys in
  tests must be obviously fake, for example `[0x11; 32]`.
- **Be honest about capabilities.** A new operation is `supported` only when fixtures cover
  every claimed variant. Use `conditional` only when there is a deterministic condition
  detector and a tested error path. Claiming that an unsupported patch, installability or
  authenticity works is a functional bug.

## Adding a format

1. Write the binary layout and validation rules into `docs/formats/<platform>.md` first.
2. Implement a parser that uses checked `u64` arithmetic, bounded allocation and strict
   validation. A parser must never panic on malformed input.
3. Declare the format in the backend's `descriptors()`. Declare conversions as
   `ConversionEdge`s with their guarantees.
4. Give every conversion an entry in the `edges!` table of `tests/safety/edges.rs`. It is
   then held to the rules below. A conversion without an entry fails the suite.
5. Add tests: synthetic fixtures, a round trip where writing is supported, negative cases,
   and a fuzz target in `fuzz/fuzz_targets`.
6. Regenerate the capability matrix:
   `ROMUX_UPDATE_DOCS=1 cargo test -p romux --all-features --test integration`.

## Checks before a pull request

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

Rust code must not use `unsafe` (`unsafe_code = "forbid"` is set workspace-wide). Every
third-party dependency is reviewed for license compatibility (MIT/Apache-2.0) and for its
use of `unsafe`.

## The safety suite

Romux handles files that people may not be able to replace, so `tests/safety` checks every
writer against the same rules: planning writes nothing; inputs keep every byte; only the
reported files appear; the output is recognized and verifies; thread count changes nothing;
lossless conversions restore the input exactly; existing files are refused without
`--overwrite`; cancelling at any point leaves the folder as it was; and no flag or spelling
of a path lets an output land on an input. Never relax a rule to make a format pass.

Three tests are too slow or too special for every run:

```sh
# Restores full-size discs; needs about 15 GB of free space
cargo test --release --all-features --test safety -- --ignored wbfs
# Lengths over 4 GiB on 32 bits
cargo test --all-features --target i686-unknown-linux-gnu --lib --test integration --test safety
# Do the tests notice when the safety code is broken? (cargo install cargo-mutants)
cargo mutants --all-features -f src/output.rs -f src/path.rs -f src/copy.rs -f src/plan.rs
```

## The web version

`web/` is a static page that runs the CLI, compiled for `wasm32-wasip1`, in a worker. All
format logic stays in Rust; the JavaScript provides files and draws results. There are no
npm dependencies.

```sh
rustup target add wasm32-wasip1
node web/build.mjs                 # writes target/site; serve it with any static server
```

Its tests require every conversion to produce the same bytes as the native build:

```sh
cargo build --release -p romux-cli
ROMUX_FIXTURES=$PWD/target/web-fixtures cargo test --all-features --test safety -- --ignored export_fixtures
node --test web/tests/*.test.mjs   # Node 24, and Python 3 to check ZIP files
```

`export_fixtures` needs `target/web-fixtures` not to exist yet. A push to `master` publishes
the site. Nothing is tested on GitHub, so run the checks before pushing.

## License

Contributions are dual-licensed under MIT and Apache-2.0.
