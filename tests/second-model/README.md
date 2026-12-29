# A second model of the vault

The rules of the vault written a second time (`src/model.rs`), from `SPEC.md` and `INTERFACE.md` and not from the program's source. `src/sim.rs` sends the same
random instructions to the built program and to the model and compares every account. `tests/directed.rs` has what random steps cannot reach.
It comes from the same project as the program, so it is no outside review.

Build the program first (`program/build.sh`). Then, in this folder:

```sh
cargo test --release --locked
cargo run --release --locked -- ../../program/target/deploy/pq_guard.so 300 150 1      # runs, steps, first seed: no difference expected
cargo run --release --locked -- ../../program/target/deploy/pq_guard.so bugs 3000 150  # mistakes planted in the model: all have to be found. Minutes
```

`THREADS` sets the number of threads (3). All keys are test keys, made at run time.
