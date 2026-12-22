# Bounded history benchmark

The [benchmark](../../tools/BoundedHistoryBenchmark.cpp) measures how much
process memory the node uses to store and reopen a growing block history
when the write batch and read caches have fixed sizes. It writes to a new
private temporary directory and accepts no data directory argument.

## Running the benchmark

Use a configured CMake build. Allow at least 4 GiB of free temporary space
per concurrent run, including room for index resizing. Run each variant as
a separate process so the operating system resets the memory high-water mark.

```sh
cmake --build "$BUILD" --target nodo_bounded_history_benchmark
"$BUILD/nodo_bounded_history_benchmark" 1000000
"$BUILD/nodo_bounded_history_benchmark" --checkpoint 1000000
```

The default run starts at genesis and appends the requested number of
blocks. The second run starts a private localnet via the CLI, submits eight
transfers and finalizes eight blocks. It pins that producer's checkpoint ID
and [installs the snapshot](../../src/node/AuthenticatedReplayBase.cpp)
in a second local directory. Every reopening reads the pinned checkpoint,
header and snapshot from disk and verifies the proof again.

The measured suffix has its own directory, separate from the published
producer and checkpoint. In the second run its first body is at height 9.
The checkpoint header resolves the parent hash, and both the genesis body
and the checkpoint body must be absent from the suffix. Each fixture body
carries one distinct ledger record and links to the preceding hash. The
benchmark constructs the next batch from the last hash without retaining
an array of previous hashes.

## Measurement and checks

- Each batch writes up to 256 bodies through
  [PersistentChainStore](../../src/storage/PersistentChainStore.cpp).
  The bulk loader synchronizes the files at each milestone and closes the
  store before opening fresh handles.
- The clean store must open in fewer than 64 reads of its own tables.
  [Blockchain](../../src/core/Blockchain.cpp) must recover the expected
  height range and tip. At each milestone 65 samples span the whole available
  range. They check parent links, height, block hash and record ID lookups
  and force cache eviction.
- The reader permits eight cached bodies, sixteen cached hashes and three
  pinned bodies. The uncommitted overlay must remain empty.
- The CSV reports process peak resident bytes through Windows
  `PeakWorkingSetSize` or POSIX `ru_maxrss`, measured since process start.
  A regression guard rejects growth above 16 MiB after the 10,000-block
  sample. This local measurement budget is independent of consensus.
  File sizes count logical bytes in the measured store. Opening time
  includes proof verification when the checkpoint option is enabled.
  Filesystem caches can affect timings.

## Observed Windows results

The [raw CSV](bounded-history-windows.csv) includes all 24 measurements.
Filter on the base height to select a run. Subtract the base height from
the observed height to obtain the number of appended blocks. The genesis
store includes one additional body at height zero.

Both runs used the CMake Debug target on Windows x64 with GCC 16.2.0.
The machine also ran integration workloads. The times describe these
runs and should not be compared as throughput measurements.

| Blocks appended | Genesis peak bytes | Genesis store bytes | Checkpoint peak bytes | Checkpoint store bytes |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 10,792,960 | 1,050,060 | 15,761,408 | 1,049,600 |
| 10,000 | 10,932,224 | 12,261,036 | 15,785,984 | 12,260,576 |
| 100,000 | 10,952,704 | 107,921,260 | 15,785,984 | 107,920,800 |
| 500,000 | 10,977,280 | 480,882,028 | 15,806,464 | 480,881,568 |
| 1,000,000 | 10,981,376 | 961,763,052 | 15,806,464 | 961,762,592 |

The final heights were 1,000,000 and 1,000,008 after 157.05 and 214.237
seconds respectively. Each run completed twelve clean reopenings with
27 store opening reads each. Every milestone reported eight cached bodies,
sixteen hashes and eleven total resident bodies in the reader. After
10,000 blocks the process peak increased by 48 KiB in the genesis run
and by 20 KiB in the checkpoint run.

## Repeating the checkpoint recovery check

For the 3.17 review, both processes ran concurrently on Windows x64 with
GCC 16.2.0, CMake Release and `-O1 -DNDEBUG`. The Windows checkpoint run
also exercises cleanup of page paths longer than 260 characters. The
benchmark uses an extended path for removing its private tree and ordinary
paths for the node. Check both the exit status and removal of the private
directory. The last CSV row precedes cleanup.

The [24 measurements](bounded-history-windows-317.csv) include twelve
reopenings per run. All reported 27 opening reads, 11 resident bodies and
16 cached hashes. Both processes exited successfully and removed their
temporary stores. Growth is the change in peak process memory between
10,000 and 1,000,000 appended bodies.

| Starting height | Final height | Peak bytes | Growth | Store bytes |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 1,000,000 | 10,022,912 | 64 KiB | 961,763,052 |
| 8 | 1,000,008 | 15,351,808 | 16 KiB | 961,762,592 |

## Scope

This is a storage and indexing workload. Its million linked bodies exercise
the canonical block codec and both on-disk lookup indexes. They do not
constitute a million rounds of consensus, a full ledger execution benchmark
or an archival availability proof. The store keeps the measured bodies
throughout the run, so its disk use grows with the number of entries.
Only the private benchmark directory is discarded at exit. Physical
retention remains subject to the [ADR 0014 gates](../spec/adr-0014-bounded-storage-and-proof-of-archival.md#physical-retention).
