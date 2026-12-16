#include "../common/HashTestSupport.hpp"
#include "node/PersistentBlockStateSync.hpp"

#include <cassert>
#include <iostream>
#include <string>

using namespace nodo::node;

int main() {
    const std::int64_t now = 1700000300;
    const nodo::crypto::Hash256 genesisHash = nodo::test::testHash("genesis-hash");
    const nodo::crypto::Hash256 block1Hash = nodo::test::repeatedHash('1');
    const nodo::crypto::Hash256 stateRoot1 = nodo::test::repeatedHash('a');

    PersistentSyncCheckpoint checkpoint = PersistentSyncCheckpoint::genesis(
        nodo::test::testHash("genesis-hash"),
        nodo::test::testHash("state-root-0"),
        now
    );

    const auto checkpointBytes = PersistentBlockStateSyncCodec::encodeCheckpoint(checkpoint);
    const auto decodedCheckpoint = PersistentBlockStateSyncCodec::decodeCheckpoint(checkpointBytes);
    assert(decodedCheckpoint.finalizedBlockHash() == checkpoint.finalizedBlockHash());
    assert(!PersistentBlockStateSyncCodec::hashCheckpoint(checkpoint).isZero());

    PersistentBlockSyncItem item(
        1,
        block1Hash,
        genesisHash,
        "Block{index=1}",
        stateRoot1,
        now + 1,
        "FINALIZED_RECORD_1"
    );

    PersistentBlockSyncBatch batch(
        "node-b",
        1,
        1,
        {item},
        now + 2
    );

    const auto batchBytes = PersistentBlockStateSyncCodec::encodeBlockSyncBatch(batch);
    const auto decodedBatch = PersistentBlockStateSyncCodec::decodeBlockSyncBatch(batchBytes);
    assert(decodedBatch.isValid());
    assert(decodedBatch.fromHeight() == 1);
    assert(decodedBatch.items().front().blockHash() == block1Hash);
    assert(!PersistentBlockStateSyncCodec::hashBlockSyncBatch(batch).isZero());

    PersistentSnapshotSyncManifest manifest(
        "node-b",
        4096,
        nodo::test::testHash("block-4096"),
        nodo::test::testHash("state-root-4096"),
        nodo::test::testHash("snapshot-digest-4096"),
        now + 3
    );

    const auto manifestBytes = PersistentBlockStateSyncCodec::encodeSnapshotManifest(manifest);
    const auto decodedManifest = PersistentBlockStateSyncCodec::decodeSnapshotManifest(manifestBytes);
    assert(decodedManifest.isValid());
    assert(decodedManifest.snapshotHeight() == 4096);
    assert(!PersistentBlockStateSyncCodec::hashSnapshotManifest(manifest).isZero());

    std::cout << "persistent block/state sync codec tests passed\n";
    return 0;
}
