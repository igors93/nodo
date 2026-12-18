#include "../common/HashTestSupport.hpp"
#include "node/ChainSyncMessages.hpp"

#include <cassert>
#include <string>
#include <vector>

int main() {
    nodo::node::ChainStatusMessage status(
        "nodo-localnet",
        "nodo-localnet-1",
        "nodo/0.11",
        20,
        nodo::test::testHash("hash-tip"),
        19,
        nodo::test::testHash("hash-finalized")
    );

    assert(status.isValid());
    assert(status.peerIsAheadOf(10));
    assert(!status.peerIsAheadOf(20));

    nodo::node::BlockLocator locator(
        11,
        32,
        {nodo::test::testHash("hash-10"), nodo::test::testHash("hash-5"),
         nodo::test::testHash("hash-0")}
    );

    assert(locator.isValid());

    nodo::node::NetworkBlockSyncRequest request(
        "node-A",
        locator,
        1000
    );

    assert(request.isValid());
    assert(request.serialize().find("NetworkBlockSyncRequest") != std::string::npos);

    return 0;
}
