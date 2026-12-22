#include "protection/ProtectionStore.hpp"

#include "ProtectionLedgerTables.hpp"

#include "../ledger/PagedLedger.hpp"

namespace nodo::protection {
namespace {

constexpr nodo::ledger::StoreFormat kFormat{"protection", "NODOPMAN", "PROT/STORE-MANIFEST",
                                            0x50FE, "PROT/STORE-CHECKPOINT"};

// The admission gate seen as the committed state of a paged store.
class GateState final : public nodo::ledger::LedgerState {
public:
  explicit GateState(ProtectionEvidenceGate &gate) : m_gate(gate) {}
  std::vector<nodo::ledger::RowsBase *> tables() override { return m_gate.tables().all(); }
  void commit() override { m_gate.commit(); }
  void reload() override { m_gate.reload(); }
  Bytes32 root() override { return m_gate.tables().root(); }
  Bytes32 transcript() const override { return m_gate.transcript(); }
  std::optional<std::uint64_t> height() const override { return m_gate.lastHeight(); }

private:
  ProtectionEvidenceGate &m_gate;
};

} // namespace

struct ProtectionStore::Impl {
  ProtectionEvidenceGate gate;
  GateState state;
  nodo::ledger::PagedLedger pages;

  Impl(std::filesystem::path dir, GateContext ctx, const FinalizedChainView &view)
      : gate(ctx, view), state(gate),
        pages(std::move(dir), kFormat, ProtectionEvidenceGate::contextDigest(ctx), state) {
    gate.keepJournal(false);
  }
};

ProtectionStore::ProtectionStore(std::unique_ptr<Impl> impl) : m(std::move(impl)) {}
ProtectionStore::ProtectionStore(ProtectionStore &&) noexcept = default;
ProtectionStore &ProtectionStore::operator=(ProtectionStore &&) noexcept = default;
ProtectionStore::~ProtectionStore() = default;

ProtectionStore ProtectionStore::open(std::filesystem::path directory, GateContext context,
                                      const FinalizedChainView &chain) {
  auto impl = std::make_unique<Impl>(std::move(directory), std::move(context), chain);
  impl->pages.recover();
  return ProtectionStore(std::move(impl));
}

ProtectionStore ProtectionStore::restoreCheckpoint(std::filesystem::path directory,
                                                   GateContext context,
                                                   const FinalizedChainView &chain,
                                                   std::span<const std::uint8_t> checkpoint) {
  auto impl = std::make_unique<Impl>(std::move(directory), std::move(context), chain);
  impl->pages.restore(checkpoint, std::nullopt);
  return ProtectionStore(std::move(impl));
}

std::vector<Decision> ProtectionStore::applyHeight(std::uint64_t height,
                                                   const std::vector<Bytes> &records) {
  return applyBatch({{height, records}}).front();
}

std::vector<std::vector<Decision>> ProtectionStore::applyBatch(
    const std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> &heights) {
  m->pages.require();
  auto expected = m->gate.lastHeight();
  for (const auto &entry : heights) {
    if (expected && entry.first != *expected + 1) {
      throw std::invalid_argument("protection store heights are consecutive");
    }
    expected = entry.first;
  }
  std::vector<std::vector<Decision>> decisions;
  try {
    for (const auto &[height, records] : heights) {
      std::vector<Decision> codes;
      if (records.empty()) {
        m->gate.advance(height);
      }
      for (const Bytes &record : records) {
        codes.push_back(m->gate.apply(height, record));
      }
      decisions.push_back(std::move(codes));
    }
  } catch (...) {
    m->pages.block();
    throw;
  }
  m->pages.publish();
  return decisions;
}

void ProtectionStore::compact() { m->pages.compact(); }

Bytes ProtectionStore::exportCheckpoint() { return m->pages.exportCheckpoint(); }

std::optional<std::uint64_t> ProtectionStore::height() const { return m->gate.lastHeight(); }

Bytes32 ProtectionStore::root() {
  m->gate.commit();
  return m->gate.tables().root();
}

const Bytes32 &ProtectionStore::transcript() const { return m->gate.transcript(); }

const StoreStats &ProtectionStore::stats() const { return m->pages.stats(); }

bool ProtectionStore::blocked() const { return m->pages.blocked(); }

std::map<std::string, std::uint64_t> ProtectionStore::rowCounts() {
  return m->pages.rowCounts();
}

ProtectionEvidenceGate &ProtectionStore::gate() { return m->gate; }

} // namespace nodo::protection
