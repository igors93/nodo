#include "ProtectionVectorSupport.hpp"

#include "storage/AtomicFile.hpp"

#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using namespace nodo::test::protection;
using nodo::protection::CodecError;
using nodo::protection::Decision;
using nodo::protection::ProtectionEvidenceCodec;
using nodo::protection::ProtectionEvidenceGate;
using nodo::storage::AtomicFile;
using nodo::test::require;

struct Step {
  std::uint64_t height = 0;
  Bytes bytes;
  std::string expected;
};

std::vector<Step> steps(const Json &scenario) {
  std::vector<Step> out;
  for (const auto &step : scenario.at("steps")) {
    out.push_back({step.at("height").get<std::uint64_t>(), hexBytes(step.at("hex")),
                   step.at("expect").get<std::string>()});
  }
  return out;
}

std::string text(const Bytes &bytes) { return std::string(bytes.begin(), bytes.end()); }

Bytes bytesOf(const std::string &value) { return Bytes(value.begin(), value.end()); }

template <typename Function> bool refused(Function &&function) {
  try {
    function();
  } catch (const CodecError &) {
    return true;
  }
  return false;
}

// Re-seals a modified snapshot body with a valid checksum, so the test
// reaches the structural and replay checks behind the checksum.
Bytes reseal(Bytes body) {
  body.resize(body.size() - 32);
  const auto checksum = crypto::taggedHash("PROT/GATE-SNAPSHOT", body);
  body.insert(body.end(), checksum.bytes().begin(), checksum.bytes().end());
  return body;
}

// A restart after every record, through a durable file, reproduces every
// decision, the transcript and the final snapshot of an uninterrupted run.
void testRestartAfterEveryRecord(const Json &all, const std::filesystem::path &root) {
  for (const auto &scenario : all.at("scenarios")) {
    const std::string name = scenario.at("name").get<std::string>();
    const SyntheticChain chain(scenario.at("context"));
    const auto list = steps(scenario);
    ProtectionEvidenceGate reference(context(scenario.at("context")), chain);
    for (const Step &step : list) {
      (void)reference.apply(step.height, step.bytes);
    }
    const Bytes finalSnapshot = reference.snapshot();
    // Long scenarios restart at every 25th record to bound the replay cost.
    const std::size_t stride = list.size() > 200 ? 25 : 1;
    const auto file = root / (name + ".snapshot");
    ProtectionEvidenceGate empty(context(scenario.at("context")), chain);
    AtomicFile::writeTextFile(file, text(empty.snapshot()));
    for (std::size_t index = 0; index < list.size(); index += stride) {
      auto gate = ProtectionEvidenceGate::restore(
          context(scenario.at("context")), chain, bytesOf(AtomicFile::readTextFile(file)));
      const std::size_t end = std::min(list.size(), index + stride);
      for (std::size_t at = index; at < end; ++at) {
        const Decision code = gate.apply(list[at].height, list[at].bytes);
        require(std::string(nodo::protection::decisionName(code)) == list[at].expected,
                name + " restart changed decision " + std::to_string(at));
      }
      AtomicFile::writeTextFile(file, text(gate.snapshot()));
    }
    const auto restored = ProtectionEvidenceGate::restore(
        context(scenario.at("context")), chain, bytesOf(AtomicFile::readTextFile(file)));
    require(restored.snapshot() == finalSnapshot, name + " snapshot differs after restarts");
    require(restored.transcript() == hash(scenario.at("transcript")),
            name + " transcript differs after restarts");
    require(restored.acceptedCount() == reference.acceptedCount(), name + " accepted count");
  }
}

// After a restart no accepted record is accepted again and none changes the
// accepted state. A retained record is a duplicate; one whose row the 3.21
// retention rules already retired is refused by its own window or anchor.
// Two independent runs are byte-identical.
void testIdempotentReplayAndDeterminism(const Json &all) {
  for (const auto &scenario : all.at("scenarios")) {
    const std::string name = scenario.at("name").get<std::string>();
    const SyntheticChain chain(scenario.at("context"));
    const auto list = steps(scenario);
    ProtectionEvidenceGate first(context(scenario.at("context")), chain);
    ProtectionEvidenceGate second(context(scenario.at("context")), chain);
    for (const Step &step : list) {
      require(first.apply(step.height, step.bytes) == second.apply(step.height, step.bytes),
              name + " runs disagree");
    }
    require(first.snapshot() == second.snapshot(), name + " runs are not byte-identical");
    auto gate = ProtectionEvidenceGate::restore(context(scenario.at("context")), chain,
                                                first.snapshot());
    const std::size_t accepted = gate.acceptedCount();
    const std::uint64_t last = list.back().height;
    const Bytes before = gate.snapshot();
    for (const Step &step : list) {
      if (step.expected == "ACCEPTED") {
        // A record creating a new obligation under a superseded rule is
        // refused as INACTIVE before the duplicate check.
        const Decision code = gate.apply(last, step.bytes);
        require(code != Decision::ACCEPTED,
                name + " replay after restart was accepted again, kind " +
                    std::to_string(step.bytes.size() > 7 ? step.bytes[7] : 0));
      }
    }
    require(gate.acceptedCount() == accepted, name + " replay changed the accepted state");
    const Bytes afterReplay = gate.snapshot();
    // Only the transcript, 32 bytes after the prefix and context digest, moves.
    require(Bytes(before.begin() + 72, before.end() - 32) ==
                Bytes(afterReplay.begin() + 72, afterReplay.end() - 32),
            name + " replay changed the journal");
  }
}

// Corrupted, truncated, foreign, reordered and noncanonical snapshots fail.
void testRejectedSnapshots(const Json &all) {
  const auto &scenario = all.at("scenarios").at(1);
  const SyntheticChain chain(scenario.at("context"));
  ProtectionEvidenceGate gate(context(scenario.at("context")), chain);
  for (const Step &step : steps(scenario)) {
    (void)gate.apply(step.height, step.bytes);
  }
  const Bytes snapshot = gate.snapshot();
  const auto restore = [&](const Bytes &bytes) {
    return refused([&] {
      (void)ProtectionEvidenceGate::restore(context(scenario.at("context")), chain, bytes);
    });
  };
  require(!restore(snapshot), "a valid snapshot was refused");
  std::mt19937 random(214);
  for (int trial = 0; trial < 64; ++trial) {
    Bytes damaged = snapshot;
    damaged[random() % damaged.size()] ^= static_cast<std::uint8_t>(1U << (random() % 8));
    require(restore(damaged), "a damaged snapshot was accepted");
  }
  for (const std::size_t cut : {std::size_t{0}, std::size_t{40}, snapshot.size() - 1}) {
    require(restore(Bytes(snapshot.begin(), snapshot.begin() + static_cast<std::ptrdiff_t>(cut))),
            "a truncated snapshot was accepted");
  }
  Bytes trailing(snapshot.begin(), snapshot.end() - 32);
  trailing.push_back(0);
  trailing.resize(trailing.size() + 32);
  require(restore(reseal(trailing)), "trailing bytes were accepted");
  auto foreign = context(scenario.at("context"));
  foreign.chainId = "another-chain";
  require(refused([&] { (void)ProtectionEvidenceGate::restore(foreign, chain, snapshot); }),
          "a snapshot of another context was accepted");
  auto rules = context(scenario.at("context"));
  rules.rules.front().target += 1;
  require(refused([&] { (void)ProtectionEvidenceGate::restore(rules, chain, snapshot); }),
          "a snapshot of other rules was accepted");
  // Swap the first two journal entries, which enroll before requesting.
  const std::size_t header = 8 + 32 + 32 + 1 + 8 + 4;
  const auto entry = [&](std::size_t at) {
    std::uint32_t size = 0;
    for (std::size_t index = 0; index < 4; ++index) {
      size = (size << 8) | snapshot[at + 8 + index];
    }
    return Bytes(snapshot.begin() + static_cast<std::ptrdiff_t>(at),
                 snapshot.begin() + static_cast<std::ptrdiff_t>(at + 12 + size));
  };
  const Bytes firstEntry = entry(header);
  const Bytes secondEntry = entry(header + firstEntry.size());
  Bytes swapped(snapshot.begin(), snapshot.begin() + static_cast<std::ptrdiff_t>(header));
  swapped.insert(swapped.end(), secondEntry.begin(), secondEntry.end());
  swapped.insert(swapped.end(), firstEntry.begin(), firstEntry.end());
  swapped.insert(swapped.end(),
                 snapshot.begin() +
                     static_cast<std::ptrdiff_t>(header + firstEntry.size() + secondEntry.size()),
                 snapshot.end());
  require(restore(reseal(swapped)), "a reordered journal was accepted");
  // Dropping an entry makes later records unacceptable or the count wrong.
  Bytes dropped(snapshot.begin(), snapshot.begin() + static_cast<std::ptrdiff_t>(header));
  dropped.insert(dropped.end(),
                 snapshot.begin() + static_cast<std::ptrdiff_t>(header + firstEntry.size()),
                 snapshot.end());
  require(restore(reseal(dropped)), "a journal without its first entry was accepted");
  Bytes otherFormat = snapshot;
  otherFormat[7] = 2;
  require(restore(reseal(otherFormat)), "an unknown snapshot format was accepted");
}

std::string g_failStep;

// An interrupted write at any step leaves the previous durable snapshot.
void testInterruptedWrites(const Json &all, const std::filesystem::path &root) {
  const auto &scenario = all.at("scenarios").at(2);
  const SyntheticChain chain(scenario.at("context"));
  const auto list = steps(scenario);
  ProtectionEvidenceGate gate(context(scenario.at("context")), chain);
  (void)gate.apply(list[0].height, list[0].bytes);
  const auto file = root / "interrupted.snapshot";
  const Bytes before = gate.snapshot();
  AtomicFile::writeTextFile(file, text(before));
  for (std::size_t index = 1; index < list.size(); ++index) {
    (void)gate.apply(list[index].height, list[index].bytes);
  }
  const Bytes after = gate.snapshot();
  for (const char *step : {"atomic.write", "atomic.sync", "atomic.rename"}) {
    AtomicFile::writeTextFile(file, text(before));
    g_failStep = step;
    AtomicFile::setFaultHookForTesting([](std::string_view current, const std::filesystem::path &) {
      if (current == g_failStep) {
        throw std::runtime_error("injected interruption");
      }
    });
    bool interrupted = false;
    try {
      AtomicFile::writeTextFile(file, text(after));
    } catch (const std::runtime_error &) {
      interrupted = true;
    }
    AtomicFile::setFaultHookForTesting(nullptr);
    require(interrupted, std::string("no interruption at ") + step);
    const Bytes durable = bytesOf(AtomicFile::readTextFile(file));
    require(durable == before || durable == after,
            std::string("a partial snapshot became durable at ") + step);
    const auto restored =
        ProtectionEvidenceGate::restore(context(scenario.at("context")), chain, durable);
    require(restored.snapshot() == durable, std::string("restore changed the snapshot at ") + step);
  }
  AtomicFile::writeTextFile(file, text(after));
  require(ProtectionEvidenceGate::restore(context(scenario.at("context")), chain,
                                          bytesOf(AtomicFile::readTextFile(file)))
                  .transcript() == hash(scenario.at("transcript")),
          "completed write lost the transcript");
}

// A mutated record is either refused or decodes to exactly its own bytes.
void testMutatedRecordsStayCanonical(const Json &all) {
  std::mt19937 random(2014);
  std::size_t accepted = 0;
  for (const auto &vector : all.at("codec")) {
    if (!vector.at("valid").get<bool>()) {
      continue;
    }
    const Bytes original = hexBytes(vector.at("hex"));
    for (int trial = 0; trial < 200; ++trial) {
      Bytes mutated = original;
      const auto at = random() % mutated.size();
      switch (random() % 3) {
      case 0:
        mutated[at] ^= static_cast<std::uint8_t>(1U << (random() % 8));
        break;
      case 1:
        mutated.resize(at);
        break;
      default:
        mutated.insert(mutated.begin() + static_cast<std::ptrdiff_t>(at),
                       static_cast<std::uint8_t>(random()));
        break;
      }
      try {
        const auto decoded = ProtectionEvidenceCodec::decode(mutated);
        require(ProtectionEvidenceCodec::encode(decoded.record) == mutated,
                "an accepted mutation is not canonical");
        ++accepted;
      } catch (const CodecError &) {
      }
    }
  }
  require(accepted > 0, "no mutation exercised a decodable variant");
}

} // namespace

int main() {
  try {
    const Json all = vectors();
    const auto root = std::filesystem::temp_directory_path() / "nodo-protection-persistence";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    testRestartAfterEveryRecord(all, root);
    testIdempotentReplayAndDeterminism(all);
    testRejectedSnapshots(all);
    testInterruptedWrites(all, root);
    testMutatedRecordsStayCanonical(all);
    std::filesystem::remove_all(root);
    std::cout << "Protection evidence persistence tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Protection evidence persistence tests failed: " << error.what() << "\n";
    return 1;
  }
}
