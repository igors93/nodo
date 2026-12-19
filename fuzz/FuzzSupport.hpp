#ifndef NODO_FUZZ_FUZZ_SUPPORT_HPP
#define NODO_FUZZ_FUZZ_SUPPORT_HPP

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <new>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

// Every fuzz target defines this libFuzzer entry point. The replay runner
// (ReplayMain.cpp) calls the same function without libFuzzer.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size);

namespace nodo::fuzz {

using Bytes = std::vector<unsigned char>;

// Installed by the corpus runner only. Record actual decoder calls, including
// rejected inputs, without calling another parser in the exception handler.
struct ReplayObserver {
  virtual void selected(unsigned selector, unsigned count) = 0;
  virtual void checked(const char *decoder, bool accepted) = 0;
protected:
  ReplayObserver() = default;
};
inline thread_local ReplayObserver *observer = nullptr;

inline void observed(const char *decoder, bool accepted = true) {
  if (observer) {
    observer->checked(decoder, accepted);
  }
}

// Aborts so that libFuzzer, and the replay runner, record the input.
[[noreturn]] inline void violation(const char *decoder, const char *rule) {
  std::fprintf(stderr, "NODO fuzz invariant violated: %s: %s\n", decoder, rule);
  std::fflush(stderr);
  std::abort();
}

inline void require(bool condition, const char *decoder, const char *rule) {
  if (!condition) {
    violation(decoder, rule);
  }
}

// Runs one decoder on untrusted input. Malformed input must be refused with a
// std::exception, reported here as nullopt. Running out of memory is not a
// refusal: it means an allocation was sized by the attacker. Any exception
// that is not a std::exception escapes and stops the fuzzer.
template <typename Decode>
auto decode(const char *decoder, Decode &&run)
    -> std::optional<std::decay_t<std::invoke_result_t<Decode>>> {
  try {
    auto result = std::forward<Decode>(run)();
    if constexpr (std::is_same_v<decltype(result), bool>) {
      observed(decoder, result);
    } else if constexpr (requires { result.has_value(); }) {
      observed(decoder, result.has_value());
    } else {
      observed(decoder);
    }
    return result;
  } catch (const std::bad_alloc &) {
    violation(decoder, "allocation sized by untrusted input");
  } catch (const std::exception &) {
    observed(decoder, false);
    return std::nullopt;
  }
}

// For canonical formats: an accepted input must re-encode to the same bytes.
// The encoder must never refuse a value its own decoder accepted.
template <typename Encoded, typename Decode, typename Encode>
auto canonical(const char *decoder, const Encoded &input, Decode &&run,
               Encode &&encode)
    -> std::optional<std::decay_t<std::invoke_result_t<Decode>>> {
  auto value = nodo::fuzz::decode(decoder, std::forward<Decode>(run));
  if (value.has_value()) {
    const auto encoded =
        nodo::fuzz::decode(decoder, [&] { return encode(*value); });
    require(encoded.has_value(), decoder, "accepted value cannot be encoded");
    require(*encoded == input, decoder, "accepted input is not canonical");
  }
  return value;
}

// The first byte of each input selects one decoder of the target, so a corpus
// entry keeps its meaning while it is mutated.
struct Selected {
  std::uint8_t selector = 0;
  const std::uint8_t *data = nullptr;
  std::size_t size = 0;

  Bytes bytes() const { return Bytes(data, data + size); }
  std::string text() const {
    return std::string(reinterpret_cast<const char *>(data), size);
  }
};

inline std::optional<Selected> select(const std::uint8_t *data,
                                      std::size_t size,
                                      std::uint8_t decoderCount) {
  if (size == 0) {
    return std::nullopt;
  }
  if (observer) {
    observer->selected(data[0] % decoderCount, decoderCount);
  }
  return Selected{static_cast<std::uint8_t>(data[0] % decoderCount), data + 1,
                  size - 1};
}

} // namespace nodo::fuzz

#endif
