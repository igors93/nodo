#ifndef NODO_NODE_HTTP_REQUEST_PARSER_HPP
#define NODO_NODE_HTTP_REQUEST_PARSER_HPP

#include <cstddef>
#include <cstdint>
#include <string>

namespace nodo::node {

struct HttpRequest {
  std::string method;
  std::string target;
  std::string body;
  std::string upgrade;
  std::string websocketKey;
  std::size_t consumedBytes = 0; // request line through the end of the body
};

enum class HttpParseStatus {
  INCOMPLETE,
  COMPLETE,
  BAD_REQUEST,
  PAYLOAD_TOO_LARGE,
  HEADERS_TOO_LARGE,
  NOT_IMPLEMENTED
};

// The untrusted half of the RPC transport: it only looks at bytes, so it can be
// tested and fuzzed without a socket or a runtime.
class HttpRequestParser {
public:
  static constexpr std::size_t MAX_REQUEST_LEN = 65536;
  static constexpr std::size_t MAX_HEADER_LEN = 16384;

  // Frames one HTTP/1.x request from the bytes received so far. A body is
  // framed only by Content-Length; chunked transfer coding, duplicate
  // Content-Length headers, folded header lines and whitespace before a colon
  // are all refused, so the request cannot be read two different ways.
  static HttpParseStatus parse(const std::string &data, HttpRequest &out);

  // Reads ?after=N from an /events target; 0 when absent or malformed.
  static std::uint64_t afterSequenceFromTarget(const std::string &target);

  static bool equalsIgnoringCase(const std::string &value,
                                 const std::string &expected);
};

} // namespace nodo::node

#endif
