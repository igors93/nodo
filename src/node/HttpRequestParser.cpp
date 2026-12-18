#include "node/HttpRequestParser.hpp"

#include <optional>
#include <utility>

namespace nodo::node {

namespace {

bool parseUint64Strict(const std::string &value, std::uint64_t &out) {
  if (value.empty()) {
    return false;
  }

  for (const char c : value) {
    if (c < '0' || c > '9') {
      return false;
    }
  }

  try {
    std::size_t parsedCharacters = 0;
    const unsigned long long parsed = std::stoull(value, &parsedCharacters);
    if (parsedCharacters != value.size()) {
      return false;
    }
    out = static_cast<std::uint64_t>(parsed);
    return true;
  } catch (...) {
    return false;
  }
}

std::string trimHttpWhitespace(const std::string &value) {
  std::size_t begin = 0;
  while (begin < value.size() &&
         (value[begin] == ' ' || value[begin] == '\t')) {
    ++begin;
  }
  std::size_t end = value.size();
  while (end > begin && (value[end - 1] == ' ' || value[end - 1] == '\t')) {
    --end;
  }
  return value.substr(begin, end - begin);
}

// RFC 9110 token characters, used for methods and header names.
bool isHttpToken(const std::string &value) {
  if (value.empty()) {
    return false;
  }
  for (const char c : value) {
    const bool alphanumeric = (c >= 'a' && c <= 'z') ||
                              (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    if (!alphanumeric && std::string("!#$%&'*+-.^_`|~").find(c) ==
                             std::string::npos) {
      return false;
    }
  }
  return true;
}

} // namespace

bool HttpRequestParser::equalsIgnoringCase(const std::string &value,
                                           const std::string &expected) {
  if (value.size() != expected.size()) {
    return false;
  }
  for (std::size_t index = 0; index < value.size(); ++index) {
    char left = value[index];
    char right = expected[index];
    if (left >= 'A' && left <= 'Z')
      left = static_cast<char>(left + ('a' - 'A'));
    if (right >= 'A' && right <= 'Z')
      right = static_cast<char>(right + ('a' - 'A'));
    if (left != right)
      return false;
  }
  return true;
}

HttpParseStatus HttpRequestParser::parse(const std::string &data, HttpRequest &out) {
  const std::size_t headerEnd = data.find("\r\n\r\n");
  if (headerEnd == std::string::npos) {
    return data.size() > MAX_HEADER_LEN
               ? HttpParseStatus::HEADERS_TOO_LARGE
               : HttpParseStatus::INCOMPLETE;
  }
  const std::size_t bodyStart = headerEnd + 4;
  if (bodyStart > MAX_HEADER_LEN) {
    return HttpParseStatus::HEADERS_TOO_LARGE;
  }

  HttpRequest request;
  const std::size_t requestLineEnd = data.find("\r\n");
  const std::string requestLine = data.substr(0, requestLineEnd);
  const std::size_t firstSpace = requestLine.find(' ');
  const std::size_t secondSpace = firstSpace == std::string::npos
                                      ? std::string::npos
                                      : requestLine.find(' ', firstSpace + 1);
  if (secondSpace == std::string::npos ||
      requestLine.find(' ', secondSpace + 1) != std::string::npos) {
    return HttpParseStatus::BAD_REQUEST;
  }
  request.method = requestLine.substr(0, firstSpace);
  request.target =
      requestLine.substr(firstSpace + 1, secondSpace - firstSpace - 1);
  const std::string version = requestLine.substr(secondSpace + 1);
  if (!isHttpToken(request.method) || request.target.empty() ||
      request.target.front() != '/' ||
      (version != "HTTP/1.0" && version != "HTTP/1.1")) {
    return HttpParseStatus::BAD_REQUEST;
  }
  for (const char c : request.target) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20 || byte >= 0x7f) {
      return HttpParseStatus::BAD_REQUEST;
    }
  }

  std::optional<std::uint64_t> contentLength;
  std::size_t cursor = requestLineEnd + 2;
  while (cursor < headerEnd) {
    const std::size_t lineEnd = data.find("\r\n", cursor);
    const std::string line = data.substr(cursor, lineEnd - cursor);
    cursor = lineEnd + 2;

    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) {
      return HttpParseStatus::BAD_REQUEST;
    }
    const std::string name = line.substr(0, colon);
    if (!isHttpToken(name)) {
      return HttpParseStatus::BAD_REQUEST;
    }
    const std::string value = trimHttpWhitespace(line.substr(colon + 1));

    if (equalsIgnoringCase(name, "content-length")) {
      std::uint64_t parsed = 0;
      if (contentLength.has_value() || !parseUint64Strict(value, parsed)) {
        return HttpParseStatus::BAD_REQUEST;
      }
      contentLength = parsed;
    } else if (equalsIgnoringCase(name, "transfer-encoding")) {
      return HttpParseStatus::NOT_IMPLEMENTED;
    } else if (equalsIgnoringCase(name, "upgrade")) {
      request.upgrade = value;
    } else if (equalsIgnoringCase(name, "sec-websocket-key")) {
      request.websocketKey = value;
    }
  }

  const std::uint64_t bodyLength = contentLength.value_or(0);
  if (bodyLength > MAX_REQUEST_LEN - bodyStart) {
    return HttpParseStatus::PAYLOAD_TOO_LARGE;
  }
  if (data.size() - bodyStart < bodyLength) {
    return HttpParseStatus::INCOMPLETE;
  }

  request.body = data.substr(bodyStart, static_cast<std::size_t>(bodyLength));
  request.consumedBytes = bodyStart + static_cast<std::size_t>(bodyLength);
  out = std::move(request);
  return HttpParseStatus::COMPLETE;
}

std::uint64_t
HttpRequestParser::afterSequenceFromTarget(const std::string &target) {
  std::uint64_t afterSequence = 0;
  const std::size_t query = target.find('?');
  if (query == std::string::npos) {
    return afterSequence;
  }
  const std::string q = target.substr(query + 1);
  const std::string marker = "after=";
  std::size_t pos = 0;
  while (pos < q.size()) {
    std::size_t end = q.find('&', pos);
    if (end == std::string::npos) {
      end = q.size();
    }
    if (q.compare(pos, marker.size(), marker) == 0) {
      (void)parseUint64Strict(
          q.substr(pos + marker.size(), end - (pos + marker.size())),
          afterSequence);
    }
    pos = end + 1;
  }
  return afterSequence;
}

} // namespace nodo::node
