#include "../common/TestFramework.hpp"

#include "node/HttpRequestParser.hpp"

#include <iostream>
#include <string>

namespace {

using nodo::node::HttpParseStatus;
using nodo::node::HttpRequest;
using nodo::node::HttpRequestParser;
using nodo::test::require;

HttpParseStatus statusOf(const std::string &data) {
  HttpRequest request;
  return HttpRequestParser::parse(data, request);
}

void testCompleteRequestLeavesLaterBytes() {
  const std::string request =
      "POST /rpc HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n{}";
  HttpRequest parsed;
  require(HttpRequestParser::parse(request + "GET / HTTP/1.1\r\n", parsed) ==
              HttpParseStatus::COMPLETE,
          "a complete request must parse");
  require(parsed.method == "POST" && parsed.target == "/rpc" &&
              parsed.body == "{}" && parsed.consumedBytes == request.size(),
          "the request must end at its Content-Length");
  for (std::size_t size = 0; size < request.size(); ++size) {
    require(statusOf(request.substr(0, size)) == HttpParseStatus::INCOMPLETE,
            "every shorter prefix must be incomplete");
  }
}

void testAmbiguousFramingIsRefused() {
  const auto post = [](const std::string &headers) {
    return "POST / HTTP/1.1\r\n" + headers + "\r\n\r\n";
  };
  require(statusOf(post("Content-Length: 0\r\nContent-Length: 0")) ==
              HttpParseStatus::BAD_REQUEST,
          "duplicate Content-Length");
  require(statusOf(post("Transfer-Encoding: chunked")) ==
              HttpParseStatus::NOT_IMPLEMENTED,
          "chunked transfer coding");
  for (const char *header :
       {"Content-Length : 0", " folded: 1", "no-colon", "Content-Length: -1",
        "Content-Length: 99999999999999999999"}) {
    require(statusOf(post(header)) == HttpParseStatus::BAD_REQUEST, header);
  }
  for (const char *line : {"GET / HTTP/2.0", "GET  / HTTP/1.1", "GET a HTTP/1.1",
                           "G(T / HTTP/1.1", "GET /\x7f HTTP/1.1", "GET /"}) {
    require(statusOf(std::string(line) + "\r\n\r\n") ==
                HttpParseStatus::BAD_REQUEST,
            line);
  }
}

void testSizesAreBounded() {
  require(statusOf("POST / HTTP/1.1\r\nContent-Length: 65536\r\n\r\n") ==
              HttpParseStatus::PAYLOAD_TOO_LARGE,
          "a body over the request limit");
  require(statusOf(std::string(HttpRequestParser::MAX_HEADER_LEN + 1, 'a')) ==
              HttpParseStatus::HEADERS_TOO_LARGE,
          "endless headers");
}

void testEventSequence() {
  require(HttpRequestParser::afterSequenceFromTarget("/events?x=1&after=42") ==
              42,
          "after=N");
  require(HttpRequestParser::afterSequenceFromTarget("/events") == 0 &&
              HttpRequestParser::afterSequenceFromTarget("/events?after=-1") ==
                  0,
          "an absent or malformed sequence is zero");
}

} // namespace

int main() {
  testCompleteRequestLeavesLaterBytes();
  testAmbiguousFramingIsRefused();
  testSizesAreBounded();
  testEventSequence();
  std::cout << "HTTP request parser tests passed\n";
  return 0;
}
