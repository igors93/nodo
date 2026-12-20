#include "FuzzSupport.hpp"

#include "node/HttpRequestParser.hpp"
#include "node/JsonRpcServer.hpp"
#include "node/WebSocketFrameCodec.hpp"
#include "utils/JsonText.hpp"

#include <nlohmann/json.hpp>

#include <string>

namespace {

using namespace nodo;
using Json = nlohmann::json;

// Parses text that Nodo itself produced: it must always be valid JSON.
Json parseOwnJson(const char *producer, const std::string &text) {
  const auto json =
      fuzz::decode(producer, [&] { return Json::parse(text); });
  fuzz::require(json.has_value(), producer, "produced invalid JSON");
  return *json;
}

const node::JsonRpcDispatcher &dispatcher() {
  static const node::JsonRpcDispatcher instance = [] {
    // Handlers echo what they received, so untrusted text reaches a response.
    const auto echo = [](const std::string &value) {
      return utils::jsonString(value);
    };
    const auto empty = [] { return std::string("{}"); };
    node::JsonRpcDispatcher result;
    result.registerStandardMethods(
        [](std::uint64_t height) { return std::to_string(height); }, echo, echo,
        echo, echo, empty,
        [](const std::string &urgency, const std::string &tx) {
          return utils::jsonString(urgency + tx);
        },
        empty, empty);
    return result;
  }();
  return instance;
}

void checkRequest(const std::string &text) {
  const auto request = fuzz::decode("JsonRpcRequest::parse", [&] {
    return node::JsonRpcRequest::parse(text);
  });
  fuzz::require(request.has_value(), "JsonRpcRequest::parse",
                "malformed input must be reported, not thrown");
  if (request->isValid()) {
    const Json params = parseOwnJson("JsonRpcRequest::params", request->params);
    fuzz::require(params.is_object() || params.is_array(),
                  "JsonRpcRequest::parse", "params must be structured");
    // The normalized request must parse to the same request.
    const node::JsonRpcRequest again = node::JsonRpcRequest::parse(
        "{\"jsonrpc\":\"2.0\",\"method\":" + utils::jsonString(request->method) +
        ",\"params\":" + request->params + ",\"id\":" + request->idJson + "}");
    fuzz::require(again.isValid() && again.method == request->method &&
                      again.params == request->params &&
                      again.idJson == request->idJson,
                  "JsonRpcRequest::parse", "normalization is not stable");
  }
}

void checkDispatch(const std::string &text) {
  const auto response = fuzz::decode("JsonRpcDispatcher::dispatch", [&] {
    return dispatcher().dispatch(text);
  });
  fuzz::require(response.has_value(), "JsonRpcDispatcher::dispatch",
                "every request must get a response");
  const Json json =
      parseOwnJson("JsonRpcResponse::serialize", response->serialize());
  fuzz::require(json.is_object() && json.size() == 3 && json.contains("id") &&
                    json.value("jsonrpc", "") == "2.0" &&
                    json.contains("result") != json.contains("error"),
                "JsonRpcResponse::serialize",
                "the response is not JSON-RPC 2.0");
}

void checkHttp(const std::string &data) {
  constexpr const char *kName = "HttpRequestParser::parse";
  using Status = node::HttpParseStatus;
  node::HttpRequest request;
  const auto status = fuzz::decode(
      kName, [&] { return node::HttpRequestParser::parse(data, request); });
  fuzz::require(status.has_value(), kName, "malformed input must not throw");
  if (*status != Status::COMPLETE) {
    return;
  }
  fuzz::require(request.consumedBytes <= data.size() &&
                    request.consumedBytes <=
                        node::HttpRequestParser::MAX_REQUEST_LEN,
                kName, "the request extends past its limits");
  // A request cannot be read two ways: its exact bytes give the same request
  // and any shorter prefix is incomplete.
  node::HttpRequest exact;
  fuzz::require(node::HttpRequestParser::parse(
                    data.substr(0, request.consumedBytes), exact) ==
                        Status::COMPLETE &&
                    exact.body == request.body &&
                    exact.target == request.target &&
                    exact.method == request.method,
                kName, "later bytes changed the request");
  node::HttpRequest shorter;
  fuzz::require(node::HttpRequestParser::parse(
                    data.substr(0, request.consumedBytes - 1), shorter) ==
                    Status::INCOMPLETE,
                kName, "a truncated request was complete");
  (void)node::HttpRequestParser::afterSequenceFromTarget(request.target);
}

void checkWebSocket(const std::string &data) {
  constexpr const char *kName = "WebSocketFrameCodec::decodeClientFrame";
  const auto frame = fuzz::decode(kName, [&] {
    return node::WebSocketFrameCodec::decodeClientFrame(data);
  });
  fuzz::require(frame.has_value(), kName, "malformed input must not throw");
  if (!frame->has_value()) {
    return;
  }
  const std::size_t consumed = (*frame)->consumedBytes;
  fuzz::require(consumed >= 2 && consumed <= data.size() &&
                    (*frame)->payload.size() < consumed,
                kName, "the frame extends past its input");
  fuzz::require(!node::WebSocketFrameCodec::decodeClientFrame(
                     data.substr(0, consumed - 1))
                     .has_value(),
                kName, "a truncated frame was accepted");
}

} // namespace

// Everything between the RPC socket and a handler: HTTP framing, WebSocket
// frames, JSON-RPC requests and the JSON they are answered with.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 6);
  if (!input.has_value()) {
    return 0;
  }
  const std::string text = input->text();
  switch (input->selector) {
  case 0:
    checkRequest(text);
    break;
  case 1:
    checkDispatch(text);
    break;
  case 2:
    fuzz::require(fuzz::decode("JsonRpcDispatcher::extractParam",
                               [&] {
                                 return node::JsonRpcDispatcher::extractParam(
                                     text, "height");
                               })
                      .has_value(),
                  "JsonRpcDispatcher::extractParam",
                  "malformed params must not throw");
    break;
  case 3:
    checkHttp(text);
    break;
  case 4:
    checkWebSocket(text);
    break;
  default:
    (void)parseOwnJson("utils::jsonString", utils::jsonString(text));
    break;
  }
  return 0;
}
