#include "utils/Logger.hpp"

#include <nlohmann/json.hpp>

#include <cassert>
#include <iostream>
#include <sstream>
#include <string>

int main() {
  std::ostringstream captured;
  std::streambuf *original = std::clog.rdbuf(captured.rdbuf());
  nodo::utils::log(nodo::utils::LogLevel::ERROR, "rpc\"worker")
      << "bad\nrequest";
  const std::string line = captured.str();
  captured.str("");
  const std::string component = "a\xc3\xa7\xc3\xa3o";
  const std::string message = component + " \xe2\x82\xac \xf0\x9f\x8c\x8d\\\"\n";
  nodo::utils::log(nodo::utils::LogLevel::ERROR, component) << message;
  std::clog.rdbuf(original);

  const auto parsed = nlohmann::json::parse(captured.str());
  assert(parsed.at("component") == component);
  assert(parsed.at("message") == message);
  assert(line.find("\"level\":\"ERROR\"") != std::string::npos);
  assert(line.find("\"component\":\"rpc\\\"worker\"") !=
         std::string::npos);
  assert(line.find("\"message\":\"bad\\u000arequest\"") !=
         std::string::npos);
  assert(!line.empty() && line.back() == '\n');
  assert(nodo::utils::escapeLogField(std::string(1, '\xFF')) == "\\u00ff");
  for (const char *bytes : {"\x80", "\xc0\x80", "\xe0\x80\x80", "\xed\xa0\x80",
                            "\xf0\x80\x80\x80", "\xf4\x90\x80\x80", "\xe2\x82"}) {
    const auto escaped = nodo::utils::escapeLogField(bytes);
    assert(escaped.size() == std::string(bytes).size() * 6);
    assert(nlohmann::json::accept("\"" + escaped + "\""));
  }
  assert(nodo::utils::escapeLogField("\xe2" + component) == "\\u00e2" + component);
  return 0;
}
