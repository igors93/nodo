#ifndef NODO_P2P_AUTHENTICATED_SESSION_TRANSPORT_HPP
#define NODO_P2P_AUTHENTICATED_SESSION_TRANSPORT_HPP

#include "p2p/AuthenticatedConnectionTransport.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nodo::p2p {

// Session secrets are borrowed as string_view from the caller's secure
// memory; implementations must not keep a copy of them (roadmap 2.9).
class AuthenticatedSessionTransport {
public:
  virtual ~AuthenticatedSessionTransport() = default;

  virtual bool stageOutboundSession(const std::string &localNodeId,
                                    const std::string &remoteNodeId,
                                    std::string_view sharedSecret,
                                    std::int64_t now,
                                    TransportConnectionId connectionId = 0) = 0;

  virtual bool activateOutboundSession(const std::string &localNodeId,
                                       const std::string &remoteNodeId) = 0;

  virtual bool establishInboundSession(const std::string &localNodeId,
                                       const std::string &remoteNodeId,
                                       std::string_view sharedSecret,
                                       std::int64_t now) = 0;

  virtual bool removeSession(const std::string &localNodeId,
                             const std::string &remoteNodeId) = 0;

  virtual bool rejectPendingConnection(const std::string &localNodeId,
                                       const std::string &remoteNodeId) = 0;

  virtual bool hasOutboundSession(const std::string &localNodeId,
                                  const std::string &remoteNodeId) const = 0;

  virtual bool hasInboundSession(const std::string &localNodeId,
                                 const std::string &remoteNodeId,
                                 TransportConnectionId connectionId = 0) const = 0;
};

} // namespace nodo::p2p

#endif
