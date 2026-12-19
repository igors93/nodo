#ifndef NODO_NODE_RPC_TRANSACTION_SUBMISSION_HPP
#define NODO_NODE_RPC_TRANSACTION_SUBMISSION_HPP

#include "core/Transaction.hpp"
#include <string>

namespace nodo::node {

// Decode the submit route's key-value wrapper and canonical transaction.
// Signature checks and admission still belong to the runtime handler.
core::Transaction parseSignedTransactionSubmission(const std::string &body);

} // namespace nodo::node

#endif
