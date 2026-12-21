# Everyday use of NODO

**Product plan.** The development node can transfer test funds. The wallet,
merchant checkout and trading features described here still need implementation
and testing. Commercial use requires the [V2 launch gates](../roadmap.md#phase-10--commercial-mainnet-readiness).

## From earning to spending

A person can start with zero NODO, complete [verified protection work](proof-of-protection.md)
and receive a credit. Once finalized and spendable, that credit works like
any other ordinary NODO lot. Someone who only wants to pay can receive a
transfer directly. Neither a validator position nor a protection session
is required to receive or spend.

| Everyday need | How the product handles it |
| --- | --- |
| Send money to a friend | Confirm the network, receiving address, amount and total cost in a self-custody wallet. Keep the contact name locally. |
| Sell goods in a shop or online | Create a signed request with a fresh receiving address. Show a QR code or send a payment link. Check finality before fulfilling the order. |
| Collect a bill or subscription | Issue a new request for each installment. The wallet can remind the payer. Each debit needs fresh approval. |
| Split a bill or pay several suppliers | Create one request or transfer per share. Review each fee and track each result separately. A list can partially complete. |
| Pay for an application | Use NODO for metered execution on V2. Review the contract, permissions, value and maximum gas charge separately. |
| Exchange assets | Use an explicitly selected, independently reviewed V2 application for a same-chain swap. Check the asset contracts, limits and minimum received. |
| Secure or govern the network | Eligible participants can lock stake or fund proposal deposits under the native rules. Locked funds stay outside the spending balance. |

## A checkout from both sides

A shop requests **2.50 NODO** for one order. The register shows a QR code.
The wallet checks the shop's request against a previously verified merchant
key, the selected network and the last acceptable block height. An unfamiliar
shop requires separate confirmation of its identity.

Suppose the transfer fee is 0.0001 NODO. The wallet shows **2.5001 NODO**
as the total debit. The shop receives **2.50 NODO** and the network burns
the **0.0001 NODO** fee. This example sets no fee floor or market price.

The register can observe the payment without a spending key. It waits for
an independently verified transfer to the one-time address, records the
payment once and issues a receipt. The shop keeps its order details,
customer information and delivery instructions outside the blockchain.

| What the register shows | What to do |
| --- | --- |
| Waiting or submitted | Wait for finality. A screenshot or wallet notification cannot authorize delivery. |
| Verification unavailable | Keep the order open. Recover the proof from a trusted local history or verify a proof supplied by another source. Avoid sending a second payment. |
| Paid | The exact transfer is final and matched to this order. Fulfill it once. |
| Needs review | Investigate an unexpected asset, amount, second transfer or late arrival. The chain cannot reverse a payment when the request expires. |
| Refunded | A separate approved transfer to the verified refund destination has finalized. The original payment remains in history. |

The [checkout specification](../spec/everyday-payments.md) defines
what each client must verify. If connectivity fails, a shop can still
present a prepared request. Wait for the authoritative order record
before handing over goods. A missing lookup cannot establish that a
payment failed. The [worked examples](../spec/payment-decisions.md)
cover late proof, duplicate delivery attempts and partial refunds.

## What stays private

The wallet keeps contacts, notes and invoice details on the user's device
by default. A customer can share evidence of a selected payment without
handing over a wallet backup or an account history. The recipient of that
evidence can look up related public activity.

**Native transfers are public and pseudonymous.** Addresses, amounts, fees,
lot history and timing can connect transactions. A fresh address reduces
reuse, and spending the funds later may reveal a connection. A remote
service may also see which account a device is checking. See the
[privacy and recovery rules](../spec/payment-privacy.md) before choosing
a provider or sharing a receipt.

## What makes the currency useful

The goal is for a person to earn, receive and spend NODO without a central
custodian or an exchange account. The network charges for the resources it
uses and rewards only authorized work. Buying, selling or moving money
does not qualify for a protection payment. A shop may display a local
currency estimate. The approved amount and settlement remain in NODO.

Measure fees relative to small purchases, successful checkouts, time to
verified payment, recoverability and the cost of spending many small earned
lots. These are product goals. Use and fee burning do not guarantee a
market price, liquidity or appreciation.
