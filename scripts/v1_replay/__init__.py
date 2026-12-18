"""Independent, offline protocol V1 state-transition reference."""

from .governance import Governance
from .ledger import Ledger
from .settlement import advance, slash
from .state import State, leaves
from .transactions import Transaction
from .wire import Reject


def pre_leaves(context):
    """Encode the input leaves even for a block which cannot be applied."""
    state = State(context["state"], context["block"]["height"] - 1)
    return [leaf.hex() for leaf in leaves(state.values())]


def run(context):
    """Replay one block from an authenticated context, without mutating the input."""
    try:
        ledger = Ledger(context)
        governance = Governance(ledger)
        for raw in ledger.block["transactions"]:
            Transaction(ledger, raw).apply(governance)
        slash(ledger)
        governance.settle()
        advance(ledger)
        return ledger.result()
    except Reject as error:
        return {"error": str(error)}
