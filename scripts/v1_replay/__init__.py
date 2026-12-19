"""Independent, offline protocol V1 state-transition reference."""

from .governance import Governance
from .ledger import Ledger
from .settlement import Ranking, advance, slash
from .state import State, leaves
from .transactions import Transaction
from .wire import Reject


def pre_leaves(context):
    """Encode the input leaves even for a block which cannot be applied."""
    state = State(context["state"], context["block"]["height"] - 1)
    return [leaf.hex() for leaf in leaves(state.values())]


def run(context, *, proposal=None):
    """Replay one block. Optional proposal fields are the authenticated
    (creation round, creator hex ID, proposal round, signer hex ID).
    """
    try:
        ledger = Ledger(context)
        ranking = Ranking(ledger.state.active, ledger.state.priority)
        if proposal is not None:
            ranking.check(proposal)
        governance = Governance(ledger)
        for raw in ledger.block["transactions"]:
            Transaction(ledger, raw).apply(governance)
        slash(ledger)
        governance.settle()
        advance(ledger, ranking)
        return ledger.result()
    except Reject as error:
        return {"error": str(error)}
