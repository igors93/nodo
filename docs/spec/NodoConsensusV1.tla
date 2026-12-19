-------------------------- MODULE NodoConsensusV1 --------------------------
(***************************************************************************)
(* Formal TLA+ specification of the Nodo v1 single-height weighted BFT     *)
(* consensus state machine (Roadmap 1.15 / ADR 0015).                      *)
(*                                                                         *)
(* Models:                                                                 *)
(*   - Frozen per-height validator set with positive linear stake weights  *)
(*     (ADR 0001) and strict more-than-two-thirds quorum Q = floor(2W/3)+1 *)
(*     (ADR 0002).                                                         *)
(*   - Deterministic round proposer assignment (ADR 0012).                 *)
(*   - Persist-before-broadcast durable vote and lock state across crash   *)
(*     recovery (Roadmap 4.2).                                             *)
(*   - Proposal justification via higher-round PREVOTE QC, PREVOTE-QC      *)
(*     unlocking, and locked/valid block re-proposal (Roadmap 4.1).        *)
(*   - Safety (Agreement, LockMonotonicity), Validity, Crash-Recovery      *)
(*     Vote Exclusivity, and Accountable Quorum Intersection.              *)
(***************************************************************************)

EXTENDS NodoProposerV1

CONSTANTS
  \* @type: Set(Int);
  Validators,
  \* @type: Set(Int);
  Byzantine,
  \* @type: Int -> Int;
  Weight,
  \* @type: Set(Str);
  ValidBlocks,
  \* @type: Set(Str);
  InvalidBlocks,
  \* @type: Str;
  Nil,
  \* @type: Int;
  MaxRound,
  \* @type: Int -> Int;
  Priority

VARIABLES
  \* @type: Int -> Int;
  round,
  \* @type: Int -> Str;
  step,
  \* @type: Int -> Str;
  lockedValue,
  \* @type: Int -> Int;
  lockedRound,
  \* @type: Int -> Str;
  validValue,
  \* @type: Int -> Int;
  validRound,
  \* @type: (Int, Int) -> Str;
  persistedPrevote,
  \* @type: (Int, Int) -> Str;
  persistedPrecommit,
  \* @type: Set([round: Int, proposer: Int, block: Str, validRound: Int]);
  proposals,
  \* @type: Set([round: Int, voter: Int, target: Str]);
  prevotes,
  \* @type: Set([round: Int, voter: Int, target: Str]);
  precommits,
  \* @type: Int -> Str;
  decided

vars ==
  << round, step, lockedValue, lockedRound, validValue, validRound,
     persistedPrevote, persistedPrecommit, proposals, prevotes,
     precommits, decided >>

Honest == Validators \ Byzantine
AllBlocks == ValidBlocks \cup InvalidBlocks
VoteTargets == AllBlocks \cup {Nil}
Rounds == 0 .. MaxRound
ValidRounds == {-1} \cup Rounds
Steps == {"PROPOSE", "PREVOTE", "PRECOMMIT", "DECIDED"}
NoneVote == "NONE"

\* Configured fixture at height 4 after three unequal-weight primaries.
FixtureWeight == <<3, 2, 2, 2>>
FixturePriority == <<0, -3, -3, 6>>
Order == Ranking(Weight, Priority)
Proposer == [r \in Rounds |-> ProposerAt(Order,r)]

RECURSIVE SumWeight(_)
SumWeight(S) ==
  IF S = {}
  THEN 0
  ELSE LET v == CHOOSE x \in S : TRUE
       IN Weight[v] + SumWeight(S \ {v})

TotalWeight == SumWeight(Validators)
ByzantineWeight == SumWeight(Byzantine)

\* Strict > 2/3 weighted quorum: floor(2 * W / 3) + 1 == W - (W - 1) \div 3
QuorumWeight == TotalWeight - ((TotalWeight - 1) \div 3)
MinQuorumIntersection == (2 * QuorumWeight) - TotalWeight
FaultBoundHolds == (3 * ByzantineWeight) < TotalWeight

ASSUME
  /\ Validators /= {}
  /\ Validators \subseteq Nat
  /\ DOMAIN Weight = Validators
  /\ CanonicalPriority(Weight,Priority)
  /\ Byzantine \subseteq Validators
  /\ ValidBlocks /= {}
  /\ ValidBlocks \cap InvalidBlocks = {}
  /\ Nil \notin AllBlocks
  /\ NoneVote \notin VoteTargets
  /\ MaxRound >= 0
  /\ \A v \in Validators : Weight[v] \in Nat \ {0}
  /\ \A r \in Rounds : Proposer[r] \in Validators

PrevoteSigners(r, target) ==
  { u \in Validators : [round |-> r, voter |-> u, target |-> target] \in prevotes }

PrecommitSigners(r, target) ==
  { u \in Validators : [round |-> r, voter |-> u, target |-> target] \in precommits }

HasPrevoteQC(r, target) ==
  SumWeight(PrevoteSigners(r, target)) >= QuorumWeight

HasPrecommitQC(r, target) ==
  SumWeight(PrecommitSigners(r, target)) >= QuorumWeight

ProposalAdmissible(p) ==
  /\ p.proposer = Proposer[p.round]
  /\ \/ p.validRound = -1
     \/ /\ p.validRound >= 0
        /\ p.validRound < p.round
        /\ HasPrevoteQC(p.validRound, p.block)

CanHonestPrevoteBlock(u, p) ==
  /\ p.block \in ValidBlocks
  /\ ProposalAdmissible(p)
  /\ \/ lockedValue[u] = Nil
     \/ lockedValue[u] = p.block
     \/ /\ p.validRound > lockedRound[u]
        /\ HasPrevoteQC(p.validRound, p.block)

Init ==
  /\ round = [u \in Validators |-> 0]
  /\ step = [u \in Validators |-> "PROPOSE"]
  /\ lockedValue = [u \in Validators |-> Nil]
  /\ lockedRound = [u \in Validators |-> -1]
  /\ validValue = [u \in Validators |-> Nil]
  /\ validRound = [u \in Validators |-> -1]
  /\ persistedPrevote = [u \in Validators |-> [r \in Rounds |-> NoneVote]]
  /\ persistedPrecommit = [u \in Validators |-> [r \in Rounds |-> NoneVote]]
  /\ proposals = {}
  /\ prevotes = {}
  /\ precommits = {}
  /\ decided = [u \in Validators |-> Nil]

\* Honest proposer re-proposes validValue if known; otherwise proposes a valid block.
HonestPropose(u, r, b) ==
  /\ u \in Honest
  /\ round[u] = r
  /\ step[u] = "PROPOSE"
  /\ Proposer[r] = u
  /\ b \in ValidBlocks
  /\ ~\E p \in proposals : p.round = r /\ p.proposer = u
  /\ LET chosenBlock == IF validValue[u] /= Nil THEN validValue[u] ELSE b
         chosenVR == IF validValue[u] /= Nil THEN validRound[u] ELSE -1
     IN /\ (chosenVR = -1 \/ (chosenVR < r /\ HasPrevoteQC(chosenVR, chosenBlock)))
        /\ proposals' = proposals \cup
             {[round |-> r, proposer |-> u, block |-> chosenBlock, validRound |-> chosenVR]}
  /\ step' = [step EXCEPT ![u] = "PREVOTE"]
  /\ UNCHANGED << round, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, prevotes, precommits, decided >>

\* Byzantine proposer may equivocate or propose invalid blocks if it is the round proposer.
ByzantinePropose(u, r, b, vr) ==
  /\ u \in Byzantine
  /\ Proposer[r] = u
  /\ b \in AllBlocks
  /\ vr \in ValidRounds
  /\ (vr = -1 \/ (vr >= 0 /\ vr < r /\ HasPrevoteQC(vr, b)))
  /\ proposals' = proposals \cup
       {[round |-> r, proposer |-> u, block |-> b, validRound |-> vr]}
  /\ UNCHANGED << round, step, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, prevotes, precommits, decided >>

\* Byzantine validators may cast arbitrary PREVOTE and PRECOMMIT messages, including double-votes.
ByzantinePrevote(u, r, target) ==
  /\ u \in Byzantine
  /\ r \in Rounds
  /\ target \in VoteTargets
  /\ prevotes' = prevotes \cup {[round |-> r, voter |-> u, target |-> target]}
  /\ UNCHANGED << round, step, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, proposals, precommits, decided >>

ByzantinePrecommit(u, r, target) ==
  /\ u \in Byzantine
  /\ r \in Rounds
  /\ target \in VoteTargets
  /\ precommits' = precommits \cup {[round |-> r, voter |-> u, target |-> target]}
  /\ UNCHANGED << round, step, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, proposals, prevotes, decided >>

\* Honest validator processes a proposal for its current round, persists PREVOTE before broadcast.
HonestPrevoteProposal(u, p) ==
  /\ u \in Honest
  /\ p \in proposals
  /\ round[u] = p.round
  /\ step[u] \in {"PROPOSE", "PREVOTE"}
  /\ persistedPrevote[u][p.round] = NoneVote
  /\ LET voteTarget == IF CanHonestPrevoteBlock(u, p) THEN p.block ELSE Nil
     IN /\ persistedPrevote' = [persistedPrevote EXCEPT ![u][p.round] = voteTarget]
        /\ prevotes' = prevotes \cup {[round |-> p.round, voter |-> u, target |-> voteTarget]}
  /\ step' = [step EXCEPT ![u] = "PREVOTE"]
  /\ UNCHANGED << round, lockedValue, lockedRound, validValue, validRound,
                  persistedPrecommit, proposals, precommits, decided >>

\* Honest validator times out waiting for a valid proposal and persists/casts a nil PREVOTE.
HonestPrevoteTimeout(u) ==
  /\ u \in Honest
  /\ step[u] \in {"PROPOSE", "PREVOTE"}
  /\ LET r == round[u]
     IN /\ persistedPrevote[u][r] = NoneVote
        /\ persistedPrevote' = [persistedPrevote EXCEPT ![u][r] = Nil]
        /\ prevotes' = prevotes \cup {[round |-> r, voter |-> u, target |-> Nil]}
  /\ step' = [step EXCEPT ![u] = "PREVOTE"]
  /\ UNCHANGED << round, lockedValue, lockedRound, validValue, validRound,
                  persistedPrecommit, proposals, precommits, decided >>

\* Honest validator observes a valid non-nil PREVOTE QC in its current round, locks, persists, and PRECOMMITs.
HonestLockAndPrecommit(u, b) ==
  /\ u \in Honest
  /\ b \in ValidBlocks
  /\ step[u] \in {"PROPOSE", "PREVOTE"}
  /\ LET r == round[u]
     IN /\ persistedPrevote[u][r] /= NoneVote
        /\ persistedPrecommit[u][r] = NoneVote
        /\ HasPrevoteQC(r, b)
        /\ lockedValue' = [lockedValue EXCEPT ![u] = b]
        /\ lockedRound' = [lockedRound EXCEPT ![u] = r]
        /\ validValue' = [validValue EXCEPT ![u] = b]
        /\ validRound' = [validRound EXCEPT ![u] = r]
        /\ persistedPrecommit' = [persistedPrecommit EXCEPT ![u][r] = b]
        /\ precommits' = precommits \cup {[round |-> r, voter |-> u, target |-> b]}
  /\ step' = [step EXCEPT ![u] = "PRECOMMIT"]
  /\ UNCHANGED << round, persistedPrevote, proposals, prevotes, decided >>

\* Honest validator observes a higher-round PREVOTE QC for a valid block and updates validValue/validRound.
HonestObserveValidPrevoteQC(u, r, b) ==
  /\ u \in Honest
  /\ r \in Rounds
  /\ b \in ValidBlocks
  /\ r > validRound[u]
  /\ HasPrevoteQC(r, b)
  /\ validValue' = [validValue EXCEPT ![u] = b]
  /\ validRound' = [validRound EXCEPT ![u] = r]
  /\ UNCHANGED << round, step, lockedValue, lockedRound, persistedPrevote,
                  persistedPrecommit, proposals, prevotes, precommits, decided >>

\* Honest validator times out in PREVOTE or observes a nil PREVOTE QC; persists/casts nil PRECOMMIT without unlocking.
HonestPrecommitNil(u) ==
  /\ u \in Honest
  /\ step[u] \in {"PROPOSE", "PREVOTE"}
  /\ LET r == round[u]
     IN /\ persistedPrevote[u][r] /= NoneVote
        /\ persistedPrecommit[u][r] = NoneVote
        /\ persistedPrecommit' = [persistedPrecommit EXCEPT ![u][r] = Nil]
        /\ precommits' = precommits \cup {[round |-> r, voter |-> u, target |-> Nil]}
  /\ step' = [step EXCEPT ![u] = "PRECOMMIT"]
  /\ UNCHANGED << round, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, proposals, prevotes, decided >>

\* Honest validator advances to a higher round after completing PRECOMMIT ( preserving lock and validValue ).
HonestAdvanceRound(u, nextR) ==
  /\ u \in Honest
  /\ nextR \in Rounds
  /\ nextR > round[u]
  /\ step[u] = "PRECOMMIT"
  /\ persistedPrecommit[u][round[u]] /= NoneVote
  /\ round' = [round EXCEPT ![u] = nextR]
  /\ step' = [step EXCEPT ![u] = "PROPOSE"]
  /\ UNCHANGED << lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, proposals, prevotes, precommits, decided >>

\* Honest validator crashes and recovers from durable state without losing its lock or double-signing.
HonestCrashRestart(u) ==
  /\ u \in Honest
  /\ decided[u] = Nil
  /\ LET r == round[u]
         pv == persistedPrevote[u][r]
         pc == persistedPrecommit[u][r]
         recoveredStep ==
           IF pc /= NoneVote THEN "PRECOMMIT"
           ELSE IF pv /= NoneVote THEN "PREVOTE"
           ELSE "PROPOSE"
     IN /\ step' = [step EXCEPT ![u] = recoveredStep]
        /\ prevotes' =
             IF pv /= NoneVote
             THEN prevotes \cup {[round |-> r, voter |-> u, target |-> pv]}
             ELSE prevotes
        /\ precommits' =
             IF pc /= NoneVote
             THEN precommits \cup {[round |-> r, voter |-> u, target |-> pc]}
             ELSE precommits
  /\ UNCHANGED << round, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, proposals, decided >>

\* Honest validator finalizes a valid block upon verifying a non-nil PRECOMMIT QC.
HonestFinalize(u, r, b) ==
  /\ u \in Honest
  /\ r \in Rounds
  /\ b \in ValidBlocks
  /\ decided[u] = Nil
  /\ HasPrecommitQC(r, b)
  /\ decided' = [decided EXCEPT ![u] = b]
  /\ step' = [step EXCEPT ![u] = "DECIDED"]
  /\ UNCHANGED << round, lockedValue, lockedRound, validValue, validRound,
                  persistedPrevote, persistedPrecommit, proposals, prevotes, precommits >>

Next ==
  \/ \E u \in Honest, r \in Rounds, b \in ValidBlocks : HonestPropose(u, r, b)
  \/ \E u \in Byzantine, r \in Rounds, b \in AllBlocks, vr \in ValidRounds :
       ByzantinePropose(u, r, b, vr)
  \/ \E u \in Byzantine, r \in Rounds, target \in VoteTargets :
       ByzantinePrevote(u, r, target)
  \/ \E u \in Byzantine, r \in Rounds, target \in VoteTargets :
       ByzantinePrecommit(u, r, target)
  \/ \E u \in Honest, p \in proposals : HonestPrevoteProposal(u, p)
  \/ \E u \in Honest : HonestPrevoteTimeout(u)
  \/ \E u \in Honest, b \in ValidBlocks : HonestLockAndPrecommit(u, b)
  \/ \E u \in Honest, r \in Rounds, b \in ValidBlocks : HonestObserveValidPrevoteQC(u, r, b)
  \/ \E u \in Honest : HonestPrecommitNil(u)
  \/ \E u \in Honest, nextR \in Rounds : HonestAdvanceRound(u, nextR)
  \/ \E u \in Honest : HonestCrashRestart(u)
  \/ \E u \in Honest, r \in Rounds, b \in ValidBlocks : HonestFinalize(u, r, b)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Model-Checked Safety, Validity, Persistence, and Accountability         *)
-----------------------------------------------------------------------------

TypeOK ==
  /\ round \in [Validators -> Rounds]
  /\ step \in [Validators -> Steps]
  /\ lockedValue \in [Validators -> ValidBlocks \cup {Nil}]
  /\ lockedRound \in [Validators -> ValidRounds]
  /\ validValue \in [Validators -> ValidBlocks \cup {Nil}]
  /\ validRound \in [Validators -> ValidRounds]
  /\ persistedPrevote \in [Validators -> [Rounds -> VoteTargets \cup {NoneVote}]]
  /\ persistedPrecommit \in [Validators -> [Rounds -> VoteTargets \cup {NoneVote}]]
  /\ proposals \subseteq [round: Rounds, proposer: Validators, block: AllBlocks, validRound: ValidRounds]
  /\ prevotes \subseteq [round: Rounds, voter: Validators, target: VoteTargets]
  /\ precommits \subseteq [round: Rounds, voter: Validators, target: VoteTargets]
  /\ decided \in [Validators -> ValidBlocks \cup {Nil}]

\* Safety (Agreement): under 3B < W, no two distinct blocks ever obtain PRECOMMIT QCs
\* or finalize at the same height across any rounds.
Agreement ==
  FaultBoundHolds =>
    /\ \A u1, u2 \in Honest :
         (decided[u1] /= Nil /\ decided[u2] /= Nil) => decided[u1] = decided[u2]
    /\ \A r1, r2 \in Rounds, b1, b2 \in AllBlocks :
         (HasPrecommitQC(r1, b1) /\ HasPrecommitQC(r2, b2)) => b1 = b2

\* Validity: under 3B < W, only valid blocks can obtain a PRECOMMIT QC or be finalized.
Validity ==
  FaultBoundHolds =>
    /\ \A u \in Honest : decided[u] /= Nil => decided[u] \in ValidBlocks
    /\ \A r \in Rounds, b \in AllBlocks : HasPrecommitQC(r, b) => b \in ValidBlocks

\* Lock monotonicity: once a PRECOMMIT QC forms for valid block b1 at round r1,
\* no PREVOTE QC can form for any distinct block b2 /= b1 at any higher round r2 > r1.
LockMonotonicity ==
  FaultBoundHolds =>
    \A r1, r2 \in Rounds, b1, b2 \in AllBlocks :
      (r1 < r2 /\ HasPrecommitQC(r1, b1) /\ HasPrevoteQC(r2, b2)) => b1 = b2

\* Honest vote exclusivity: no honest validator ever broadcasts conflicting votes in one round,
\* even across crashes and restarts.
HonestVoteExclusivity ==
  \A u \in Honest, r \in Rounds, v1, v2 \in VoteTargets :
    /\ ([round |-> r, voter |-> u, target |-> v1] \in prevotes /\
        [round |-> r, voter |-> u, target |-> v2] \in prevotes) => v1 = v2
    /\ ([round |-> r, voter |-> u, target |-> v1] \in precommits /\
        [round |-> r, voter |-> u, target |-> v2] \in precommits) => v1 = v2

\* Persist-before-broadcast: every vote on the wire from an honest validator matches its durable record.
PersistedBeforeExposed ==
  \A u \in Honest, r \in Rounds, v \in VoteTargets :
    /\ ([round |-> r, voter |-> u, target |-> v] \in prevotes =>
          persistedPrevote[u][r] = v)
    /\ ([round |-> r, voter |-> u, target |-> v] \in precommits =>
          persistedPrecommit[u][r] = v)

\* Accountable conflict: any two conflicting PRECOMMIT QCs intersect in at least 2Q - W > W/3 weight.
AccountableConflict ==
  \A r1, r2 \in Rounds, b1, b2 \in AllBlocks :
    (HasPrecommitQC(r1, b1) /\ HasPrecommitQC(r2, b2) /\ b1 /= b2) =>
      SumWeight(PrecommitSigners(r1, b1) \cap PrecommitSigners(r2, b2)) >= MinQuorumIntersection

=============================================================================
