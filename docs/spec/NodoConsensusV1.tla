-------------------------- MODULE NodoConsensusV1 --------------------------
EXTENDS NodoProposerV1

\* One frozen height. Integer IDs preserve byte order. The two fixtures
\* use reachable priorities, after 2 or 3 primary debits respectively.
CONSTANTS Recovery, Uncoordinated
Weight == IF Recovery THEN <<3,2,2,2>> ELSE <<2,1,1>>
Priority == IF Recovery THEN <<0,-3,-3,6>> ELSE <<0,-2,2>>
Validators == DOMAIN Weight
Byzantine == {Cardinality(Validators)}
Honest == Validators \ Byzantine
Rounds == 0 .. 1
Order == Ranking(Weight, Priority)
Proposer == [r \in Rounds |-> ProposerAt(Order,r)]
SumWeight(ids) == PrioritySum(Weight,ids)
TotalWeight == SumWeight(Validators)
QuorumWeight == TotalWeight - ((TotalWeight - 1) \div 3)
MinQuorumIntersection == (2 * QuorumWeight) - TotalWeight
FaultBoundHolds == 3 * SumWeight(Byzantine) < TotalWeight

ASSUME /\ Recovery \in BOOLEAN
       /\ Uncoordinated \in BOOLEAN /\ ~(Recovery /\ Uncoordinated)
       /\ CanonicalPriority(Weight,Priority)
       /\ FaultBoundHolds
       /\ Proposer[0] \in Byzantine /\ Proposer[1] = 1
       /\ SumWeight(Honest) >= QuorumWeight

\* The atom for one block ID includes its immutable header origin, a
\* commitment identifying the complete payload, and the exact parent QC.
\* NoValue (absence of a signature) and Nil (a signed nil) are distinct.
Value(r,u,b) == [creation |-> r, creator |-> u, payload |-> b, parent |-> "P"]
Nil == Value(-1,0,"NIL")
NoValue == Value(-1,0,"NONE")
A == Value(0,Proposer[0],"A")
B == Value(0,Proposer[0],"B")
Bad == Value(0,Proposer[0],"INVALID")
C == Value(1,Proposer[1],"C")
ValidBlocks == {A,B,C}
AllBlocks == ValidBlocks \cup {Bad}
Targets == AllBlocks \cup {Nil}
Envelope(r,b,vr) == [round |-> r, proposer |-> Proposer[r], block |-> b, validRound |-> vr]
Vote(r,u,b) == [round |-> r, voter |-> u, target |-> b]
Proof(r,b) == [round |-> r, block |-> b]
Absent == Proof(-1,Nil)

\* The faulty proposer can send either fresh value, or an invalid block,
\* selectively. Before GST all of its conflicting old votes are available
\* to a certificate sender. This never forces receipt by any process.
InitialBlocks == IF Recovery THEN {A} ELSE {A,B,Bad}
ByzVotes == IF Recovery THEN {} ELSE
    {Vote(0,u,b) : u \in Byzantine, b \in (InitialBlocks \cup {Nil})} \cup
    (IF Uncoordinated THEN {Vote(1,u,b) : u \in Byzantine, b \in Targets} ELSE {})

VARIABLES round, offline, locked, valid, persistedPrevote, persistedPrecommit,
          prepared, proposals, prevotes, precommits, inbox, decided, gst, cursor
data == <<round, offline, locked, valid, persistedPrevote, persistedPrecommit,
          prepared, proposals, prevotes, precommits, inbox, decided, gst>>
vars == <<data,cursor>>
Init ==
    /\ round = [u \in Honest |-> 0]
    /\ offline = {}
    /\ locked = [u \in Honest |-> Absent]
    /\ valid = [u \in Honest |-> Absent]
    /\ persistedPrevote = [u \in Honest |-> [r \in Rounds |-> NoValue]]
    /\ persistedPrecommit = persistedPrevote
    /\ prepared = {}
    /\ proposals = {Envelope(0,b,-1) : b \in InitialBlocks}
    /\ prevotes = ByzVotes
    /\ precommits = ByzVotes
    /\ inbox = [u \in Honest |-> {}]
    /\ decided = [u \in Honest |-> Absent]
    /\ gst = FALSE
    /\ cursor = 0

Signers(messages,r,b) == {u \in Validators : Vote(r,u,b) \in messages}
PrevoteSigners(r,b) == Signers(prevotes,r,b)
PrecommitSigners(r,b) == Signers(precommits,r,b)
HasPrevoteQC(r,b) == SumWeight(PrevoteSigners(r,b)) >= QuorumWeight
HasPrecommitQC(r,b) == SumWeight(PrecommitSigners(r,b)) >= QuorumWeight
HasValue(r,b) == \E p \in proposals : p.round = r /\ p.block = b
ProposalAdmissible(p) ==
    /\ p.proposer = Proposer[p.round]
    /\ p.block \in ValidBlocks
    /\ p.block.creator = Proposer[p.block.creation]
    /\ IF p.validRound = -1
       THEN p.block.creation = p.round
       ELSE /\ p.block.creation <= p.validRound /\ p.validRound < p.round
            /\ HasPrevoteQC(p.validRound,p.block)
            /\ HasValue(p.validRound,p.block)

CanHonestPrevoteBlock(u, p) ==
    /\ ProposalAdmissible(p)
    /\ \/ locked[u] = Absent
       \/ locked[u].block = p.block
       \/ p.validRound > locked[u].round

Online(u) == u \notin offline /\ decided[u] = Absent
PV(u) == persistedPrevote[u][round[u]]
PC(u) == persistedPrecommit[u][round[u]]
SentPV(u) == Vote(round[u],u,PV(u)) \in prevotes
SentPC(u) == Vote(round[u],u,PC(u)) \in precommits
Clear(u) == [inbox EXCEPT ![u] = {}]
AllDecided == \A u \in Honest : decided[u] /= Absent

\* Publication never constructs a signature. Each durable intention and
\* each publication are separate transitions, including for nil.
HonestPropose(u, r, b) ==
    /\ Online(u) /\ round[u] = r /\ Proposer[r] = u
    /\ PV(u) = NoValue /\ prepared = {}
    /\ b = (IF valid[u] = Absent THEN C ELSE valid[u].block)
    /\ LET p == Envelope(r,b,valid[u].round)
       IN /\ ProposalAdmissible(p)
          /\ prepared' = {p}
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   proposals,prevotes,precommits,inbox,decided,gst>>

PublishProposal(u) ==
    /\ Online(u) /\ Proposer[round[u]] = u
    /\ prepared \ proposals /= {}
    /\ proposals' = proposals \cup prepared
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,prevotes,precommits,inbox,decided,gst>>

PersistPrevote(u,b) ==
    /\ Online(u) /\ PV(u) = NoValue
    /\ persistedPrevote' = [persistedPrevote EXCEPT ![u][round[u]] = b]
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrecommit,prepared,
                   proposals,prevotes,precommits,inbox,decided,gst>>

\* The recipient chooses one envelope. Validation and durable vote intent
\* consume it; the sender's archive remains available for redelivery.
HonestPrevoteProposal(u, p) ==
    /\ p \in proposals /\ p.round = round[u]
    /\ PersistPrevote(u,IF CanHonestPrevoteBlock(u,p) THEN p.block ELSE Nil)

HonestPrevoteTimeout(u) == PersistPrevote(u,Nil)

PublishPrevote(u) ==
    /\ Online(u) /\ PV(u) /= NoValue /\ ~SentPV(u)
    /\ prevotes' = prevotes \cup {Vote(round[u],u,PV(u))}
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,precommits,inbox,decided,gst>>

\* One receiver and one sender per delivery. A receiver counts its own
\* exposed vote locally. Only authenticated honest votes count toward the
\* fresh post-GST quorum. Named signers are unique even on retransmission.
CollectingPV(u) == SentPV(u) /\ PC(u) = NoValue
CollectingPC(u) == SentPC(u)
DeliverVote(u,v) ==
    /\ Online(u) /\ v \in Honest \ ({u} \cup inbox[u])
    /\ \/ /\ CollectingPV(u)
          /\ \E b \in ValidBlocks : Vote(round[u],v,b) \in prevotes
       \/ /\ CollectingPC(u)
          /\ \E b \in ValidBlocks : Vote(round[u],v,b) \in precommits
    /\ inbox' = [inbox EXCEPT ![u] = @ \cup {v}]
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,decided,gst>>

Collected(u,messages,b) ==
    SumWeight((inbox[u] \cup {u}) \cap Signers(messages,round[u],b)) >= QuorumWeight

\* A separately delivered aggregate carries its exact value and proof.
\* In the synchronized round the node must collect the individual votes.
HonestLockAndPrecommit(u, b) ==
    /\ Online(u) /\ CollectingPV(u) /\ b \in ValidBlocks
    /\ HasValue(round[u],b)
    /\ \/ Collected(u,prevotes,b)
       \/ (~gst /\ HasPrevoteQC(round[u],b))
    /\ locked' = [locked EXCEPT ![u] = Proof(round[u],b)]
    /\ valid' = [valid EXCEPT ![u] = Proof(round[u],b)]
    /\ persistedPrecommit' = [persistedPrecommit EXCEPT ![u][round[u]] = b]
    /\ inbox' = Clear(u)
    /\ UNCHANGED <<round,offline,persistedPrevote,prepared,proposals,
                   prevotes,precommits,decided,gst>>

HonestPrecommitNil(u) ==
    /\ Online(u) /\ CollectingPV(u)
    /\ persistedPrecommit' = [persistedPrecommit EXCEPT ![u][round[u]] = Nil]
    /\ inbox' = Clear(u)
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,prepared,
                   proposals,prevotes,precommits,decided,gst>>

PublishPrecommit(u) ==
    /\ Online(u) /\ PC(u) /= NoValue /\ ~SentPC(u)
    /\ precommits' = precommits \cup {Vote(round[u],u,PC(u))}
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,inbox,decided,gst>>

\* Late delivery to one validator after precommit, including in a later
\* round. It can only raise the known proof. It cannot rewrite a vote or lock.
HonestObserveValidPrevoteQC(u,r,b) ==
    /\ Online(u) /\ valid[u].round < r /\ r <= round[u]
    /\ r < round[u] \/ PC(u) /= NoValue
    /\ b \in ValidBlocks /\ HasValue(r,b) /\ HasPrevoteQC(r,b)
    /\ valid' = [valid EXCEPT ![u] = Proof(r,b)]
    /\ UNCHANGED <<round,offline,locked,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,inbox,decided,gst>>

HonestAdvanceRound(u) ==
    /\ Online(u) /\ round[u] = 0 /\ SentPC(u)
    /\ round' = [round EXCEPT ![u] = 1]
    /\ inbox' = Clear(u)
    /\ UNCHANGED <<offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,decided,gst>>

HonestCrash(u) ==
    /\ Online(u)
    /\ offline' = offline \cup {u}
    /\ inbox' = Clear(u)
    /\ UNCHANGED <<round,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,decided,gst>>

\* Current step and pending publication follow from the surviving journal,
\* lock and exposure history. Unprocessed vote fragments must be redelivered.
HonestCrashRestart(u) ==
    /\ u \in offline
    /\ offline' = offline \ {u}
    /\ UNCHANGED <<round,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,inbox,decided,gst>>

HonestFinalize(u,r,b) ==
    /\ Online(u) /\ b \in ValidBlocks /\ HasValue(r,b)
    /\ \/ /\ r = round[u] /\ CollectingPC(u) /\ Collected(u,precommits,b)
       \/ /\ HasPrecommitQC(r,b)
          /\ ~gst \/ (\E v \in Honest : decided[v] = Proof(r,b))
    /\ decided' = [decided EXCEPT ![u] = Proof(r,b)]
    /\ inbox' = Clear(u)
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,gst>>

\* The final round models a successful synchronizer invocation. Every
\* undecided honest signer has joined; any prior lock's proof and value
\* have reached the proposer. A previously decided peer instead relays
\* the final certificate. No later timeout, crash or Byzantine help.
StartGST ==
    /\ offline = {}
    /\ \A u \in Honest : decided[u] /= Absent \/ round[u] = 1
    /\ \/ \E v \in Honest : decided[v] /= Absent
       \/ \A v \in Honest : locked[v] = Absent \/ valid[Proposer[1]] = locked[v]
    /\ gst' = TRUE
    /\ UNCHANGED <<round,offline,locked,valid,persistedPrevote,persistedPrecommit,
                   prepared,proposals,prevotes,precommits,inbox,decided>>

\* No atomic advance or global receipt. Before the successful round each
\* validator independently times out, receives a QC, advances or restarts.
VoteWork(u) ==
    \/ \E p \in proposals : HonestPrevoteProposal(u,p)
    \/ PublishPrevote(u)
    \/ \E v \in Honest : DeliverVote(u,v)
    \/ \E b \in ValidBlocks : HonestLockAndPrecommit(u,b)
    \/ PublishPrecommit(u)

AsyncWork ==
    \/ StartGST
    \/ \E u \in Honest :
        \/ HonestCrashRestart(u)
        \/ /\ round[u] = 0
           /\ \/ VoteWork(u)
              \/ HonestPrevoteTimeout(u)
              \/ HonestPrecommitNil(u)
              \/ HonestAdvanceRound(u)
        \/ \E b \in {A,B} :
            \/ HonestObserveValidPrevoteQC(u,0,b)
            \/ HonestFinalize(u,0,b)

SynchronizedWork ==
    \/ /\ \A v \in Honest : decided[v] = Absent
       /\ \/ \E b \in ValidBlocks : HonestPropose(Proposer[1],1,b)
          \/ PublishProposal(Proposer[1])
          \/ \E u \in Honest : VoteWork(u)
    \/ \E u \in Honest, r \in Rounds, b \in ValidBlocks : HonestFinalize(u,r,b)

\* A reproducible adverse prefix, constructed entirely from protocol
\* steps. The faulty validator only sends a proposal. ID 2 alone locks,
\* crashes before sending, and restores. ID 1 has moved ahead independently
\* and learns the delayed QC before being allowed to propose.
Prefix ==
    CASE cursor = 0 -> HonestPrevoteProposal(1,Envelope(0,A,-1))
      [] cursor = 1 -> PublishPrevote(1)
      [] cursor = 2 -> HonestPrevoteProposal(2,Envelope(0,A,-1))
      [] cursor = 3 -> PublishPrevote(2)
      [] cursor = 4 -> HonestPrevoteProposal(3,Envelope(0,A,-1))
      [] cursor = 5 -> PublishPrevote(3)
      [] cursor = 6 -> HonestLockAndPrecommit(2,A)
      [] cursor = 7 -> HonestCrash(2)
      [] cursor = 8 -> HonestPrecommitNil(1)
      [] cursor = 9 -> PublishPrecommit(1)
      [] cursor = 10 -> HonestAdvanceRound(1)
      [] cursor = 11 -> HonestPrecommitNil(3)
      [] cursor = 12 -> PublishPrecommit(3)
      [] cursor = 13 -> HonestCrashRestart(2)
      [] cursor = 14 -> PublishPrecommit(2)
      [] cursor = 15 -> HonestObserveValidPrevoteQC(1,0,A)
      [] cursor = 16 -> HonestAdvanceRound(2)
      [] cursor = 17 -> HonestAdvanceRound(3)
      [] cursor = 18 -> StartGST

Work ==
    IF gst THEN SynchronizedWork /\ UNCHANGED cursor
    ELSE IF Recovery THEN Prefix /\ cursor' = cursor + 1
    ELSE AsyncWork /\ UNCHANGED cursor

\* Safety also checks the two rounds without a synchronizer. For this
\* attack surface the faulty validator supports all conflicting targets
\* at both steps. No progress is claimed after exhausting the round bound.
UncoordinatedWork ==
    /\ UNCHANGED cursor
    /\ \/ \E b \in ValidBlocks : HonestPropose(Proposer[1],1,b)
       \/ PublishProposal(Proposer[1])
       \/ \E u \in Honest :
           \/ HonestCrash(u)
           \/ HonestCrashRestart(u)
           \/ VoteWork(u)
           \/ HonestPrevoteTimeout(u)
           \/ HonestPrecommitNil(u)
           \/ HonestAdvanceRound(u)
           \/ \E b \in ValidBlocks, r \in Rounds :
               \/ HonestObserveValidPrevoteQC(u,r,b)
               \/ HonestFinalize(u,r,b)

Next ==
    IF Uncoordinated THEN UncoordinatedWork \/ (AllDecided /\ UNCHANGED vars)
    ELSE \/ Work
         \/ /\ ~Recovery /\ ~gst
            /\ \E u \in Honest : HonestCrash(u)
            /\ UNCHANGED cursor
         \/ /\ AllDecided /\ UNCHANGED vars

\* After stabilization every nonstuttering work step consumes a finite
\* pending write, network delivery or decision. No competing infinite
\* sequence of work steps is possible. Weak fairness excludes stuttering
\* forever at a state where a next such step is enabled.
Spec == Init /\ [][Next]_vars
FairSpec == Spec /\ WF_vars(Work)
PostGstProgress == gst ~> AllDecided
RecoveryProgress == <> (gst /\ AllDecided)
EventualRecovery == (<>[](offline = {})) => RecoveryProgress
NoDecisionWitness == ~AllDecided
CanContinue == AllDecided \/ ENABLED Work

TypeOK ==
    /\ round \in [Honest -> Rounds]
    /\ offline \subseteq Honest
    /\ locked \in [Honest -> [round : {-1,0,1}, block : ValidBlocks \cup {Nil}]]
    /\ valid \in [Honest -> [round : {-1,0,1}, block : ValidBlocks \cup {Nil}]]
    /\ persistedPrevote \in [Honest -> [Rounds -> Targets \cup {NoValue}]]
    /\ persistedPrecommit \in [Honest -> [Rounds -> Targets \cup {NoValue}]]
    /\ prepared \cup proposals \subseteq
        [round: Rounds, proposer: Validators, block: AllBlocks, validRound: {-1,0,1}]
    /\ prevotes \cup precommits \subseteq [round: Rounds, voter: Validators, target: Targets]
    /\ inbox \in [Honest -> SUBSET Honest]
    /\ decided \in [Honest -> [round: {-1,0,1}, block: ValidBlocks \cup {Nil}]]
    /\ gst \in BOOLEAN /\ cursor \in 0..19

CommitQCs ==
    {q \in [round: Rounds, block: AllBlocks] : HasPrecommitQC(q.round,q.block)}

Agreement ==
    /\ Cardinality({decided[u].block : u \in Honest} \ {Nil}) <= 1
    /\ Cardinality({q.block : q \in CommitQCs}) <= 1

Validity ==
    /\ \A r \in Rounds : ~HasPrevoteQC(r,Bad)
    /\ \A q \in CommitQCs : q.block \in ValidBlocks
    /\ \A u \in Honest : decided[u] /= Absent =>
        (decided[u] \in CommitQCs /\ HasValue(decided[u].round,decided[u].block))

LockMonotonicity ==
    /\ \A q \in CommitQCs, b \in AllBlocks :
        (q.round = 0 /\ HasPrevoteQC(1,b)) => q.block = b
    /\ \A u \in Honest :
        /\ locked[u].round <= valid[u].round /\ valid[u].round <= round[u]
        /\ \A proof \in {locked[u],valid[u]} \ {Absent} :
            HasPrevoteQC(proof.round,proof.block) /\ HasValue(proof.round,proof.block)
        /\ \A r \in Rounds :
            persistedPrecommit[u][r] \in ValidBlocks =>
              (locked[u].round >= r /\
               (locked[u].round = r => locked[u].block = persistedPrecommit[u][r]))

HonestVoteExclusivity ==
    /\ \A u \in Honest, r \in Rounds, messages \in {prevotes,precommits} :
        Cardinality({m \in messages : m.voter = u /\ m.round = r}) <= 1
    /\ Cardinality(prepared) <= 1

PersistedBeforeExposed ==
    /\ \A m \in prevotes : m.voter \in Honest => persistedPrevote[m.voter][m.round] = m.target
    /\ \A m \in precommits : m.voter \in Honest => persistedPrecommit[m.voter][m.round] = m.target
    /\ \A p \in proposals : p.proposer \in Honest => p \in prepared

ValueIdentity ==
    /\ \A p \in prepared : ProposalAdmissible(p)
    /\ \A m \in prevotes \cup precommits :
       (m.voter \in Honest /\ m.target /= Nil) =>
           \E p \in proposals : p.block = m.target /\ p.round = m.round /\ ProposalAdmissible(p)
    /\ (Recovery /\ gst) =>
       /\ \A p \in prepared : p = Envelope(1,A,0)
       /\ \A u \in Honest : decided[u] \in {Absent,Proof(1,A)}

AccountableConflict ==
    \A a,b \in CommitQCs :
        a.block /= b.block =>
            SumWeight(PrecommitSigners(a.round,a.block) \cap
                      PrecommitSigners(b.round,b.block)) >= MinQuorumIntersection

=============================================================================
