------------------------- MODULE NodoProposerTraceV1 -------------------------
EXTENDS NodoProposerVectorsV1, Sequences

\* Independent expected values. A validator's integer ID is its position in
\* the total raw-ID ordering, including departed and incoming members.
Cases == {"stable", "churn", "shrink", "replace", "remove"}
WithFive(a,b,c,d) == (1 :> a) @@ (2 :> b) @@ (3 :> c) @@ (5 :> d)
Fresh(a,b,c,d) == (5 :> a) @@ (6 :> b) @@ (7 :> c) @@ (8 :> d)
Kept(a,b,c) == (2 :> a) @@ (3 :> b) @@ (4 :> c)
Weights(c,h) ==
    CASE c = "shrink" -> IF h = 4 THEN <<1,1,1,1>> ELSE <<1,1,1,100>>
      [] h >= 3 /\ c = "churn"   -> WithFive(1,3,1,1)
      [] h >= 3 /\ c = "replace" -> Fresh(1,1,1,1)
      [] h >= 3 /\ c = "remove"  -> Kept(3,1,1)
      [] OTHER -> <<1,3,1,1>>
Expected(c,h) ==
    CASE c = "shrink" -> << <<0,0,0,0>>, <<1,1,1,-3>>,
                             <<2,2,2,-6>>, <<2,1,1,-4>> >>[h]
      [] c /= "shrink" /\ h = 1 -> <<0,0,0,0>>
      [] c /= "shrink" /\ h = 2 -> <<1,-3,1,1>>
      [] OTHER -> CASE c = "stable" -> IF h = 3 THEN <<-4,0,2,2>> ELSE <<-3,-3,3,3>>
                     [] c = "churn" -> IF h = 3 THEN WithFive(-1,3,5,-7) ELSE WithFive(0,0,6,-6)
                     [] c = "replace" -> IF h = 3 THEN Fresh(0,0,0,0) ELSE Fresh(-3,1,1,1)
                     [] c = "remove" -> IF h = 3 THEN Kept(-2,1,1) ELSE Kept(1,-3,2)
ExpectedOrder(c,h) ==
    CASE c = "shrink" -> <<4,1,2,3>>
      [] c /= "shrink" /\ h = 1 -> <<2,1,3,4>>
      [] c /= "shrink" /\ h = 2 -> <<1,3,4,2>>
      [] OTHER -> CASE c = "stable" -> <<2,3,4,1>>
                    [] c = "churn" -> <<2,3,1,5>>
                    [] c = "replace" -> <<5,6,7,8>>
                    [] c = "remove" -> <<3,4,2>>

VARIABLES scenario, height, r, priority
vars == <<scenario, height, r, priority>>
w == Weights(scenario,height)
Init ==
    /\ scenario \in Cases
    /\ height = 1
    /\ r = 0
    /\ priority = <<0,0,0,0>>
FailOrSkip ==
    /\ r' \in (r+1) .. 9
    /\ UNCHANGED <<scenario, height, priority>>
Finalize ==
    /\ priority' = AdvancePriority(w,priority,Weights(scenario,height+1))
    /\ height' = height + 1
    /\ r' = 0
    /\ UNCHANGED scenario
Next == IF height < 4 THEN FailOrSkip \/ Finalize ELSE UNCHANGED vars
Spec == Init /\ [][Next]_vars

Normalized == CanonicalPriority(w,priority)
RoundIndependent == priority = Expected(scenario,height)
CorrectSigner ==
    IF height = 4 THEN TRUE
    ELSE LET order == ExpectedOrder(scenario,height)
         IN ProposerAt(Ranking(w,priority),r) = order[1 + (r % Len(order))]
=============================================================================
