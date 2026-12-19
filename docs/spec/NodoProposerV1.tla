---------------------------- MODULE NodoProposerV1 ----------------------------
EXTENDS Integers, FiniteSets
\* ADR 0012. Positive integer IDs preserve the unsigned order of the raw IDs.
\* w and p are functions keyed by that ID. The frozen input is authenticated
\* before entering the model. Only a finalization can replace p.

RECURSIVE PrioritySum(_, _)
PrioritySum(f, ids) ==
    IF ids = {} THEN 0
    ELSE LET i == CHOOSE x \in ids : TRUE
         IN f[i] + PrioritySum(f, ids \ {i})

Smallest(s) == CHOOSE x \in s : \A y \in s : x <= y
Largest(s)  == CHOOSE x \in s : \A y \in s : x >= y
Spread(p) ==
    LET vals == {p[i] : i \in DOMAIN p}
    IN Largest(vals) - Smallest(vals)
TruncZero(a,b) == IF a < 0 THEN - ((-a) \div b) ELSE a \div b

CanonicalPriority(w,p) ==
    /\ DOMAIN w = DOMAIN p
    /\ DOMAIN w /= {}
    /\ \A i \in DOMAIN w : w[i] \in (Nat \ {0}) /\ p[i] \in Int
    /\ PrioritySum(p, DOMAIN p) = 0
    /\ Spread(p) <= 2 * PrioritySum(w, DOMAIN w) + 1

Scores(w,p) == [i \in DOMAIN w |-> p[i] + w[i]]
Place(s,i) ==
    Cardinality({j \in DOMAIN s : s[j] > s[i] \/ (s[j] = s[i] /\ j < i)})
Ranking(w,p) ==
    LET s == Scores(w,p)
    IN [k \in 0 .. (Cardinality(DOMAIN w)-1) |-> CHOOSE i \in DOMAIN w : Place(s,i) = k]
ProposerAt(order,r) == order[r % Cardinality(DOMAIN order)]

Center(v) ==
    LET ids == DOMAIN v
        avg == TruncZero(PrioritySum(v, ids), Cardinality(ids))
        a == [i \in ids |-> v[i] - avg]
        resid == PrioritySum(a, ids)
        adjust(i) ==
            LET pos == Cardinality({j \in ids : j < i})
            IN IF pos < resid THEN -1 ELSE IF pos < -resid THEN 1 ELSE 0
    IN [i \in ids |-> a[i] + adjust(i)]

AdvancePriority(w,p,nextW) ==
    LET oldTotal == PrioritySum(w, DOMAIN w)
        newTotal == PrioritySum(nextW, DOMAIN nextW)
        primary == Ranking(w,p)[0]
        updated == [i \in DOMAIN w |-> Scores(w,p)[i] -
                                       (IF i = primary THEN oldTotal ELSE 0)]
        kept == (DOMAIN w) \cap (DOMAIN nextW)
        start == IF kept = {} THEN 0 ELSE Smallest({updated[i] : i \in kept}) - newTotal
        raw == [i \in DOMAIN nextW |-> IF i \in kept THEN updated[i] ELSE start]
        divisor == IF Spread(raw) <= 2 * newTotal THEN 1
                   ELSE (Spread(raw) + 2 * newTotal - 1) \div (2 * newTotal)
    IN Center([i \in DOMAIN nextW |-> TruncZero(raw[i], divisor)])
=============================================================================
