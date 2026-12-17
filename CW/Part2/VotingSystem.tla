---------------- MODULE VotingSystem ----------------

VARIABLES electionState

Init ==
    electionState = "not_started"

OpenElection ==
    electionState = "not_started"
    /\ electionState' = "open"

CloseElection ==
    electionState = "open"
    /\ electionState' = "closed"

Next ==
    OpenElection \/ CloseElection

Spec ==
    Init /\ [][Next]_electionState

======================================================