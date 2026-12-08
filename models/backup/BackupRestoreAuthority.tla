--------------------- MODULE BackupRestoreAuthority ---------------------
\* Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
\*
\* Independently durable restore-authority deletion journal, pinned encrypted
\* backup cut, pre-intake quota reconciliation, and fresh bootstrap-only auth
\* generation on disaster restore (Phase 5, Task 5.1; obligations C12-4, C12-5,
\* C12-6, C12-7, D7.3-6, D12-8).
\*
\* Models:
\* - An append-only, hash-chained, monotonic RestoreAuthority journal storing
\*   completed deletion generations (HEAD sequence 0..MaxSeq). Every deletion
\*   writes its authority record and verifies the read-back HEAD before
\*   transitioning to "completed".
\* - Backup capture at control cut C: pins post-cut evidence and reservation
\*   proofs until the data bundle is sealed; records the authority HEAD at cut.
\*   Reservations may be reserved/consumed/cancelled at cut C, or created
\*   after C and consumed or fenced-cancelled in sealed data D.
\* - Disaster restore: MUST fetch and validate the current RestoreAuthority
\*   HEAD (unbroken chain, sequence >= backupAuthSeq, matching authoritative
\*   current HEAD at validation time, pinned for the restore) BEFORE any read
\*   of restored data is permitted. Stale or rolled-back HEADs are rejected
\*   fail-closed.
\* - Quota reconciliation before restored intake opens: computes and persists
\*   a verified quota reconciliation certificate with exactly 1 charge per
\*   consumed reservation (including post-cut reservations) and 0 charges for
\*   fenced-cancelled reservations.
\* - Fresh bootstrap-only authentication generation on disaster restore:
\*   advances authGen, keeps every pre-restore credential/session/elevation
\*   inactive permanently, and requires audited recovery-admin reauthorization
\*   to issue new-generation access while old keys decrypt data only.
\*
\* Mutations (CONSTANTS; all FALSE in `correct.cfg`):
\*   SkipHeadCheckOnRestore          restore allows reads before validating the
\*                                   current monotonic authority HEAD
\*   CompleteDeleteBeforeHeadVerify  deletion marks itself completed before its
\*                                   authority HEAD record is written & verified
\*   DoubleChargeReservation         quota reconciliation charges a reservation
\*                                   both from cut C and from sealed data D
\*   ActivateRestoredSession         disaster restore preserves/activates a
\*                                   pre-restore session in the restored cluster

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Deletions,                      \* Deletion operations (model values)
    Reservations,                   \* Admission reservations (model values)
    Principals,                     \* Pre-restore principals (model values)
    MaxSeq,                         \* Max authority HEAD sequence
    SkipHeadCheckOnRestore,         \* Mutant 1
    CompleteDeleteBeforeHeadVerify, \* Mutant 2
    DoubleChargeReservation,        \* Mutant 3
    ActivateRestoredSession         \* Mutant 4

ASSUME /\ MaxSeq \in 1..5
       /\ \A m \in {SkipHeadCheckOnRestore, CompleteDeleteBeforeHeadVerify,
                    DoubleChargeReservation, ActivateRestoredSession} : m \in BOOLEAN

DelStates == {"idle", "fenced", "head_written", "head_verified", "completed"}
ResCutStates == {"none", "reserved", "consumed", "cancelled"}
ResDataStates == {"none", "consumed", "fenced_cancel"}
RestorePhases == {"idle", "authority_fetched", "authority_validated",
                  "quota_reconciled", "auth_bootstrapped", "serving", "rejected"}
CredStates == {"active", "inactive", "reauthorized_new_gen"}

VARIABLES
    \* Independent restore authority journal
    authSeq,                \* Current authoritative HEAD sequence (0..MaxSeq)
    maxAuthSeqEver,         \* Ghost high-water mark of authSeq
    authDeleted,            \* [0..MaxSeq -> SUBSET Deletions] deletions recorded at seq
    authChainValid,         \* Whether authority chain up to authSeq is monotonic & unbroken
    \* Deletion operations on live cluster
    delState,               \* [Deletions -> DelStates]
    delVerifiedSeq,         \* [Deletions -> 0..MaxSeq] verified HEAD seq for deletion
    \* Reservations & backup cut
    resAtCut,               \* [Reservations -> ResCutStates]
    resInData,              \* [Reservations -> ResDataStates]
    evidencePinned,         \* Whether post-cut evidence & reservation proofs are pinned
    backupSealed,           \* Whether encrypted backup bundle is sealed
    backupAuthSeq,          \* Authority HEAD sequence recorded in backup manifest
    \* Disaster restore pipeline
    restorePhase,           \* Current restore phase
    restoreObservedSeq,     \* Authority HEAD sequence presented to restore
    authSeqAtValidation,    \* Authoritative HEAD sequence at validation instant
    restoreAuthorityValid,  \* Whether authority HEAD was verified valid & current
    restoreReadOccurred,    \* Whether any read of restored data occurred
    quotaCharge,            \* [Reservations -> 0..2] reconciled charges
    quotaCertPersisted,     \* Whether verified quota reconciliation cert is persisted
    \* Auth generation on restore
    authGen,                \* 1 = pre-restore, 2 = fresh bootstrap-only generation
    preRestoreCredState,    \* [Principals -> CredStates]
    preRestoreSessionActive,\* [Principals -> BOOLEAN]
    oldKeysDecryptOnly,     \* Old backup keys decrypt data only (never sign/auth)
    \* Witness flags
    rollbackRejected,       \* Witness: stale/rolled-back authority HEAD was rejected
    preRestoreBlocked       \* Witness: pre-restore session attempt was denied after restore

authVars == <<authSeq, maxAuthSeqEver, authDeleted, authChainValid>>
delVars == <<delState, delVerifiedSeq>>
backupVars == <<resAtCut, resInData, evidencePinned, backupSealed, backupAuthSeq>>
restoreVars == <<restorePhase, restoreObservedSeq, authSeqAtValidation,
                 restoreAuthorityValid, restoreReadOccurred,
                 quotaCharge, quotaCertPersisted>>
credVars == <<authGen, preRestoreCredState, preRestoreSessionActive, oldKeysDecryptOnly>>
witnessVars == <<rollbackRejected, preRestoreBlocked>>

vars == <<authVars, delVars, backupVars, restoreVars, credVars, witnessVars>>

Init ==
    /\ authSeq = 0
    /\ maxAuthSeqEver = 0
    /\ authDeleted = [s \in 0..MaxSeq |-> {}]
    /\ authChainValid = TRUE
    /\ delState = [d \in Deletions |-> "idle"]
    /\ delVerifiedSeq = [d \in Deletions |-> 0]
    /\ resAtCut = [r \in Reservations |-> "none"]
    /\ resInData = [r \in Reservations |-> "none"]
    /\ evidencePinned = FALSE
    /\ backupSealed = FALSE
    /\ backupAuthSeq = 0
    /\ restorePhase = "idle"
    /\ restoreObservedSeq = 0
    /\ authSeqAtValidation = 0
    /\ restoreAuthorityValid = FALSE
    /\ restoreReadOccurred = FALSE
    /\ quotaCharge = [r \in Reservations |-> 0]
    /\ quotaCertPersisted = FALSE
    /\ authGen = 1
    /\ preRestoreCredState = [p \in Principals |-> "active"]
    /\ preRestoreSessionActive = [p \in Principals |-> TRUE]
    /\ oldKeysDecryptOnly = TRUE
    /\ rollbackRejected = FALSE
    /\ preRestoreBlocked = FALSE

\* ---------------------------------------------------------------------------
\* Live Cluster: Reservations & Deletions & Authority Journal

SetReservationAtCut(r, st) ==
    /\ ~evidencePinned /\ ~backupSealed /\ restorePhase = "idle"
    /\ resAtCut[r] = "none"
    /\ st \in {"reserved", "consumed", "cancelled"}
    /\ resAtCut' = [resAtCut EXCEPT ![r] = st]
    /\ UNCHANGED <<authVars, delVars, resInData, evidencePinned, backupSealed,
                   backupAuthSeq, restoreVars, credVars, witnessVars>>

BeginDeletion(d) ==
    /\ delState[d] = "idle"
    /\ delState' = [delState EXCEPT ![d] = "fenced"]
    /\ UNCHANGED <<authVars, delVerifiedSeq, backupVars, restoreVars, credVars, witnessVars>>

WriteAuthorityHead(d) ==
    /\ delState[d] = "fenced"
    /\ authSeq < MaxSeq
    /\ LET nextSeq == authSeq + 1
           nextSet == authDeleted[authSeq] \cup {d}
       IN
       /\ authSeq' = nextSeq
       /\ maxAuthSeqEver' = IF nextSeq > maxAuthSeqEver THEN nextSeq ELSE maxAuthSeqEver
       /\ authDeleted' = [authDeleted EXCEPT ![nextSeq] = nextSet]
       /\ delState' = [delState EXCEPT ![d] = "head_written"]
    /\ UNCHANGED <<authChainValid, delVerifiedSeq, backupVars, restoreVars, credVars, witnessVars>>

VerifyAuthorityHead(d) ==
    /\ delState[d] = "head_written"
    /\ d \in authDeleted[authSeq]
    /\ delState' = [delState EXCEPT ![d] = "head_verified"]
    /\ delVerifiedSeq' = [delVerifiedSeq EXCEPT ![d] = authSeq]
    /\ UNCHANGED <<authVars, backupVars, restoreVars, credVars, witnessVars>>

CompleteDeletion(d) ==
    /\ \/ delState[d] = "head_verified"
       \/ (CompleteDeleteBeforeHeadVerify /\ delState[d] \in {"fenced", "head_written"})
    /\ delState' = [delState EXCEPT ![d] = "completed"]
    /\ UNCHANGED <<authVars, delVerifiedSeq, backupVars, restoreVars, credVars, witnessVars>>

\* ---------------------------------------------------------------------------
\* Backup Capture & Pinned Sealing

BeginBackupPin ==
    /\ ~evidencePinned /\ ~backupSealed /\ restorePhase = "idle"
    /\ evidencePinned' = TRUE
    /\ UNCHANGED <<authVars, delVars, resAtCut, resInData, backupSealed,
                   backupAuthSeq, restoreVars, credVars, witnessVars>>

RecordSealedDataReservation(r, dst) ==
    /\ evidencePinned /\ ~backupSealed /\ restorePhase = "idle"
    /\ resInData[r] = "none"
    /\ dst \in {"consumed", "fenced_cancel"}
    /\ (resAtCut[r] = "cancelled" => dst = "fenced_cancel")
    /\ (resAtCut[r] = "consumed" => dst = "consumed")
    /\ resInData' = [resInData EXCEPT ![r] = dst]
    /\ UNCHANGED <<authVars, delVars, resAtCut, evidencePinned, backupSealed,
                   backupAuthSeq, restoreVars, credVars, witnessVars>>

SealBackup ==
    /\ evidencePinned /\ ~backupSealed /\ restorePhase = "idle"
    /\ backupSealed' = TRUE
    /\ backupAuthSeq' = authSeq
    /\ UNCHANGED <<authVars, delVars, resAtCut, resInData, evidencePinned,
                   restoreVars, credVars, witnessVars>>

\* ---------------------------------------------------------------------------
\* Disaster Restore Pipeline

FetchAuthorityForRestore(obsSeq) ==
    /\ backupSealed
    /\ restorePhase \in {"idle", "rejected"}
    /\ obsSeq \in 0..authSeq
    /\ restorePhase' = "authority_fetched"
    /\ restoreObservedSeq' = obsSeq
    /\ restoreAuthorityValid' = FALSE
    /\ UNCHANGED <<authVars, delVars, backupVars, authSeqAtValidation,
                   restoreReadOccurred, quotaCharge, quotaCertPersisted,
                   credVars, witnessVars>>

ValidateRestoreAuthority ==
    /\ restorePhase = "authority_fetched"
    /\ LET isCurrent == /\ authChainValid
                        /\ restoreObservedSeq >= backupAuthSeq
                        /\ restoreObservedSeq = authSeq
       IN
       IF isCurrent
       THEN /\ restorePhase' = "authority_validated"
            /\ restoreAuthorityValid' = TRUE
            /\ authSeqAtValidation' = authSeq
            /\ UNCHANGED rollbackRejected
       ELSE /\ restorePhase' = "rejected"
            /\ restoreAuthorityValid' = FALSE
            /\ authSeqAtValidation' = 0
            /\ rollbackRejected' = TRUE
    /\ UNCHANGED <<authVars, delVars, backupVars, restoreObservedSeq,
                   restoreReadOccurred, quotaCharge, quotaCertPersisted,
                   credVars, preRestoreBlocked>>

ReadRestoredData ==
    /\ backupSealed
    /\ \/ restorePhase \in {"authority_validated", "quota_reconciled",
                            "auth_bootstrapped", "serving"}
       \/ (SkipHeadCheckOnRestore /\ restorePhase \in {"idle", "authority_fetched", "rejected"})
    /\ restoreReadOccurred' = TRUE
    /\ UNCHANGED <<authVars, delVars, backupVars, restorePhase, restoreObservedSeq,
                   authSeqAtValidation, restoreAuthorityValid,
                   quotaCharge, quotaCertPersisted, credVars, witnessVars>>

ReconcileRestoreQuotas ==
    /\ restorePhase = "authority_validated"
    /\ restoreAuthorityValid
    /\ quotaCharge' = [r \in Reservations |->
         IF resInData[r] = "consumed"
         THEN IF DoubleChargeReservation /\ resAtCut[r] \in {"reserved", "consumed"}
              THEN 2
              ELSE 1
         ELSE IF resInData[r] = "fenced_cancel"
              THEN 0
              ELSE IF resAtCut[r] \in {"reserved", "consumed"}
                   THEN 1
                   ELSE 0]
    /\ quotaCertPersisted' = TRUE
    /\ restorePhase' = "quota_reconciled"
    /\ UNCHANGED <<authVars, delVars, backupVars, restoreObservedSeq,
                   authSeqAtValidation, restoreAuthorityValid,
                   restoreReadOccurred, credVars, witnessVars>>

BootstrapRestoreAuth ==
    /\ restorePhase = "quota_reconciled"
    /\ quotaCertPersisted
    /\ authGen' = 2
    /\ preRestoreCredState' = [p \in Principals |->
         IF ActivateRestoredSession THEN "active" ELSE "inactive"]
    /\ preRestoreSessionActive' = [p \in Principals |->
         IF ActivateRestoredSession THEN TRUE ELSE FALSE]
    /\ oldKeysDecryptOnly' = TRUE
    /\ restorePhase' = "auth_bootstrapped"
    /\ UNCHANGED <<authVars, delVars, backupVars, restoreObservedSeq,
                   authSeqAtValidation, restoreAuthorityValid,
                   restoreReadOccurred, quotaCharge, quotaCertPersisted,
                   witnessVars>>

AttemptPreRestoreSession(p) ==
    /\ restorePhase \in {"auth_bootstrapped", "serving"}
    /\ IF ActivateRestoredSession
       THEN /\ preRestoreSessionActive' = [preRestoreSessionActive EXCEPT ![p] = TRUE]
            /\ UNCHANGED preRestoreBlocked
       ELSE /\ preRestoreBlocked' = TRUE
            /\ UNCHANGED preRestoreSessionActive
    /\ UNCHANGED <<authVars, delVars, backupVars, restoreVars, authGen,
                   preRestoreCredState, oldKeysDecryptOnly, rollbackRejected>>

AuditedReauthorizePrincipal(p) ==
    /\ restorePhase \in {"auth_bootstrapped", "serving"}
    /\ authGen > 1
    /\ preRestoreCredState[p] = "inactive"
    /\ preRestoreCredState' = [preRestoreCredState EXCEPT ![p] = "reauthorized_new_gen"]
    /\ UNCHANGED <<authVars, delVars, backupVars, restoreVars, authGen,
                   preRestoreSessionActive, oldKeysDecryptOnly, witnessVars>>

OpenRestoredServing ==
    /\ restorePhase = "auth_bootstrapped"
    /\ restoreAuthorityValid /\ quotaCertPersisted /\ authGen > 1
    /\ restorePhase' = "serving"
    /\ UNCHANGED <<authVars, delVars, backupVars, restoreObservedSeq,
                   authSeqAtValidation, restoreAuthorityValid,
                   restoreReadOccurred, quotaCharge, quotaCertPersisted,
                   credVars, witnessVars>>

Next ==
    \/ \E r \in Reservations, st \in {"reserved", "consumed", "cancelled"} :
          SetReservationAtCut(r, st)
    \/ \E d \in Deletions : BeginDeletion(d)
    \/ \E d \in Deletions : WriteAuthorityHead(d)
    \/ \E d \in Deletions : VerifyAuthorityHead(d)
    \/ \E d \in Deletions : CompleteDeletion(d)
    \/ BeginBackupPin
    \/ \E r \in Reservations, dst \in {"consumed", "fenced_cancel"} :
          RecordSealedDataReservation(r, dst)
    \/ SealBackup
    \/ \E s \in 0..MaxSeq : FetchAuthorityForRestore(s)
    \/ ValidateRestoreAuthority
    \/ ReadRestoredData
    \/ ReconcileRestoreQuotas
    \/ BootstrapRestoreAuth
    \/ \E p \in Principals : AttemptPreRestoreSession(p)
    \/ \E p \in Principals : AuditedReauthorizePrincipal(p)
    \/ OpenRestoredServing

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants

TypeOK ==
    /\ authSeq \in 0..MaxSeq
    /\ maxAuthSeqEver \in 0..MaxSeq
    /\ authChainValid \in BOOLEAN
    /\ \A d \in Deletions : delState[d] \in DelStates /\ delVerifiedSeq[d] \in 0..MaxSeq
    /\ \A r \in Reservations :
          /\ resAtCut[r] \in ResCutStates
          /\ resInData[r] \in ResDataStates
          /\ quotaCharge[r] \in 0..2
    /\ evidencePinned \in BOOLEAN
    /\ backupSealed \in BOOLEAN
    /\ backupAuthSeq \in 0..MaxSeq
    /\ restorePhase \in RestorePhases
    /\ restoreObservedSeq \in 0..MaxSeq
    /\ authSeqAtValidation \in 0..MaxSeq
    /\ restoreAuthorityValid \in BOOLEAN
    /\ restoreReadOccurred \in BOOLEAN
    /\ quotaCertPersisted \in BOOLEAN
    /\ authGen \in 1..2
    /\ \A p \in Principals :
          /\ preRestoreCredState[p] \in CredStates
          /\ preRestoreSessionActive[p] \in BOOLEAN
    /\ oldKeysDecryptOnly \in BOOLEAN
    /\ rollbackRejected \in BOOLEAN
    /\ preRestoreBlocked \in BOOLEAN

\* obligation: C12-6
MonotonicAuthorityHead ==
    /\ authSeq >= maxAuthSeqEver
    /\ \A s1, s2 \in 0..authSeq : s1 <= s2 => authDeleted[s1] \subseteq authDeleted[s2]

\* obligation: C12-6
DeletionNeverCompleteWithoutVerifiedHead ==
    \A d \in Deletions :
        delState[d] = "completed" =>
            /\ delVerifiedSeq[d] > 0
            /\ delVerifiedSeq[d] <= authSeq
            /\ d \in authDeleted[delVerifiedSeq[d]]

\* obligation: C12-6, D12-8
RestoreRejectsStaleOrRolledBackHead ==
    restorePhase \in {"authority_validated", "quota_reconciled",
                      "auth_bootstrapped", "serving"} =>
        /\ restoreAuthorityValid
        /\ restoreObservedSeq >= backupAuthSeq
        /\ restoreObservedSeq = authSeqAtValidation

\* obligation: C12-6, D12-8
NoReadBeforeAuthorityValidation ==
    restoreReadOccurred =>
        /\ restoreAuthorityValid
        /\ restorePhase \in {"authority_validated", "quota_reconciled",
                             "auth_bootstrapped", "serving"}

\* obligation: C12-4, C12-5, D12-8
ExactOneQuotaChargePerConsumedReservation ==
    quotaCertPersisted =>
        \A r \in Reservations :
            /\ (resInData[r] = "consumed" => quotaCharge[r] = 1)
            /\ (resInData[r] = "fenced_cancel" => quotaCharge[r] = 0)
            /\ (resInData[r] = "none" /\ resAtCut[r] \in {"reserved", "consumed"} => quotaCharge[r] = 1)
            /\ (resInData[r] = "none" /\ resAtCut[r] \in {"none", "cancelled"} => quotaCharge[r] = 0)

\* obligation: C12-7
PreRestoreCredentialsInactiveAfterRestore ==
    restorePhase \in {"auth_bootstrapped", "serving"} =>
        /\ authGen > 1
        /\ oldKeysDecryptOnly
        /\ \A p \in Principals : ~preRestoreSessionActive[p]

\* ---------------------------------------------------------------------------
\* Reachability Witnesses (each action property is VIOLATED when the step is reachable)

Unreachable_DeletionHeadVerified ==
    [][~(\E d \in Deletions :
            delState[d] # "completed" /\ delState'[d] = "completed" /\ delVerifiedSeq'[d] > 0)]_vars

Unreachable_RestoreRejectsRolledBackHead ==
    [][~(~rollbackRejected /\ rollbackRejected')]_vars

Unreachable_RestoreReconcilesPostCutReservation ==
    [][~(~quotaCertPersisted /\ quotaCertPersisted' /\ \E r \in Reservations :
            resAtCut'[r] = "none" /\ resInData'[r] = "consumed" /\ quotaCharge'[r] = 1)]_vars

Unreachable_RestoreBootstrapReauth ==
    [][~((restorePhase' = "serving" /\ \E p \in Principals :
             preRestoreCredState'[p] = "reauthorized_new_gen" /\ ~preRestoreSessionActive'[p])
         /\ ~(restorePhase = "serving" /\ \E p \in Principals :
             preRestoreCredState[p] = "reauthorized_new_gen" /\ ~preRestoreSessionActive[p]))]_vars

Unreachable_RestoreBlocksPreRestoreSession ==
    [][~(~preRestoreBlocked /\ preRestoreBlocked')]_vars

\* obligation: C12-4, D12-8
Unreachable_BackupPinsPostCutEvidence ==
    [][~(~backupSealed /\ backupSealed' /\ evidencePinned'
         /\ \E r \in Reservations : resInData'[r] # "none")]_vars

=============================================================================
