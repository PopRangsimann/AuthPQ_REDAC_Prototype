::: IEEEkeywords
Redactable Blockchain, Post-Quantum Security, Permissioned Blockchain,
Chameleon Hash, Batch Authorization, Scalable Redaction.
:::

# Introduction {#sec:introduction}

Permissioned blockchains provide an auditable shared ledger for
multi-organization applications, but strict immutability can conflict
with legitimate requirements to correct erroneous records, remove
sensitive information, or update obsolete content
 [@ref8; @ref20; @ref21; @ref28; @ref36]. Redactable blockchains address
this tension through controlled modification while preserving ledger
consistency. Chameleon hashes are widely used for this purpose because
authorized parties can adapt a commitment after modification without
breaking the blockchain linkage  [@ref1; @ref2; @ref6].

Existing studies strengthen redaction through distributed trapdoors,
threshold approval, fine-grained policies, and verifiable modification  
[@ref3; @ref7; @ref14; @ref18; @ref26; @ref31]. Post-quantum (PQ)
chameleon hashes have also emerged to protect this capability against
quantum-capable adversaries  [@ref9; @ref10; @ref16; @ref17; @ref35].
However, these mechanisms predominantly organize security-critical
processing around individual redaction requests. Under concurrent
workloads, request-level policy validation, multi-party authorization,
authenticated-state updates, and PQ chameleon-hash adaptation can
therefore incur substantial repeated cost.

Three limitations are particularly relevant. *First*, distributed and
policy-controlled schemes  [@ref1; @ref14; @ref26; @ref32] generally
authorize requests individually, repeating committee work even when
multiple eligible requests share the same committee and authorization
epoch. *Second*, naive batching does not solve this problem securely:
requests may differ in policy, target state, and freshness, so
collective approval must not allow an invalid or stale request to
inherit authorization from other batch members. *Third*, per-request
execution fails to exploit *target locality*. Multiple authorized
modifications may affect different leaves of the same transaction batch,
yet independent execution repeats overlapping Merkle updates and may
require a separate distributed PQ chameleon-hash adaptation for each
modification. Existing approaches address distributed authorization,
policy control, state processing, or PQ redaction 
[@ref1; @ref13; @ref16; @ref19; @ref26; @ref32], but do not jointly
exploit authenticated batching across both authorization and PQ state
adaptation while retaining request-level eligibility.

This observation motivates separating *validation granularity* from
*authorization and execution granularity*. Request eligibility must
remain individually established, whereas common committee work can be
amortized over an authenticated set of eligible requests. Likewise,
compatible state modifications can be coalesced when they affect the
same authenticated transaction batch. We therefore propose
*AuthPQ-REDAC*, a post-quantum redaction framework following the
principle of *validate individually, authorize collectively, and execute
coalesced*.

AuthPQ-REDAC first authenticates each request and validates its policy,
freshness, and target state. A successful validation produces an
*Authenticated Validation Commitment (AVC)* that binds the request,
proposed modification, policy, and authenticated state. Eligible AVCs
are then freshness-filtered and committed into an exact, canonically
ordered authorization snapshot. A $t$-of-$n$ committee authorizes this
snapshot once through a *Batch Authorization Certificate (BAC)*,
preventing requests from being inserted, removed, or modified without
invalidating the collective authorization.

Execution further exploits target locality. BAC-authorized requests are
revalidated for execution freshness and partitioned by affected
transaction batch. Compatible modifications within each batch are
combined into one Merkle-root transition, which is cryptographically
bound to its BAC before distributed PQ chameleon-hash adaptation. Thus,
for $m$ executable requests affecting $|\Omega|$ distinct transaction
batches, AuthPQ-REDAC requires at most $|\Omega|$ distributed
adaptations rather than up to $m$, where $|\Omega|\leq m$. This
establishes an end-to-end binding from individual validation to
collective authorization and the resulting coalesced state transition.

The main contributions are as follows:

- **Authenticated Adaptive Batch Authorization.** We introduce an
  AVC-to-BAC mechanism that decouples request-level validation from
  committee-level authorization. Independently validated and state-bound
  AVCs are freshness-filtered and committed into an exact authorization
  snapshot, allowing a $t$-of-$n$ committee decision to be amortized
  across multiple requests without allowing batch membership to
  substitute for individual eligibility.

- **BAC-Bound Coalesced Post-Quantum Redaction.** We introduce a
  target-local execution mechanism that decouples request-level
  authorization from state-update granularity. Compatible modifications
  within the same transaction batch are coalesced into one authenticated
  Merkle-root transition and one distributed PQ chameleon-hash
  adaptation. A BAC-bound transition commitment preserves the
  authorization-to-execution binding while reducing PQ adaptation from
  per-request to per-affected-batch granularity.

- **Security Under an Untrusted Validation Service.** Assuming a PQCH
  satisfying properties (i)--(v), we argue that AuthPQ-REDAC preserves
  batch-authorization soundness, authorization-to-execution binding, and
  threshold redaction safety without assuming an honest VPS. Committee
  spot-checks block invalid attestations with tunable probability and
  make any undetected one attributable, while epoch-based resharing, the
  required key-exposure-free and share-private PQCH, and version-checked
  finalization protect against compromised members and replayed, stale,
  or conflicting requests.

# Related Work {#sec:related}

Redactable blockchains commonly employ chameleon hashes to enable
authorized modification of committed data without invalidating the
blockchain structure [@ref1; @ref2; @ref6]. Since centralized trapdoor
ownership creates a privileged point of control, subsequent work has
introduced distributed and threshold redaction
mechanisms [@ref11; @ref23]. For example, Scheme [@ref1] distributes
redaction authority and provides consistency checking, while
Scheme [@ref26] employs $(t,n)$-threshold redaction to prevent a single
participant from independently modifying committed data. Other
approaches combine distributed redaction with accountability or
authorization
mechanisms [@ref3; @ref15; @ref18; @ref27; @ref33; @ref34]. Fine-grained
control has further been investigated through attribute- and
policy-based redaction [@ref4; @ref5; @ref7; @ref14; @ref32], including
policy-hiding mechanisms that protect sensitive authorization
conditions [@ref29; @ref32]. Redaction control has also been extended to
cross-chain and interoperable settings [@ref24; @ref30]. Verifiable and
auditable schemes additionally provide evidence for checking whether
modifications were properly performed [@ref12; @ref19; @ref31]. These
approaches strengthen authorization and accountability, but redaction is
predominantly organized around individual requests, causing threshold
authorization and associated cryptographic operations to be repeated
under concurrent workloads.

Scalability has been addressed through more efficient state maintenance,
verification, and redaction processing  
[@ref13; @ref19; @ref22; @ref25]. Such techniques reduce individual
components of the redaction path, including transaction resolution,
authenticated-state maintenance, and verification. Nevertheless,
multiple concurrent requests may expose additional opportunities that
per-request optimization does not capture. In particular, requests
validated under the same authorization epoch can share committee
authorization, while modifications affecting the same committed
transaction batch can share overlapping Merkle updates and the resulting
chameleon-hash adaptation. Naive batching alone is insufficient because
collective authorization must remain bound to the policy, target state,
and freshness conditions established for each individual request.

Post-quantum security further increases the importance of such
amortization. Quantum-resistant chameleon hashes have been studied for
redactable blockchains using lattice-based and related constructions
 [@ref9; @ref10; @ref16; @ref17; @ref35]. These approaches protect
controlled redaction against quantum-capable adversaries, but PQ
authentication, threshold operations, and distributed chameleon-hash
adaptation can increase computation and communication overhead when
repeatedly executed for individual requests. Existing work therefore
provides important building blocks for distributed authorization,
policy-controlled redaction, scalable state processing, and post-quantum
redaction, but does not jointly address how these expensive operations
can be safely shared across independently validated concurrent requests.

Block-level redaction  [@ref1; @ref8] adapts one chameleon hash per
block but authorizes modifications at block granularity, so individual
request eligibility is not preserved. Conversely, transaction-level
schemes  [@ref7; @ref26; @ref32] enforce per-request control but repeat
authorization and adaptation for every request. As summarized in
Table [1](#tab:comparison){reference-type="ref"
reference="tab:comparison"}, AuthPQ-REDAC combines per-request
eligibility with batch-level authorization and coalesced post-quantum
adaptation.

::: {#tab:comparison}
+------------+--------------+--------------+--------------+--------------+---------------+
| **Scheme** | **Dist.**    | **Policy**   | **PQ**       | **Batch      | **Coalesced** |
|            |              |              |              | Auth.**      |               |
+:===========+:============:+:============:+:============:+:============:+:=============:+
| [@ref1]    | $\checkmark$ | $\times$     | $\times$     | $\times$     | $\times$      |
+------------+--------------+--------------+--------------+--------------+---------------+
| [@ref7]    | $\times$     | $\checkmark$ | $\times$     | $\times$     | $\times$      |
+------------+--------------+--------------+--------------+--------------+---------------+
| [@ref8]    | $\circ$      | $\times$     | $\times$     | $\times$     | $\circ$       |
+------------+--------------+--------------+--------------+--------------+---------------+
| [@ref10]   | $\times$     | $\times$     | $\checkmark$ | $\times$     | $\times$      |
+------------+--------------+--------------+--------------+--------------+---------------+
| [@ref17]   | $\times$     | $\checkmark$ | $\checkmark$ | $\times$     | $\times$      |
+------------+--------------+--------------+--------------+--------------+---------------+
| [@ref26]   | $\checkmark$ | $\times$     | $\times$     | $\times$     | $\times$      |
+------------+--------------+--------------+--------------+--------------+---------------+
| [@ref32]   | $\times$     | $\checkmark$ | $\times$     | $\times$     | $\times$      |
+------------+--------------+--------------+--------------+--------------+---------------+
| **Ours**   | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$ | $\checkmark$  |
+------------+--------------+--------------+--------------+--------------+---------------+
| $\checkmark$: Supported; $\times$: Not supported; $\circ$: Partial (block-level only)  |
+----------------------------------------------------------------------------------------+

: Comparison with Representative Redactable Blockchain Schemes
:::

# Proposed AuthPQ-REDAC Framework {#sec:design}

AuthPQ-REDAC is designed to preserve request-level authorization while
amortizing expensive post-quantum operations across concurrent redaction
requests. Its central principle is to *validate individually, authorize
collectively, and execute coalesced*. This section presents the system
model, threat model, and four-phase redaction process.

## System Model {#sec:system-model}

AuthPQ-REDAC operates over a permissioned blockchain network (PBN)
maintained by a consortium and consists of the following entities.
Figure [1](#fig:framework){reference-type="ref"
reference="fig:framework"} presents the system model and the
interactions among the entities involved in transaction submission,
request validation, batch authorization, and post-quantum redaction.

<figure id="fig:framework" data-latex-placement="t">
<img src="./abrrr_system_model.png" />
<figcaption>System model of the proposed AuthPQ-REDAC
framework.</figcaption>
</figure>

- **Data Owner (DO):** Creates and submits redactable transactions, each
  bound to a redaction policy $PID_i$ registered by the consortium. The
  immutable transaction context remains bound to the original owner and
  policy after an authorized redaction.

- **Authorized Requester (AU):** Submits a signed redaction request for
  a committed transaction and provides the credentials or proof required
  by its redaction policy.

- **Validation and Policy Service (VPS):** Authenticates requests,
  verifies policy compliance and target-state freshness, and issues a
  signed commitment for each successfully validated request. The VPS is
  not fully trusted: its attestations are randomly re-verified by the
  committee and remain auditable by consortium members.

- **Redaction Committee (RC):** Consists of $n$ members, denoted
  $\mathcal{C}_e$, in authorization epoch $e$. At least $t$ members must
  authorize a request batch and participate in distributed post-quantum
  chameleon-hash (PQCH) adaptation. No individual member possesses the
  complete redaction trapdoor. At most $f$ members are compromised per
  epoch, with $n\geq 3f+1$ and $t=n-f$; hence $f<t$, the $n-f$ honest
  members can always form a quorum, and any two quorums intersect in at
  least one honest member.

- **Permissioned Blockchain Network (PBN):** Maintains transactions,
  authenticated commitments, redaction policies, and finalized state
  transitions under the consortium consensus protocol.

Let $H$ denote a quantum-resistant hash function, $\mathsf{PQSIG}$ a
post-quantum signature scheme, $\mathsf{PQZK}$ a post-quantum
zero-knowledge proof system, and $\mathsf{Merkle}$ a binary Merkle tree
over $H$, where $\mathsf{Merkle.Verify}$ checks a leaf against a root
using its authentication path and $\mathsf{Merkle.Update}$ recomputes a
root after replacing multiple leaves. $\mathsf{PQCH}$ is a distributed
post-quantum chameleon hash: $\mathsf{Hash}(pk_{\mathsf{CH}},M,r)$
hashes message $M$ with randomness $r$; each committee member uses its
trapdoor share $td_{e,k}$ to compute an adaptation share via
$\mathsf{PartAdapt}$, and $\mathsf{Combine}$ merges at least $t$ shares
into $r'$ such that
$\mathsf{Hash}(pk_{\mathsf{CH}},M',r')=\mathsf{Hash}(pk_{\mathsf{CH}},M,r)$.
We require (i) *collision resistance* without the trapdoor; (ii)
*threshold adaptation security*, i.e., fewer than $t$ shares of the same
epoch cannot produce a valid adaptation; (iii) *key-exposure
freeness* [@ref10], i.e., published collisions reveal neither the
trapdoor nor its shares, even after any number of adaptations of the
same commitment; (iv) *share privacy and verifiability*, i.e.,
adaptation shares reveal nothing about $td_{e,k}$ beyond the resulting
collision, yet each share can be checked for correctness against public
verification data produced by $\mathsf{DistSetup}$ and
$\mathsf{Reshare}$; and (v) *secure resharing*, i.e., $\mathsf{Reshare}$
preserves $pk_{\mathsf{CH}}$, reveals nothing about the trapdoor, and
yields shares that cannot be combined with those of other epochs.
Properties (iii) and (iv) are essential because each batch commitment
may be adapted repeatedly: a naive threshold variant that computes the
collision linearly from shares of a lattice trapdoor does not suffice,
since every adaptation then exposes a linear image of the trapdoor.
AuthPQ-REDAC uses $\mathsf{PQCH}$ as a black box; lattice-based
chameleon hashes [@ref9; @ref10; @ref35] provide building blocks, and
the framework applies to any instantiation satisfying (i)--(v).
AuthPQ-REDAC assumes that the underlying PBN satisfies its prescribed
consensus fault-tolerance condition.

## Threat Model {#sec:threat-model}

AuthPQ-REDAC considers an adversary that can observe blockchain state
and network-visible protocol messages, submit arbitrary redaction
requests, replay previously valid requests, and manipulate requests
during batch formation or execution. A malicious requester may attempt
to bypass the applicable policy, substitute proposed content after
validation, reuse a valid request against a newer blockchain state, or
obtain execution for a request that was not covered by the authorized
batch.

Committee members may also behave maliciously or collude. We assume
that, in each epoch, at most $f<t$ of the $n$ active committee members
are compromised, with $n\geq 3f+1$ and $t=n-f$
(Section [3.1](#sec:system-model){reference-type="ref"
reference="sec:system-model"}). The adversary may attempt to forge
collective approval, insert, remove, or replace requests after
authorization, reuse a valid Batch Authorization Certificate (BAC) for a
different request set or state transition, or generate PQCH adaptation
shares for an unauthorized transition. The VPS may also be compromised
and attest requests that do not satisfy their policies; AuthPQ-REDAC
does not assume an honest VPS, but detects and attributes such
misbehavior. The PBN consensus layer is assumed to correctly finalize
transactions according to its configured fault model; attacks on the
underlying consensus protocol are outside the scope of this work.

Accordingly, AuthPQ-REDAC targets three principal security properties:
(i) *batch-authorization soundness*, whereby only requests represented
by valid VPS-attested AVCs can be covered by a BAC, authorization
requires at least $t$ distinct valid committee approvals, and
attestations for ineligible requests are blocked with probability that
grows with the sampling rate and remain attributable to the VPS; (ii)
*authorization-to-execution binding*, whereby a BAC cannot be
transferred to a different request set, a modified target leaf, or an
unauthorized coalesced state transition; and (iii) *threshold redaction
safety*, whereby fewer than $t$ committee members cannot produce a valid
distributed PQCH adaptation. Freshness and version checks further
prevent replayed, stale, or conflicting requests from modifying the
finalized state.

The cryptographic and trust assumptions underlying these properties are
stated in Section [4](#sec:security){reference-type="ref"
reference="sec:security"}. Denial-of-service attacks, compromise of at
least $t$ committee members within an epoch, and failures beyond the
assumed PBN consensus fault model are outside the considered threat
model.

## System Process {#sec:system-process}

AuthPQ-REDAC consists of four phases, as presented below.

### **Phase 1: System and Commitment Initialization** {#sec:phase1 .unnumbered}

Phase 1 establishes the cryptographic parameters, redaction authority,
policies, and authenticated transaction state used by subsequent phases.
Let $\lambda$ denote the security parameter and $e$ the current
authorization epoch.

#### Step 1: Global and Committee Setup {#step-1-global-and-committee-setup .unnumbered}

The consortium instantiates the primitives introduced in
Section [3.1](#sec:system-model){reference-type="ref"
reference="sec:system-model"}, yielding the public system parameters
$$\begin{equation}
PP=(\lambda,H,\mathsf{PQSIG},\mathsf{PQZK},
\mathsf{PQCH},\mathsf{Merkle})
\label{eq:pp}
\end{equation}$$

Each registered entity $X$ that authenticates protocol messages obtains
a post-quantum signature key pair $$\begin{equation}
(sk_X,pk_X)\leftarrow
\mathsf{PQSIG.KeyGen}(1^\lambda)
\label{eq:pqsig-keygen}
\end{equation}$$ In particular, the requester $AU$, VPS $V$, and
committee members $C_k$ obtain $(sk_{AU},pk_{AU})$, $(sk_V,pk_V)$, and
$(sk_{C_k},pk_{C_k})$, respectively. Their authenticated public keys are
made available to the PBN and protocol participants.

For policies requiring private-attribute verification, the consortium
also initializes the PQZK system: $$\begin{equation}
(pk_{\mathsf{PQZK}},vk_{\mathsf{PQZK}})
\leftarrow
\mathsf{PQZK.Setup}(1^\lambda,\mathcal{R}_{P})
\label{eq:pqzk-setup}
\end{equation}$$ where $\mathcal{R}_{P}$ denotes the supported policy
relation. The proving and verification parameters are subsequently used
to generate and verify the policy-compliance proofs in Phase 2.

For authorization epoch $e$, the consortium selects the $n$ members of
the RC, $\mathcal{C}_e=\{C_1,\ldots,C_n\}$, with threshold $t$. The
distributed PQCH setup generates a common public key $pk_{\mathsf{CH}}$
and epoch-bound secret trapdoor shares: $$\begin{equation}
(pk_{\mathsf{CH}},
 \{td_{e,k}\}_{k=1}^{n})
\leftarrow
\mathsf{PQCH.DistSetup}(1^\lambda,n,t,e)
\label{eq:pqch-setup}
\end{equation}$$ This setup is executed once, at system initialization,
by a trusted setup procedure that securely delivers $td_{e,k}$ only to
$C_k$ and then erases the full trapdoor and all intermediate randomness.
The public key $pk_{\mathsf{CH}}$ is published. After setup, no single
entity possesses the complete redaction trapdoor, and at least $t$ valid
shares are required for distributed PQCH adaptation. Replacing this
one-time setup with a lattice-compatible distributed key generation
protocol remains an open problem
(Section [6](#sec:conclusion){reference-type="ref"
reference="sec:conclusion"}).

When the authorization epoch advances from $e$ to $e+1$, the committee
may change to $\mathcal{C}_{e+1}$ with $n'$ members and threshold $t'$.
Since every finalized batch state $S_b$ remains committed under the same
$pk_{\mathsf{CH}}$, the trapdoor is not regenerated; instead, a set
$\mathcal{K}_e\subseteq\mathcal{C}_e$ of committee members proactively
reshares its trapdoor shares to the new committee, where
$$\begin{equation}
\{td_{e+1,k'}\}_{k'=1}^{n'}
\leftarrow
\mathsf{PQCH.Reshare}\big(\{td_{e,k}\}_{k\in \mathcal{K}_e},
\mathcal{C}_{e+1},t'\big)
\label{eq:pqch-reshare}
\end{equation}$$ $$\begin{equation}
|\mathcal{K}_e|\geq t
\label{eq:reshare-quorum}
\end{equation}$$ The public key $pk_{\mathsf{CH}}$ is unchanged, so
existing commitments $CH_b$ remain adaptable. After resharing, members
of $\mathcal{C}_e$ erase $td_{e,k}$. Shares from different epochs cannot
be combined, so departing members, and shares compromised in earlier
epochs, cannot contribute to adaptation in epoch $e+1$.

#### Step 2: Redaction-Policy Registration {#step-2-redaction-policy-registration .unnumbered}

Before accepting redactable transactions, the consortium registers each
redaction policy $P_j$ under a unique identifier $PID_j$ and version
$pv_j$. The policy specifies the eligible requester conditions and
permitted redaction operations. Its authenticated commitment is
$$\begin{equation}
CP_j=H(PID_j\|pv_j\|H(P_j))
\label{eq:policy-commit}
\end{equation}$$ The PBN records $(PID_j,pv_j,CP_j)$ so that subsequent
request validation is bound to a specific policy state rather than only
to a policy identifier. For policies involving private requester
attributes, the corresponding relation under $\mathcal{R}_{P}$ is used
by the PQZK mechanism in Phase 2.

#### Step 3: Redaction-Aware Transaction Commitment {#step-3-redaction-aware-transaction-commitment .unnumbered}

Consider a transaction $T_i$ with unique identifier $TID_i$, submitted
by data owner $DO_i$ with content $m_i$, data type $DT_i$, applicable
policy $PID_i$, and timestamp $ts_i$. The owner generates fresh random
values $\rho_i$ and $n_i$ and derives $$\begin{equation}
Tag_i=H(TID_i\|n_i\|ts_i)
\label{eq:tag}
\end{equation}$$ Since $n_i$ is known only to $DO_i$, $Tag_i$ allows the
owner to later prove ownership of $T_i$ by revealing $n_i$.

AuthPQ-REDAC separates the transaction state into an immutable context
commitment $$\begin{equation}
I_i=
H(TID_i\|ID_{DO_i}\|DT_i\|PID_i\|pv_i\|
CP_i\|ts_i\|Tag_i)
\label{eq:immutable}
\end{equation}$$ and a redactable content commitment $$\begin{equation}
D_i=H(m_i\|\rho_i)
\label{eq:content-commit}
\end{equation}$$ The authenticated transaction leaf is
$$\begin{equation}
L_i=H(I_i\|D_i)
\label{eq:radc}
\end{equation}$$

An authorized modification replaces $(m_i,\rho_i,D_i)$ with
$(m_i',\rho_i',D_i')$, while $I_i$ remains unchanged. Thus, redaction
cannot silently modify the transaction identifier, data owner, data
type, or policy state bound to the original transaction. The transaction
content is kept separate from the hash-linked ledger. Each PBN node
stores $(m_i,\rho_i)$ in a local payload store indexed by $TID_i$,
whereas only the commitment $D_i$ enters the authenticated leaf $L_i$;
the fields of $I_i$ are recorded with the transaction on the PBN. Any
party holding the payload can verify it against the ledger by checking
$H(m_i\|\rho_i)=D_i$. This separation allows a redaction to physically
remove the old content from every node rather than only replacing its
commitment; whether the payload store is co-located with the PBN nodes
or realized as a separate replicated storage layer is an implementation
choice.

#### Step 4: Batch Commitment and Blockchain Anchoring {#step-4-batch-commitment-and-blockchain-anchoring .unnumbered}

Transactions are organized into batches. Let
$\mathcal{T}_b=(T_1,\ldots,T_N)$ denote batch $b$ with authenticated
leaves $(L_1,\ldots,L_N)$. The corresponding Merkle root is
$$\begin{equation}
MR_b=\mathsf{Merkle.Root}(L_1,\ldots,L_N)
\label{eq:merkle-root}
\end{equation}$$ Using fresh randomness $r_b$ and the initial batch
version $v_b=0$, the system constructs the PQCH commitment over the
version-bound state message $M_b$: $$\begin{equation}
M_b=H(\mathsf{ST}\|b\|MR_b\|v_b),\qquad
CH_b=\mathsf{PQCH.Hash}(pk_{\mathsf{CH}},M_b,r_b)
\label{eq:pqch-commit}
\end{equation}$$ where $\mathsf{ST}$ is a domain-separation tag. The
authenticated state $$\begin{equation}
S_b=(b,MR_b,CH_b,r_b,v_b,e)
\label{eq:batch-state}
\end{equation}$$ is finalized by the PBN according to its consensus
protocol. The system also maintains the mapping from each $TID_i$ to its
batch $b$ and leaf position for subsequent authenticated state
resolution.

The PBN links batches through $CH_b$ rather than $MR_b$: the block that
anchors batch $b$ includes $(b,CH_b)$ in its hash-linked content,
whereas $(MR_b,r_b,v_b)$ are maintained as the mutable state of the
batch. Any participant can check that this mutable state is consistent
with the anchored commitment by verifying
$\mathsf{PQCH.Hash}(pk_{\mathsf{CH}},M_b,r_b)=CH_b$. An authorized
redaction changes $MR_b$, $v_b$, and $r_b$ but leaves $CH_b$ unchanged
(Eq. ([\[eq:pqch-correct\]](#eq:pqch-correct){reference-type="ref"
reference="eq:pqch-correct"})), so the hash links of subsequent blocks
remain valid. A modified root without a matching threshold adaptation
fails this check. Since every earlier opening of $CH_b$ remains a valid
opening after adaptation, currency is established by the PBN rather than
by $CH_b$ alone: a verifier accepts $(MR_b,r_b,v_b)$ as current only if
it equals the corresponding values of the latest finalized $S_b$.
Because $M_b$ binds $v_b$, every opening also carries its version, and
the locked finalization of Phase 4 ensures that at most one opening per
version is ever finalized.

Since payloads are stored off-chain and $D_i$ is hiding, erasure itself
is achieved by payload deletion, and an append-only design recording
$D_i\rightarrow D_i'$ as a new update would also permit it. AuthPQ-REDAC
instead targets the chameleon-hash redactable-blockchain
model [@ref1; @ref2; @ref6], in which the original block remains the
authoritative record of $T_i$: its anchor $CH_b$ stays fixed, the
current content of $T_i$ remains at its original location $(b,pos_i)$,
and every change requires a $t$-of-$n$ trapdoor adaptation, so the
committee's threshold authorization is enforced cryptographically,
independently of the ledger's update logic. The AVC-to-BAC authorization
of Phase 3 applies equally to append-only designs, whereas coalesced
PQCH adaptation is specific to this model, where it removes the dominant
per-request cost.

Because $CH_b$ commits to the batch root rather than to individual
transactions, multiple authorized modifications affecting the same batch
can later be coalesced into one updated root $MR_b'$ and one distributed
PQCH adaptation $(r_b\rightarrow r_b')$. Phase 1 therefore establishes
the authenticated and post-quantum state used by the validation,
batch-authorization, and coalesced-redaction mechanisms in Phases 2--4.

### **Phase 2: Authenticated Request Validation** {#sec:phase2 .unnumbered}

Phase 2 independently validates each redaction request before it can
participate in batch authorization. A successfully validated request is
represented by an *Authenticated Validation Commitment (AVC)* that binds
the authenticated request, proposed modification, applicable policy, and
finalized blockchain state.

#### Step 1: Request Construction and Authentication {#step-1-request-construction-and-authentication .unnumbered}

Requester $AU$ proposes a modification of transaction $T_i$ by choosing
fresh randomness $\rho_i'$ and computing $$\begin{equation}
D_i'=H(m_i'\|\rho_i')
\label{eq:new-content-commit}
\end{equation}$$ The request is $$\begin{equation}
R_i=(ID_{AU},TID_i,op_i,D_i',e,ts_i^R,n_i^R)
\label{eq:req}
\end{equation}$$ where $op_i$ denotes the requested operation, $ts_i^R$
is the request timestamp, and $n_i^R$ is a fresh nonce. The requester
computes $$\begin{equation}
\sigma_i^R=
\mathsf{PQSIG.Sign}_{sk_{AU}}\!\left(H(R_i)\right)
\label{eq:req-sign}
\end{equation}$$ Using the registered $pk_{AU}$, the VPS verifies
$$\begin{equation}
\mathsf{PQSIG.Verify}_{pk_{AU}}
\!\left(H(R_i),\sigma_i^R\right)=1
\label{eq:req-verify}
\end{equation}$$ together with the validity of epoch $e$, request
freshness, i.e., $ts^{\mathsf{cur}}-W_R\le ts_i^R\le
ts^{\mathsf{cur}}+\delta_{\mathsf{clk}}$ for a freshness window $W_R$
and clock-skew bound $\delta_{\mathsf{clk}}$, and nonce uniqueness.
Since a request is accepted only within this interval, nonces need only
be retained for $W_R+\delta_{\mathsf{clk}}$. It then derives
$$\begin{equation}
RID_i=H(ID_{AU}\|TID_i\|n_i^R\|H(R_i))
\label{eq:rid}
\end{equation}$$ which identifies the authenticated request in
subsequent phases. Together with $R_i$, the requester delivers the
replacement payload $(m_i',\rho_i')$ to the VPS over a confidential
authenticated channel. The VPS checks $H(m_i'\|\rho_i')=D_i'$ and
rejects the request otherwise, so no request can be authorized whose new
content is unavailable. The payload is held in a staging area of the
payload store, keyed by $RID_i$, until the corresponding transition is
finalized or the request is rejected.

#### Step 2: Authenticated State and Policy Validation {#step-2-authenticated-state-and-policy-validation .unnumbered}

The VPS resolves $TID_i$ against the latest finalized PBN state and
obtains $$\begin{equation}
\mathcal{S}_i=(I_i,D_i,b,pos_i,MR_b,v_b,e_i)
\label{eq:tx-state}
\end{equation}$$ where $b$ and $pos_i$ identify the containing
transaction batch, $MR_b$ and $v_b$ are its current authenticated root
and version, and $e_i$ is the epoch recorded in $S_b$, i.e., the epoch
of its last finalized update. The VPS reconstructs $L_i=H(I_i\|D_i)$ and
verifies its Merkle authentication path $MP_i$: $$\begin{equation}
\mathsf{Merkle.Verify}(MR_b,L_i,pos_i,MP_i)=1
\label{eq:state-check}
\end{equation}$$ It also confirms that $(MR_b,CH_b,r_b,v_b,e_i)$
corresponds to the latest finalized state of batch $b$.

Using the recorded fields of $I_i$, after checking that they hash to
$I_i$, the VPS retrieves the policy identified by $(PID_i,pv_i)$ and
verifies $$\begin{equation}
CP_i
\stackrel{?}{=}
H(PID_i\|pv_i\|H(P_i))
\label{eq:policy-check}
\end{equation}$$ It then checks that $op_i$ is permitted by $P_i$. If
compliance depends on private requester attributes, $AU$ proves the
public statement $$\begin{equation}
\begin{split}
x_i=(&RID_i,TID_i,ID_{AU},op_i,D_i',PID_i,\\
&pv_i,CP_i,MR_b,v_b,e_i,e)
\end{split}
\label{eq:zk-statement}
\end{equation}$$ using a private witness $w_i$: $$\begin{equation}
\pi_i^{PQ}
\leftarrow
\mathsf{PQZK.Prove}(pk_{\mathsf{PQZK}},x_i,w_i)
\end{equation}$$ $$\begin{equation}
1
\stackrel{?}{=}
\mathsf{PQZK.Verify}
(vk_{\mathsf{PQZK}},x_i,\pi_i^{PQ})
\label{eq:zk-verify}
\end{equation}$$ Policies without private attributes are evaluated
directly by the VPS. For such requests, define
$h_i^{PQ}=H(\mathsf{NO\mbox{-}PQZK})$; otherwise,
$h_i^{PQ}=H(\pi_i^{PQ})$.

#### Step 3: Authenticated Validation Commitment {#step-3-authenticated-validation-commitment .unnumbered}

After all checks succeed, the VPS constructs $$\begin{equation}
\begin{split}
AVC_i=H(&RID_i\|H(R_i)\|I_i\|D_i\|D_i'\|PID_i\|pv_i\\
&\|CP_i\|b\|pos_i\|MR_b\|v_b\|e_i\|e\|h_i^{PQ})
\end{split}
\label{eq:avc}
\end{equation}$$ Thus, $AVC_i$ binds the request and proposed
modification to the exact transaction, policy version, and finalized
state against which they were validated. The VPS attests that these
checks succeeded by computing $$\begin{equation}
\alpha_i=
\mathsf{PQSIG.Sign}_{sk_V}
\left(H(RID_i\|AVC_i\|e)\right)
\label{eq:avc-attestation}
\end{equation}$$ The validated request forwarded for authorization is
$$\begin{equation}
VR_i=
(RID_i,AVC_i,b,pos_i,MR_b,v_b,e_i,e,\alpha_i)
\label{eq:validated-request}
\end{equation}$$

#### Step 4: Admission to Batch Authorization {#step-4-admission-to-batch-authorization .unnumbered}

Only successfully validated requests are inserted into the pending queue
$\mathcal{Q}_e$. For each such request, the VPS records the validation
evidence, available to consortium members for auditing,
$$\begin{equation}
VE_i=(R_i,\sigma_i^R,I_i,D_i,PID_i,pv_i,\pi_i^{PQ},cred_i,AVC_i,\alpha_i)
\label{eq:validation-evidence}
\end{equation}$$ where $cred_i$ is the requester's signed attribute
certificate evaluated directly by the VPS, which contains no secret
since private attributes are proven through $\pi_i^{PQ}$, and
$\pi_i^{PQ}$ is replaced by $\mathsf{NO\mbox{-}PQZK}$ for policies
without private attributes. During Phase 3, committee members verify
$\alpha_i$, recompute $AVC_i$ from $VR_i$ and $VE_i$, and recheck
leaf-level freshness and the authorization epoch. Because $\alpha_i$
authenticates the AVC issued after successful Phase 2 validation, this
costs one signature verification and a constant number of hash
evaluations per request, plus one full Phase 2 re-verification for the
sampled fraction $p$; batch authorization therefore repeats the full
request-specific validation only for sampled requests.

To avoid relying on the VPS without verification, each committee member
$C_k$ additionally re-verifies a random fraction $p$ of the requests in
each authorization snapshot. Each member selects its sample using its
own private randomness after the snapshot is fixed, so neither the VPS
nor the coordinator can predict or influence which requests are checked.
For each sampled request, $C_k$ repeats the Phase 2 checks using $VE_i$,
including recomputing $AVC_i$ and verifying $\pi_i^{PQ}$. If any check
fails, $C_k$ refuses to sign the snapshot and distributes $VE_i$ to the
committee as evidence of VPS misbehavior. So that no honest member
approves before such evidence arrives, members sign a snapshot only
after a spot-check window $\Delta_S$ has elapsed since its proposal,
where $\Delta_S$ exceeds the spot-check time plus the message-delay
bound $\delta_{\mathsf{net}}$ among committee members; every honest
member that receives valid evidence within $\Delta_S$ likewise refuses.
Since at most $f<t$ members are compromised, the snapshot then cannot
obtain $t$ approvals. The next coordinator excludes the request
identified by $VE_i$ and re-proposes the remaining requests, so an
invalid attestation delays, but does not block, the honest requests of
the same snapshot. An invalid request is therefore blocked before
authorization with probability at least $1-(1-p)^{n_h}$, where
$n_h\geq n-f$ is the number of honest committee members. Because
$\alpha_i$ is a non-repudiable signature and $VE_i$ is retained for
auditing, any invalid attestation that escapes sampling remains
attributable to the VPS, so repeated misbehavior is detected with
overwhelming probability. Since a redaction deletes content, however, an
invalid request that escapes sampling cannot be undone; the consortium
therefore sets $p=1$ for policies under which an unauthorized deletion
is unacceptable.

The AVC therefore forms the security boundary between individual
validation and collective authorization: each request is independently
authenticated, policy-validated, and bound to finalized state before
batching, while Phase 3 can collectively authorize the resulting AVCs
without treating batch membership itself as evidence of eligibility.

### **Phase 3: Authenticated Adaptive Batch Authorization** {#sec:phase3 .unnumbered}

Phase 3 converts individually validated AVCs into an authenticated
authorization batch. The objective is to amortize committee
authorization across multiple requests without allowing batch membership
to replace request-level eligibility. Accordingly, only fresh AVCs
admitted in Phase 2 can enter an authorization snapshot, and the
resulting authorization certificate is bound to its exact request
membership.

#### Step 1: Workload-Adaptive Batch Formation {#step-1-workload-adaptive-batch-formation .unnumbered}

Each authorization round is driven by a coordinator. To prevent any
single member from controlling batch formation, the coordinator role
rotates deterministically among committee members, with round $r$
coordinated by $C_{(r \bmod n)+1}$. The VPS forwards every validated
request $VR_i$, together with its evidence $VE_i$, to all committee
members, so each member maintains its own copy of the queue of validated
requests. A request is *overdue* at height $h_r$ if
$ts(h_r)-ts_i^R>T_{\max}$, where $ts(h_r)$ is the timestamp of block
$h_r$, so all honest members classify it identically. Each member
forwards every overdue request it holds to the current coordinator. A
member refuses to approve a snapshot that includes a non-overdue request
while omitting an overdue eligible request that the member forwarded to
the coordinator at least $\delta_{\mathsf{net}}$ before the proposal, or
that contains fewer than $\min(B_{\max},o_r)$ requests when $o_r$ such
overdue requests are eligible, where eligibility is determined after the
per-$TID_i$ selection of Step 2. The rule thus depends only on requests
the coordinator provably received, so differing queue views among honest
members cannot stall authorization. Since at most $f<t$ members are
compromised, a censoring coordinator cannot obtain $t$ approvals, the
omitted requests are included by the next coordinator, and under
overload the rule still admits a full batch of the oldest requests
rather than blocking every snapshot.

Let $\mathcal{Q}_e$ denote the queue of validated requests in
authorization epoch $e$. At authorization round $r$, the coordinator
estimates the recent request-arrival rate $\hat{\lambda}_r$ over a
window $W_\lambda$ and observes the number of eligible queued requests
$q_r=|\mathcal{Q}_e|$. The workload-derived target is $$\begin{equation}
\hat m_r=
\min\!\left\{
B_{\max},
\max\!\left(
B_{\min},
\left\lceil\hat{\lambda}_r T_{\max}\right\rceil
\right)
\right\}
\label{eq:batchtarget}
\end{equation}$$ where $B_{\min}$ and $B_{\max}$ bound the preferred
batch size and $T_{\max}$ bounds batching delay. When
$q_r\geq B_{\min}$, the batch contains $$\begin{equation}
m_r=\min\{q_r,\hat m_r\}
\label{eq:batchsize}
\end{equation}$$ When $o_r$ overdue eligible requests exist, $m_r$ is
raised to at least $\min(B_{\max},o_r)$. If fewer than $B_{\min}$
eligible requests are available, the round remains open until either
additional requests arrive or the oldest eligible request reaches
$T_{\max}$, at which point the available requests are processed. Thus,
heavy workloads favor larger authorization batches, whereas sparse
workloads remain latency-bounded.

#### Step 2: Freshness-Gated Authorization Snapshot {#step-2-freshness-gated-authorization-snapshot .unnumbered}

To ensure that all committee members evaluate the same state, the
coordinator of round $r$ fixes a reference height $h_r$, the height of
the latest finalized PBN block, and proposes the snapshot together with
$h_r$. Every member performs the attestation, freshness, and selection
checks below against the finalized state at height $h_r$ rather than its
own latest view, so honest members reach identical decisions for the
same proposal. A member that has not yet reached $h_r$ waits until it
does, and a proposed request that a member has not yet received can be
obtained from the coordinator, since it is self-authenticating through
its VPS attestation $\alpha_i$. Before batch construction, the committee
verifies the VPS attestation associated with each candidate $VR_i$:
$$\begin{equation}
\mathsf{PQSIG.Verify}_{pk_V}
\left(H(RID_i\|AVC_i\|e),\alpha_i\right)=1
\label{eq:phase3-avc-check}
\end{equation}$$ Each member then recomputes $AVC_i$ via
Eq. ([\[eq:avc\]](#eq:avc){reference-type="ref" reference="eq:avc"})
from $VR_i$ and $VE_i$, obtaining $CP_i$ from the PBN policy registry,
and excludes the request on any mismatch. This ensures that every value
used below, in particular $b_i$, $pos_i$, $D_i$, and $D_i'$, is exactly
the one validated and attested by the VPS rather than one supplied by
the coordinator. Freshness is then enforced at the granularity of the
target leaf rather than the entire transaction batch. Let
$MR_{b_i}^{\mathsf{cur}}$ denote the finalized root of batch $b_i$ at
height $h_r$, which may differ from the root $MR_{b_i}$ bound in $AVC_i$
if other leaves of the same batch have since been redacted. Using the
current authentication path $MP_i^{\mathsf{cur}}$, the committee
requires $$\begin{equation}
\mathsf{Merkle.Verify}\!\left(
MR_{b_i}^{\mathsf{cur}},\,H(I_i\|D_i),\,pos_i,\,MP_i^{\mathsf{cur}}
\right)=1
\label{eq:freshness-gate}
\end{equation}$$ and $e=e^{\mathsf{cur}}$. That is, the target leaf must
still contain exactly the content commitment $D_i$ against which the
request was validated, and the authorization epoch must remain current.
Because policy compliance in Phase 2 depends only on the immutable
context $I_i$, the current content $D_i$, and the requester's
credentials, modifications to other leaves of batch $b_i$ do not affect
the eligibility of $VR_i$. Since credentials may be revoked after
validation, the PBN also maintains a revocation list $\mathsf{RL}$, and
each member requires that $ID_{AU}$ in $R_i$ is not in $\mathsf{RL}$ at
height $h_r$. A request with an invalid AVC attestation, an expired
authorization epoch, a modified target leaf, or a revoked requester is
excluded before authorization. The validation-time values
$(MR_{b_i},v_{b_i},e_i)$ remain bound in $AVC_i$ for auditability.

Let $\mathcal{E}_r$ denote the remaining eligible requests. To avoid
authorizing conflicting modifications, at most one request per target
$TID_i$ is retained in $\mathcal{E}_r$, namely the one with the earliest
request timestamp $ts_i^R$ (ties broken by $RID_i$); the others remain
queued for later rounds. If $|\mathcal{E}_r|>m_r$, the $m_r$ requests
with the earliest request timestamps $ts_i^R$ are selected, with ties
broken by $RID_i$; if $|\mathcal{E}_r|<m_r$, $m_r$ is reduced to
$|\mathcal{E}_r|$. Oldest-first selection prevents eligible requests
from being repeatedly deferred, and since Phase 2 admits only requests
whose timestamps fall within $W_R$, a requester cannot gain significant
priority by backdating. To obtain a deterministic authorization
snapshot, the selected requests are then ordered lexicographically by
$RID_i$, yielding $$\begin{equation}
\mathcal{B}_r=(VR_1,\ldots,VR_{m_r})
\label{eq:authsnapshot}
\end{equation}$$

#### Step 3: Exact-Membership Batch Commitment {#step-3-exact-membership-batch-commitment .unnumbered}

For each request in $\mathcal{B}_r$, AuthPQ-REDAC constructs the
authorization leaf $$\begin{equation}
\eta_i=
H(\mathsf{AUTH}\|RID_i\|AVC_i\|\alpha_i)
\label{eq:batchleaf}
\end{equation}$$ where $\mathsf{AUTH}$ is a domain-separation tag. Since
$AVC_i$ already binds the authenticated request, proposed modification,
policy, validation evidence, and target state, these fields need not be
repeated in the batch leaf.

The canonically ordered leaves are committed through $$\begin{equation}
R_r^{A}=
\mathsf{Merkle.Root}(\eta_1,\ldots,\eta_{m_r})
\label{eq:authroot}
\end{equation}$$ A unique authorization-batch identifier is then derived
as $$\begin{equation}
BID_r=
H(\mathsf{BID}\|e\|r\|h_r\|m_r\|R_r^{A})
\label{eq:bid}
\end{equation}$$ and the committee authorization commitment is
$$\begin{equation}
C_r^{A}=
H(\mathsf{BATCH\mbox{-}AUTH}\|
BID_r\|e\|m_r\|R_r^{A})
\label{eq:batchcommit}
\end{equation}$$ Consequently, the authorization decision is bound to
one exact, canonically ordered set of independently validated requests.

#### Step 4: $t$-of-$n$ Batch Authorization {#step-4-t-of-n-batch-authorization .unnumbered}

Each committee member $C_k\in\mathcal{C}_e$ independently approves the
authorization snapshot only after the AVC, freshness, and spot-check
verifications succeed and the spot-check window $\Delta_S$ has closed
without valid evidence against the snapshot. An approving member
computes $$\begin{equation}
\sigma_{r,k}^{A}=
\mathsf{PQSIG.Sign}_{sk_{C_k}}(C_r^{A})
\label{eq:committee-sign}
\end{equation}$$ Let $A_r\subseteq\mathcal{C}_e$ be the set of distinct
approving members. Authorization succeeds only when $$\begin{equation}
|A_r|\geq t
\quad\land\quad
\bigwedge_{k\in A_r}
\mathsf{PQSIG.Verify}_{pk_{C_k}}
(C_r^{A},\sigma_{r,k}^{A})=1
\label{eq:threshold-condition}
\end{equation}$$ The resulting *Batch Authorization Certificate (BAC)*
is $$\begin{equation}
BAC_r=
\left(
BID_r,e,m_r,R_r^{A},
\{\sigma_{r,k}^{A}\}_{k\in A_r}
\right)
\label{eq:bac}
\end{equation}$$ Here, the BAC represents a $t$-of-$n$ authorization
certificate formed from individual PQ committee signatures; it does not
assume an aggregate or threshold-signature primitive.

For each $VR_i\in\mathcal{B}_r$, its membership is demonstrated by a
Merkle authentication path $\mu_{i,r}^{A}$ satisfying $$\begin{equation}
\mathsf{Merkle.Verify}
(R_r^{A},\eta_i,\mu_{i,r}^{A})=1
\label{eq:batch-membership}
\end{equation}$$ Under collision resistance of $H$ and unforgeability of
$\mathsf{PQSIG}$, inserting, removing, replacing, or modifying a request
changes the committed authorization snapshot and therefore requires a
new valid BAC.

#### Step 5: Authorization-to-Execution Handoff {#step-5-authorization-to-execution-handoff .unnumbered}

Phase 3 outputs $$\begin{equation}
\mathcal{A}_r=
\left(
\mathcal{B}_r,
BAC_r,
\{\mu_{i,r}^{A}\}_{i=1}^{m_r}
\right)
\label{eq:auth-output}
\end{equation}$$ to Phase 4. Because blockchain state may change between
authorization and execution, BAC membership alone does not imply
executability; Phase 4 rechecks the target leaf and authorization epoch
before applying each authorized modification.

The key distinction of AuthPQ-REDAC is therefore the separation of
*validation granularity* from *authorization granularity*. Request
authentication, policy compliance, and state binding remain individual
through $AVC_i$, whereas the common $t$-of-$n$ committee decision is
performed once over the exact AVC set committed by $R_r^{A}$. For $m_r$
requests, this shifts committee authorization from $m_r$ independent
authorization rounds to one authenticated batch decision while
preserving request-level eligibility and membership binding.

### **Phase 4: BAC-Bound Coalesced Post-Quantum Redaction** {#sec:phase4 .unnumbered}

Phase 4 executes BAC-authorized requests while coalescing compatible
modifications that affect the same transaction batch. This shifts
expensive Merkle updates and distributed PQCH adaptation from
per-request to per-affected-batch granularity. Execution is coordinated
by an executor, which may be any committee member (e.g., the round
coordinator); since committee members independently verify each
transition before contributing adaptation shares, the executor is not
trusted for correctness.

#### Step 1: Execution Admission {#step-1-execution-admission .unnumbered}

For each $VR_i\in\mathcal{B}_r$, the executor verifies $BAC_r$ and the
membership proof of
Eq. ([\[eq:batch-membership\]](#eq:batch-membership){reference-type="ref"
reference="eq:batch-membership"}). It then rechecks leaf-level
freshness,
Eq. ([\[eq:freshness-gate\]](#eq:freshness-gate){reference-type="ref"
reference="eq:freshness-gate"}), $e=e^{\mathsf{cur}}$, and
$ID_{AU}\notin\mathsf{RL}$ against the latest finalized state
$(MR_{b_i}^{\mathsf{cur}},r_{b_i}^{\mathsf{cur}},v_{b_i}^{\mathsf{cur}})$
of the target batch. The executor retrieves the staged replacement
payload $(m_i',\rho_i')$ for $RID_i$, which must satisfy
$H(m_i'\|\rho_i')=D_i'$. Requests whose target leaf has changed are
rejected and require revalidation, whereas requests targeting other
leaves of an updated batch remain executable. Since each authorization
snapshot contains at most one request per $TID_i$, conflicting requests
from different rounds are resolved by leaf-level freshness: once one of
them is executed, the others fail
Eq. ([\[eq:freshness-gate\]](#eq:freshness-gate){reference-type="ref"
reference="eq:freshness-gate"}) and require revalidation. Let
$\mathcal{X}_r$ denote the resulting executable set. In Steps 2--4,
$(MR_b,r_b,v_b)$ denote these current finalized values of batch $b$.

#### Step 2: Target-Local Coalescing {#step-2-target-local-coalescing .unnumbered}

Executable requests are partitioned by transaction batch:
$$\begin{equation}
\mathcal{X}_{r,b}
=\{VR_i\in\mathcal{X}_r:b_i=b\},
\qquad b\in\Omega_r
\label{eq:partition}
\end{equation}$$ where $\Omega_r$ is the set of affected batches. For
each admitted request, $$\begin{equation}
L_i=H(I_i\|D_i)
\longrightarrow
L_i'=H(I_i\|D_i'),
\qquad I_i'=I_i
\label{eq:newleaf}
\end{equation}$$ All modified leaves in batch $b$ are applied jointly:
$$\begin{equation}
MR_b'=
\mathsf{Merkle.Update}
(MR_b,\mathcal{L}_b,\mathcal{L}_b',
MP_b^{\mathsf{multi}})
\label{eq:coalesced}
\end{equation}$$ allowing shared authentication paths to be processed
once.

To fix exactly which modifications produced $MR_b'$, the executor
derives the change-set commitment $$\begin{equation}
\begin{split}
\Delta_{r,b}=H\big(&\mathsf{CHG}\,\|\,BID_r\,\|\,b\,\|\\
&(RID_i\|pos_i\|D_i\|D_i')_{VR_i\in\mathcal{X}_{r,b}}\big)
\end{split}
\label{eq:changeset}
\end{equation}$$ where $\mathsf{CHG}$ is a domain-separation tag and the
tuples are ordered by $pos_i$. Since at most one request per $TID_i$ is
admitted, this ordering is unique.

#### Step 3: BAC-Bound PQCH Adaptation {#step-3-bac-bound-pqch-adaptation .unnumbered}

Each resulting root transition is bound to its authorization batch and
its exact change set by $$\begin{equation}
C_{r,b}^{T}=
H(\mathsf{TRANS}\|BID_r\|b\|v_b\|
MR_b\|MR_b'\|R_r^{A}\|\Delta_{r,b})
\label{eq:transition-commit}
\end{equation}$$ Before contributing an adaptation share, each committee
member $C_k$ independently verifies that (i) $BAC_r$ is valid; (ii)
every tuple $(RID_i,pos_i,D_i,D_i')$ in $\Delta_{r,b}$ belongs to a
request with a valid membership proof under $R_r^{A}$, matches the
values bound by its recomputed $AVC_i$, and satisfies the admission
checks of Step 1; and (iii) recomputing
$\mathsf{Merkle.Update}(MR_b,\mathcal{L}_b,\mathcal{L}_b',
MP_b^{\mathsf{multi}})$ from these tuples yields exactly $MR_b'$. Only
then does $C_k$ compute its adaptation share from the version-bound
messages $M_b$ and $M_b'=H(\mathsf{ST}\|b\|MR_b'\|v_b+1)$ and bind it to
the transition commitment by signing both: $$\begin{equation}
\delta_{r,b,k}\leftarrow
\mathsf{PQCH.PartAdapt}
(td_{e,k},M_b,r_b,M_b')\label{eq:partadapt}
\end{equation}$$ $$\begin{equation}
\tau_{r,b,k}=
\mathsf{PQSIG.Sign}_{sk_{C_k}}\!\big(
H(\mathsf{SHARE}\|C_{r,b}^{T}\|\delta_{r,b,k})\big)
\label{eq:share-sign}
\end{equation}$$ where $\mathsf{SHARE}$ is a domain-separation tag. Each
The executor requests shares from $t$ members; each submits
$(\delta_{r,b,k},\tau_{r,b,k})$ to the PBN, where it is recorded under
the lock for $C_{r,b}^{T}$ and thus available to all committee members.
A share that is missing or fails the verification below is replaced by
requesting one from the next member, until $t$ valid shares are
recorded. Only shares that pass the share verification of property (iv)
and whose signatures $\tau_{r,b,k}$ verify under distinct committee
members of $\mathcal{C}_e$ for the same $C_{r,b}^{T}$ are accepted; a
share that fails verification is retained with its signature
$\tau_{r,b,k}$ as evidence against its signer. Any party holding at
least $t$ such shares derives $$\begin{equation}
r_b'\leftarrow
\mathsf{PQCH.Combine}
(\{\delta_{r,b,k}\}_{k\in T_{r,b}}),
\qquad |T_{r,b}|\geq t
\label{eq:combine}
\end{equation}$$ and accepts only if $$\begin{equation}
\begin{split}
\mathsf{PQCH.Hash}(pk_{\mathsf{CH}},M_b,r_b)
&=\mathsf{PQCH.Hash}(pk_{\mathsf{CH}},M_b',r_b')\\
&=CH_b
\end{split}
\label{eq:pqch-correct}
\end{equation}$$ Consequently, an executor cannot add, omit, or alter a
leaf modification in $MR_b'$ without changing $\Delta_{r,b}$, which
fails the members' recomputation; substituting $pos_i$, $D_i$, or
$D_i'$, which fails the AVC recomputation; or including a request
outside $R_r^{A}$, which fails the BAC membership check. Adaptation
shares therefore cannot be detached from the BAC-authorized change set
and its old-to-new state transition. Although every finalized redaction
publishes a PQCH collision and exposes adaptation shares to the
executor, properties (iii) and (iv) ensure that neither reveals the
trapdoor or any share.

#### Step 4: Locked Atomic Finalization {#step-4-locked-atomic-finalization .unnumbered}

Before requesting adaptation shares, the executor records a lock
$(b,v_b,C_{r,b}^{T})$ on the PBN, which consensus accepts only if
$v_b=v_b^{\mathsf{cur}}$ and no active lock exists for batch $b$.
Committee members contribute adaptation shares
(Eqs. ([\[eq:partadapt\]](#eq:partadapt){reference-type="ref"
reference="eq:partadapt"})--([\[eq:share-sign\]](#eq:share-sign){reference-type="ref"
reference="eq:share-sign"})) only for the currently locked
$C_{r,b}^{T}$. A transition that cannot obtain the lock, because another
transition on batch $b$ holds it or has already advanced
$v_b^{\mathsf{cur}}$, is *rebased* before any share is requested: its
requests are rechecked against the latest finalized state using
Eq. ([\[eq:freshness-gate\]](#eq:freshness-gate){reference-type="ref"
reference="eq:freshness-gate"}), the epoch check, and
$ID_{AU}\notin\mathsf{RL}$, and $MR_b'$, $\Delta_{r,b}$, and
$C_{r,b}^{T}$ are recomputed from the latest root. Since $BAC_r$ binds
the authorized request set rather than a batch version, rebasing does
not require new committee authorization. Requests whose target leaf was
itself modified fail
Eq. ([\[eq:freshness-gate\]](#eq:freshness-gate){reference-type="ref"
reference="eq:freshness-gate"}) and are returned for revalidation.

Finalization is permissionless: any party holding $r_b'$ may submit it.
The PBN finalizes the transition only if it holds the lock for
$(b,v_b)$, $BAC_r$ is valid, $C_{r,b}^{T}$ is correctly recomputed from
$(BID_r,b,v_b,MR_b,MR_b',R_r^{A},\Delta_{r,b})$,
Eq. ([\[eq:pqch-correct\]](#eq:pqch-correct){reference-type="ref"
reference="eq:pqch-correct"}) holds, every staged payload satisfies
$H(m_i'\|\rho_i')=D_i'$, and $v_b=v_b^{\mathsf{cur}}$. The resulting
state is $$\begin{equation}
S_b'=(b,MR_b',CH_b,r_b',v_b+1,e)
\label{eq:new-batch-state}
\end{equation}$$ A lock expires after a timeout only if fewer than $t$
verified shares for its $C_{r,b}^{T}$ are recorded on the PBN; otherwise
any party can combine $t$ verified shares and complete finalization, so
the lock persists until the transition is finalized. Since malformed
shares are rejected individually, a compromised member cannot block
finalization. Consequently, at most one transition, and hence at most
one opening of $CH_b$ per version, is finalized for each predecessor
state of a batch, and each finalized transition incurs exactly one
distributed PQCH adaptation, preserving
Eq. ([\[eq:adapt-count\]](#eq:adapt-count){reference-type="ref"
reference="eq:adapt-count"}).

Each executed request retains a compact binding $$\begin{equation}
EB_i=
H(RID_i\|AVC_i\|BID_r\|C_{r,b}^{T}\|v_b\|v_b+1)
\label{eq:execution-binding}
\end{equation}$$ linking individual validation, batch authorization, and
the finalized state transition. Once the transition is finalized, every
PBN node replaces $(m_i,\rho_i)$ with $(m_i',\rho_i')$ in its payload
store and permanently deletes the previous content and randomness. Only
the hiding commitment $D_i$ remains in audit records such as $AVC_i$,
and it reveals nothing about the deleted content because $\rho_i$ has
been erased.

For $m_r^{\mathsf{exec}}$ executable requests affecting $|\Omega_r|$
transaction batches, AuthPQ-REDAC performs only $$\begin{equation}
N_{\mathsf{PQCH}}=|\Omega_r|
\leq m_r^{\mathsf{exec}}
\label{eq:adapt-count}
\end{equation}$$ distributed PQCH adaptations, rather than up to one per
request. Distinct batches can be processed in parallel. Hence,
AuthPQ-REDAC preserves request-level authorization and accountability
while coalescing expensive post-quantum state adaptation at the
authenticated transaction-batch level.

# Security Analysis {#sec:security}

#### Security Assumptions. {#security-assumptions. .unnumbered}

We assume collision resistance of $H$, EUF-CMA security of
$\mathsf{PQSIG}$, security of the underlying PQZK scheme, and properties
(i)--(v) of the distributed PQCH
(Section [3.1](#sec:system-model){reference-type="ref"
reference="sec:system-model"}). Registered public keys and committee
membership are authenticated, and the signing keys and PQCH shares of
uncompromised entities remain secret. The VPS is not assumed to be
honest; instead, its attestations are spot-checked by the committee and
remain auditable through $VE_i$, so VPS misbehavior is detected with
probability that grows with the sampling rate $p$ and with each repeated
violation, and is always attributable. The one-time PQCH setup is
executed honestly and erases the full trapdoor after distributing the
shares. In each epoch, at most $f$ of the $n$ active committee members
are compromised, with $n\geq 3f+1$ and $t=n-f$, and members erase their
shares after resharing. The PBN consensus correctly exposes and
finalizes authenticated state according to its fault model, and messages
among honest committee members are delivered within a known delay bound
$\delta_{\mathsf{net}}$.

## Authenticated Batch-Authorization Soundness

**Claim 1.** An adversary cannot cause a request without a VPS-attested
AVC to be covered by a valid $BAC_r$, except with negligible
probability; an ineligible request with a VPS-attested AVC is blocked
with probability at least $1-(1-p)^{n_h}$, and always when $p=1$, and
otherwise remains attributable to the VPS.

*Proof sketch.* Each authorization leaf
$\eta_i=H(\mathsf{AUTH}\|RID_i\|AVC_i\|\alpha_i)$ contains a
VPS-authenticated AVC, and the committee verifies $\alpha_i$ and
leaf-level freshness before constructing $R_r^{A}$. The BAC requires at
least $t$ valid committee signatures over the commitment to this exact
root. Inserting, replacing, or modifying a request after authorization
would therefore require forging a VPS attestation, finding a hash
collision that preserves the committed root, or obtaining a new set of
at least $t$ valid committee approvals. Under the stated assumptions,
these events occur only with negligible probability. Thus, batch
membership cannot substitute for individual request validation.
Separately, a misbehaving VPS that attests an ineligible request is
blocked before authorization with probability at least $1-(1-p)^{n_h}$,
where $n_h\geq n-f$ is the number of honest committee members, and is
otherwise identifiable afterwards from $VE_i$ and its non-repudiable
attestation $\alpha_i$. The bound relies on the spot-check window
$\Delta_S$, which ensures that evidence from any detecting honest member
reaches all honest members before they sign.

## Authorization-to-Execution Binding

**Claim 2.** A valid BAC cannot be transferred to a different request
set, a modified target leaf, or an unauthorized coalesced state
transition except with negligible probability.

*Proof sketch.* Execution requires a valid membership proof under the
BAC-committed root $R_r^{A}$, a recomputation of $AVC_i$ that fixes the
attested values $(b_i,pos_i,D_i,D_i')$, and a leaf-level freshness proof
showing that each target leaf still holds this $D_i$. Substituting any
of these values would require a collision in $H$ or a forged VPS
attestation. Each coalesced transition is further committed by
$C_{r,b}^{T}$ in
Eq. ([\[eq:transition-commit\]](#eq:transition-commit){reference-type="ref"
reference="eq:transition-commit"}), where $\Delta_{r,b}$ commits to the
exact set of applied leaf modifications. Changing the authorized request
set, target batch, predecessor version, old/new Merkle root, or any
applied modification therefore changes the transition commitment.

Coalesced and concurrent execution preserve this binding. Committee
members contribute adaptation shares only after recomputing $MR_b'$ from
$\Delta_{r,b}$, so an executor cannot obtain a valid adaptation for a
root that includes unauthorized or omitted modifications without
violating collision resistance of $H$ or the Merkle construction.
Leaf-level freshness preserves eligibility because the Phase 2 policy
decision depends only on $I_i$, $D_i$, and the requester's credentials,
none of which are affected by modifications to other leaves. Finally,
the PBN's lock and version check ensure that at most one transition is
finalized per predecessor state and that no two finalized openings of
$CH_b$ share a version. Reusing a BAC or adaptation against another
state would thus require violating the authenticated commitment,
signature, or PQCH assumptions.

## Threshold Redaction and Commitment Preservation

**Claim 3.** An adversary controlling fewer than $t$ committee members
cannot produce a valid distributed PQCH adaptation, while a correctly
authorized coalesced adaptation preserves the PQCH commitment and
immutable transaction context.

*Proof sketch.* The PQCH trapdoor is distributed among the committee,
and adaptation requires at least $t$ valid shares bound to the same
transition commitment. Hence, fewer than $t$ compromised members cannot
generate a valid adaptation by property (ii) of the distributed PQCH.
Repeated redactions do not help the adversary accumulate trapdoor
information, since published collisions and observed adaptation shares
reveal nothing about the trapdoor or uncompromised shares by properties
(iii) and (iv). For a valid authorized transition, the reconstructed
randomness $r_b'$ must satisfy
Eq. ([\[eq:pqch-correct\]](#eq:pqch-correct){reference-type="ref"
reference="eq:pqch-correct"}), so the PQCH commitment $CH_b$ remains
unchanged.

Coalesced redaction also preserves the immutable transaction context:
each modified leaf retains $I_i$ and changes only its redactable
commitment $D_i$. Coalesced execution therefore updates the
authenticated content state while preserving both the immutable
transaction-policy context and the PQCH linkage.

## Freshness, Replay, and Deletion

A replayed request is rejected by the VPS nonce check and, in a later
epoch, by the epoch check $e=e^{\mathsf{cur}}$. A stale request, whose
target leaf has changed since validation, fails
Eq. ([\[eq:freshness-gate\]](#eq:freshness-gate){reference-type="ref"
reference="eq:freshness-gate"}) in Phase 3 or Phase 4. Conflicting
requests on the same leaf are never authorized together, since each
snapshot contains at most one request per $TID_i$, and once one of them
is executed, the others become stale. The lock and version check of
Phase 4 further ensure that at most one transition, and hence one
opening of $CH_b$, is finalized per predecessor state of each batch. A
coordinator cannot censor requests, since honest members refuse
snapshots that omit forwarded overdue requests while including newer
ones, and the coordinator role rotates. Finally, every honest node
deletes the previous content $(m_i,\rho_i)$ after finalization. As in
any redactable blockchain, however, AuthPQ-REDAC cannot force the
deletion of copies retained by compromised nodes or by parties that read
the content before redaction; it guarantees removal from all honest
nodes and from the current ledger state.

Overall, the AVC-to-BAC construction preserves individual validation
under collective authorization, while the BAC-bound transition
commitment preserves authorization-to-execution binding under coalesced
processing. AuthPQ-REDAC therefore shifts common committee authorization
and PQCH adaptation from per-request to authenticated batch granularity
without weakening the request- and state-level bindings established by
the protocol.

# Experimental Evaluation {#sec:evaluation}

We evaluate AuthPQ-REDAC with three objectives: (i) quantify end-to-end
scalability under increasing redaction workloads; (ii) determine how
authenticated batch authorization amortizes committee cost; and (iii)
measure the blockchain-processing benefit of coalescing authorized
modifications. These experiments directly evaluate the two principal
mechanisms of AuthPQ-REDAC: AVC-to-BAC authorization and BAC-bound
coalesced PQ redaction.

## Experimental Setup

The prototype implements the AuthPQ-REDAC workflow using ML-DSA-65 for
post-quantum signatures, SHA3-256 for cryptographic hashing, a binary
SHA3-based Merkle tree for authenticated state, and an SIS-based
post-quantum chameleon-hash construction   [@ref9; @ref16; @ref35]. The
permissioned blockchain is implemented using Hyperledger Besu with QBFT
consensus. Components are deployed using Docker on XXX. Unless otherwise
stated, the committee contains XXX members with authorization threshold
XXX.

We compare AuthPQ-REDAC with three representative redactable-blockchain
schemes: Scheme [@ref1], representing distributed threshold redaction;
Scheme [@ref26], providing robust threshold-based redaction; and
Scheme [@ref32], supporting fine-grained policy-controlled redaction.
These baselines capture the principal authorization and redaction
mechanisms most relevant to AuthPQ-REDAC while keeping the evaluation
focused.

## **Experiment 1: End-to-End Scalability** {#experiment-1-end-to-end-scalability .unnumbered}

This experiment evaluates the complete AuthPQ-REDAC pipeline under
increasing redaction workloads. The request arrival rate is varied from
100 to 5,000 requests/s, and we measure (i) completed redactions per
second and (ii) $p95$ end-to-end latency from request submission to
blockchain finalization. The measurement therefore covers request-level
validation, AVC-to-BAC authorization, coalesced state processing, and
PQCH adaptation.

Figure [2](#fig:e2e){reference-type="ref" reference="fig:e2e"}(a) shows
that AuthPQ-REDAC initially benefits from increased opportunities for
batch authorization and coalesced processing, reaching approximately 120
completed redactions/s around 250 requests/s. Beyond its sustainable
processing region, queue accumulation causes throughput to decline.
Scheme [@ref26] achieves higher raw throughput at heavy offered loads,
reaching approximately 140 redactions/s, whereas Scheme [@ref1]
saturates at a lower throughput and Scheme [@ref32] remains
substantially lower across the evaluated range.

Figure [2](#fig:e2e){reference-type="ref" reference="fig:e2e"}(b) shows
the corresponding $p95$ latency. AuthPQ-REDAC maintains low latency
under light load but experiences rapidly increasing queueing delay as
the arrival rate approaches and exceeds its processing capacity. At
heavy offered loads, its latency converges toward approximately
80--90 s, similar to the saturated behavior of the stronger baselines.
These high values represent overload-induced queueing rather than normal
operating latency.

Overall, the results characterize the sustainable operating region of
AuthPQ-REDAC and show that its additional authenticated validation,
multi-party authorization, and post-quantum state processing can be
supported at substantial concurrent request rates. AuthPQ-REDAC does not
target unconditional raw-throughput superiority over lighter redaction
schemes; instead, E2 and E3 separately quantify how batch authorization
and coalesced execution amortize the additional security-processing
costs.

<figure id="fig:e2e" data-latex-placement="t">
<span class="image placeholder" data-original-image-src="fig_e2e.pdf"
data-original-image-title="" width="\columnwidth"></span>
<figcaption>End-to-end scalability versus request arrival rate: (a)
completed redactions per second and (b) <span
class="math inline"><em>p</em>95</span> end-to-end latency.</figcaption>
</figure>

## **Experiment 2: Batch-Authorization Amortization** {#experiment-2-batch-authorization-amortization .unnumbered}

This experiment isolates the cost and amortization benefit of
authenticated batch authorization in Phase 3. We first vary the
authorization batch size $m\in\{1,8,32,64,128,256\}$ and measure the
amortized authorization latency per request. We then fix $m=64$ and vary
the committee size $n\in\{4,7,10,16,32\}$, with
$t=\lfloor2n/3\rfloor+1$, to evaluate sensitivity to multi-party
authorization. Authorization latency is measured from formation of the
eligible validated-request snapshot to availability of the corresponding
BAC; Phase 2 AVC generation is therefore excluded.

Figure [3](#fig:authorization){reference-type="ref"
reference="fig:authorization"}(a) shows that the amortized authorization
cost of AuthPQ-REDAC decreases from approximately 3.2 ms/request at
$m=1$ to approximately 1.4 ms/request as the batch size increases.
Although every request retains its individual AVC, the common $t$-of-$n$
committee decision is performed once over the exact request set
committed by $R_r^{A}$. Its amortized cost can be expressed as
$$\begin{equation}
T_{\mathsf{auth/request}}
\approx
T_{\mathsf{req}}
+
\frac{T_{\mathsf{BAC}}(n,t)}{m}
\label{eq:auth-amortization}
\end{equation}$$ where $T_{\mathsf{req}}$ captures per-request
AVC-attestation and freshness verification within Phase 3, while
$T_{\mathsf{BAC}}(n,t)$ includes authorization-root construction and the
committee operations required to produce and verify a valid BAC.

Some baselines have lower absolute per-request authorization cost
because they provide lighter authorization semantics. The relevant
result is therefore the reduction in AuthPQ-REDAC's own amortized cost
as $m$ increases, demonstrating that independently validated requests
can share the common committee decision without replacing request-level
eligibility with batch-level trust.

Figure [3](#fig:authorization){reference-type="ref"
reference="fig:authorization"}(b) evaluates a 64-request batch while
increasing the committee size. AuthPQ-REDAC requires approximately
90--100 ms per batch across the evaluated configurations, whereas
Scheme [@ref32] exhibits substantially greater growth with committee
size. The results indicate that BAC-based authorization keeps the common
committee operation at batch granularity even as multiple independently
validated requests are authorized together.

Overall, E2 confirms the first core contribution of AuthPQ-REDAC: the
AVC-to-BAC construction preserves request-level validation while
amortizing the common $t$-of-$n$ authorization cost across the
authenticated request batch.

<figure id="fig:authorization" data-latex-placement="t">
<span class="image placeholder"
data-original-image-src="fig_authorization.pdf"
data-original-image-title="" width="\columnwidth"></span>
<figcaption>AVC-to-BAC authorization performance: (a) amortized
authorization latency versus batch size and (b) per-batch authorization
latency versus committee size for <span
class="math inline"><em>m</em> = 64</span>.</figcaption>
</figure>

## **Experiment 3: BAC-Bound Coalesced Redaction** {#experiment-3-bac-bound-coalesced-redaction .unnumbered}

The final experiment evaluates the second core contribution: BAC-bound
coalesced post-quantum redaction. Unlike authorization amortization, the
execution benefit depends not only on the number of authorized requests
but also on their *target locality*. We therefore fix the executable
batch size at $m=64$ and vary the Zipf skew of target transaction
batches as $s\in\{0,0.4,0.8,1.2\}$, where $s=0$ represents uniformly
distributed targets and larger $s$ concentrates requests on fewer
transaction batches. For each configuration, we measure (i) the number
of distributed PQCH adaptations per 1,000 finalized redactions and (ii)
the amortized blockchain processing cost per redaction.

Let $\Omega_r$ denote the set of distinct transaction batches affected
by the executable requests in round $r$. AuthPQ-REDAC performs one
coalesced Merkle-root transition and one distributed PQCH adaptation for
each affected batch, giving $$\begin{equation}
N_{\mathsf{PQCH}}=|\Omega_r|
\leq m_r^{\mathsf{exec}}
\label{eq:pqch-reduction}
\end{equation}$$ Consequently, increasing target locality reduces
$|\Omega_r|/m_r^{\mathsf{exec}}$ and increases the opportunity for
coalesced execution.

Figure [4](#fig:coalescing){reference-type="ref"
reference="fig:coalescing"}(a) shows that independently processed
schemes require approximately one PQCH adaptation per finalized
redaction, whereas AuthPQ-REDAC requires progressively fewer adaptations
as target locality increases. This reduction follows directly from
grouping BAC-authorized modifications by affected transaction batch and
adapting the resulting Merkle root once rather than independently
adapting each modified leaf.

Figure [4](#fig:coalescing){reference-type="ref"
reference="fig:coalescing"}(b) shows the corresponding blockchain
processing cost. As more authorized requests share the same target
batches, the cost of Merkle-state processing and PQCH adaptation is
amortized across multiple redactions. The benefit is smaller under
uniformly distributed targets, where $|\Omega_r|$ approaches the number
of executable requests, and becomes larger under clustered workloads
where $|\Omega_r|\ll m_r^{\mathsf{exec}}$.

These results demonstrate that AuthPQ-REDAC does not eliminate the cost
of post-quantum redaction; rather, it changes the dominant execution
granularity from individual requests to distinct affected transaction
batches. Together with E2, this confirms the intended separation between
authorization and execution granularity: committee authorization is
amortized over the BAC, while PQCH adaptation is amortized according to
target locality.

<figure id="fig:coalescing" data-latex-placement="t">
<span class="image placeholder"
data-original-image-src="fig_coalescing.pdf"
data-original-image-title="" width="\columnwidth"></span>
<figcaption>Effect of target locality on BAC-bound coalesced redaction:
(a) distributed PQCH adaptations per 1,000 finalized redactions and (b)
amortized blockchain processing cost per redaction.</figcaption>
</figure>

# Conclusion {#sec:conclusion}

This paper presented AuthPQ-REDAC, a scalable post-quantum redaction
framework for permissioned blockchains. AuthPQ-REDAC separates
request-level validation from collective processing through AVC-to-BAC
authorization, while BAC-bound coalesced execution combines compatible
modifications into a shared Merkle-root transition and distributed PQCH
adaptation. Experimental results demonstrate that batch authorization
amortizes committee overhead and that coalesced execution reduces
redundant PQCH processing as target locality increases. Overall,
AuthPQ-REDAC follows the principle of *validate individually, authorize
collectively, and execute coalesced*, preserving request- and
state-level security bindings while shifting expensive post-quantum
operations from per-request to authenticated batch granularity. The
current design relies on a one-time trusted PQCH setup and on a PQCH
instantiation that jointly provides threshold adaptation, resharing,
key-exposure freeness, and share privacy; it detects VPS misbehavior
probabilistically through spot-checks, so an invalid redaction that
escapes sampling is attributable but irreversible unless $p=1$, and it
can guarantee content deletion only on honest nodes. Future work will
construct such a lattice-based PQCH with distributed key generation,
decentralize request validation, and investigate adaptive execution
under more dynamic redaction workloads.

# Acknowledgment

This research has been supported by the Thammasat University Research
Unit in Cyber Security.

::: thebibliography
99

C. Li, Q. Shen, and Z. Wu, "Redactable Blockchain From Decentralized
Chameleon Hash Functions, Revisited," *IEEE Trans. Comput.*, vol. 74,
no. 6, pp. 1911--1920, Jun. 2025, doi: 10.1109/TC.2025.3544878.

K. Huang, X. Zhang, Y. Mu, X. Wang, G. Yang, X. Du, F. Rezaeibagha, Q.
Xia, and M. Guizani, "Building Redactable Consortium Blockchain for
Industrial Internet-of-Things," *IEEE Trans. Ind. Informat.*, vol. 15,
no. 6, pp. 3670--3679, Jun. 2019, doi: 10.1109/TII.2019.2901011.

W. Wang, L. Wang, J. Duan, X. Tong, and H. Peng, "Redactable Blockchain
Based on Decentralized Trapdoor Verifiable Delay Functions," *IEEE
Trans. Inf. Forensics Security*, vol. 19, pp. 7492--7507, 2024, doi:
10.1109/TIFS.2024.3431917.

H. Guo, W. Gan, M. Zhao, C. Zhang, T. Wu, L. Zhu, and J. Xue, "PriChain:
Efficient Privacy-Preserving Fine-Grained Redactable Blockchains in
Decentralized Settings," *Chin. J. Electron.*, vol. 34, no. 1, pp.
82--97, Jan. 2025, doi: 10.23919/cje.2023.00.305.

D. Zhang, J. Le, X. Lei, T. Xiang, and X. Liao, "Secure Redactable
Blockchain With Dynamic Support," *IEEE Trans. Dependable Secure
Comput.*, vol. 21, no. 2, pp. 717--731, Mar.--Apr. 2024, doi:
10.1109/TDSC.2023.3261343.

X. Wu, X. Du, Q. Yang, N. Wang, and W. Wang, "Redactable Consortium
Blockchain Based on Verifiable Distributed Chameleon Hash Functions,"
*J. Parallel Distrib. Comput.*, vol. 183, Art. no. 104777, Jan. 2024,
doi: 10.1016/j.jpdc.2023.104777.

D. Derler, K. Samelin, D. Slamanig, and C. Striecks, "Fine-Grained and
Controlled Rewriting in Blockchains: Chameleon-Hashing Gone
Attribute-Based," in *Proc. Netw. Distrib. Syst. Secur. Symp. (NDSS)*,
San Diego, CA, USA, 2019, doi: 10.14722/ndss.2019.23066.

G. Ateniese, B. Magri, D. Venturi, and E. Andrade, "Redactable
Blockchain---or---Rewriting History in Bitcoin and Friends," in *Proc.
IEEE Eur. Symp. Secur. Privacy (EuroS&P)*, Paris, France, 2017, pp.
111--126, doi: 10.1109/EuroSP.2017.37.

C. Peng, H. Xu, and P. Li, "Redactable Blockchain Using Lattice-Based
Chameleon Hash Function," in *Proc. Int. Conf. Blockchain Technol. Inf.
Secur. (ICBCTIS)*, 2022, pp. 94--98, doi:
10.1109/ICBCTIS55569.2022.00032.

C. Wu, L. Ke, and Y. Du, "Quantum Resistant Key-Exposure Free Chameleon
Hash and Applications in Redactable Blockchain," *Inf. Sci.*, vol. 548,
pp. 438--449, Feb. 2021, doi: 10.1016/j.ins.2020.10.008.

K. Y. Chan, L. Chen, Y. Tian, and T. H. Yuen, "Reconstructing Chameleon
Hash: Full Security and the Multi-Party Setting," in *Proc. 19th ACM
Asia Conf. Comput. Commun. Secur. (ASIA CCS)*, Singapore, 2024, pp.
1066--1081, doi: 10.1145/3634737.3656291.

X. Zhang, Z. Cai, K. Chen, G. Ha, and C. Jia, "Efficient Auditing and
Querying in Verifiable Redactable Blockchain: A Lightweight VDS Protocol
With Integrity Verification," in *Proc. IEEE 24th Int. Conf. Trust,
Secur. Privacy Comput. Commun. (TrustCom)*, Guiyang, China, 2025, pp.
504--511, doi: 10.1109/Trustcom66490.2025.00062.

K. Huang, X. Zhang, Y. Mu, F. Rezaeibagha, and X. Du, "Scalable and
Redactable Blockchain With Update and Anonymity," *Inf. Sci.*, vol. 546,
pp. 25--41, Feb. 2021, doi: 10.1016/j.ins.2020.07.016.

Y. Dong, Y. Li, Y. Cheng, and D. Yu, "Redactable Consortium Blockchain
With Access Control: Leveraging Chameleon Hash and Multi-Authority
Attribute-Based Encryption," *High-Confidence Comput.*, vol. 4, no. 1,
Art. no. 100168, Mar. 2024, doi: 10.1016/j.hcc.2023.100168.

Y. Zhang, Z. Ma, S. Luo, and P. Duan, "Dynamic Trust-Based Redactable
Blockchain Supporting Update and Traceability," *IEEE Trans. Inf.
Forensics Security*, vol. 19, pp. 821--834, 2024, doi:
10.1109/TIFS.2023.3326379.

X. Wang, Y. Chen, X. Zhu, C. Li, and K. Fang, "A Redactable Blockchain
Scheme Supporting Quantum-Resistance and Trapdoor Updates," *Appl.
Sci.*, vol. 14, no. 2, Art. no. 832, Jan. 2024, doi:
10.3390/app14020832.

J. B. Klamti and M. A. Hasan, "Revocable Policy-Based Chameleon Hash
Using Lattices," *J. Math. Cryptol.*, vol. 18, no. 1, Art. no. 20230012,
2024, doi: 10.1515/jmc-2023-0012.

X. Huang, Y. Wang, Y. Ding, Q. Wu, C. Yang, and H. Liang, "Dynamically
Redactable Blockchain Based on Decentralized Chameleon Hash," *Digit.
Commun. Netw.*, vol. 11, no. 3, pp. 757--767, Jun. 2025, doi:
10.1016/j.dcan.2024.10.013.

M. Miao, X. Yang, J. Wei, G. Tian, and W. Susilo, "A Verifiable and
Redactable Blockchain With Lightweight Storage and Permission
Supervision," *Information*, vol. 17, no. 2, Art. no. 176, Feb. 2026,
doi: 10.3390/info17020176.

S. Fugkeaw, S. Sungchai, S. Nakprame, and P. Sreekongpan, "Enabling
Secure and Scalable GDPR-Compliant Blockchain-Based e-KYC With Efficient
Redaction," *IEEE Access*, vol. 13, pp. 136834--136853, 2025, doi:
10.1109/ACCESS.2025.3594656.

C. G. Harris, "A Redactable Blockchain Architecture for Regulatory
Compliance," in *Proc. IEEE Int. Conf. Blockchain (Blockchain)*,
Zhengzhou, China, 2025, pp. 1--6, doi:
10.1109/Blockchain67634.2025.00010.

Z. Wu, L. Wang, X. Zhang, and X. Feng, "EMT: Extended Merkle Tree
Structure for Inserted Data Redaction in Permissioned Blockchain," *IEEE
Trans. Netw. Sci. Eng.*, vol. 12, no. 4, pp. 3025--3038, Jul.--Aug.
2025, doi: 10.1109/TNSE.2025.3555979.

J. W. Heo, G. Ramachandran, and R. Jurdak, "Decentralised Redactable
Blockchain: A Privacy-Preserving Approach to Addressing Identity Tracing
Challenges," in *Proc. IEEE Int. Conf. Blockchain Cryptocurrency
(ICBC)*, Dublin, Ireland, 2024, pp. 215--219, doi:
10.1109/ICBC59979.2024.10634438.

T. Sengupta, S. Chakraborty, and S. Sural, "ReAcct: Redaction Control
for Interoperable Blockchains," in *Proc. 7th Conf. Blockchain Res.
Appl. Innov. Netw. Serv. (BRAINS)*, Zurich, Switzerland, 2025, pp.
1--10, doi: 10.1109/BRAINS67003.2025.11302947.

L. Yin, J. Shi, B. Xie, and Y. Liu, "Rchain: A Universal and Efficient
Redactable Blockchain Scheme," in *Proc. IEEE Int. Conf. Blockchain
(Blockchain)*, Zhengzhou, China, 2025, pp. 235--240, doi:
10.1109/Blockchain67634.2025.00038.

Z. Liu, B. Zhou, and Y. Zhao, "Enhancing Redactable Blockchain With
Robust and Efficient Threshold Redaction," *IEEE Trans. Dependable
Secure Comput.*, vol. 23, no. 2, pp. 3238--3251, Mar.--Apr. 2026, doi:
10.1109/TDSC.2025.3634512.

F. Wang, R. Dong, J. Cui, Q. Zhang, and H. Zhong, "Blockchain-Based
Anonymous and Accountable Data Redaction for the Industrial Internet of
Things," *IEEE Trans. Cloud Comput.*, vol. 14, no. 4, pp. 2349--2362,
Oct. 2026, doi: 10.1109/TCC.2026.3725253.

S. Biswas, S. Chakraborty, and R. S. Chakraborty, "Redacting Without
Regret: A Dual-Layer Framework for Policy-Compliant Blockchains," in
*Proc. 7th Conf. Blockchain Res. Appl. Innov. Netw. Serv. (BRAINS)*,
Zurich, Switzerland, 2025, pp. 1--9, doi:
10.1109/BRAINS67003.2025.11302930.

Z. Yuqi, "Policy-Hiding Chameleon Hash With Traceability for Redactable
Blockchains," in *Proc. 22nd Int. Comput. Conf. Wavelet Active Media
Technol. Inf. Process. (ICCWAMTIP)*, Chengdu, China, 2025, pp. 1--4,
doi: 10.1109/ICCWAMTIP68645.2025.11352637.

S. Hu, M. Li, J. Weng, J.-N. Liu, J. Weng, and Z. Li, "IvyRedaction:
Enabling Atomic, Consistent and Accountable Cross-Chain Rewriting,"
*IEEE Trans. Dependable Secure Comput.*, vol. 21, no. 4, pp. 3883--3900,
Jul.--Aug. 2024, doi: 10.1109/TDSC.2023.3339675.

L. Xue, H. Huang, F. Xiao, Q. Li, and W. Wang, "A Controllable, Publicly
Auditable, and Redactable Blockchain With a Main--Auxiliary
Architecture," *IEEE Trans. Dependable Secure Comput.*, vol. 23, no. 2,
pp. 1847--1864, Mar.--Apr. 2026, doi: 10.1109/TDSC.2025.3620854.

J. Xue, L. Liu, F. Li, X. Jing, W. Zhang, X. Zhang, and Y. Zhou,
"Attribute-Based Policy-Hiding Redactable Blockchain With Authorizable
Verification for Energy Internet," *IEEE Internet Things J.*, vol. 12,
no. 15, pp. 29570--29583, Aug. 2025, doi: 10.1109/JIOT.2025.3569699.

K. Huang, X. Li, F. Rezaeibagha, L. Zhang, and X. Zhang, "Time Updatable
Policy-Based Chameleon Hash for Traceable and Accountable Redactable
Blockchain," *IEEE Trans. Inf. Forensics Security*, vol. 21, pp.
1470--1483, 2026, doi: 10.1109/TIFS.2026.3655919.

J. Duan, W. Wang, L. Wang, and L. Gu, "Controlled Redactable Blockchain
Based on $T$-Times Chameleon Hash and Signature," *IEEE Trans. Inf.
Forensics Security*, vol. 19, pp. 7560--7572, 2024, doi:
10.1109/TIFS.2024.3436925.

W.-C. Kuo, D.-R. Lin, and S.-X. Chen, "Identity-Based Chameleon Hashing
From the SIS Assumption in a Central Authority Model," in *Proc. IEEE
Conf. Dependable Secure Comput. (DSC)*, Taipei, Taiwan, 2025, pp. 1--6,
doi: 10.1109/DSC65356.2025.11260874.

M. Shirmohammadi, A. Islam, and H. Karimipour, "An Intent-Based
Networking Framework for Secure and Privacy-Compliant Machine Unlearning
Using Meta-Learning and Redactable Blockchain," *IEEE Internet Things
J.*, vol. 13, no. 9, pp. 18167--18181, May 2026, doi:
10.1109/JIOT.2025.3638966.
:::
