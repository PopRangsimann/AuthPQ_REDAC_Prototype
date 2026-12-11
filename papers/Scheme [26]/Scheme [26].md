IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 

3238 

# Enhancing Redactable Blockchain With Robust and Efficient Threshold Redaction 

Zhaoman Liu , Biming Zhou , and Yunlei Zhao 

**_Abstract_ —Blockchain technology, known for its decentralized and tamper-resistant nature, offers strong auditing guarantees across a wide range of applications. However, its inherent immutability presents challenges when correcting erroneous transactions or removing sensitive information is necessary. To address this, the concept of redactable blockchain has emerged, aiming to improve adaptability to real-world regulatory and operational needs. Yet, existing designs often suffer from limitations in decentralization, security, or efficiency. This paper introduces an Enhanced Threshold Chameleon Hash (ETCH) scheme as a foundational building block for redactable blockchains. ETCH enables redactions only when a predefined threshold of nodes collaborates to generate trapdoor shares, preserving decentralization. It also enhances collision resistance, overcoming key security flaws in prior schemes, and incorporates a periodic trapdoor refresh mechanism to improve long-term robustness. Experimental results show that ETCH reduces computational overhead by 50% in Hash and Verify phases and by 22.26% in the Adapt phase. The prototype implementation of the ETCH-based redactable blockchain further confirms ETCH’s effectiveness in supporting low-latency redactions and mitigating blockchain state growth. Overall, ETCH improves both the security and efficiency of redactable blockchains, broadening their applicability in privacy-sensitive and regulated scenarios.** 

**_Index Terms_ —Redactable blockchain, threshold chameleon hash, enhanced collision resistance, robust, key update.** 

## I. INTRODUCTION 

LOCKCHAIN technology has revolutionized data storage **B** and management owing to its unique features of decen- 

and management owing to its unique features of decentralization, security and transparency. This technology ensures that data remains tamper-proof, providing novel solutions in areas such as finance, supply chain management and healthcare, etc [1], [2], [3]. However, its immutability poses challenges, particularly when data needs to be updated or corrected once it has been recorded on blockchain. For example, financial transactions may involve inaccuracies, such as the transfer of incorrect amounts to recipients. Supply chain management may require product recalls or updates due to quality issues, and healthcare information may need modifications due to changes in patient details or treatment plans. Furthermore, immutability conflicts 

Received 31 July 2024; revised 25 July 2025; accepted 8 November 2025. Date of publication 19 November 2025; date of current version 12 March 2026. This work was supported in part by the Special Fund for Key Technologies in Blockchain of Shanghai Scientific and Technological Committee under Grant 23511100300 and in part by Shanghai Collaborative Innovation Fund under Grant XTCX-KJ-2023-54. _(Corresponding author: Yunlei Zhao.)_ 

The authors are with the College of Computer Science and Artificial Intelligence, Fudan University, Shanghai 200000, China (e-mail: liuzm@m. fudan.edu.cn; bmzhou22@m.fudan.edu.cn; ylzhao@fudan.edu.cn). Digital Object Identifier 10.1109/TDSC.2025.3634512 

with legal requirements such as the General Data Protection Regulation (GDPR) [4], which grants individuals the right to have their personal data erased. These highlight the need for redactable blockchain framework that allows controlled data redaction while maintaining the linkability and consistency of the blockchain system [5]. 

From a technical perspective, redactable blockchain research can be divided into two primary categories: consensus voting mechanism-based [6], [7], [8], [9] and chameleon hashbased [5], [10], [11] approaches. The former is predominantly utilized in permissionless blockchain environments, where any node has the capability to request modifications to a block or transaction. Once a modification is proposed, it requires a specified number of blocks to be generated for voting to reach a consensus. However, this approach has a significant drawback: voting on the proposal and checking whether the redaction reaches consensus by traversing the block is timeconsuming. Later, Li et al. [12] proposed an instantly redactable blockchain protocol that separates the voting process from the consensus protocol, thereby enhancing the efficiency of redaction decisions. In contrast, chameleon hash-based constructions are mainly applied to permissioned blockchain, where specific nodes are granted the ability to perform redactions. Ateniese et al. [5] first proposed to construct redactable blockchain using chameleon hash, which is a centralized redaction method. After that, Derler et al. [10] introduced a policy-based chameleon hash that allows users to redact blocks if their attributes align with the access policy, realizing fine-grained and controlled rewriting on the blockchain. Although this policy-based chameleon hash enables a somewhat decentralized redaction, achieving accountability for malicious redaction remains challenging since multiple users may satisfy the access policy. Subsequent studies [13], [14], [15] have sought to enhance Derler’s work by integrating an accountability feature. However, these improvements still face delays in their monitoring processes, unable to effectively prevent the occurrence of malicious redactions. 

To further decentralize the redaction privilege, Huang et al. [11] first devised threshold chameleon hash to construct redactable blockchain. In threshold chameleon hash, each node holds a fragment of the trapdoor key, and block or transaction redactions can only be executed when a threshold number of nodes collaborate. This design avoids the time-consuming consensus process associated with voting mechanisms and significantly elevates the complexity of malicious redactions, thus demonstrating higher security and efficiency in redaction permission management. 

1545-5971 © 2025 IEEE. All rights reserved, including rights for text and data mining, and training of artificial intelligence and similar technologies. Personal use is permitted, but republication/redistribution requires IEEE permission. See https://www.ieee.org/publications/rights/index.html for more information. 


LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 

3239 



<!-- Start of picture text -->
Core Block of Seheme [14] and [28] Core Block of Scheme {10}, [15] and [16]<br>mr@2;, y=" is public key isa customizedID and y= is publickey<br>Haskkm.r,y)=<br>g°y! modp macdyra(eb= HOD ye)<br>Hash T.m.r)= gH mod<br>GivenCallisonhash Attackolson(mr)Procedure and (m7)<br>x= (m—miXr—ry'modg reorire<br>and for any wa" «2°,<br>yey ne<br>rae)<br><!-- End of picture text -->

Fig. 1. An illustration of collision attacks in threshold chameleon hashes. 

However,existingthresholdchameleonhashsolutionspresent several problems, as illustrated in Fig. 1. First, they exhibit significant security flaws in relation to collision resistance. Those solutions either leak the trapdoor key [16] or are able to compute collisions for new arbitrary messages after a single redaction [11], [17], [18]; Second, those solutions do not take into account the key fatigue issue. If the trapdoor shares remain unchanged over extended periods, they may gradually be compromised through various attack vectors (e.g., social engineering, phishing, or physical theft). Once an attacker obtains a sufficient number of trapdoor shares, the entire system’s stability will be completely compromised. 

To address the aforementioned issues, in this paper, we first propose an enhanced collision-resistant threshold chameleon hash scheme with key update feature as a theoretical tool. Then, we refine the transaction and block structures in existing permissioned blockchains and present a novel decentralized redactable blockchain framework. The main contributions of this paper are as follows: 

- 1) To tackle the collision attack problem in existing solutions, inspired by the scheme proposed by Ateniese er al. [5], [19], we design a threshold chameleon hash scheme with enhanced collision resistance. The proposed scheme ensures that the adversary cannot compute new collisions, even with polynomial-time access to messages and their respective collisions. Moreover, nodes collaborate to compute their respective trapdoor shares through distributed key generation protocol, while the trapdoor key remains unknown to all nodes. This strategy not only shields against targeted attacks on individual nodes but also preserves the decentralization property of blockchain. 

- 2) To strengthen the robustness and adaptability of the redactable blockchain, we incorporate a key update algorithm into our threshold chameleon hash design. This algorithm facilitates periodic updates of trapdoor shares among collaborating nodes without changing the trapdoor key. In this way, the system’s enduring security remains uncompromised even in instances where a trapdoor share might be exposed at any given time. Moreover, by configuring the update process to leave the trapdoor key intact, we proactively circumvent the computational overhead typically associated with key updates, thereby enhancing the system’s adaptability and efficiency. 

- 3) We apply the proposed enhanced threshold chameleon hash to transaction and block structure. Specifically, we replace the conventional authentication on the transaction content (i.e., the signature of the transaction) with the authentication on the chameleon hash value. This modification ensures that the signature remains valid for transactions even after they have been redacted. Furthermore, we also replace the bottom hash function used to compute the Merkle root with our threshold chameleon hash. This substitution minimizes alterations to the existing block structure and the computational overhead caused by redaction. 

- 4) We implement experiments to compare our threshold chameleon hash solution with other existing solutions. The experimental results show that our solution halves the computational overhead on average during the Hash and Verify phases, and reduces it by 22.26% on average during the Adapt phase. These findings compellingly demonstrate that applying our solution to construct redactable blockchain is significantly more efficient. 

## II. RELATED WORK 

In the exploration of redaction blockchain technologies, we broadly categorize existing work into two types: schemes based on consensus voting mechanism and schemes based on chameleon hash. Each of these two types has its own strengths and weaknesses. In the following, we provide an in-depth analysis of their specific details and summarize their characteristics in Table I. 

## _A. Consensus Voting Mechanism-Based Approaches_ 

Puddu et al. [6] introduced a blockchain protocol enabling transaction modifications through encrypted backups. Their framework mandates updates to all transactions affected by a modification, which ensures consistency but potentially destabilizes confirmed transactions and presents scalability challenges, especially with large participant numbers. 

Later, Deuber et al. [7] proposed a redactable blockchain scheme using a consensus voting mechanism. In this mechanism, edit requests initiated by a node for a specific block or transaction are adjudicated by other nodes through the incorporation of the hash of the request into newly generated blocks at predetermined intervals (e.g., every 1024 blocks). This method guarantees somewhat decentralization and transparency but suffers from significant efficiency issues, particularly when under high transaction volumes or numerous nodes. 

To address compatibility issues with specific blockchain platforms and enhance system generality, Thyagarajan et al. [8] introduced Reparo, which employs a voting mechanism similar to that of [7], and maintains system consistency through a distributed database technology. This allows for the storage of both old and new blocks in the database for subsequent querying and verification. Currently, Marsalek et al. [9] proposed a dual-chain structure comprising an original chain and a modification chain running in parallel. The original chain stores the initial state of transactions, while the modification chain records modifications 


IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 

3240 

TABLE I 

COMPARISON OF EXISTING REDACTION BLOCKCHAIN SCHEMES AND OURS 



to the original transaction states. In this architecture, nodes in the system vote to decide whether a specific edit block should be added to the modification chain. However, similar to previous schemes, the use of consensus protocols introduces additional computational overhead in practice, particularly in scenarios requiring frequent updates to block content. This not only affects the overall performance of the system but also limits its application potential in consortium blockchain environments that prioritize high efficiency and economic benefits. 

## _B. Chameleon Hash-Based Approaches_ 

The first redactable blockchain scheme based on chameleon hash was proposed by Ateniese et al. [5], which was also the first time redactable blockchain was proposed as a new concept. In their scheme, the standard hash function used to compute the hash of the entire block is replaced with a chameleon hash function. 

To achieve more fine-grained and controlled block redaction, Derler et al. [10] further refined the concept of chameleon hash and proposed a policy-based chameleon hash function (PCH). They replaced the regular hash function used for leaf nodes of a Merkle tree with PCH and integrated Ciphertext Plicy Attribute-Based Encryption (CP-ABE) [25] and Chameleon Hash with Ephemeral Trapdoor (CHET) [26] to give a modular structure. In this design, the hash value is associated with access policies and an ephemeral trapdoor, and the latter one is distributed via CP-ABE. This ensures that only entities authorized by a central authority (CA) and whose attributes satisfy the access policies can obtain the ephemeral trapdoor and redact the block data. Further work based on PCH focuses on functionality and flexibility aspects, such as attribute update/revocation [20], [27], accountability [13], [14], [15], selfmanagement [28], multiple authorities [21], [22], [23], redaction version detection [29], and K-time modification operations [30], [31]. 

To further mitigate the centralization of block redaction permission, an effective solution is to share trapdoor among participants secretly. In this regard, Huang et al. [11] employed a ( _n, n_ )-threshold key sharing mechanism, wherein each of the 

_n_ participants selects their own trapdoor shares and collaboratively computes the trapdoor in a given sequence. This design mandates that each redaction operation must be approved by all _n_ predefined nodes, effectively preventing centralized control of redaction processes. However, the limitation lies in that it cannot tolerate any node’s offline state, and once a node is unreachable, the whole redaction process will fail, causing potential inconvenience in practical applications. Later, Zhang et al. [24] adopted a ( _t, n_ )-threshold setting to improve the trapdoor generation process, aiming to resolve issues in distributed data management within edge computing architectures and enable the system to operate normally even if some nodes are offline. Zhang and Ni etal. [16],leveragingthechameleonhashproposedbyKrawczyk and Rabin [32], introduced a threshold chameleon hash scheme utilizing smart contracts for key verification and aggregation, thus effectively addressing industrial data security management concerns. Although [24] and [16] enhance the distributed redaction capabilities of redactable blockchain to some extent, they still rely on a trusted dealer or KGC for key distribution, so the risk of single point of failure still exists. After that, Jia et al. [17] designed a more flexible distributed chameleon hash and proposed using RSA accumulator to efficiently verify the blockchain consistency. Wu et al. [18] designed a verifiable distributed chameleon hash and proposed a new consensus protocol based on verifiable threshold signatures. Their work gives a comprehensive redactable consortium blockchain solution. 

The above schemes [11], [24], [17], [18] are all based on the scheme proposed by Chen et al. [33] as the building tool, which is weakly collision-resistant and ensures security only if the adversary cannot find collisions for any pair of messages. Such a requirement is particularly limiting in scenarios where the transaction contents need to be publicly recorded on the blockchain, as it restricts the transparency and verifiability of transaction data. In contrast, our proposed threshold chameleon hash is based on the commitment scheme proposed by Ateniese et al. [19], which avoids the strong assumptions of the above schemes. In addition, our scheme not only adopts a fully decentralized key generation mechanism, but also supports trapdoor share update, making it more conducive to constructing robust redactable blockchain. 


LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 

3241 



<!-- Start of picture text -->
Application level<br>‘a;SBc Ya @ *<br>Supply Chain Financial Crypto- Crowd-<br>Management System Healthcare currency sourcing<br>‘Blockchain level ‘<br>—<br>TXlevel “ZX Creation1X JRedactionTX<br>& &<br>ea<br>Redactor Group<br><!-- End of picture text -->

Fig. 2. System model of redactable blockchain. 

## III. PRELIMINARIES 

## _A. Trapdoor Commitment Scheme_ 

In this section, we propose a new trapdoor commitment scheme based on the construction in [19]. The scheme inherits from an extended version of the twin Nyberg-Rueppel signature scheme [34]. This trapdoor commitment scheme can be viewed as a chameleon hash, which is resistant to key leakage and satisfies enhanced collision resistance in the generic group model based on the Discrete Logarithm assumption [5]. In this paper, we utilize it as a prototype to construct threshold chameleon hash with adaptive update property. The trapdoor commitment scheme comprises four algorithms: Setup, HGen, Hash, and HCol. The specific algorithm descriptions are as follows: 

   - e r Setup( _κ_ ) _→_ ( _p, q, g, H_ ) _._ On input a security parameter _κ_ and specify a _κ_ bit-length security prime _p_ that satisfy _p_ = 2 _q_ + 1. Let _g ∈_ Z _p_ is an element of order _q_ . Define _H_ : _{_ 0 _,_ 1 _}_<sup>_∗_</sup> _→_ Z _q_ asacollision-resistanthashfunctionthat maps bit strings of arbitrary length to a group value. Output _pp_ = _{p, q, g, H}_ as public parameters. 

   - e r HGen( _pp_ ) _→_ ( _tk, hk_ ). Choose _x ←_ Z _q_ randomly as the trapdoor key _tk_ , compute _y_ = _g_<sup>_x_</sup> and use it as the hash key _hk_ . 

   - e r Hash( _m, y_ ; _r, w_ ) _→_ ( _h, r, w_ ). Given a message _m_ and _y_ as inputs, select random numbers ( _r, w_ ) _←_ Z _p ×_ Z _q_ , compute _e_ = _H_ ( _m, r_ ), _h_ = _ry_<sup>_e_</sup> _g_<sup>_w_</sup> mod _p_ , and output ( _h, r, w_ ). 

   - ° r HCol( _x, m, r, w, h, m′_ ) _→_ ( _r′, w′_ ). Given the trapdoor key _x_ , the tuple ( _m, r, w, h_ ) and a new message _m_<sup>_′_</sup> as inputs, choose a random number _k_<sup>_′_</sup> _←_ Z<sup>_∗_</sup> _q_<sup>,com-</sup> pute _r_<sup>_′_</sup> = _h/g_<sup>_k′_</sup> mod _p_ , _e_<sup>_′_</sup> = _H_ ( _m_<sup>_′_</sup> _, r_<sup>_′_</sup> ), _w_<sup>_′_</sup> = _k_<sup>_′_</sup> _− e_<sup>_′_</sup> _· x_ mod _q_ , and output ( _r_<sup>_′_</sup> _, w_<sup>_′_</sup> ). 

- _Correctness:_ It can be seen that _r_<sup>_′_</sup> _y_<sup>_e′_</sup> _g_<sup>_w′_</sup> mod _p_ = _h/g_<sup>_k′_</sup> _·_ 

- _g_<sup>_xe′_</sup> _· g_<sup>_k′−e′·x_</sup> mod _p_ = _h_ . 

- The above trapdoor commitment scheme satisfies the follow- 

- ing security properties: r _Enhanced Collision Resistance:_ Enhanced collision - resistance means that for any probabilistic polynomial time (PPT) adversary without access to the trapdoor private key, it is infeasible to find a hash collision ( _h_<sup>_∗_</sup> _, m_<sup>_∗_</sup> _, r_<sup>_∗_</sup> _, m′∗, r′∗_ ) if no collision for this specific _h_<sup>_∗_</sup> has ever been revealed to the adversary before. Formally, for all PPT adversaries _A_ , we have: _Pr_ [( _h, m,_ ( _r, ω_ ) _, m_<sup>_′_</sup> _,_ ( _r_<sup>_′_</sup> _, ω_<sup>_′_</sup> )) _←A_<sup>_OHCol_</sup> (1<sup>_k_</sup> ) : Hash( _m, y_ ; _r, ω_ ) = Hash( _m_<sup>_′_</sup> _, y_ ; _r_<sup>_′_</sup> _, ω_<sup>_′_</sup> ) _∧_ ( _m̸_ = _m_<sup>_′_</sup> ) _∧_ ( _h ∈Q/_ ))] _≤ ε_ ( _k_ ). where _ε_ ( _k_ ) represents a probability / 

- that is negligible as the security parameter grows. 

   - r _Semantic Security:_ Semantic Security means that the chameleon hash value _h_ does not reveal anything about the possible message _m_ that was hashed. In other words, let **H** [ _X_ ] denote the entropy of the random variable _X_ , and **H** [ _Y |X_ ] denote the conditional entropy of the random variable _Y_ subject to _X_ . Given the hash value _h_ , the conditional entropy **H** [ _m|h_ ] of the message _m_ should be equal to the overall entropy of the message space **H** [ _m_ ]. 

## _B. Proactive Secret Sharing_ 

The proactive secret sharing scheme [35] comprises two main protocols: the share renewal protocol and the share recovery protocol. The former is designed to refresh the shares periodically to maintain the secrecy of the shared secret even if some nodes are compromised over time, and the latter is used when a node has lost its share or when the last resharing did not work correctly for it. 

- e r _Sharerenewalprotocol:_ Initially,eachnode _i ∈_ [1 _, n_ ] holds a share _si_ of the secret _s_ , encoded in a polynomial _P_ ( _x_ ) such that _P_ (0) = _s_ . Each node _i_ generates a _k_ -degree random polynomial _Qi_ ( _x_ ) with _Qi_ (0) = 0 and computes _Qi_ ( _j_ ) for every node _j ∈_ [1 _, n_ ] _\{i}_ in the group. Node _i_ then secretly sends _Qi_ ( _j_ ) to each node _j_ along with a commitment that allows node _j_ to verify _Qi_ ( _j_ ). The new polynomial _Q_ ( _x_ ) is the sum of all _n_ polynomials, that is, _Q_ ( _x_ ) =<sup>�</sup> x _i∈_ [1 _,n_ ]<sup>_Qi_(</sup><sup>_x_). Each node</sup><sup>_i_updates its share</sup> to _s_<sup>_′_</sup> _i_<sup>=</sup><sup>_si_+</sup><sup>_Q_(</sup><sup>_i_).Thenewshares</sup><sup>_{s′_</sup> _i_<sup>_}_encodethe same</sup> secret _s_ in the polynomial _P_ ( _x_ ) + _Q_ ( _x_ ), which remains a random polynomial with the same constant term _s_ . 

- e r _Share recovery protocol:_ When node _r ∈_ [1 _, n_ ] requires share recovery, each node _i ∈_ [1 _, n_ ] picks a random _k_ - degree polynomial _Ri_ ( _x_ ) over Z _q_ such that _Ri_ ( _r_ ) = 0, i.e., it picks random coefficients _{Rij}j∈{_ 1 _,...,k} ⊂_ Z _q_ and then computes _Ri_ 0 = _−_<sup>�</sup> x _j∈{_ 1 _,...,k}_<sup>_Rijrj_mod</sup><sup>_q_. Each node</sup><sup>_i_</sup> broadcasts _{Ri_ ( _j_ ) _}j∈_ [1 _,n_ ] in secret. Each node _i_ creates its new share of _s_<sup>_′_</sup> _i_<sup>such that</sup><sup>_s′_</sup> _i_<sup>=</sup><sup>_si_+ �</sup> u _j∈_ [1 _,n_ ]<sup>_Rj_(</sup><sup>_i_) and</sup> sends it to _Pr_ by broadcasting _s_<sup>_′_</sup> _i_<sup>insecret.Thenode</sup><sup>_r_</sup> decrypts these shares and interpolates them to recover _sr_ . 

- The correctness definition of Proactive Secret Sharing, along 

- with its security definitions and proofs for semantic security and robustness, are elaborated in [35]. Due to space constraints, we do not discuss these aspects further here. 


IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 

3242 

## _C. Digital Signature_ 

Let DS = (KeyGen _,_ Sign _,_ Verify) be a digital signature scheme [36]. 

- r ( _pk, sk_ ) _←_ KeyGen(1 _λ_ ). Given a security parameter _λ_ , this algorithm outputs a pair of public-private key pair ( _pk, sk_ ). 

- r _σ ←_ Sign( _sk, m_ ). Given a private key _sk_ and a message _m_ , this algorithm outputs a signature _σ_ . 

- r _δ ←_ Verify( _pk, m, σ_ ). Given a public key _pk_ and a message-signature pair ( _m, σ_ ), this algorithm outputs a bit _δ_ indicating the validity (1) or invalidity (0) of the pair. 

The correctness definition of digital signature, along with its security definitions and proofs, are elaborated in [36]. Due to space constraints, we do not discuss these aspects further here. 

## IV. OVERVIEW 

In this section, we provide an overview of redactable blockchain, including the system model, threat model, and main phases. 

## _A. System Model_ 

As shown in Fig. 2, our redactable blockchain mainly consists of two types of entities: initiator and redactors. Among them, each new transaction is first published by the initiator. When the transaction content needs to be updated or revised, a group of redactors collaborate to revise it by executing our proposed threshold chameleon hash. The redaction process can be successfully executed only if the number of redactors exceeds the threshold value. Afterwards, following the broadcast and consensus process of the blockchain, the new transaction is stored on the blockchain, and the link consistency of blockchain can be ensured throughout the process. Our redactable blockchain construction imposes a threshold requirement for redaction operations, which provides a certain degree of flexibility and fault tolerance, and can find applications in distributed systems or trust-sharing models that require multi-party consensus and collective decision-making. 

_Initiator:_ In practical applications, the initiator often serves as an authority or delegator. Within our conceived framework for a redactable blockchain, the initiator is required only to be online during the transaction creation phase. Subsequent updates to the transaction can be entrusted to redactors. This design affords the initiator the opportunity to go offline after the transaction has been published, thereby mitigating the necessity for perpetual online presence. Crucially, even when transaction details are amended by redactors, these revised transactions continue to be issued under the initiator’s name. This feature is especially apt for settings such as task crowdsourcing, where the task publisher might be dormant during execution but must uphold ultimate control over the task. 

_Redactors:_ In the redactable blockchain framework, redactors act as trustees. Throughout the system initialization phase, they collaborate to distribute and obtain the corresponding trapdoor shares. This strategic key distribution mechanism guarantees that a transaction can only be updated when a predefined threshold of redactors achieves consensus, which markedly 

enhances the system’s overall security and effectively resists potential security threats and internal malicious actions. Furthermore, our model is designed to periodically renew the trapdoor shares held by the redactors, thereby reinforcing the security of the trapdoor keys. 

## _B. Threat Model_ 

In our proposed model, the initiator is considered as a fullytrusted entity that is expected to faithfully create and disseminate transactions throughout the blockchain network. In contrast, the redactors and external users are viewed as semi-trusted entities. While redactors are expected to honestly engage in the redaction process, they might attempt to misuse their information advantage (i.e., their own trapdoor share, hash key shares of other redactors, transaction data and its collision information, etc.) to deduce the trapdoor key, thereby facilitating unauthorized transaction modifications. Moreover, we recognize the potential for collusion among redactors, and stipulate that such colluding group sizes do not surpass the system’s predefined threshold. For the sake of analytical clarity, we do not delve into the potential attacks by external users, as these can be considered special cases within the capabilities of semi-trusted redactors. 

## _C. Main Phases_ 

In the redactable blockchain framework proposed in this paper, we mainly define the following phases: 

_Initialization Phase:_ In this phase, the transaction initiator generates a pair of signing keys. Given the threshold parameter ( _t, n_ ) of ETCH, a group of redactors obtains their own trapdoor share, hash key share, hash key through a specific interactive protocol. 

_Transaction Creation Phase:_ This phase is executed by the transactioninitiator.Theinitiatorcreatesaredactabletransaction with the support of ETCH. Following this, the transaction is encapsulated in a novel block. This block is then broadcasted over the network and verified through a consensus mechanism, eventually attached to the redactable blockchain. 

_Transaction Redaction Phase:_ This phase is jointly executed by the redactors whenever modifications to the transaction content lodged within the block are necessitated. Once more than _t_ redactors reach a consensus on the new transaction content, they collaborate to compute the new randomness that corresponds to the updated transaction, so that the new transaction does not affect the linkage of the blocks. 

_Key Update Phase:_ To enhance the security of the redactable blockchain, the trapdoor shares held by redactors are periodically refreshed by executing the key update algorithm of the ETCH scheme. 

## V. ENHANCED THRESHOLD CHAMELEON HASH 

## _A. Definition_ 

An enhanced collision-resistant threshold chameleon hash scheme, characterized by a message space _M_ , consists of six distinct algorithms ΠETCH = (Setup _,_ KeyGen _,_ Hash _,_ Verify _,_ Adapt _,_ KeyUpt) such that: 


LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 

3243 

- r Setup( _λ_ ) _→ pp_ . The Setup algorithm takes a security parameter _λ_ as input, and outputs the system’s public parameters _pp_ . 

- r KeyGen( _pp, t, n_ ). The KeyGen algorithm operates as a distributed key generation protocol collaboratively executed by _n_ participants. Given the public parameter _pp_ and threshold parameters ( _t, n_ ), each participant _Pi_ , after a round of interaction, independently generates their trapdoor share _si_ , hash key share _yi_ , and the hash key _y_ . Notably, although each participant can obtain the aforementioned elements, the trapdoor _s_ itself remains secret and is only recoverable when more than _t_ ( _t < n_ ) participants combine their efforts. 

- r Hash( _y, m_ ) _→_ ( _h, r, w_ ). The Hash algorithm takes the hash key _y_ and a message _m_ as inputs, yielding a hash value _h_ along with a tuple of randomness ( _r, w_ ). 

- r Verify( _y, m, r, w, h_ ) _→{_ 0 _,_ 1 _}_ . The Verify algorithm takes the hash key _y_ , the message _m_ , the randomness pair ( _r, w_ ) and the chameleon hash value _h_ as inputs, and it outputs a bit indicating whether the hash value _h_ is valid. 

- r Adapt( _{si}i∈S, m, r, w, m′_ ) _→_ ( _r′, w′_ ). The Adapt algorithm is a collaborative protocol requiring at least _t_ participants. Let _S ⊆{_ 1 _, . . . , n}_ and _|S| ≥ t_ . Each participant _Pi_ ( _i ∈ S_ ) uses their trapdoor share _si_ , the messagerandomness pair ( _m,_ ( _r, w_ )), and a new message _m_<sup>_′_</sup> as inputs. They reach a consensus on the new randomness _r_<sup>_′_</sup> after the first round of interaction, and then they reach a consensus on the new randomness _w_<sup>_′_</sup> following the second round of interaction. Ultimately, each participant _Pi_ obtains the new randomness pair ( _r_<sup>_′_</sup> _, w_<sup>_′_</sup> ). 

- r KeyUpt( _T −_ 1 _, s_<sup>(</sup> _i_<sup>_T −_1)</sup> ) _→ s_<sup>(</sup> _i_<sup>_T_)</sup> . Let _T −_ 1 denote the current period, and _s_<sup>(</sup> _i_<sup>_T −_1)</sup> denote the threshold share held by participant _Pi_ ( _i ∈{_ 1 _, . . . , n}_ ) in period _T −_ 1. The KeyUpt algorithm is a distributed key generation protocol that enables each participant _Pi_ to update their trapdoor share for the next period _T_ by performing steps similar to the KeyGen algorithm. During this process, although the trapdoor shares of the participants are updated, it is crucial that the trapdoor of the system remains unchanged throughout the update process. 

_Correctness:_ Correctness requires that for all security parameters _λ ∈_ N, for all _pp ←_ Setup( _λ_ ), for all ( _s_ 1 _, . . . , sn, y_ 1 _, . . . , yn, y_ ) _←_ KeyGen(pp _, t, n_ ), where _t < n_ , for all messages _m, m_<sup>_′_</sup> _, m_<sup>_′′_</sup> _∈M_ , for all ( _h, r, w_ ) _←_ Hash( _y, m_ ), for all _S ⊆{_ 1 _, . . . , n}_ and _|S| ≥ t_ , for all ( _r_<sup>_′_</sup> _, w_<sup>_′_</sup> ) _←_ Adapt( _{si}i∈S, m, r, w, m_<sup>_′_</sup> ), it satisfies Verify( _y, m, r, w, h_ ) = Verify( _y, m_<sup>_′_</sup> _, r_<sup>_′_</sup> _, w_<sup>_′_</sup> _, h_ ) = 1. Moreover, for all time slots _T_ , for all _s_<sup>(</sup> _i_<sup>_T_)</sup> _←_ KeyUpt( _T −_ 1 _, s_<sup>(</sup> _i_<sup>_T −_1)</sup> ) and for all ( _r_<sup>_′′_</sup> _, w_<sup>_′′_</sup> ) _←_ Adapt( _{s_<sup>_T_</sup> _i_<sup>_}i∈S, m, r, w, m′′_),itsatisfies</sup> Verify( _y, m, r, w, h_ ) = Verify( _y, m_<sup>_′′_</sup> _, r_<sup>_′′_</sup> _, w_<sup>_′′_</sup> _, h_ ) = 1. 

## _B. Security Model_ 

Our security model for ETCH is defined as follows through the game between the challenger and the attacker. _Indistinguishability:_ For a probabilistic polynomial-time (PPT) adversary _A_ , it is computationally infeasible to 

distinguish whether a random value is derived from a Hash algorithm or obtained through an Adapt algorithm. In other words, the modified hash output is computationally indistinguishable from a freshly generated hash output. Therefore, if the adversary _A_ wins the following experiment with only negligibly advantageous, that is, 



<!-- Start of picture text -->
− 1<br>� Exp IND A, ETCH ( λ ) = 1 �<br>����Pr 2 ���� ≤ ε ( λ ) ,<br><!-- End of picture text -->

where **Exp**<sup>IND</sup> _A,_ ETCH<sup>(</sup><sup>_λ_)denotesadversary</sup><sup>_A_succeedsinthe</sup> IND game, _λ_ represents the security parameter, and _ϵ_ ( _λ_ ) is a negligible function. We can then assert that the ETCH function is computationally indistinguishable. _Enhanced Collision Resistance:_ The enhanced collision resistance property requires that for any PPT adversary with adaptive access to the Adapt oracle, if the adversary knows no more than _t_ shares at any given period (potentially a different set of shares in each period), it is infeasible to find a hash collision ( _h_<sup>_∗_</sup> _, m_<sup>_∗_</sup> _, r_<sup>_∗_</sup> _, w_<sup>_∗_</sup> _, m′∗, r′∗, w′∗_ ) unless a collision involving this specific _h_<sup>_∗_</sup> has been revealed to the adversary before. That is, the ETCH is enhanced collision-resistant if the probability that the adversary _A_ wins the game is negligible, i.e., 



<!-- Start of picture text -->
��Pr � Exp ECR A, ETCH ( λ ) = 1 ��� ≤ ε ( λ ) ,<br><!-- End of picture text -->

where **Exp**<sup>ECR</sup> _A,_ ETCH<sup>(</sup><sup>_λ_) denotes adversary</sup><sup>_A_succeeds in finding</sup> a collision, _λ_ represents the security parameter, and _ϵ_ ( _λ_ ) is a negligible function. 

_Semantic Security:_ Semantic security ensures that the chameleon hash value _h_ does not reveal any information about the potential message _m_ that was hashed. Formally, this can be expressed by stating that given the hash value _h_ , the conditional entropy **H** [ _m|h_ ] of the message _m_ should be equivalent to the overall entropy of the message space **H** [ _m_ ]. 

## _C. Construction_ 

In this study, we propose a novel threshold chameleon hash construction, which comprises six algorithms: Setup, keyGen, Hash, Adapt, Verify and keyUpt. Notably, our keyGen algorithm innovatively incorporates Pedersen’s Distributed Key Generation (DKG) scheme and Proactive Secret Sharing mechanism [35], achieving fully decentralized key generation and period trapdoor share updation. Such a design ensures that nodes within the network can collaboratively generate a shared trapdoor key in a secure manner, even in the absence of a central authority or trusted third party. 

- r Setup( _λ_ ) _→ pp._ Given a security parameter _λ_ , choose a secure prime _p_ of bit length _λ_ , where _p_ satisfies _p_ = 2 _q_ + 1 and _q_ is also a prime. Let _g_ be a _q_ -order generator of the quadratic residues subgroup Q _p_ of Z<sup>_∗_</sup> _p_<sup>.Define</sup><sup>_H_:</sup> _{_ 0 _,_ 1 _}_<sup>_∗_</sup> _→{_ 0 _,_ 1 _}_<sup>_τ_</sup> as a collision-resistant hash function that maps binary strings of arbitrary length to binary strings of fixed length _τ_ . Output _pp_ = _{p, q, g, H}_ as public parameters. 

- r KeyGen( _pp, t, n_ ) The KeyGen algorithm is an interactive protocol involving _n_ participants. Given threshold parameters ( _t, n_ ), it can be executed in the following three steps. 


IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 

3244 

- 1) Each participant _Pi_ samples _t_ random values ( _ai_ 0 _, . . . , ai_ ( _t−_ 1)) _←_ Z<sup>_∗_</sup> _q_<sup>,andusesthesevaluesasco-</sup> efficients to define a _t −_ 1 degree polynomial _fi_ ( _x_ ) = _ai_ 0 + _ai_ 1 _x_ + _· · ·_ + _ai_ ( _t−_ 1) _x_<sup>_t−_1</sup> . Then, every participant _Pi_ computes a public commitment list _Ci_ = ( _ϕi_ 0 _, . . . , ϕi_ ( _t−_ 1)), where _ϕij_ = _g_<sup>_aij_</sup> , _j ∈_ [0 _, t −_ 1]. 

- 2) _Pi_ computes secret share ( _j, fi_ ( _j_ )) designated for each participant _Pj_ , broadcasts _Ci_ and securely sends secret share ( _j, fi_ ( _j_ )) to participant _Pj_ . Subsequently, _Pi_ deletes _fi_ and each share except for ( _i, fi_ ( _i_ )), which they keep for themselves. 

- 3) _Pi_ extracts ( _ϕj_ 0 _, . . . , ϕj_ ( _t−_ 1)) from _Cj_ and verifies whether _g_<sup>_fj_(</sup><sup>_i_)</sup> =<sup>�</sup><sup>_t_</sup> _k_<sup>_−_</sup> =0<sup>1</sup><sup>_ϕi_</sup> _jk_<sup>_k_holds.Ifitdoesnothold,</sup> the process is terminated. If all the information received from other participants satisfy the above equation, _Pi_ computes its trapdoor share _si_ =<sup>�</sup><sup>_n_</sup> _j_ =1<sup>_fj_(</sup><sup>_i_)andits</sup> public key share _yi_ = _g_<sup>_si_</sup> , where _si_ is stored securely, and each _fj_ ( _i_ ) will be deleted later. It is worth noting that _Pi_ can compute the public key shares _yj_ = � _ni_ =1 � _tk−_ =01<sup>_ϕj_</sup> _ik_<sup>_k_mod</sup><sup>_q_forotherparticipantsandthe</sup> hash key _y_ =<sup>�</sup><sup>_n_</sup> _j_ =1<sup>_ϕj_0.</sup> 

- r Hash( _y, m_ ) _→_ ( _h, r, w_ ) _._ The Hash algorithm can be independently executed by any participant within the system. Given a hash key _y_ and a message _m_ , to commit to a message _m_ , it is sufficient to choose random values ( _r, w_ ) _∈_ Z<sup>_∗_</sup> _p_<sup>_×_Z</sup><sup>_∗_</sup> _q_<sup>and compute</sup><sup>_e_=</sup><sup>_H_(</sup><sup>_m, r_) and Hash(</sup><sup>_m, r, w_) =</sup> _h_ = _ry_<sup>_e_</sup> _g_<sup>_w_</sup> mod _p_ . Ultimately, the algorithm outputs the hash value _h_ along with the randomness pair ( _r, w_ ). 

- r Verify( _y, m, r, w, h_ ) _→{_ 0 _,_ 1 _}._ On input hash key _y_ , message _m_ , randomness pair ( _r, w_ ) and hash value _h_ , compute _e_ = _H_ ( _m, r_ ). If _h_ = _ry_<sup>_e_</sup> _g_<sup>_w_</sup> mod _p_ , then the algorithm outputs 1; otherwise, it outputs 0. 

- r Adapt( _{si}i∈S, m, r, w, m′_ ) _→_ ( _r′, w′_ ) _._ The Adapt algorithm is an interactive protocol that can be successfully executed when the number of participants exceeds a given threshold. To simplify the description, assume that there are exactly _t_ participants included in _S_ , and an Commitment Aggregator called CA is responsible for aggregating collision shares from other parties. 

- The introduction of a semi-trusted CA to instantiate ETCH significantly reduces the communication cost between participants and is more applicable to real-world application scenarios. Notably, ETCH can also be deployed in a fully decentralized manner without a CA. In this case, each participant only needs to broadcast once directly, without coordination through the CA. This design ensures that the system maintains its decentralized nature and efficiency even in the absence of a centralized coordinator. 

The entire collision computation process can be divided into the following four steps. 

- 1) _Pi_ ( _i ∈ S_ ) selects _ki ← Zq_<sup>_∗_, computes and sends</sup><sup>_Ki_=</sup> _g_<sup>_ki_</sup> to CA. 

- 2) Once receiving _t_ random commitments _Ki_ ( _i ∈ S_ ), CA computes _K_ =<sup>�</sup> _i∈S_<sup>_Ki_and sends</sup><sup>_K_, a new message</sup> _m_<sup>_′_</sup> to each _Pi_ ( _i ∈ S_ ). 

- 3) _Pi_ ( _i ∈ S_ ) computes _r_<sup>_′_</sup> = _h/K_ , _e_<sup>_′_</sup> = _H_ ( _m_<sup>_′_</sup> _, r_<sup>_′_</sup> ), _wi_ = _ki − e_<sup>_′_</sup> _λisi_ , where _λi_ =<sup>�</sup> _j∈S j−j i_<sup>is the Lagrange co-</sup> efficient of _Pi_ . Then, _Pi_ sends _wi_<sup>_′_to CA.</sup> 

- 4) Once CA receives _t_ new randomness shares _wi_<sup>_′_,it</sup> computes _w_<sup>_′_</sup> =<sup>�</sup> _i∈S_<sup>_w_</sup> _i_<sup>_′_and outputs (</sup><sup>_r′, w′_).</sup> 

- r KeyUpt( _T −_ 1 _, s_<sup>(</sup> _i_<sup>_T −_1)</sup> ) _→ s_<sup>(</sup> _i_<sup>_T_)</sup> . To enhance the robustness and security of the scheme, the trapdoor shares of the participants are periodically updated to prevent adversaries from launching long-term attacks on specific shares. Let _T_ = 0 at the initial time slot. During this time slot, the polynomial defined by _Pi_ is denoted as _fi_<sup>(0)</sup> and its trapdoor share is denoted as _s_<sup>(0)</sup> _i_<sup>.Thetrapdoorkeyatthistimeis</sup> denoted as _s_<sup>(0)</sup> , which satisfies _s_<sup>(0)</sup> =<sup>�</sup><sup>_n_</sup> _i_ =1<sup>_f_(0)</sup> _i_ (0). Afterwards, at the beginning of each time slot _T_ ( _T_ = 1 _,_ 2 _, . . ._ ), all participants execute a share renewal protocol. We aim to add a 0 component to the trapdoor key so that the trapdoor key remains unchanged while updating the trapdoor shares of the participants. Specifically, this can be achieved by having each participant redefine a polynomial with a constant term of zero at the beginning of each new time slot, and then decompose and distribute this polynomial according to the established KeyGen algorithm. Assume that the trapdoor share calculated by participant _Pi_ in period _T −_ 1 is denoted by _s_<sup>(</sup> _i_<sup>_T −_1)</sup> . The process for updating its share in period _T_ is as follows. 

- 1) Participant _Pi_ selects _t −_ 1 random numbers _δik ←_ Z<sup>_∗_</sup> _q_ ( _k ∈_ [1 _, t −_ 1]) and defines a new polynomial _δi_ ( _x_ ) = _δi_ 1 _x_ + _· · ·_ + _δitx_<sup>_t−_1</sup> , which satisfies _δi_ (0) = 0. Then, it computes the values _g_<sup>_δi_1</sup> _, . . . , g_<sup>_δit−_1</sup> . 

- 2) _Pi_ broadcasts _g_<sup>_δi_1</sup> _, . . . , g_<sup>_δit−_1</sup> and secretly sends _zij_ = _δi_ ( _j_ ) to _Pj_ . 

- 3) Upon receiving _g_<sup>_δj_1</sup> _, . . . , g_<sup>_δjt−_1</sup> _, zji_ from participant _Pj_ , _Pi_ verifies whether the equation ( _g_<sup>_δj_1</sup> )<sup>_i_</sup> ( _g_<sup>_δj_2</sup> )<sup>_i_2</sup> _· · ·_ ( _g_<sup>_δjt−_1</sup> )<sup>_it−_1</sup> = _g_<sup>_zji_</sup> holds. If the information sent by the other participants satisfies the equation, _Pi_ computes its trapdoor share _s_<sup>(</sup> _i_<sup>_T_)</sup> = _s_<sup>(</sup> _i_<sup>_T −_1)</sup> +<sup>�</sup><sup>_n_</sup> _j_ =1<sup>_δj_(</sup><sup>_i_)</sup> and hash key share _yi_<sup>(</sup><sup>_T_)</sup> = _g_<sup>_s_</sup> _i_<sup>(</sup><sup>_T_)</sup> . Then, _s_<sup>(</sup> _i_<sup>_T_)</sup> is stored securely, and all other variables used are cleared. It is evident that after the participants’ trapdoor shares are updated, the system’s trapdoor key and hash key remain unchanged. 

## _D. Security Analysis_ 

_Indistinguishability:_ Consider the IND-game, where _H_ is modeled as a random oracle. The game proceeds as follows: 

- r When _b_ = 0, the pair ( _r′, ω′_ ) is selected uniformly at random from Z<sup>_∗_</sup> _p_<sup>_×_Z</sup><sup>_∗_</sup> _q_<sup>.Thehashvalue</sup><sup>_h′_iscomputed</sup> using the formula _h_<sup>_′_</sup> = _ry_<sup>_e_</sup> _g_<sup>_w_</sup> , where _e_ = _H_ ( _m, r_ ). Here, _e_ is deterministically derived from the hash function _H_ , applied to the message _m_ and the randomness _r_ . 

- r When _b_ = 1, _k′_ is chosen uniformly at random, which results in _r_<sup>_′_</sup> also being uniformly distributed due to its dependency on _k_<sup>_′_</sup> . The hash parameter _e_<sup>_′_</sup> = 


3245 

LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 

_H_ ( _m_<sup>_′_</sup> _, r_<sup>_′_</sup> ) is uniformly random as well, ensuring that _w_<sup>_′_</sup> , calculated from _k_<sup>_′_</sup> and _e_<sup>_′_</sup> , is independent of _r_<sup>_′_</sup> and uniformly random. Consequently, the hash value _h_ is formulated as _h_ = _ry_<sup>_e′_</sup> _g_<sup>_w′_</sup> , with _e_<sup>_′_</sup> = _H_ ( _m_<sup>_′_</sup> _, r_<sup>_′_</sup> ) establishing the hash parameters for the new message _m_<sup>_′_</sup> . 

Consequently, it can be observed that the distributions in both scenarios are identical except for a negligible probability, making it infeasible for an adversary to distinguish between them. It should be noted that other oracles do not assist the adversary in making such a distinction during the challenge phase. 

_Enhanced Collision Resistance:_ The underlying trapdoor commitment scheme can be regarded as a chameleon hash and demonstrates enhanced collision resistance in the generic group model based on the Discrete Logarithm assumption [5]. The proof here is similar to the proof in [19], Section IV. More precisely, it can be shown straightforwardly that if an adversary can find a collision in the game, then we can construct a reduction to successfully attack the underlying twin Nyberg-Rueppel signature scheme [34]. Therefore, this construction is ad-hoc and depends on the Nyberg-Rueppel signature scheme [34], whose security can be proven under the Discrete Logarithm assumption in the generic group model [37]. 

_Semantic Security:_ Note that Semantic Security ensures that the chameleon hash value _h_ reveals no information about the underlying message _m_ that was hashed. It is evident that during the computation of _h_ , the uniformly random selection of _ω_ ensures its independence from both _m_ and _r_ . Additionally, as _g_ is an element of order _q_ , the term _g_<sup>_ω_</sup> uniformly covers the entire subgroup, irrespective of the value of _ry_<sup>_e_</sup> . Formally, for each random _r_ and message _m_ , there exists a one-to-one correspondence between the hash value _h_ and the value _e_ . Thus, we can conclude that the chameleon hash value _h_ reveals nothing about the underlying message _m_ . 

## VI. ETCH-BASED REDACTABLE BLOCKCHAIN 

In this section, we illustrate how to apply our designed ETCH to blockchain to design a redactable blockchain framework, thereby supporting threshold-based transaction redaction and dynamic transaction updating. The proposed framework offers a flexible and adaptive solution to address the challenge where transaction initiators are unable to continuously maintain their transaction state online due to factors such as unstable network connections, hardware limitations, or simply unpredictable offline events. 

The main procedures involved in a redactable blockchain encompass initialization, transaction creation, share update and transaction redaction phases. We specifically improve the transaction and block structures to accommodate the redaction characteristics. Notably, aside from the block proposal and validation mechanisms, other integral components of the redactable blockchain– such as the consensus protocol and block propagation mechanism–align with the foundational principles of conventional immutable blockchains. This implies that existing blockchain systems (i.e., Bitcoin and Ethereum), can be enhanced to support transaction redaction through relatively minimal modifications. 

_Initialization:_ In this phase, the transaction initiator first sets the threshold parameters ( _t, n_ ), where _t_ ( _t ≤ n_ ) denotes the minimum threshold value, and _n_ represents the total number of users granted redaction privileges. Subsequently, the transaction initiator designates a group of nodes as redactor nodes. These nodes are authorized to execute necessary modifications and updates of the transactions on the blockchain, effectively acting on behalf of the transaction initiator. This methodology conceptually resembles the traditional proxy authorization model. 

- r _Signature Key Generation:_ The transaction initiator invokes the DS.KeyGen algorithm to generate a signature key pair, wherein the private key _sks_ is dedicated to signing transactions, and the corresponding public key _pks_ verifies the authenticity of these signatures. Following this, the public key _pks_ is disclosed publicly, while the private key _sks_ is securely kept by the transaction initiator. 

- r _Trapdoor Share Generation:_ Consider _n_ redactor nodes denoted as _{P_ 1 _, . . . , Pn}_ . Given the threshold parameters ( _t, n_ ),bycollaborativelyexecutingtheETCH.KeyGen protocol, each redactor _Pi_ ( _i ∈{_ 1 _, . . . , n}_ ) can obtain its trapdoor share pair ( _ski, pki_ ) for the initial period. Moreover, each redactor can indirectly compute the hash key shares of other redactors and the whole system’s hash key _y_ . Finally, thehashkey _y_ ispublished,ensuringthatalltheparticipants possess access to it. 

_Transaction Creation:_ The conventional transaction in blockchain typically includes pertinent details such as sender, receiver, transaction amount, etc. These transactions are then signed by the initiators using their private key. Within the framework of a redactable blockchain, we modify the signature component to support the editing of the transaction content. Specifically, when a transaction initiator intends to create a new transaction _TX_ , they forgo directly signing the transaction itself. Instead, it first executes ETCH.Hash( _y,_ TX) to derive the hash value _h_ and a randomness pair ( _r, w_ ). Subsequently, the initiator uses its signing key _sks_ to execute DS.Sign( _sks, h_ ) to generate the signature _σT X_ for _h_ . This step is crucial as it maintains the transaction initiator’s continued authentication authority over the transaction content, which can be interpreted as although redactors perform actual updates of transaction content, the transaction still appears in the name of the transaction initiator for public disclosure and legal liability. Such a principle is reflected in various scenarios: in smart city applications, government agencies permit service providers to update city infrastructure data in real-time, yet all decisions pertaining to city infrastructure are publicly attributed to the government; in supply chain management, brands authorize a series of raw material processors to update product ingredient data, yet all related updates are published in the brand’s name and subject to brand quality control and legal constraints; in financial service scenarios, investment companies grant fund managers the prerogative to adjust investment portfolios, yet all investment decisions are ultimately attributed to the investment company. 

Finally, the randomness pair ( _r, w_ ) is embedded into the transaction for subsequent verification. The newly created transaction, as depicted in Fig. 3, is then propagated to all participating nodes, enabling them to execute the necessary verification and confirmation procedures. 


3246 

IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 



<!-- Start of picture text -->
[15> 5<br>ETCH] [ETCHO<br>meta] {sig ][rand] Creation™ meta] [sig] [rnd] Redaction™ §<br>data | |(6;x)| |(r,»). = data’ | |(Grx)| |r’) -_<br>‘dh = ETCH Hash, TX.metadata) Initiator (whem ETCH.Adapt(at,<br>an (sky Pk), Redactor Group<br>(skispk) i E (yee MY<br><!-- End of picture text -->

Fig. 3. The structure of redactable blockchain. 

Upon receiving the transaction _TX_ , the node first extracts the random number and the hash key from _TX_ to compute the hash value. It then invokes the DS.Verify algorithm to authenticate the legitimacy of the signature. If this algorithm outputs 1, it indicates that _TX_ is valid and it will be packed into the block along with other transactions verified as valid. 

_Transaction Redaction:_ Suppose a redactor observes that the contentoftransaction _TX_ needstobemodifiedto _TX_<sup>_′_</sup> ,itwillinvite other redactors to collaboratively execute the ETCH.Adapt algorithm. Only if the number of redactors involved in the redaction exceeds the threshold _t_ , i.e., no less than _t_ redactors have reached a consensus on the update, the ETCH.Adapt algorithm can be successfully executed and outputs a new randomness pairs ( _r_<sup>_′_</sup> _, w_<sup>_′_</sup> ). After that, the randomness pair will be embedded into the randomness segment of _TX_<sup>_′_</sup> , while its signature part remains consistent with _TX_ as the signature of _TX_ retains its validity for _TX_<sup>_′_</sup> . Notably, during block creation process, the bottom hash of the Merkle tree is replaced with ETCH, which ensures the link consistency between blocks even when on-chain transactions are modified. 

The redacted transaction _TX_<sup>_′_</sup> is then broadcast and verified. Upon receiving the transaction, the node in the blockchain invokes ETCH.Hash( _y, TX_<sup>_′_</sup> _, r_<sup>_′_</sup> _, w_<sup>_′_</sup> ) and DS.Verify( _pks, h, σT X_ ) algorithms, where _h_ denotes the output of ETCH.Hash. If both algorithms output 1, the node updates its local chain state by replacing transaction _TX_ with _TX_<sup>_′_</sup> . 

_ShareUpdate:_ Astimeprogresses,adversariesmightaccumulate sufficient information to infer more than _t_ trapdoor shares, thereby compromising system security. To address this challenge, all participants must periodically update their trapdoor shares. Specifically, assuming the current time slot is _T_ , at the onset of this interval, _Pi_ collaborates with others to execute the ETCH.KeyUpt protocol to obtain the trapdoor share key pair for this period. Notably, from the architectural perspective of ETCH, it is observed that although the trapdoor shares of the redactors are updated in each period, the system’s hash key 

remains invariant. This design avoids the transaction initiator to request the latest hash key from the redactors whenever a new transaction is created, thus further enhancing the flexibility and practicality of the redactable blockchain. 

Overall, our ETCH-based redactable blockchain aligns with the conventional principles of block broadcasting and consensus protocols in existing blockchains. However, it introduces several key distinctions: (1) Beyond the conventional transaction fields, our system necessitates the inclusion of an additional element: the random pair ( _r, w_ ), which is crucial for the computation of the chameleon hash. (2) The signature portion of the transaction records the signature on the chameleon hash, rather than the transaction content itself. (3) During block creation, the bottom hash of the Merkle tree is adjusted as ETCH. (4) The verification process of a transaction mandates an additional hashing step for the ETCH value. While the integration of the random pair may lead to a marginal expansion in transaction size, the overall throughput of the blockchain system remains largely unaffected due to the compact nature of ( _r, w_ ) and the dominant influence of the consensus mechanism on system throughput. 

## VII. PERFORMANCE EVALUATION 

In this section, we begin with a comprehensive complexity analysis of ETCH and representative threshold chameleon hash schemes. We then present a detailed performance evaluation comparing their computational efficiency. Finally, we implement a prototype redactable blockchain system based on ETCH to assess its practical deployment overheads 

## _A. Complexity Analysis_ 

We provide an in-depth comparison of ETCH with DCH [17], TCH [11] andVDCH [18],intermsofcomputationalcomplexity and size overhead, as well as the type of algorithm execution. Tables IV and V show the detailed comparison results respectively. 


LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 

3247 

TABLE II 

THE DIAGRAM OF INDISTINGUISHABILITY EXPERIMENT 



### TABLE III 

THE DIAGRAM OF ENHANCED COLLISION RESISTANCE EXPERIMENT 



In terms of computational complexity, we mainly focus on group operations, including exponentiation, multiplication and inverse operations on groups, as well as hashing operations. These operations typically involve complex mathematical computations, resulting in substantial computational cost that significantly impacts on system performance. Regarding size overhead, we concentrate on the storage requirements of trapdoor share, hash value, and random numbers. The sizes of these variables are directly correlated with the storage and communication efficiency of redactable blockchain system, which is particularly important in resource-constrained environments such as embedded devices or low-power networks. 

As shown in Table IV, TCH exhibits the lowest computational complexity during the key generation phase. However, it employs a sequential algorithm for key generation and collision computation, which may adversely affect the computational efficiency. Particularly in scenarios involving a large number of transactions that need to be edited, their algorithm might lead to the failure of the entire task if it encounters execution faults or interruptions, and thereby potentially degrading the overall blockchain performance. Additionally, from a security perspective, TCH omits the commitment to trapdoor shares during hash key computation, which increases the risk of key substitution attacks and perpetuates security risks inherent in centralized 





Fig. 4. Performance comparison among threshold chameleon hash schemes. 

configurations. Therefore, despite its excellent performance in terms of computational complexity, TCH is deficient in terms of algorithm design and security. 

In contrast, DCH, VDCH, and our proposed scheme support concurrent execution in the key generation process. However, both DCH and TCH require a ( _t, t_ )-threshold setting, implying that all participants must be concurrently online. This requirement deviates from traditional threshold setup and restricts system flexibility. VDCH adopts a more standard ( _t, n_ )-threshold setting but, similar to DCH and other schemes, it only achieves weak collision-resistant security. Our proposed scheme not only adheres to the generalized threshold setting but also slightly outperforms the overall computational performance of threshold chameleon hash schemes with weakly collision-resistant security. 

## _B. Efficiency Evaluation_ 

We conducted our experiments on a PC equipped with a 2.3 GHz AMD R5-5600 U processor, 6 GB of RAM, and a XiaoxinAir 14+ laptop. For implementation, we selected the secp256k1 curve with a 256-bit security level as the cyclic group and utilized Sha256 to instantiate the hash function in the chameleon hash scheme. To minimize experimental error, we repeated the experiments 1,000 times and averaged the results. 

We assessed the time overhead of existing threshold chameleon hash schemes (TCH, DCH, VDCH) and our proposed scheme at various algorithm stages, with the results presented in Fig. 4. As illustrated in Fig. 4(a), the TCH scheme exhibits the lowest computational overhead in the KeyGen stage. This is because TCH calculates the hash key by sequentially relaying hash key shares among participants rather than employing a threshold approach. Moreover, TCH sacrifices security for computational efficiency by omitting the verification of the transmitted values during the trapdoor share generation process, which will lead to erroneous execution in subsequent 


IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 

3248 

TABLE IV 

COMPUTATIONAL COMPLEXITY COMPARISON BETWEEN EXISTING SCHEMES AND ETCH 



TABLE V 

SIZE AND OTHER INDICES COMPARISON BETWEEN EXISTING SCHEMES AND 

TABLE VI SYSTEM PARAMETER CONFIGURATION 

ETCH 



stages if malicious participants exists. Conversely, while DCH, VDCH and our scheme do not show significant advantages in the KeyGen stage, considering that the KeyGen algorithm can be pre-computed, it will not impact the redaction process of on-chain transactions when applied to the blockchain. Since TCH, DCH, and VDCH all use Chen’s scheme [33] as a base, their computational overhead in the Hash, Adapt, and Verify stages is highly consistent. In comparison, our approach reduces computational overhead by nearly 50% in the Hash stage, approximately 22.26% in the Adapt stage related to TCH, and about 51.78% in the Verify stage compared to VDCH. The above findings conclusively demonstrate that applying our scheme to construct a redactable blockchain offers enhanced efficacy in transaction generation, confirmation, and redaction. 

## _C. Prototype System Implementation_ 

To examine the practical deployability of the ETCH scheme within real-world blockchain infrastructures, we implemented a prototype redactable blockchain system that incorporates ETCH as the redaction engine<sup>1</sup> . The prototype is developed based on the publicly available redactable blockchain implementation by Karim Boubouh<sup>2</sup> , with Bitcoin serving as the underlying architecture. Notably, the redaction mechanism is implemented as an auxiliary function, ensuring that redacted blocks remain verifiable by native consensus mechanisms (e.g., Proof-of-Work or PBFT). This is achieved through backward-compatible extensions to block and transaction formats, allowing ETCH to be integrated as a modular component without altering core consensus workflows. 

For reproducibility, our experimental configuration, detailed in Table VI, aligns with standard blockchain deployment parameters. We also integrated a network model with configurable round-trip times (RTT) to simulate diverse operational environments, from local consortium chains to globally distributed 

> 1https://github.com/Water-lzm/ETCH-based-Redaction-Blockchain 

2https://github.com/karimboubouh/Redactable_blockchain_benchmarks/ tree/main 



Fig. 5. Computation overhead comparison between ETCH and SHA-256. 

networks. Our empirical evaluation focused on three key performance aspects. 

First,wemeasuredthelocalcomputationaloverheadofETCH in both standalone hash operations and full block construction scenarios. As shown in Fig. 5, while a single ETCH hash operation takes approximately 1.8 _×_ longer than SHA-256, it remains within the millisecond range. Furthermore, since hash computation constitutes only a minor portion of the block construction process—alongside transaction processing and Merkle tree generation—this modest increase has a negligible impact on the total block creation time. Consequently, ETCH does not introduce a computational bottleneck, as the block creation time remains well below typical block intervals (e.g., 10 minutes in Bitcoin). 

Second, we evaluated the responsiveness of distributed redaction under varying network latency conditions. To simulate real-world deployment scenarios, we defined five representative network settings: local network (RTT = 20 ms), regional (RTT=50 ms), inter-provincial (RTT=100 ms), intercontinental (RTT=200 ms), and global (RTT=300 ms). The experimental results demonstrate (depicted in Fig. 6) that even under the most demanding setting—a 300 ms RTT with a redaction threshold of 33 nodes—the total redaction process completes in under 0.38 seconds. This latency is orders of magnitude lower than a standard block interval and thus does not impact system throughput or real-time performance. 


LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 

3249 



Fig. 6. Redaction overhead under varying network delays. 

Lastly, we constructed end-to-end update simulations to compare the performance of ETCH-based redactable blockchains with conventional immutable chains in handling long-term data modification requests. In this experiment, updates were triggered at fixed intervals (720 s, 840 s, 960 s, 1000 s), and we assessed the impact on chain size growth and update load over time. In immutable blockchains, updates are implemented by issuing new transactions and waiting for them to be included in future blocks, whereas ETCH enables direct modification through redaction. Although redactions incur coordination costs, they avoid redundant record duplication, leading to a more compact chain structure. As illustrated in Fig. 7, ETCH significantly reduces chain size growth, achieving a 21.58% reduction under high-frequency update intervals (e.g., 720 seconds), and maintaining a substantial 11.91% reduction in moderately frequent update scenarios (e.g., 960 seconds). This advantage becomes more pronounced as update frequency increases, highlighting the storage efficiency of ETCH-based redactable blockchains, particularly in resource-constrained environments. 

Taken together, these results confirm that ETCH delivers practical redactability without compromising core system performance. Given that consortium blockchains are typically operated by industry alliances or regulated organizations, redactable blockchain designs like ETCH naturally align with their governance and compliance requirements. Nevertheless, we believe that threshold-based redaction mechanisms can be extended to permissionless blockchains by decoupling redaction authority from mining or consensus roles and assigning it to a dedicated set of redacting nodes. These nodes, which may be elected or authorized through on-chain governance, are responsible for overseeing sensitive data and coordinating redaction proposals based on predefined policies. To enable such integration, additional system-level considerations are necessary—such as incorporating redaction logic into Layer-2 protocols, embedding threshold access control via smart contracts, or employing interoperability layers to coordinate redaction decisions off-chain, while the actual enforcement of redactions remains subject to confirmation by the underlying consensus protocol. Owing to ETCH’s lightweight cryptographic core and modular design, these adaptations are technically feasible, opening pathways for 



Fig. 7. Analysis of chain growth, update overhead, and storage savings for ETCH vs. conventional blockchains. 

deploying redaction capabilities even in decentralized, trustless environments. 

## VIII. CONCLUSION 

In this work, we introduced an Enhanced Threshold Chameleon Hashing (ETCH) scheme specifically designed for a redactable blockchain system. This ETCH scheme employed a fullydecentralizedapproachfortrapdoorgeneration,whereeach node possessed only a trapdoor share, and a threshold number of shares was required for complete trapdoor reconstruction. This mechanism effectively prevented attackers from compromising the entire system by targeting individual nodes. Furthermore, the ETCH scheme diminished the security assumptions in existing threshold chameleon hash schemes and achieved enhanced collision resistance. This augmented robustness ensured the system’s security even if attackers could observe arbitrary collisions, significantly improving its practicality. Additionally, the ETCH scheme introduced a periodic trapdoor share update mechanism, providing higher applicability and forward security for redactable blockchains. When evaluated from a performance standpoint, the ETCH scheme demonstrated a notable reduction in computational overhead—by half during the Hash and Verify phases, and by approximately 22.26% during the Adapt 


3250 

IEEE TRANSACTIONS ON DEPENDABLE AND SECURE COMPUTING, VOL. 23, NO. 2, MARCH/APRIL 2026 

phase—compared to existing schemes. These performance improvements made the ETCH scheme more attractive for practical applications. 

In the future, we will focus on resolving the dynamic node problem; namely, the ramifications of nodes either joining or leaving the redactable blockchain. Our goal is to devise a secure and efficient dynamic threshold chameleon hash scheme to meet the needs of redactable blockchains in ever-changing network environments. 

## REFERENCES 

- [1] O. Ali, M. Ally, Y. Dwivedi, and P. Clutterbuck, “The state of play of blockchain technology in the financial services sector: A systematic literature review,” _Int. J. Inf. Manage._ , vol. 54, 2020, Art. no. 102199. 

- [2] B. Müßigmann, H. v. d. Gracht, and E. Hartmann, “Blockchain technology in logistics and supply chain management— A bibliometric literature review from 2016 to january 2020,” _IEEE Trans. Eng. Manag._ , vol. 67, no. 4, pp. 988–1007, 2020, doi: 10.1109/TEM.2020.2980733. 

- [3] S. Sai, V. Chamola, K.-K. R. Choo, B. Sikdar, and J. J. P. C. Rodrigues, “Confluence of blockchain and artificial intelligence technologies for secure and scalable healthcare solutions: A review,” _IEEE Internet Things J._ , vol. 10, no. 7, pp. 5873–5897, Apr. 2023, doi: 10.1109/JIOT.2022.3232793. 

- [4] L.-Y. Yeh, W.-H. Hsu, and C.-Y. Shen, “GDPR-compliant personal health record sharing mechanism with redactable blockchain and revocable IPFS,” _IEEE Trans. Dependable Secur. Comput._ , vol. 21, no. 4, pp. 3342–3356, Jul./Aug. 2024, doi: 10.1109/TDSC.2023.3325907. 

- [5] G. Ateniese, B. Magri, D. Venturi, and E. Andrade, “Redactable blockchain– or - - rewriting history in bitcoin and friends,” in _Proc. IEEE Eur. Symp. Secur. Privacy_ , Apr. 2017, pp. 111–126. [Online]. Available: https://ieeexplore.ieee.org/document/7961975/ 

- [6] I. Puddu, A. Dmitrienko, and S. Capkun, “ _µ_ chain: How to forget without hard forks,” Preprint. MINOR revision, 2017. [Online]. Available: https: //eprint.iacr.org/2017/106 

- [7] D. Deuber, B. Magri, and S. A. K. Thyagarajan, “Redactable blockchain in the permissionless setting,” in _Proc. IEEE Symp. Secur. Privacy_ , San Francisco, CA, USA, May 2019, pp. 124–138. [Online]. Available: https: //ieeexplore.ieee.org/document/8835372/ 

- [8] S.A.K.Thyagarajan,A.Bhat,B.Magri,D.Tschudi,andA.Kate,“Reparo: Publicly verifiable layer to repair blockchains,” in _Proc. 25th Int. Conf. Financial Cryptogr. Data Secur._ (Lecture Notes in Computer Science Series), N. Borisov and C. Diaz, Eds., 2021, vol. 12675, pp. 37–56, doi: 10.1007/978-3-662-64331-0. 

- [9] A. Marsalek and T. Zefferer, “A correctable public blockchain,” in _Proc. 18th IEEE Int. Conf. Trust, Secur. Privacy Comput. Commun. / 13th IEEE Int. Conf. Big Data Sci. Eng._ , Aug. 2019, pp. 554–561. [Online]. Available: https://ieeexplore.ieee.org/document/8887342 

- [10] D. Derler, K. Samelin, D. Slamanig, and C. Striecks, “Fine-grained and controlled rewriting in blockchains: Chameleon-hashing gone attributebased,” in _Proc. Netw. Distrib. System Secur. Symp._ , San Diego, CA, USA, 2019. [Online]. Available: https://www.ndss-symposium.org/wp-content/ uploads/2019/02/ndss2019_02A-3_Derler_paper.pdf 

- [11] K. Huang et al., “Building redactable consortium blockchain for industrial Internet-of-Things,” _IEEE Trans. Ind. Informat._ , vol. 15, no. 6, pp. 3670– 3679, Jun. 2019. 

- [12] X. Li, J. Xu, L. Yin, Y. Lu, Q. Tang, and Z. Zhang, “Escaping from consensus: Instantly redactable blockchain protocols in permissionless setting,” _IEEE Trans. Dependable Secur. Comput._ , vol. 20, no. 5, pp. 3699–3715, Sep./Oct. 2023, doi: 10.1109/TDSC.2022.3212601. 

- [13] Y. Tian, N. Li, Y. Li, P. Szalachowski, and J. Zhou, “Policy-based chameleon hash for blockchain rewriting with black-box accountability,” in _Proc. 36th Annu. Comput. Secur. Appl. Conf._ , New York, NY, USA, Dec. 2020, pp. 813–828, doi: 10.1145/3427228.3427247. 

- [14] S. Xu, X. Huang, J. Yuan, Y. Li, and R. H. Deng, “Accountable and finegrained controllable rewriting in blockchains,” _IEEE Trans. Inf. Forensics Secur._ , vol. 18, pp. 101–116, 2023. [Online]. Available: https://ieeexplore. ieee.org/document/9931163/ 

- [15] Y. Tian, B. Liu, Y. Li, P. Szalachowski, and J. Zhou, “Accountable finegrained blockchain rewriting in the permissionless setting,” _IEEE Trans. Inf. Forensics Secur._ , vol. 19, pp. 1756–1766, 2024. [Online]. Available: https://ieeexplore.ieee.org/document/10348544 

- [16] C. Zhang, Z. Ni, Y. Xu, E. Luo, L. Chen, and Y. Zhang, “A trustworthy industrial data management scheme based on redactable blockchain,” _J. Parallel Distrib. Comput._ , vol. 152, pp. 167–176, Jun. 2021. [Online]. Available: https://www.sciencedirect.com/science/ article/pii/S0743731521000472 

- [17] M. Jia et al., “Redactable blockchain from decentralized chameleon hash functions,” _IEEE Trans. Inf. Forensics Secur._ , vol. 17, pp. 2771–2783, 2022. 

- [18] X. Wu, X. Du, Q. Yang, N. Wang, and W. Wang, “Redactable consortium blockchain based on verifiable distributed chameleon hash functions,” _J. Parallel Distrib. Comput._ , vol. 183, 2024, Art. no. 104777. 

- [19] G. Ateniese and B. D. Medeiros, “On the key exposure problem in chameleon hashes,” in _Proc. 4th Int. Conf. Secur. Commun. Netw._ , in LectureNotesinComputerScience,C.BlundoandS.Cimato,Eds.,Berlin, Germany, Springer, 2005, pp. 165–179. 

- [20] G. Panwar, R. Vishwanathan, and S. Misra, “ReTRACe: Revocable and traceable blockchain rewrites using attribute-based cryptosystems,” in _Proc. 26th ACM Symp. Access Control Models Technol._ , New York, NY, USA, Jun. 2021, pp. 103–114, doi: 10.1145/3450569.3463565. 

- [21] Z. Zhang, T. Li, Z. Wang, and J. Liu, “Redactable transactions in consortium blockchain: Controlled by multi-authority CP-ABE,” in _Proc. 26th Australas. Conf., Inf. Secur. Privacy_ , 2021, vol. 26, pp. 408–429. 

- [22] J. Ma, S. Xu, J. Ning, X. Huang, and R. H. Deng, “Redactable blockchain in decentralized setting,” _IEEE Trans. Inf. Forensics Secur._ , vol. 17, pp. 1227–1242, 2022. 

- [23] D. Zhang, J. Le, X. Lei, T. Xiang, and X. Liao, “Secure redactable blockchain with dynamic support,” _IEEE Trans. Dependable Secure Comput._ , vol. 21, no. 2, pp. 717–731, Mar./Apr. 2024. 

- [24] J. Zhang et al., “Serving at the edge: A redactable blockchain with fixed storage,” in _Proc. 17th Int. Conf., Web Inf. Syst. Appl._ , Guangzhou, China, 2020, pp. 654–667. 

- [25] V. Goyal, O. Pandey, A. Sahai, and B. Waters, “Attribute-based encryption for fine-grained access control of encrypted data,” in _Proc. 13th ACM Conf. Comput. Commun. Secur._ , New York, NY, USA, Oct. 2006, pp. 89–98, doi: 10.1145/1180405.1180418. 

- [26] J. Camenisch, D. Derler, S. Krenn, H. C. Pöhls, K. Samelin, and D. Slamanig, “Chameleon-hashes with ephemeral trapdoors: And applications to invisible sanitizable signatures,” in _Proc. 20th IACR Int. Conf. Pract. Theory Public-Key Cryptogr._ , Amsterdam, The Netherlands, 2017, pp. 152–182. 

- [27] G. Yu et al., “Enabling attribute revocation for fine-grained access control in blockchain-iot systems,” _IEEE Trans. Eng. Manag._ , vol. 67, no. 4, pp. 1213–1230, Nov. 2020. 

- [28] Y. Jia, S.-F. Sun, Y. Zhang, Z. Liu, and D. Gu, “Redactable blockchain supporting supervision and self-management,” in _Proc. ACM Asia Conf. Comput. Commun. Secur._ , New York, NY, USA, Jun. 2021, pp. 844–858, doi: 10.1145/3433210.3453091. 

- [29] W. Wang, H. Peng, J. Duan, L. Wang, X. Hu, and Z. Zhao, “Resilient and redactable blockchain with two-level rewriting and version detection,” _IEEE Trans. Inf. Forensics Secur._ , vol. 20, pp. 1163–1175, 2025, doi: 10.1109/TIFS.2024.3520830. 

- [30] S. Xu, J. Ning, J. Ma, X. Huang, and R. H. Deng, “K-time modifiable and epoch-based redactable blockchain,” _IEEE Trans. Inf. Forensics Secur._ , vol. 16, pp. 4507–4520, 2021. 

- [31] J. Duan, W. Wang, L. Wang, and L. Gu, “Controlled redactable blockchain basedont-timeschameleonhashandsignature,” _IEEETrans.Inf.Forensics Secur._ , vol. 19, pp. 7560–7572, 2024, doi: 10.1109/TIFS.2024.3436925. 

- [32] H. Krawczyk, and T. Rabin, “Chameleon hashing and signatures,” _Cryptology ePrint Arch._ , 1998, 

- [33] X. Chen, F. Zhang, H. Tian, B. Wei, and K. Kim, “Discrete logarithm based chameleon hashing and signatures without key exposure,” _Comput. Elect. Eng._ , vol. 37, no. 4, pp. 614–623, Jul. 2011. [Online]. Available: https://www.sciencedirect.com/science/article/pii/S0045790611000383 

- [34] K. Nyberg and R. A. Rueppel, “Message recovery for signature schemes based on the discrete logarithm problem,” in _Proc. Workshop Theory Appl. Cryptographic Techn., Adv. Cryptol._ , A. De Santis Ed. 1995, pp. 182–193. 

- [35] A. Herzberg, S. Jarecki, H. Krawczyk, and M. Yung, “Proactive secret sharing or: How to cope with perpetual leakage,” in _Proc. 15th Annu. Int. Cryptol. Conf., Adv. Cryptol._ , Barbara, CA, USA, 1995, pp. 339–352. 

- [36] K. Gjøsteen and T. Jager, “Practical and tightly-secure digital signatures and authenticated key exchange,” in _Proc. 38th Annu. Int. Cryptol. Conf., Adv. Cryptol._ , Santa Barbara, CA, USA, 2018, pp. 95–125. 

- [37] V. Shoup, “Lower bounds for discrete logarithms and related problems,” in _Proc. Int. Conf. Theory Appl. Cryptographic Techn., Adv. Cryptol._ , 1997, pp. 256–266. 


3251 

LIU et al.: ENHANCING REDACTABLE BLOCKCHAIN WITH ROBUST AND EFFICIENT THRESHOLD REDACTION 





**Zhaoman Liu** is currently working toward the PhD degree with the College of Computer Science and ArtificialIntelligence,FudanUniversity.Herresearch interests include redactable blockchain, digital signature, and authenticated encryption. 

**Biming Zhou** is currently working toward the PhD degree with the College of Computer Science and Artificial Intelligence, Fudan University. His research interests include post-quantum secure cryptography and real-world cryptographic protocols. 



**Yunlei Zhao** received the PhD degree from Fudan University in 2004. He is currently a distinguished professor with Fudan university. His research interests include post-quantum cryptography, cryptographic protocols, and theory of computing. 


