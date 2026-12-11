29570 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

# Attribute-Based Policy-Hiding Redactable Blockchain With Authorizable Verification for Energy Internet 

Jingting Xue , Liang Liu , Fagen Li , _Member, IEEE_ , Ximin Jing, Wenzheng Zhang , Xiaojun Zhang , and Yu Zhou 

**_Abstract_ —The goal of the energy internet is to enable communication between distributed energy endpoints to facilitate information exchange and trading matching. Blockchain, which ensures content consistency, bridges the gaps between multiple energy stakeholders and satisfies the need for universal trust. However, applying blockchain directly in peer-to-peer trading can result in the permanent inclusion of illegal or outdated data in blockchain databases, hindering efficient interaction. Driven by emerging application requirements and legal regulations, redactable blockchain (EuroS&P 2017) was introduced, allowing the block history to be rewritten via collisions in chameleon hash functions (CHFs). Nevertheless, current solutions still face challenges, including trapdoor security risks, privacy leakage, and indefinite redactions. This article presents a redactable energy blockchain scheme (REBS) with partially attribute-based policy hiding, which enables controlled multiauthority key generation and redactor attribute verification. To prevent the abuse of redaction permission, REBS employs time-updatable CHFs for redaction. Additionally, we design a delegation algorithm that adds dynamic flexibility to attribute verification nodes, permitting them to delegate key share distribution authority to other nodes on demand. The detailed security proofs and performance evaluations demonstrate the feasibility of REBS.** 

**_Index Terms_ —Attribute-based policy hiding, authorizable verification, distributed energy trading, privacy protection, redactable blockchain.** 

Received 1 October 2024; revised 24 December 2024; accepted 3 May 2025. Date of publication 13 May 2025; date of current version 25 July 2025. This work was supported in part by the Natural Science Foundation of Sichuan Province Under Grant 2023NSFSC1398, Grant 2022YFG0172, Grant 2022JDRC0061 and Grant 2025ZNSFSC0495; in part by the Natural Science Starting Project of SWPU Under Grant 2021QHZ017 and Grant 2023QHZ002; in part by the Foundation of Science and Technology of the Communication Security Laboratory of China Under Grant 61421030107012102; and in part by the National Natural Science Foundation of China Under Grant 61902327. _(Jingting Xue and Liang Liu are co-first authors.) (Corresponding authors: Jingting Xue; Fagen Li.)_ 

Jingting Xue, Liang Liu, Ximin Jing, and Xiaojun Zhang are with the School of Computer Science and Software Engineering, Engineering Research Center for Intelligent Oil and Gas Exploration, Southwest Petroleum University, Chengdu 610500, China (e-mail: jtxue@swpu.edu.cn; liuliang202401@163.com; cjhsjjxm12833@163.com; zhangxjdzkd2012@163.com). 

Fagen Li is with the School of Computer Science and Engineering, University of Electronic Science and Technology of China, Chengdu 611731, China (e-mail: fagenli@uestc.edu.cn). 

Wenzheng Zhang and Yu Zhou are with the Science and Technology on Communication Security Laboratory, Institute of Southwestern Communication, Chengdu 610041, China (e-mail: zwz85169038@sina.com; zhouyu.zhy@tom.com). 

Digital Object Identifier 10.1109/JIOT.2025.3569699 

## I. INTRODUCTION 

**W** ITHto-peerthe (P2P)rapid growthenergy oftradingthe energyhas becomeinternet,a peer-key model for ensuring the efficient bidirectional flow of distributed energy and data [1]. Consequently, blockchain applications in the energy sector have garnered significant attention from academia [2], [3], [4] and industry. For example, the TransActive microgrid project in Brooklyn, New York; the Share&Charge electric vehicle charging station project in Germany; and China’s first blockchain-based clean energy project—Shekou Energy Blockchain. As it matures, blockchain is better able to provide secure data sharing for energy trading, whereas consensus mechanisms guarantee robust on-chain security and support transparent regulation. However, the immutability of blockchain also raises concerns about data validity and limits its flexibility in applications. 

From a data disclosure perspective, blockchain immutability can mean that erroneous energy trading data or flawed contracts are not corrected [5] and that outdated information remains undeleted. For example, in the highly publicized DAO incident [6], a recursive call vulnerability in a smart contract led to theft of 3.6 million Ether. Similarly, in the Ethereum King incident [7], an attack rendered a contract nonfunctional. As of June 2024, the Bitcoin ledger had grown to 580.70 GB, imposing high storage overheads and performance limitations. Additionally, the read–write and interaction demands of emerging blockchain applications are constrained by immutability. In distributed energy trading, stakeholders need to continuously updatesharedenergydata,authenticationinformation,andsmart contract conditions in real time to provide viable energy trading services. In response to these current situations and needs, governments have enacted data security laws promoting flexible redaction and data management. The European Union’s general data protection regulation (GDPR) [8] grants users the “right to be forgotten,” allowing them to delete or modify personal data at any time. China’s personal information protection law (PIPL) [9], enacted in 2021, imposes similar requirements on data storage. Researching blockchain redaction is thus crucial for improving application compatibility and addressing new demands. 

The concept of a redactable blockchain [10] emerged to allow the modification of on-chain data through trapdoor management. Current representative redactable blockchain solutions fall into two categories: noncryptography-based and cryptography-based approaches. The former approaches [11], 

2327-4662 ⃝c 2025 IEEE. All rights reserved, including rights for text and data mining, and training of artificial intelligence and similar technologies. Personal use is permitted, but republication/redistribution requires IEEE permission. 


29571 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 

[12], [13], [14], [15], [16] typically update transactions or blocks through voting, but they suffer from high redaction overheads and struggle with high-frequency redaction requests. and may allow the reconstruction of historical transactions. Cryptography-based solutions effectively mitigate these issues. Specifically, chameleon hash functions (CHFs) replace the traditional hash functions used for block consensus, enabling the trapdoor holder to modify the transaction content without altering the block’s hash value, preserving the blockchain structure between blocks. To allow flexible control over redaction permission, Derler et al. [17] introduced the policy-based chameleon hash (PCH) primitive, which supports fine-grained redaction. Building on the PCH, subsequent research [18], [19], [20], [21], [22], [23], [24], [25], [26] improved trapdoor management, redaction authorization, and decentralized redaction, but challenges related to protecting redactor privacy and preventing the abuse of redaction permission remain unresolved. Thus, designing a transaction-level redundant blockchain solution that protects privacy and prevents redaction abuse without relying on a trusted central authority is the next challenge to address. 

This article presents a redactable energy blockchain scheme (REBS) featuring time-limited redaction and authorizable verification; this scheme safeguards redactor privacy through partially attribute-based policy hiding. The specific contributions of this study are as follows. 

- 1) A REBS is proposed for flexible management of distributed energy trading. It establishes attribute-based redaction policies, creates a mapping between node attributes and trapdoors, and employs CHFs with ephemeral trapdoors for transaction-level redaction. Distributed consensus among stakeholders ensures the consistency of redacted transactions. 

- 2) Partially attribute-based policy hiding is implemented. REBS uses a linear secret sharing scheme to enforce attribute-based redaction permissions. A semiopen consortium blockchain supports node privacy by concealing attributes in the policy. 

- 3) REBS is expanded to include time-limited redaction and authorizable verification. A time parameter enables time-sensitive transaction redaction and, by linking to predefined redaction permissions, prevents abuse resulting from attribute changes, even if the node previously held the attribute key. Drawing on re-encryption concepts, REBS implements authorizable attribute verification, allowing flexible joining/exiting of verification nodes. Multiauthority attribute-based encryption (MA-ABE) is used for decentralized redaction key distribution. 

- 4) A rigorous security analysis is conducted, which demonstrates the robustness of REBS in terms of indistinguishability, public and private collision resistance, and partial policy hiding. Performance evaluations, backed by theoretical analysis and simulations, attest to the feasibility of REBS. 

The remainder of this article is organized as follows. Section II reviews related work. Section III introduces a preliminary overview of REBS. Section IV presents a system 

overview, including the system model, design goals, security models, and definition and explanation. Section V presents a concrete instantiation of REBS. Sections VI and VII discuss the security and performance of the proposed approach, respectively. Finally, Section VIII concludes this article and future work. 

## II. RELATED WORK 

In response to the need for “removing inappropriate content and ensuring the right to be forgotten,” Ateniese et al. [10] first introduced the concept of a redactable blockchain. Research on redactable blockchains has since expanded, covering both noncryptography-based and cryptography-based solutions. _Noncryptographic-Based Solutions:_ Puddu et al. [11] developed the _μ_ -chain, a blockchain structure supporting the redaction of on-chain transactions by releasing new transaction versionnumbers,althoughitdoesnotensurecontentconsistency. To address this, Deuber et al. [12] proposed a permissionless redaction method in which voting is used to reach consensus on modified transactions. Ren et al. [13] introduced a privacypreserving solution for the Internet of Things. Notably, these early approaches are limited by high overhead and frequent interactions. Florian et al. [14] proposed a data erasing strategy that supports redaction on local blockchains, whereas Thyagarajan et al. [15] introduced the Reparo protocol, which is based on sidechain technology, as a publicly verifiable redaction layer. However, Reparo only modifies local blockchain content and does not affect the immutability of original transactions on other nodes. Li et al. [16] proposed a universal redactable blockchain protocol without permission settings, compatible with both proof-of-stake and proof-of-work mechanisms. Overall, existing noncryptographic solutions face issues, such as high redaction overheads, inability to handle frequent redaction requests, lack of transaction history security, and vulnerability to historical version reconstruction, rendering them impractical. 

Ateniese et al. [10] introduced a coarse-grained redactable blockchain solution using a chameleon hash, which modifies data via hash collisions. Ashritha et al. [34] enhanced security by incorporating nonlinear secret sharing, whereas Li et al. [35] proposed a new CHF granting redaction rights to nodes in consortium blockchain networks. For fine-grained redaction, Derler et al. [17] combined CHFs with ephemeral trapdoors [36] and attribute-based encryption [37] to create a PCH function. This links transactions to access policies, granting redaction rights when nodes meet specific attribute requirements. Subsequent research [18], [19], [20], [21], [22], [23], [24] expanded functionality to include accountability [18], [19], revocability [20], [21], self-management [22], [23], and _k_ -time modification operations [24]. Clearly, trapdoor management is central to PCH-based schemes. Unfortunately, the aforementioned schemes focus primarily on implementation, overlooking inefficiencies and centralization issues related to trapdoor management. Jia et al. [28] introduced a decentralized CHF and designed a distributed redactable blockchain structure. Xu et al. [33] applied redactable blockchains in healthcare, supporting user privacy protection. Li et al. [30] 


29572 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

TABLE I 

FUNCTION COMPARISON OF SEVERAL REPRESENTATIVE REDACTABLE BLOCKCHAIN WORKS 



introduced a noninteractive CHF that dynamically distributes trapdoor keys within a group, implementing the permissionless Wolverine blockchain system. To improve redaction granularity, Ma et al. [25] proposed a decentralized chameleon hash (DPCH) function based on attribute policies but did not address issues with attribute verification institutions. Zhang et al. [26] combined re-encryption, ciphertext-policy attribute-based encryption, and CHFs to develop a decentralized attribute-based chameleon hash (DACH) function, which supports dynamic node joining. However, none of these schemes consider the risk of user attribute privacy leaks. Additionally, assigning redactors to modify blockchain content introduces security concerns, such as authority abuse and inappropriate or unnecessary modifications. 

In summary, current cryptography-based redactable blockchain solutions focus on trapdoor management, redaction authorization, and decentralization, but they fail to address user attribute privacy protection or the abuse of redaction rights. Moreover, most solutions struggle to balance performance and security, making them unsuitable for regulatory P2P energy trading consortium blockchain systems. On the basis of these findings, we propose REBS. Table I compares several representative redactable blockchain solutions with our proposed scheme. 

## III. PRELIMINARIES 

## _A. Access Structures and Linear Secret Sharing Scheme_ 

_Definition 1 (Access Structure):_ Let U be a set of attributes. A nonempty collection A ⊆ 2<sup>U</sup> \{∅} is called an access structure on U. For any attribute sets _B_ and _C_ , if _B_ ∈ A and _B_ ⊆ _C_ implies that _C_ ∈ A, then A is called a monotone access structure. 

_Definition 2 (Linear Secret Sharing Scheme [38]):_ Given a set of participants P = { _P_ 1 _, . . . , Pn_ }, a secret sharing scheme _�_ is called a linear secret sharing scheme if it satisfies the following. 

- 1) The participants’ secret shares form a vector over Z _p_ . 

- 2) Given a secret _s_ ∈ Z _p_ , random numbers _r_ 2 _, . . . , rm_ ∈ Z _p_ are chosen to construct the column vector⃗ _v_ = _(s, r_ 2 _, . . . , rm)_<sup>⊤</sup> . On the basis of _�_ , **_A_** _ℓ_ × _m_ ·⃗ _v_ yields _ℓ_ share vectors of _s_ , with share _(_ **_A_** _ℓ_ × _m_ ·⃗ _v)i_ distributed to participant _P(i)_ . Here, **_A_** _ℓ_ × _m_ is the share generation matrix of _�_ , with elements in Z _p_ . 

Liu et al. proposed [39] to convert any threshold access structure into a corresponding LSSS matrix.<sup>1</sup> For an _(t, n)_ threshold access structure _((_ attr1 _, t_ 1 _), (_ attr2 _, t_ 2 _), . . . , (_ attr _n, tn), t_ ), the auxiliary matrix 



<!-- Start of picture text -->
⎛11 21 21 2 · · ·· · · 2 t 1 −1 ⎞<br>1 3 3 2 · · · 3 t −1<br>M = (1)<br>... ... ... ... ...<br>⎜⎜⎜⎜⎜⎝1 n n 2 · · · n t −1 ⎟⎟⎟⎟⎟⎠<br><!-- End of picture text -->

is used to construct the corresponding LSSS matrix **_A_** _ℓ_ × _m_ , where each attribute _(_ attr _i, ti)_ includes an attribute name attr _i_ and an attribute value _ti_ . The mapping function _ρ(i)_ = attr _i_ can identify a participant’s attribute name on the basis of matrix indices without revealing the attribute value. According to [38], every linear secret sharing scheme exhibits linear reconstruction properties. Let _�_ be the LSSS corresponding to a monotone access structure A, and let _S_ ∈ A be any authorized set.<sup>2</sup> Define _I_ = { _i_ | _ρ(i)_ ∈ _S_ }, with _I_ ⊆{1 _, . . . , ℓ_ }. If _λi_ is a valid share of secret _s_ for _�_ , then there exists a set of constants { _μi_ ∈ Z _p_ } _i_ ∈ _I_<sup>3</sup> such that<sup>�</sup> _i_ ∈ _I_<sup>_μi_</sup><sup>**_A_**</sup><sup>_i_=</sup><sup>_(_1</sup><sup>_,_0</sup><sup>_, . . . ,_0</sup><sup>_)_,</sup> where _μi_ satisfies<sup>�</sup> _i_ ∈ _I_<sup>_μiλi_=</sup><sup>_s_,and</sup><sup>**_A_**</sup><sup>_i_isthe</sup><sup>_i_throwofthe</sup> matrix **_A_** _ℓ_ × _m_ . 

> 1Compared with the Lewko-Waters algorithm [39], [40] avoids converting a _(t, n)_ threshold string into an AND-OR access tree, reducing preprocessing overheads and producing a smaller, more efficient LSSS matrix. 

2A set in A is called authorized, whereas a set not in A is called unauthorized. 

3On the basis of matrix **_A_** , the set of constants { _μi_ } _i_ ∈ _I_ can be computed in polynomial time [38]. For unauthorized sets, no such constants exist. 


29573 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 

## _B. Predicate Encryption_ 

Katz et al. [41] first introduced predicate encryption (PE), which links keys with predicates and ciphertexts with attributes. A user can decrypt the ciphertext only if the result of evaluating their private key predicate on the ciphertext’s attributes is 1. PE is defined as a four-tuple _(_ Setup _,_ Encrypt _,_ KeyGen _,_ Decrypt _)_ . PE guarantees attribute hiding [41] against any probabilistic polynomial time (PPT) adversary **P** , with the adversary’s advantage being negligible, i.e., Adv<sup>AttrHid</sup> **P** _,PE_<sup>_(λ)_≤</sup> f<sup>_f(λ)_.</sup> 

## _C. Multiauthority Attribute-Based Encryption_ 

Lewko and Waters [40] introduced MA-ABE, which supports fine-grained access control and decentralized key distribution. MA-ABE is defined by a five-tuple _(_ GPSetup _,_ AASetup _,_ Encrypt _,_ KeyGen _,_ Decrypt _)_ . MA-ABE provides static security (indistinguishability under chosenciphertext attack, IND-CCA2)<sup>4</sup> [40] against any PPT adversary **M** . The adversary’s advantage in the IND-CCA2 experiment is negligible, i.e., Adv<sup>IND</sup> **M** _,_ MA<sup>−CCA2</sup> −ABE<sup>_(λ)_≤</sup> f<sup>_f(λ)_.</sup> 



<!-- Start of picture text -->
Fy BY) @=,<br>3 ace > eae 5<br>TRs ys se icalap Tama<br>aanSea ~F<br>2 po =dodoaco cn Res Ceae<br><!-- End of picture text -->

Fig. 1. System model. 

through collusion attacks) to gain redaction rights for personal benefit. AVN _s_ can dynamically join/leave the network. 

- 4) The AMC is a trusted entity responsible for distributing chameleon hash keys to TR _s_ that meet redaction policy requirements and oversee the legality of AVN _s_ ’ actions during protocol execution. For scalability, the AMC can be represented by highly reputable AVN _s_ . 

## _D. Chameleon Hash With Ephemeral Trapdoor_ 

Camenisch et al. [36] introduced CHFs with an ephemeral trapdoor (CHET), which is designed to resist key exposure attacks. CHET is defined as a five-tuple _(_ GPGen _,_ KeyGen _,_ CHash _,_ ChVer _,_ ChCld _)_ . Under the RSAlike assumption, CHET offers strong indistinguishability, public collision resistance, and private collision resistance against any PPT adversary **C** [36]. The adversary’s advantage in the corresponding experiments is negligible, i.e., Adv<sup>SIND</sup> **C** _,_ CHET<sup>_(λ)_</sup> ≤ f _f (λ)_ , Adv<sup>PubCR</sup> **C** _,_ CHET<sup>_(λ)_</sup> ≤ f _f (λ)_ , and Adv<sup>PriCR</sup> **C** _,_ CHET<sup>_(λ)_≤</sup> f<sup>_f(λ)_.</sup> 

## IV. SYSTEM OVERVIEW 

## _A. System Model_ 

As shown in Fig. 1, the system model involves the attribute management center _(_ AMC _)_ , attribute verification nodes _(_ AVN _s)_ , transaction senders _(_ TS _s)_ , and transaction redactors _(_ TR _s)_ . The model also includes a redactable consortium blockchain _(_ RCB _)_ for energy trading, which supports ondemand updates of on-chain information and publishes the latest consensus on energy data to stakeholders. 

- 1) TS _s_ are the creators and initiators of transactions on the consortium blockchain. They define transaction redaction policies, including attribute requirements and time constraints. 

- 2) TR _s_ are entities that meet the attribute requirements specified in the redaction policies; typically, TRs are stakeholders needing to redact transactions. 

- 3) AVN _s_ act as consensus nodes within the blockchain network. They distribute attribute key shares to TR _s_ on the basis of attributes and validate redacted transactions to reach block consensus. AVN _s_ are considered semihonest and may attempt to recover attribute keys (e.g., 

> 4Compared with IND-CCA1 (indistinguishability under nonadaptive selective ciphertext attack), IND-CCA2 offers stronger security. 

## _B. Design Goals_ 

_Fine-Grained Redaction:_ Within the redaction period specified by any TS, TR _s_ should be able to perform transaction-level redactions on the energy blockchain. _Dynamic Participation:_ AVN _s_ should be able to dynamically join and leave the network, ensuring forward and backward security without affecting attribute verification or transaction redaction accuracy. 

_Consensus Correctness:_ Network nodes should reach consensus on the hash values generated by TS _s_ and the chameleon hash values generated by TR _s_ . 

_Indistinguishability:_ Adversaries should not be able to determine whether a random number in a block originates from a hash generation algorithm or a hash collision algorithm. Postredaction hash values should be indistinguishable from the original transaction hashes. 

_Collision resistance:_ Only TR _s_ meeting the redaction policies should be able to find hash collisions; other nodes should not. 

_Privacy Protection:_ TR _s_ complying with redaction policies should not reveal attribute values containing sensitive user information. 

## _C. Security Models_ 

Referring to [17], we define the following security model for indistinguishability, public collision resistance, private collision resistance, and partial policy hiding under the design goals outlined above. 

_1) Security Model for Indistinguishability:_ Any PPT adversary **A** should find it difficult to distinguish whether the random number _r_ is generated by **_CHash_** or **_ChCld_** . In other words, **A** should not be able to tell whether a transaction hash is redacted or original. Formally, if the probability that **A** wins _Experiment_ 1 is negligible, i.e., Adv<sup>SIND</sup> **A** _,_ REBS<sup>_(λ)_=</sup> 


29574 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

_Pr_ |[IND<sup>REBS</sup> **A** _(λ)_ = 1] − [1 _/_ 2]| ≤ _f (λ)_ , then it is said to have indistinguishability. 

_Experiment_ 1: IND<sup>REBS</sup> **A** _(λ)_ run **_GPGen_** _,_ **_KeyGen_** _,_ **_LSSSConvert_** ; OR = { **_CHash_** _,_ **_ChCld_** }; _(h, t, r,_ InfoTrap _)_ ← **_CHash_** _(pk_ AMC _, Tx, (_ **_A_** _ℓ_ × _m, ρ,_ T _))_ ; _(h, t,_ ¯ _r,_ InfoTrap _)_ ← **_ChCld_** _(k_ TR _, K_ Attr−TR _, Tx, h, t, r,_ InfoTrap _, Tx_<sup>�</sup> _)_ . _b_ ˜ ← **A**<sup>OR</sup> _(pk_ AMC _, sk_ AVN _i, k_ TR _, b)_ , where _b_ ∈{0 _,_ 1}. 

In _Experiment_ 1, if _r_ ˜ = ⊥∨¯ _r_ = ⊥, return ⊥; if _b_ = 0, return _(h_<sup>˜</sup> _, t,_ ˜ _r, Info_<sup>�</sup> _Trap)_ ; if _b_ = 1, return _(h, t,_ ¯ _r,_ InfoTrap _)_ . If _b_ ˜ = _b_ , return 1; otherwise, return 0. 

_2) Security Model for Public Collision Resistance:_ A PPT adversary **A** should not be able to find new random numbers satisfying **_ChCld_** by querying the oracle OR _(_ **_ChCld_** _)_ . Formally, the probability that **A** finds a hash collision in _Experiment_ 2 is negligible, i.e., Adv<sup>PubCR</sup> **A** _,_ REBS _(λ)_ = _Pr_ |[PubCollRes<sup>REBS</sup> **A** _(λ)_ = 1]| ≤ _f (λ)_ , then it is said to have public collision resistance. 

_Experiment_ 2: PubCollRes<sup>REBS</sup> **A** _(λ)_ run **_GPGen_** _,_ **_KeyGen_** _,_ **_LSSSConvert_** ; 

OR = { **_AttrKeyGen_** _,_ **_ChCld_** }; 

� 

_k_ attr _i_ −TR ← **_AttrKeyGen_** _(ID_ TR _, (attr_ TR _i, t_ TR _i), sk_ AVN _i ,_ SigAMC _)_ ; If **_ChVer_** _(Tx, h, t, r)_ ̸ = 1 ∨ _(j, KAttr_ −TR _)_ ∈ _/_ Q, return ⊥, Otherwise, return _r_ ˜ ← **_ChCld_**<sup>�</sup> _(k_ TR _, K_ Attr−TR _, Tx, h, t, r,_ InfoTrap _, Tx_<sup>�</sup> _)_ . _(Tx_ 0 _, h_ 0 _, t_ 0 _,_ InfoTrap0 _, Tx_<sup>�</sup> 0 _,_ ˜ _r_ 0 _)_ ← A<sup>OR</sup> _(pk_ AMC _)_ . 

In _Experiment_ 2, if **_ChVer_** _(pk_ AMC _, Tx_ 0 _, h_ 0 _, t_ 0 _, r_ 0 _)_ = 1 ∧ **_ChVer_** _Tx_ � 0 _)_ , return _(pk_ AMC1; _,_ otherwise, _Tx_<sup>�</sup> 0 _, h_ 0 _, t_ 0 _,_ return ˜ _r_ 0 _)_ =0.1 ∧ _(Tx_ 0 ∈ _/_ TX _)_ ∧ _(Tx_ 0̸ = 

_3) Security Model for Private Collision Resistance:_ When oracle OR _(_ **_AttrKeyGen_** _,_ **_ChCld_** _)_ is adaptively accessible, any PPT adversary **A** should find it difficult to find a new random number that satisfies **_ChCld_** under the redaction policy. Formally, if the probability of **A** finding a hash collision in _Experiment_ 3 is negligible, i.e., Adv<sup>PriCR</sup> **A** _,_ REBS _(λ)_ = _Pr_ |[PriCollRes<sup>REBS</sup> **A** _(λ)_ = 1]| ≤ _f (λ)_ , then it is said to have private collision resistance. 

_Experiment_ 3: PriCollRes<sup>REBS</sup> **A** _(λ)_ run **_GPGen_** _,_ **_KeyGen_** _,_ **_LSSSConvert_** ; 

� OR = { **_AttrKeyGen_** _,_ **_AttrKeyGen_** _,_ **_CHash_** _,_ **_ChCld_** }; 

_k_ attr _i_ −TR ← **_AttrKeyGen_** _(ID_ TR _, (_ attrTR _i, t_ TR _i), sk_ AVN _i ,_ SigAMC _)_ , 

� _k_ attr _i_ −TR ← **_AttrKeyGen_** _(ID_ TR _, (_ attrTR _i, t_ TR _i), sk_ AVN _i , Sig_ AMC _)_ , _(h, t, r,_ InfoTrap _)_ ← **_CHash_** _(pk_ AMC _, Tx, (_ **_A_** _ℓ_ × _m, ρ,_ T _))_ , If _(j, K_ Attr−TR _)_ ∈ _/_ Q, return ⊥; Otherwise, return _r_ ˜ ← **_ChCld_** _(k_ TR _, K_ Attr−TR _, Tx, h, t, r,_ InfoTrap _, Tx_<sup>�</sup> _)_ ; _(Tx_ 0 _, h_ 0 _, t_ 0 _,_ InfoTrap0 _, Tx_<sup>�</sup> 0 _,_ ˜ _r_ 0 _)_ ← A<sup>OR</sup> _(pk_ AMC _)_ . 

In _Experiment_ 3, if **_ChVer_** _(pk_ AMC _, Tx_ 0 _, h_ 0 _, t_ 0 _, r_ 0 _)_ = 1 ∧ **_ChVer_** _(pk_ AMC _, Tx_<sup>�</sup> 0 _, h_ 0 _, t_ 0 _,_ ˜ _r_ 0 _)_ = 1 ∧ _(h, .,_ **_A_** _ℓ_ × _m, ρ,_ T _)_ ∈ H ∧ _(Tx_ 0̸ = _Tx_<sup>�</sup> 0 _)_ ∧ _(_ { _(_ Attr _,_ T _)_ } ∩ V = ∅ _)_ ∧ _(h, Tx_<sup>�</sup> _, ., ., .)_ ∈ _/_ H, return 1; otherwise, return 0. 

_4) Security Model for Partially Policy Hiding:_ If any PPT adversary **A** has a negligible probability of winning _Game_ against challenger **B** , i.e., if Adv<sup>ParPH</sup> **A** _,_ REBS _(λ)_ = | _Pr_ [PartPolHid<sup>REBS</sup> **A** _(λ)_ = 1] − _(_ 1 _/_ 2 _)_ | ≤ _f (λ)_ , then it is considered to have partial policy hiding. 

_Game_ PartPolHid<sup>REBS</sup> **A** _(λ)_ : 

- 1) _Setup_<sup>5</sup> : **B** runs **_GPGen_** to obtain the global parameters _gp_ and _(pk_ AMC _, sk_ AMC _)_ . **B** then executes **_Key_ TR** **_Gen_** to generate _k_ TR and **_Key_ AVN** **_Gen_** to generate _(pk_ AVN _, sk_ AVN _)_ . 

- 2) _Query Phase 1_<sup>6</sup> : **A** adaptively queries **B** for attribute keys. For each query, **A** sends an attribute set _(_ AttrTR _,_ TTR _)_ and an identifier _ID_ TR to **B** , which then generates the attribute key _k_ attr _i_ −TR and the attribute key set _K_ Attr−TR = { _k_ attr _i_ −TR} _i_ ∈AttrTR and returns it to **A** , ensuring that each _ID_ TR is distinct. 

- 3) _Challenge:_ **A** runs **_LSSSConvert_** to generate two redaction policies, A0 = _(_ **_A_** _ℓ_ × _m, ρ,_ T0 _)_ and A1 = _(_ **_A_** _ℓ_ × _m, ρ,_ T1 _)_ . **A** sends A0, A1, and two transactions _Tx_ 0 and _Tx_ 1 of the same length to **B** . In response, **B** randomly selects a bit _β_ ∈ {0 _,_ 1} and runs **_CHash_** _(pk_ AMC _, Txβ , (_ **_A_** _ℓ_ × _m, ρ,_ T _β ))_ , obtaining _(hβ , tβ , rβ ,_ InfoTrap _β )_ , which is sent to **A** as the challenge ciphertext. 

- 4) _Query Phase 2:_ **A** continues querying **B** for keys corresponding to attribute sets and global identifiers. 

- 5) _Guess:_ **A** outputs a guess bit _β_<sup>˜</sup> ∈{0 _,_ 1}. If _β_<sup>˜</sup> = _β_ , **A** wins and returns 1; otherwise, it returns 0. 

In the game, the probability that **A** wins is represented as Adv<sup>ParPH</sup> **A** _,_ REBS _(λ)_ = | _Pr_ [ _β_<sup>˜</sup> = _β_ ] − _(_ 1 _/_ 2 _)_ | ≤ _f (λ)_ . 

## _D. Definition and Explanation_ 

_Definition 3:_ The RSA key generation algorithm is represented as _(n, p, q,_ ˘ _e, d_<sup>˘</sup> _)_ ← **_RSAKeyGen_** _(_ 1<sup>_λ_</sup> _)_ . Given the security parameter _λ_ , **_RSAKeyGen_** outputs large primes _p_ and _q_ , a constant _e_ ˘, and its inverse _d_<sup>˘</sup> such that _e_ ˘ _d_<sup>˘</sup> ≡ 1 _(_ mod _ϕ(n))_ , where _n_ = _pq_ and _ϕ(.)_ is Euler’s totient function. 

_Definition 4:_ The bilinear pair generation algorithm is represented as _(N,_ G _,_ G _T , e, g)_ ← **_BilGen_** _(_ 1<sup>_λ_</sup> _)_ . Given _λ_ , **_BilGen_** outputs two multiplicative cyclic groups G and G _T_ of order _N_ and a bilinear map _e_ : G × G → G _T_ . Here, _N_ = _p_ 1 _p_ 2 _p_ 3, G _p_ 1 = ⟨ _g_ ⟩, and G = G _p_ 1 × G _p_ 2 × G _p_ 3, with _p_ 1, _p_ 2, and _p_ 3 as the orders of the subgroups G _p_ 1 , G _p_ 2, and G _p_ 3 , respectively. 

_Definition 5:_ The policy transformation algorithm is represented as _(_ **_A_** _ℓ_ ′× _m_ ′ _,_ ⃗ _L_<sup>′</sup> _)_ ← **_Convert_** _(_ **_A_** _ℓ_ × _m,_ ⃗ _L)_ , where⃗ _L_ = _(L_ 1 _, L_ 2 _, . . . , Lℓ)_ contains attributes or threshold strings. Given 

> 5Since the number of AVN and TR in this scheme does not affect security, **B** can replace all AVN in the security proof. 

> 6The attribute sets from _Query Phase 1_ must not satisfy redaction policies A0 or A1. 


29575 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 

- matrix **_A_** _ℓ_ × _m_ and vector⃗ _L_ , **_Convert_** outputs the transformed matrix **_A_** _ℓ_ ′× _m_ ′ and vector⃗ _L_<sup>′</sup> , with the following process. 

- 1) Iterate through⃗ _L_ to find the first index _z_ where the element is a threshold string rather than an attribute, i.e., a threshold string _Lz_ : _Fz_ = _(Fz,_ 1 _, Fz,_ 2 _, . . . , Fz,ℓ_ 2 _, m_ 2 _)_ exists. If none is found, return _(_ **_A_** _ℓ_ × _m,_ ⃗ _L)_ . 

- 2) Analyze _Fz_ to obtain its _ℓ_ 2 subthreshold strings _Fz,_ 1 _, Fz,_ 2 _, . . . , Fz,ℓ_ 2 and threshold _m_ 2. 

- 3) For the _(m_ 2 _, ℓ_ 2 _)_ threshold access structure, construct the corresponding LSSS matrix per formula (1), then insert this matrix into row _z_ of **_A_** _ℓ_ × _m_ to obtain the new matrix **_A_** _ℓ_ ′× _m_ ′ and vector⃗ _L_<sup>′</sup> = _(L_ 1 _, L_ 2 _, . . . , Fz,_ 1 _, . . . , Fz,ℓ_ 2 _, . . . , Lℓ)_ , where _ℓ_<sup>′</sup> = _ℓ_ + _ℓ_ 2 − 1 and _m_<sup>′</sup> = _m_ + _m_ 2 − 1. Finally, return _(_ **_A_** _ℓ_ ′× _m_ ′ _,_ ⃗ _L_<sup>′</sup> _)_ . 

- Here, we formally describe the REBS redaction policy as an 

- LSSS policy matrix, including symbols and their relationships. Let _(_ **_A_** _ℓ_ × _m, ρ,_ T _)_ represent the redaction policy, involving _m_ attribute categories (each node can have up to _m_ attributes). Each attribute includes the attribute name _ρ(i)_ and value _tρ(i)_ . **_A_** _ℓ_ × _m_ is the policy matrix, _ρ_ is the mapping function that associates each row **_A_** _l_ of **_A_** _ℓ_ × _m_ with the attribute name _ρ(i)_ , and T is the set of attribute values _(tρ(_ 1 _), . . . , tρ(ℓ))_ , where _tρ(i)_ ∈ Z _N_ . In REBS, the transaction redactor attribute set _(ID_ TR _)_ is _(_ AttrTR _,_ TTR _)_ , where AttrTR ⊆ Z _N_ represents the attribute names and where TTR = { _t_ TR _i_ } _i_ ∈AttrTR represents the attribute values. To protect privacy, REBS hides the set of attribute values T, while _(_ **_A_** _ℓ_ × _m, ρ)_ is sent openly with the ciphertext. 

## V. PROPOSED _REBS_ 

## _A. System Initialization Phase_ 

**_GPGen_** : AMC generates public/private keys and global parameters. 

- 1 _)_ Run _(n, p, q)_ ← **_RSAKeyGen_** _(_ 1<sup>_λ_</sup> _)_ , where _λ_ is the security parameter, _p_ and _q_ are large primes, and _n_ = _pq_ . Select a random number _α_ ∈ Z _N_ to generate the private key _sk_ AMC = _(p, q, α)_ . 

- 2 _)_ Run _(N,_ G _,_ G _T , e, g)_ ← **_BilGen_** _(_ 1<sup>_λ_</sup> _)_ to generate the public key _pk_ AMC = _(n, g_<sup>_α_</sup> _)_ , where _N_ = _p_ 1 _p_ 2 _p_ 3 and where _p_ 1, _p_ 2, and _p_ 3 are large primes. G and G _T_ are multiplicative cyclic groups, _e_ is the bilinear pairing operation, and _g_ is a generator of G. 

- 3 _)_ Choose a large prime _e_ ˘ _> n_ ˘, where _n_ ˘ = max{ _n_ | _n_ ← **_RSAKeyGen_** _(_ 1<sup>_λ_</sup> _)_ }. Select secure hash functions _H_ : G _T_ → {0 _,_ 1}<sup>∗</sup> , _H_ ID : {0 _,_ 1} × ID → G, and _Hsig_ : {0 _,_ 1}<sup>∗</sup> × Z _N_ × ID → G, where ID represents user identifiers. The encoding function **_encode_** : {0 _,_ 1}<sup>∗</sup> → G _T_ and decoding function **_decode_** : G _T_ →{0 _,_ 1}<sup>∗</sup> are chosen, = 

- and the global parameters _gp_ { _(N,_ G _,_ G _T , e, g), e_ ˘ _, H, H_ ID _, Hsig,_ **_encode_** _,_ **_decode_** } are generated. 

- **_Key_ TS** **_Gen_** : TS generates public and private keys. 

- 1 _)_ Choose a random number _ϑ_ ∈ Z _N_ to generate the private key _sk_ TS = _ϑ_ and the public key _pk_ TS = _g_<sup>_ϑ_</sup> . 

- **_Key_ TR** **_Gen_** : AMC generates a chameleon hash key and 

- signature for TR. 

- 1 _)_ Upon receiving a registration request from TR, the chameleon hash key _k_ TR = _(p, q)_ and the signature _Sig_ AMC = _(H_ ID _(_ 1 _, ID_ TR _))_<sup>_α_</sup> are generated. 

- 2 _)_ Send _(k_ TR _, Sig_ AMC _)_ to TR via a secure channel. **_Key_ AVN** **_Gen_** : AVN generates public and private keys. 

- 1 _)_ For each AVN _i_ , random numbers _εi, ηi_ ∈ Z _N_ are selected to generate the private key _sk_ AVN _i_ = _(εi, ηi)_ and the public key _pk_ AVN _i_ = _(e(g, g)_<sup>_εi_</sup> _, g_<sup>_ηi_</sup> _)_ . 

## _B. Transaction Generation Phase_ 

**_LSSSConvert_** : TS creates the redaction policy tree A and generates the corresponding threshold string _F_ A, converting it into the LSSS matrix **_A_** _ℓ_ × _m_ . 

- 1) Define⃗ _L_ = _(L_ 1 _, L_ 2 _, . . . , Lℓ)_ , where _Li_ corresponds to the _i_ th row of **_A_** _ℓ_ × _m_ , representing an attribute in A. 

- 2) Initialize the policy matrix **_A_** _ℓ_ × _m_ = [1]1×1 and the vector _L_ = [ _F_ A]. 

- 3) Run _(_ **_A_** _ℓ_ ′× _m_ ′ _,_ ⃗ _L_<sup>′</sup> _)_ ← **_Convert_** _(_ **_A_** _ℓ_ × _m,_ ⃗ _L)_ to convert **_A_** _ℓ_ × _m_ to **_A_** _ℓ_ ′× _m_ ′ and⃗ _L_ to⃗ _L_<sup>′</sup> . This process is repeated until all the elements of⃗ _L_ correspond to attributes in the redaction policy. 

- 4) Define the redaction policy RP : _(_ **_A_** _ℓ_ × _m, ρ,_ T _),_ where _ρ_ maps the _i_ th row of **_A_** _ℓ_ × _m_ to the _i_ th attribute in _F_ A and where T is the set of attribute values. 

**_CHash_** : TS generates and broadcasts the original energy transaction and its chameleon hash tuple. 

- 1 _)_ Run _(n_ ˜ _,_ ˜ _p,_ ˜ _q)_ ← **_RSAKeyGen_** _(_ 1<sup>_λ_</sup> _)_ , where _n_ ˜ = _p_ ˜ _q_ ˜ and gcd _(n,_ ˜ _n)_ = 1. Execute _Trap_ ← **_encode_** _(p_ ˜ _,_ ˜ _q)_ to get an ephemeral trapdoor _Trap_ and its hash _hTrap_ = _H(Trap)_ . Keep _Trap_ confidential and publish _n_ ˜. 

- 2 _)_ select a secure hash function H : {0 _,_ 1}<sup>∗</sup> → Z<sup>∗</sup> _nn_ ˜<sup>anda</sup> random number _r_ ∈ Z<sup>∗</sup> _nn_ ˜<sup>andsetaglobaltimeinterval</sup> _�t_ ∈ Z<sup>∗</sup> _nn_ ˜<sup>.Generatetheoriginalenergytransaction</sup><sup>_Tx_,</sup> and compute the chameleon hash value _h_ = H _(Tx)_<sup>_t_</sup> _r_<sup>_e_˘</sup> mod _(nn_ ˜ _),_ where _e_ ˘ _> n_ ˘ and _t_ is the timestamp. 

- 3 _)_ choose random vectors⃗ _v_ = _(s, v_ 2 _, . . . , vm)_<sup>⊤</sup> ∈ Z<sup>_m_</sup> _N_<sup>and</sup> _ω_ = _(_ 0 _, ω_ 2 _, . . . , ωm)_<sup>⊤</sup> ∈ Z<sup>_m_</sup> _N_<sup>.Compute⃗</sup><sup>_λ_=</sup><sup>**_A_**</sup><sup>_ℓ_×</sup><sup>_m_·⃗</sup><sup>_v_=</sup> _(λ_ 1 _, λ_ 2 _, . . . , λℓ)_<sup>⊤</sup> and⃗ _θ_ = **_A_** _ℓ_ × _m_ ·⃗ _ω_ = _(θ_ 1 _, θ_ 2 _, . . . , θℓ)_<sup>⊤</sup> . For each row **_A_** _l_ of **_A_** _ℓ_ × _m_ , choose a random number _rl_ ∈ Z _N_ , and generate the trapdoor auxiliary information 

_InfoTrap_ = � _(_ **_A_** _ℓ_ × _m, ρ), c_ 0 _,_ { _c_ 1 _,l, c_ 2 _,l, c_ 3 _,l_ }1≤ _l_ ≤ _ℓ, hTrap_ � 

where _c_ 1 _,l_ = _e(g, g)_<sup>_λl_</sup> _e(g, g)_<sup>_ερ(l)tρ(l)rl_</sup> , _c_ 2 _,l_ = _g_<sup>_rl_</sup> , _c_ 3 _,l_ = _g_<sup>_rlηρ(l)_</sup> _g_<sup>_θl_</sup> , and _c_ 0 = _Trap_ · _e(g, g)_<sup>_s_</sup> . 

- 4 _)_ Broadcast the chameleon hash tuple _(h, t, r, InfoTrap)_ and transaction _Tx_ to AVN _s_ , with _r_ as the random number in the block. 

**_ChVer_** : AVN _s_ validates the chameleon hash tuple _(h, t, r, InfoTrap)_ and reaches a consensus on _Tx_ . 

- 1 _)_ Verify _h_ and _r_ ∈ Z<sup>∗</sup> _nn_ ˜<sup>before</sup><sup>_t_+</sup><sup>_�t_. Check</sup><sup>_h_=?H</sup><sup>_(Tx)tre_˘</sup> mod _(nn_ ˜ _)._ If the equality holds, set the verification result _ver_ = 1, indicating consensus on _Tx_ ; otherwise, set _ver_ = 0. 


29576 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

## _C. Transaction Redaction Phase_ 

- **_AttrKeyGen_** : On the basis of the attribute set _(Attr_ TR _,_ TTR _)_ , 

- AVN _i_ distributes the corresponding attribute key to TR. 

- 1 _)_ Verify the signature _Sig_ AMC by checking _e(g, Sig_ AMC _)_ =? _e(gα, H_ ID _(_ 1 _, ID_ TR _))_ . If true, proceed; otherwise, return ⊥. 

- 2 _)_ For each attribute _attr_ TR _i_ ∈ _Attr_ TR and value _t_ TR _i_ ∈ TTR, generate the attribute key _kattri_ −TR = _g_<sup>_εit_TR</sup><sup>_i_</sup> _h_ ID<sup>_ηi_</sup> _,_ and send _kattri_ −TR to TR, where _h_ ID = _H_ ID _(_ 0 _, ID_ TR _)_ and _sk_ AVN _i_ = _(εi, ηi)_ . 

**_ChCld_** : Based on the attribute key set, the TR redacts the target transaction on-chain. 

- 1 _)_ Check whether the attribute set _(Attr_ TR _,_ TTR _)_ satisfies the redaction policy RP : _(_ **_A_** _ℓ_ × _m, ρ,_ T _)_ . Let L **_A_** _,ρ_ represent the set of rows in the matrix **_A_** _ℓ_ × _m_ corresponding to AttrTR. Then: 

   - _a_ ) With trapdoor auxiliary information InfoTrap, compute 



<!-- Start of picture text -->
c 0<br>Trap ′ =<br>c 1 ,l · e(H ID ( 0 ,ID TR ),c 3 ,l)<br>� l ∈L A ,ρ � e � k attr ρ(l) −TR ,c 2 ,l � � μl<br>where μl satisfies � l ∈L A ,ρ μl A l =  ( 1 ,  0 , . . . ,  0 ) .<br>b ) Verify h Trap =? H( Trap′ ) . If true, proceed; other-<br>wise, return ⊥.<br><!-- End of picture text -->

   - 1 _)_ and 

- 2 _)_ Compute _ϕ(n)_ = _(p_ − 1 _)(q_  1 _)_ and _ϕ(n_ ˜ _)_ = _(p_ ˜ − 1 _)(q_ ˜ − 1 _)_ , where the chameleon hash key is _k_ TR = _(p, q)_ and _(p_ ˜ _,_ ˜ _q)_ ← **_decode_** _(_ Trap<sup>′</sup> _)_ . Then, compute _d_<sup>˘</sup> such that _e_ ˘ _d_<sup>˘</sup> ≡ 1 mod _ϕ(nn_ ˜ _)_ . 

- 3 _)_ Compute the new random number _r_ ˜ = _(h_ · _(_ H _(Tx_<sup>�</sup> _)_<sup>_t_</sup> _)_<sup>−1</sup> _)_<sup>_d_˘</sup> mod _(nn_ ˜ _)._ 

- 4 _)_ Run **_ChVer_** _(pk_ AMC _, Tx_<sup>�</sup> _, h, t,_ ˜ _r)_ . If it outputs 1, indicating that the new transaction is valid, broadcast the updated chameleon hash tuple _(h, t,_ ˜ _r,_ InfoTrap _)_ and the new transaction _Tx_<sup>�</sup> to the AVN _s_ ; otherwise, return ⊥. 

- **_TimeUpdate_** : According to the global time interval _�t_ , TS 

- updates the random number _r_ , ensuring that only authorized nodes can modify transactions within a fixed time frame. 

- 1 _)_ Compute _ϕ(n)_ = _(p_ − 1 _)(q_ − 1 _)_ and _ϕ(n_ ˜ _)_ = _(p_ ˜ − 1 _)(q_ ˜ − 1 _)_ , where _k_ TR = _(p, q)_ and _(p_ ˜ _,_ ˜ _q)_ ← **_decode_** _(_ Trap _)_ . Compute _d_<sup>˘</sup> such that _e_ ˘ _d_<sup>˘</sup> ≡ 1 mod _ϕ(nn_ ˜ _)_ . 

- 2 _)_ Compute the time-updated random number _r_<sup>′</sup> = _r_ · = 

- _((_ H _(Tx)_<sup>_�t_</sup> _)_<sup>−1</sup> _)_<sup>_d_˘</sup> mod _(nn_ ˜ _),_ and generate SigTS _(H_ sig _(Tx, r_<sup>′</sup> _, ID_ TS _))_<sup>_ϑ_</sup> . 

- 3 _)_ Run **_ChVer_** to verify the validity of the time update. If it outputs 1, send the transaction _Tx_ , the updated chameleon hash tuple _(h, t_ + _�t, r_<sup>′</sup> _,_ InfoTrap _)_ , and the signature SigTS to the AVN _s_ ; otherwise, output ⊥. 

## _D. Authorization Phase_ 

- **_Delegate_** : Perform the secure removal of attribute validation 

- node AVN _i_ and the secure joining of the new node AVN<sup>�</sup> _i_ . 1 _)_ For each TR _j_ that has the attribute AVN _i_ − attr _i_ , where _ρ(l)_ = attrAVN _i_ = attrTR _ij_ in the policy matrix, compute _σ_ 1 = _g_<sup>_εit_TR</sup><sup>_ij_</sup> , _σ_ 2 = _g_<sup>_rlηi_</sup> , and _h_<sup>′</sup> ID<sup>=</sup><sup>_H_ID</sup><sup>_(_0</sup><sup>_, ID_TR</sup><sup>_j)_,</sup> 

= where _sk_ AVN _i (εi, ηi)_ and _t_ TR _ij_ correspond to attrTR _ij_ . 

- 2 _)_ Verify _e(k_ attr _ρ(l)_ −TR _j, c_ 2 _,l)_ =? _e(σ_ 1 _, c_ 2 _,l)_ · _e(h_ ′ID<sup>_, σ_2</sup><sup>_)._If</sup> it is valid, choose random numbers _ε_ ˜ _i, η_ ˜ _i_ ∈ Z _N_ such that _ε_ ˜ _i_ ̸ = _εi_ and _η_ ˜ _i_ ̸ = _ηi_ . Then, generate new trapdoor auxiliary information for TR _j Info_ � _Trap_ −TR _j_ = � _(_ **_A_** _ℓ_ × _m, ρ),_ {˜ _c_ 0 _,_ ˜ _c_ 1 _,l,_ ˜ _c_ 2 _,l,_ ˜ _c_ 3 _,l_ } _, h_<sup>˜</sup> _Trap_ � 

- where _c_ ˜0 = _c_ 0, _c_ ˜1 _,l_ = _c_ 1 _,l_ · _e(c_ 2 _,l, g_<sup>_ε_˜</sup><sup>_it_TR</sup><sup>_ij_</sup> _)/e(c_ 2 _,l, σ_ 1 _)_ , _c_ ˜2 _,l_ = _c_ 2 _,l_ , _c_ ˜3 _,l_ = _c_ 3 _,l_ · _(c_ 2 _,l)_<sup>_η_˜</sup><sup>_i_</sup> _/σ_ 2, and _h_<sup>˜</sup> Trap = _h_ Trap. 

- 3 _)_ Run _k_ ˜attr _i_ −TR _j_ ← **_AttrKeyGen_** _(ID_ TR _j , (_ attrTR _ij, t_ TR _ij), (ε_ ˜ _i, η_ ˜ _i))_ to generate a new attribute key share _k_<sup>˜</sup> attr _i_ −TR _j_ and send the updated _(Info_<sup>�</sup> Trap−TR _j , k_ ˜ _attri_ −TR _j)_ to TR _j_ . 

## VI. SECURITY ANALYSIS 

## _A. Correctness of REBS_ 

Nodes that comply with the redaction policy can find valid hash collisions in **_ChCld_** , update the verification time _t_ in **_TimeUpdate_** , and ensure that the chameleon hash value is verified within _t_ + _�t_ . An AVN leaving the P2P network can delegate key distribution authority to another legitimate node in **_Delegate_** . The correctness analysis details are as follows. 

First, given an attribute set _(_ AttrTR _,_ TTR _)_ that satisfies the policy RP : _(_ **_A_** _ℓ_ × _m, ρ,_ T� _)_ , and _(h, t, r,_ InfoTrap _)_ ← **_CHash_** _Info_ � _Trap()_ · _, Tx_ ← _,_ · **_CHash_** _)_ , for _(Tx_ · _, Tx_<sup>�</sup> = _,_ · _)_ , _Tx_ then, if **_ChVer_** the hash _(_ · _, Tx_<sup>�</sup> tuple _, h_<sup>˜</sup> _, t,_ ˜ _r()h_<sup>˜</sup> _,_ = _t,_ ˜ _r_ 1 _,_ and _h_ = _h_<sup>˜</sup> . Running **_AttrKeyGen_** and **_ChCld_** on attributes _(_ AttrTR _,_ TTR _)_ outputs a new transaction _Tx_<sup>�</sup> with a new random number _r_ ˜ = _(h_ · H _(Tx_<sup>�</sup> _)_<sup>−</sup><sup>_t_</sup> _)_<sup>_d_˘</sup> mod _(nn_ ˜ _)_ , where _e_ ˘ _d_<sup>˘</sup> ≡ 1 mod _ϕ(nn_ ˜ _)_ . The chameleon hash value is computed as _h_<sup>˜</sup> = H _(Tx_<sup>�</sup> _)_<sup>_t_</sup> _r_ ˜<sup>_e_˘</sup> = _h_ , meaning _r_ ˜ satisfies **_ChVer_** _(_ · _, Tx_<sup>�</sup> _, h_<sup>˜</sup> _, t,_ ˜ _r)_ = 1 and _h_ = _h_<sup>˜</sup> . Thus, nodes meeting the redaction policy can find valid hash collisions. 

Next, TS runs **_TimeUpdate_** to update the time _t_ and random number _r_ , updating the hash tuple _(h, t, r,_ InfoTrap _)_ to _(h, t_ + _�t, r_<sup>′</sup> _,_ InfoTrap _)_ , and generates the signature SigTS, where _r_<sup>′</sup> = _r_ · _((_ H _(Tx)_<sup>_�t_</sup> _)_<sup>−1</sup> _)_<sup>_d_˘</sup> mod _(nn_ ˜ _)_ . Verifying _Sig_ TS involves checking _e(g,_ SigTS _)_ = _e(g_<sup>_ϑ_</sup> _, H_ sig _(Tx, r_<sup>′</sup> _, ID_ TS _))_ . The chameleon hash value is calculated as _h_<sup>′</sup> = H _(Tx)_<sup>_t_+</sup><sup>_�t_</sup> _r_<sup>_e_˘</sup> = _h_ . Hence, _r_<sup>′</sup> ensures that **_ChVer_** _(_ · _, Tx, h, t_ + _�t, r_<sup>′</sup> _)_ = 1 and _h_ = _h_<sup>′</sup> . Therefore, TS effectively updates the verification time and ensures that the chameleon hash value passes verification within _t_ + _�t_ . 

Finally, AVN _i_ inputs the attribute name _attr_ AVN _i_ ∈ _Attr_ TR into **_Delegate_** to obtain the new trapdoor auxiliary information _Info_<sup>�</sup> Trap−TR _j_ = _((_ **_A_** _ℓ_ × _m, ρ),_ {˜ _c_ 0 _,_ ˜ _c_ 1 _,l,_ ˜ _c_ 2 _,l, c_ ˜3 _,l_ } _, h_<sup>˜</sup> Trap _)_ . With the cooperation of other AVN nodes managing attributes in AttrAVN, the new key for AVN _i_ should recover the ephemeral trapdoor Trap. Assume that the attribute key shares { _k_ attr _t_ −TR _j_ } _t_ ∈AttrTR _j_ \attrAVN _i_ and attribute values { _Cρ_ −1 _(t)_ } _t_ ∈AttrTR _j_ \attrAVN _i_ are known, where _Cρ_ −1 _(t)_ = [ _c_ 1 _,l_ · _e(h_ ID _, c_ 3 _,l)/e(k_ attr _t_ −TR _, c_ 2 _,l)_ ] and _h_ ID = _H_ ID _(_ 0 _, ID_ TR _)_ . The attribute name controlled by AVN _i_ is _ρ(l)_ = attrAVN _i_ = attrTR _ij_ , and the corresponding attribute 


29577 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 

key share is _k_ attr _i_ −TR _j_ = _g_<sup>_ε_˜</sup><sup>_it_TR</sup><sup>_ij_</sup> _h_ ID<sup>_η_˜</sup><sup>_i_</sup> . Let _ρ(l)_ = _i_ ; then, the _Info_ � Trapnew−TRtrapdoor _j_ , is expressedauxiliaryasinformation related to attrAVN _i_ , 



<!-- Start of picture text -->
⎧ c ˜0 =  c 0 = Trap ·  e(g, g) s<br>e c 2 ,l,gε ˜ it TR ij<br>� �<br>c ˜1 ,l =  c 1 ,l  · =  e(g, g) λl ·  e(g, g) ε ˜ it TR ij rl<br>e(c 2 ,l,σ 1 )<br>⎪⎪⎪⎪⎪⎪⎪⎪⎨ c ˜2 ,l =  c 2 ,l =  g rl<br>c ˜3 ,l =  c 3 ,l  · (c 2 σ ,l 2 )η ˜ i =  g rl  ˜ ηi g θl<br>⎪⎪⎪⎪⎪⎪⎪⎪⎩ h ˜ Trap =  h Trap =  H( Trap ).<br><!-- End of picture text -->

Therefore, we have 



<!-- Start of picture text -->
Cρ −1 (t) = c ˜1 ,l  ·  e � h ID ,  ˜ c 3 ,l �<br>e<br>� k attr i −TR j ,  ˜ c 2 ,l �<br>= e(g, g)λl ·  e(g, g)ε ˜ it TR ij rl ·  e � h ID , g rl  ˜ ηi g θl �<br>e � g ε ˜ it TR ij h ID η ˜ i , g rl �<br>= e(g, g)λl ·  e � h ID , g θl � ·  e(g, g) ε ˜ it TR ij rl ·  e � h ID , g rl  ˜ ηi �<br>e(g, g) ε ˜ it TR ij rl ·  e � h ID , g rl  ˜ ηi �<br>= e(g, g) λl ·  e(h ID , g) θl .<br><!-- End of picture text -->

Based on _Cρ_ −1 _(i)_ ∪{ _Cρ_ −1 _(t)_ } _t_ ∈AttrTR _j_ \attrAVN _i_ , calculate 



<!-- Start of picture text -->
c 1 ,l  ·  e � h ID , c 3 ,l �<br>� �<br>e<br>� � k attr ρ (l) −TR , c 2 ,l � � μl<br>l ∈ ρ −1 �AttrTR j � (Cl)μl = l ∈ ρ −1 �AttrTR j �<br>= e(g, g) s<br><!-- End of picture text -->

where _μl_ satisfies<sup>�</sup> _l_ ∈ _ρ_<sup>−1</sup> _(_ AttrTR _j )_<sup>_μl_</sup><sup>**_A_**</sup><sup>_l_=</sup><sup>_(_1</sup><sup>_,_0</sup><sup>_, . . . ,_0</sup><sup>_)_.</sup> Recover the effective ephemeral trapdoor Trap from _c_ 0 = Trap · _e(g, g)_<sup>_s_</sup> . Given _(p_ ˜ _,_ ˜ _q)_ ← **_decode_** _(_ Trap _)_ and the chameleon hash key _k_ TR = _(p, q)_ , compute _d_<sup>˘</sup> such that _e_ ˘ _d_<sup>˘</sup> ≡ 1 mod _ϕ(nn_ ˜ _)_ , where _e_ ˘ is a large prime. Using the ephemeral trapdoor Trap, the hash collision is computed as outlined in first. Thus, AVN _i_ running **_Delegate_** can assist TR in recovering the ephemeral trapdoor to find the hash collision. 

## _B. Security Proof of REBS_ 

_Theorem 1:_ For any PPT adversary, if the underlying chameleon hash algorithm is strongly indistinguishable, then REBS possesses indistinguishability. 

_Proof:_ Assume that a PPT adversary **A** can break the indistinguishability of REBS with a nonnegligible advantage. A PPT simulator **S** is constructed such that the probability of **A** breaking the strong indistinguishability of the CHET is defined as Adv<sup>SIND</sup> **S** _,_ CHET _(λ)_ = Adv<sup>SIND</sup> **A** _,_ REBS _(λ)_ . The secure game between **S** and **A** proceeds as follows. 

- 1) _Setup_ : **S** generates the parameters (excluding those from CHET) by running the relevant algorithms in the Setup phase and sends them to **A** . **A** returns the system parameters _gp_ and a set of public/private key pairs _(pk_ AVN _i , sk_ AVN _i )_ to **S** . 

- 2) _Query_ : **A** queries _(Tx, Tx_<sup>�</sup> _, (_ **_A_** _ℓ_ × _m, ρ,_ T _))_ via OR. **S** uses _(Tx, Tx_<sup>�</sup> _)_ as input for CHET and outputs _(h, t, r)_ . It generates an ephemeral trapdoor Trap and encrypts it to obtain the ciphertext InfoTrap. **S** randomly selects a 

bit _b_ ∈{0 _,_ 1}. If _b_ = 0, **S** generates _(h_<sup>˜</sup> _, t,_ ˜ _r)_ from _Tx_<sup>�</sup> . If _b_ = 1, it generates _(h, t, r,_ InfoTrap _)_ from _Tx_ , runs **_ChCld_** , modifies _Tx_ to _Tx_<sup>�</sup> , and obtains _(h, t,_ ¯ _r,_ InfoTrap _)_ . 

**S** returns _((h_<sup>˜</sup> _,_ ˜ _r), (h,_ ¯ _r), t,_ InfoTrap _)_ . 

3) _Guess_ : **A** outputs a bit _b_<sup>˜</sup> , and **S** forwards it to CHET. 

As **S** and **A** have the same probability of winning, and on the basis of the one-more RSA inversion assumption, CHET is indistinguishable [42]. Therefore, REBS is indistinguishable, confirming the theorem. 

_Theorem 2:_ For any PPT adversary, if the underlying chameleon hash algorithm is collision resistant, then REBS has public collision resistance. 

_Proof:_ Suppose that there exists a PPT adversary **A** that can break the public collision resistance of REBS with a nonnegligible advantage. A PPT simulator **S** is constructed, and the probability that **A** breaks the collision resistance of the internal CHET is defined as Adv<sup>PubCR</sup> **S** _,_ CHET _(λ)_ = Adv<sup>PubCR</sup> **A** _,_ REBS _(λ)_ . The secure interaction between **S** and **A** proceeds as follows. 

- 1) _Setup_ : **S** generates all the parameters (excluding those from CHET) by running the relevant algorithms during the Setup phase. It initializes all AVN _s_ via **_Key_ AVN** **_Gen_** to obtain public and private key pairs { _pk_ AVN _i, sk_ AVN _i_ }. 

- 

- 2) _Query_ : **A** can query OR = { **_AttrKeyGen_** _,_ **_AttrKeyGen_** _,_ **_ChCld_** _,_ **_ChCld_**<sup>�</sup> }. For the input _(ID_ TR _, (_ attrTR _i , t_ TR _i ))_ : **A** queries the attribute key generation oracle with identity _ID_ TR and attribute _(_ attrTR _i , t_ TR _i)_ . and **KeyTR** **_Gen_** outputs _(k_ TR _, Sig_ AMC _)_ . For each _(attr_ TR _i , t_ TR _i )_ ∈ {AttrTR _,_ TTR}, the **_AttrKeyGen_** outputs _k_ attr _i_ −TR. Since **A** is the adversary,� **S** stores keys _k_ TR _,_ { _k_ attr _i_ −TR} _i_ ∈AttrTR . For **_ChCld_** : **A** queries the transaction _Tx_ , hash value _h_ , time _t_ , random number _r_ , auxiliary information InfoTrap, and new transaction _Tx_<sup>�</sup> . The tuple _(Tx, h, t, r, Tx_<sup>�</sup> _)_ is sent to CHET, which returns a new random number _r_ ˜ to **A** . 

- 3) _Output_ : **A** outputs _(Tx_ 0 _, r_ 0 _, Tx_<sup>�</sup> 0 _,_ ˜ _r_ 0 _, t_ 0 _, h_ 0 _,_ InfoTrap0 _)_ to **S** , which forwards it to CHET. 

From the above process, for any message { _Tx, Tx_<sup>�</sup> 0} not queried from oracle OR, **S** can find a valid collision tuple _(Tx_ 0 _, r_ 0 _, Tx_<sup>�</sup> 0 _,_ ˜ _r_ 0 _, t_ 0 _, h_ 0 _,_ InfoTrap0 _)_ with the same probability as **A** . This implies that **S** and **A** have the same chance of success. On the basis of the RSA assumption, if there is no valid Trap0, **S** cannot compute _r_ ˜0. Therefore, REBS has public collision resistance, and the theorem is proven. 

_Theorem 3:_ For any PPT adversary, if the underlying MAABE scheme provides static security (IND-CCA2) in the CCA setting, the chameleon hash algorithm is collision resistant, and the digital signature (DS) scheme is unforgeable under adaptive chosen message attacks (EUF-CMA), then REBS exhibits private collision resistance. 

_Proof:_ Let **C** , **M** , and **D** represent adversaries targeting the private collision resistance of CHET, IND-CCA2 security of MA-ABE, and EUF-CMA security of DS, respectively. Let _Pr_ [ _Gi_ ] denote the probability that the adversary succeeds in game Gamei, and let _q_ be the number of **_ChCld_** queries. The games are as follows. 


29578 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

- 1) _Game0:_ This corresponds to the private collision resistance experiment PriCollRes<sup>REBS</sup> **A** _(λ)_ . 

- 2) _Game1:_ The adversary **A** lacks sufficient attributes for the _k_ th query _(Tx_ 0 _, h_ 0 _, t_ 0 _, r_ 0 _,_ InfoTrap0 _, Tx_<sup>�</sup> 0 _)_ , where _Tx_ 0 and _Tx_<sup>�</sup> 0 are unmodified transactions. The oracle OR runs **_ChCld_** as CHET _._ ChCld. If **A** discovers a valid collision, the game ends. Otherwise, it mirrors Game0. The probability of winning remains the same, _Pr_ [ _G_ 1] = _Pr_ [ _G_ 0] · _(_ 1 _/q)_ . 

- 3) _Game2:_ The ephemeral trapdoor Trap0 is used directly for collisions without decrypting InfoTrap0. The rest are identical to Game1, so _Pr_ [ _G_ 2] = _Pr_ [ _G_ 1]. 

- 4) _Game3:_ In oracle OR, when **_ChCld_** queries CHET _._ ChCld, **M** encrypts 0 instead of the real Trap0. The game remains indistinguishable from Game2 because of the IND-CCA2 security of MA-ABE, meaning | _Pr_ [ _G_ 3] − _Pr_ [ _G_ 2]| ≤ Adv<sup>IND−CCA2</sup> **M** _,MA_ − _ABE(λ)_ . 

- 5) _Game4:_ If **A** finds a valid collision, the game terminates and returns the information _(Tx_ 0 _, r_ 0 _, Tx_<sup>�</sup> 0 _,_ ˜ _r_ 0 _, t_ 0 _, h_ 0 _,_ InfoTrap0 _)_ to **C** , who attempts to break the CHET’s private collision resistance. The probability remains the same as in Game3, _Pr_ [ _G_ 4] = _Pr_ [ _G_ 3], with _Pr_ [ _G_ 4] ≤ Adv<sup>PriCR</sup> **C** _,_ CHET _(λ)_ . 

- 6) _Game5:_ Honest attribute verification nodes with initial identifiers _ID_ TR and chameleon hash keys _k_ TR are represented by **D** , which can generate keys for new transaction editors. The rest of Game5 is identical to Game4, with _Pr_ [ _G_ 5] = _Pr_ [ _G_ 4] and _Pr_ [ _G_ 5] ≤ Adv<sup>EUF−CMA</sup> **D** _,DS(λ)_ . 

In Game0, the adversary’s success probability is _Pr_ [ _G_ 0] ≤ _q_ · _(_ Adv<sup>PriCR</sup> **C** _,CHET (λ)_ + Adv<sup>IND−CCA2</sup> **M** _,MA_ − _ABE(λ)_ + Adv<sup>EUF−CMA</sup> **D** _,DS(λ))_ . Since each of these terms is negligible, _Pr_ [ _G_ 0] ≤ _f (λ)_ , and thus, the adversary’s probability of success is negligible. Therefore, REBS exhibits private collision resistance, confirming the theorem. 

Furthermore, since REBS is resistant to key compromise attacks, it withstands both public and private collisions. Even with a message collision, key leakage is less severe than public collision resistance, preventing any PPT adversary from extracting the key to find a hash collision [43]. 

_Theorem 4:_ If assumptions 1, 2, 3 and 4<sup>7</sup> hold, then REBS exhibits the partial policy hiding property. 

On the basis of complexity assumptions 1, 2, 3 and 4, we use a series of game sequences to prove that REBS exhibits partial strategy hiding. Let _q_ represent the number of key queries made by the adversary **A** . For _k_ ranging from 1 to _q_ , we define the following game sequences. 

- 1) _GameReal:_ The ciphertext and keys are identical to those of the original scheme. 

- 2) _GameReal_<sup>′</sup> _:_ The random oracle maps the redactor’s identifier _ID_ TR randomly to G _p_ 1, with all other aspects the same as in GameReal. 

- 3) _Game0:_ The challenge ciphertext is a semifunctional ciphertext of the _SemiFuncCip_ − _InfoTrap_ type, with all other aspects the same as in GameReal<sup>′</sup> . 

- 4) _Gamek,1:_ The first _k_ − 1 keys received are of the _SemiFuncKey_ − _KAttr_ −TR−2 type, the _k_ th key is of the _SemiFuncKey_ − _KAttr_ −TR−1 type, and all other aspects are the same as in Game0. 

- 5) _Gamek,2:_ The first _k_ keys received are of the _SemiFuncKey_ − _KAttr_ −TR−2 type, with all other aspects the same as in Game0. In Gameq,2, all keys are of the _SemiFuncKey_ − _KAttr_ −TR−2 type. 

- 6) _GameFinal0 :_ The ciphertext is a semifunctional ciphertext _SemiFuncCip_ − _InfoTrap_ of a random message _Tx_ , and all keys are of the _SemiFuncKey_ − _KAttr_ −TR−2 type. **A** has no advantage in this game, i.e., _Adv_<sup>_Game_</sup> **A** _,Final_ 0<sup>_(λ)_≤</sup><sup>_f(λ)_.</sup> 

- 7) _GameFinal1 :_ Part of the challenge ciphertext information _c_ 1 _,l_ is randomly chosen from G _p_ 1 _p_ 2 _p_ 3. All other aspects are the same as in GameFinal0 . **A** has no advantage in this game, i.e., _Adv_<sup>_Game_</sup> **A** _,Final_ 1<sup>_(λ)_≤</sup><sup>_f(λ)_.</sup> 

- The relevant lemma (the derivation path in Fig. 2) is as 

- follows. 

_Lemma 1:_ Assume the existence of a PPT adversary A, such that _ϵ(λ)_ = Adv<sup>Game</sup> **A** _(λ)_ − Adv<sup>Game′</sup> **A** _(λ)_ . If REBS satisfies this assumption, then _ϵ(λ)_ ≤ _f (λ)_ , meaning that Game and Game<sup>′</sup> are computationally indistinguishable, where Game _,_ Game<sup>′</sup> ∈{GameReal _,_ GameReal′ _,_ Game0 _,_ Game _k,_ 1 _,_ Game _k,_ 2 _,_ GameFinal0 _,_ GameFinal1 }. 

_Proof:_ Suppose that the probabilities **A** wins in GameFinal0 and GameFinal1 are Adv<sup>Game</sup> **A** _,_ Final0 _(λ)_ and Adv<sup>Game</sup> **A** _,_ Final1 _(λ)_ , respectively. In GameFinal1, part of the challenge ciphertext _c_ 1 _,l_ belongs to G _p_ 1 _p_ 2 _p_ 3, whereas the other parts are identical to those in GameFinal0. Part of the initial challenge ciphertext is _c_ ˆ1 _,l_ = _e(g_ 1 _, g_ 1 _)_<sup>_λl_</sup> _e(g_ 1 _, g_ 1 _)_<sup>_ερ(l)tρ(l)rl_</sup> , and from this expression, it is clear that _c_ ˆ1 _,l_ ∈ G _T_ . Since REBS satisfies Assumption 4, GameFinal0 and GameFinal1 are computationally indistinguishable. Thus, Adv<sup>Game</sup> **A** _,_ Final0 _(λ)_ − Adv<sup>Game</sup> **A** _,_ Final1 _(λ)_ ≤ _f (λ)_ , confirming Lemma 1. The ciphertext and key structure of REBS are similar to those in [40], and the semifunctional ciphertext and key generated on the basis of this structure are also similar. Therefore, the proofs of the preceding steps are omitted here; interested readers can refer to [40]. When _k_ = 0, Game0 is identical to Gamek,2. When _k_ = _q_ , Gamek,1 and Gamek,2 are identical to Gameq,1 and Gameq,2, respectively. From the derivation path in Fig. 2, it is evident that GameReal and GameFinal1 are computationally indistinguishable. Given the indistinguishability of GameReal and GameFinal1 , the probability that **A** wins in GameFinal1 is Adv<sup>Game</sup> **A** _,_ Final1 _(λ)_ ≤ _f (λ)_ . Therefore infer that the probability of **A** winning in GameReal is Adv<sup>Game</sup> **A** _,_ Real _(λ)_ ≤ _f (λ)_ , meaning that Adv<sup>Game</sup> **A** _,_ Real is negligible, thus proving Theorem 4. 

## VII. PERFORMANCE EVALUATION 

## _A. Computational Overhead of REBS_ 

> 7Lewko and Waters [44] demonstrated the security of assumptions 1, 2, 3, and Caro et al. [45] proved the security of assumption 4. 

This section compares the computational overhead of representative redactable blockchain schemes (PCH [17], 

29579 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 

TABLE II 

COMPARISON OF COMPUTATIONAL OVERHEAD OF SEVERAL REPRESENTATIVE REDACTABLE BLOCKCHAIN SCHEMES 



<!-- Start of picture text -->
Schemes KeyGen Hash Verity Adapt<br>bore! (15 + 98)E(6++ 6s)(9 + 6s) M+ 6sl)M(74 G6L4+9s)B+ (3+ 61++ 6s)H(44314+ SE 26 +2M +2BP (116sl)M+ 6k +61+6BP+ 9sl)B+ (3+ +61 (10+6s)H+ 6h ++61SB -+<br>0) 4sE +2sM +2BP +3sH (G+ODE+(3+20M4 (1+ 2E 42M +2BP (BHR+ ODE + (344k +2)M 4 (04<br>bo): (154 9s)E+(946s)M+ — ( 2 )346149s)E+(4 BP + (2+ 2- 4 28)314+68l)M++ SE 4E+3M+3BP42H (324+3k +21)7k +614 BP + 9s)E (4+ 214+ (17 28)H+8k 431++ SE<br>(6+ 6s) 3BP + (5+ 121+ 6s)H +5E 6sl)M+9BP+(11+k+131+6s)H<br>(3 44s)E<br>bh BI +29<br>Ours WE+sM+2BP+(1+s)H+ (1+25)M (747) (2+SNE+Q+ME+(3+21)M+2BP+3H2 BP +2H 4 (+ 2E+M+E+M+BP BP (14h)(1+ B+(143k)M+(143h) k)E + (1+2k)M+ 2kBP BP+H+SE+2H<br>- B and M denote exponentiation and multiplication operations on the group, respectively; BP represents the bilinear mapping operation; H stands for<br>the hash operation; SE signifies the symmetric encryption operation.<br>- L denotes the number of attributes in the access policy; s represents the number of attributes owned by the user; k is the number of attributes in the<br>decryption key that satisfy the access policy, where k </.<br><!-- End of picture text -->



<!-- Start of picture text -->
L-]<br><!-- End of picture text -->

Fig. 2. Derivation path from GameReal to GameFinal1 

DPCH [25], PCHA [19], and PRHBS [33]) to assess the computational efficiency of REBS. These schemes, like ours, use attribute-based redaction permissions and CHFs to support transaction redaction in blockchain. 

Table II presents the theoretical computational overhead of the comparison schemes, including **_KeyGen_** , **_Hash(CHash)_** , **_Verify(ChVer)_** , and **_Adapt (ChCld)_** . Generally, the overhead increases with the number of attributes, but REBS has a lower time complexity than the other methods do. Additionally, REBS supports dynamic node updates (i.e., **_Delegate_** _)_ and verification time updates with time (i.e., **_Update_** _)_ complexities of 6 _kE_ + 4 _kM_ + 7 _kBP_ + 2 _kH_ and 3 _E_ + 2 _M_ + 2 _BP_ + _H_ , respectively. In summary, REBS achieves redaction policy hiding with reduced computational overhead, supports dynamic node updates and verification time updates, and prevents the misuse of redaction permissions. 

To further evaluate the feasibility and performance of REBS, we used Python along with Charm-Crypto 0.5, which relies on the PBC, GMP, and OpenSSL libraries for algebraic operations and communication setups.<sup>8</sup> The experiments were conducted on an Intel Core i5-8250U 1.80 GHz CPU with 8 GB RAM. We implemented the SS512 (supersingular 512bit) curve for bilinear pairing and RSA with 1024-bit keys, along with SHA256 for hash functions and pseudorandom number generation. The experiments were repeated 100 times, and the average results were used for final evaluation to ensure objectivity. 

As shown in Fig. 3, as the number of required attributes in the redaction policies increased from 10 to 100, the runtime of most algorithms increased at varying rates. Compared with other schemes, our approach has significant performance 

> 8https://github.com/JHUISI/charm; http://crypto.stanford.edu/pbc/;https: //gmplib.org/; https://github.com/openssl/openssl. 

advantages. Notably, as seen in Fig. 3(c) and (f), the computational overhead for **_Verify_** and **_Update_** algorithms remains constant, unaffected by the number of required attributes. Fig. 3(e) and (f) illustrate that the **_Delegate_** and **_Update_** algorithms add functionality without significantly increasing resource consumption. Specifically, the **_Delegate_** algorithm’s computational overhead scales linearly with the number of attributes, taking only 0.5 s for 100 attributes. The **_Update_** algorithm’s overhead is constant, with a consistent runtime of 0.0057 s. 

Fig. 4 shows the total computational overhead of the comparison schemes. Without dynamic node exit and verification time updates, as in [25] and [33], REBS achieves 0.130 s less runtime than does [33] and 0.801 s less runtime than does [25] when up to 100 attributes are considered. Fig. 5 depicts the computational overhead of REBS as the number of attributes increases from 10 to 60. Specifically, when _l_ = 40, the time bounds for 20 experimental runs are 0.608 s (upper bound) and 0.320 s (lower bound), with an average runtime of 0.432 s. Fig. 6 shows the computational overhead distributions for the algorithms in this scheme. Specifically, the computational overhead of REBS mainly consists of the runtimes of algorithms **_KeyGen_** , **_Hash(CHash)_** , **_Adapt(ChCld)_** , and **_Delegate_** , where different selections of parameters _l_ , _k_ , and _s_ influence the results. For example, when _s_ = 20 and _k_ = 15, as _l_ increases from 20 to 30, the time overhead proportions for algorithms **_Hash_** and **_Delegate_** change from 36% and 46% to 46% and 39%, respectively. Therefore, in practical applications, adjusting these parameters can further optimize REBS performance. Overall, the experimental data demonstrate that REBS delivers high performance while expanding functionality. 

## _B. Communication Overhead of REBS_ 

This section compares the communication overhead of several redactable blockchain schemes (PCH [17], DPCH [25], PCHA [19], and PRHBS [33]) to evaluate the communication efficiency of REBS. Theoretical analysis examines the relationship between the number of attributes and communication overhead. Specifically, for the chameleon hash algorithm in REBS, communication overhead is measured on the basis of three components: 1) the attribute key _KAttr_ −TR; 2) the 


29580 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

TABLE III 

COMPARISON OF COMMUNICATION OVERHEAD OF SEVERAL REPRESENTATIVE REDACTABLE BLOCKCHAIN SCHEMES 



<!-- Start of picture text -->
Schemes: Attribute Key Size Hash Tuple Size Ciphertext Size<br>PCH (17)<br>DPCH (1+ 34)/6| +316),| sz BIG] + 31Gp,| + 21Gr| + [251<br>PCHA [25][19] (9 +2kIG|3k)|G| 6|Zy)|5IZy| 3G](10 + +(14+31)|G| 0|Gr]+ 2\Z5.| + [Ziel<br>PRHBS [33] (2+ 2k)/G) (44 KZN<br>RIG) 3|ZN1 2G] + (1+ DIGr| + |ZnI<br>Ours I (1+ 30/6] + [Gr]<br>|G. [Gp|, [Gr], and |Z5,| denote the bit lengths of the elements in the groups G, Gp,, Gr, and Z4,, respectively.<br><!-- End of picture text -->



<!-- Start of picture text -->
1s [=r ore] 3s| sear ore | a<br>| arain eras = ° as |[ someres coos | [arcu pen —=reua rns “+ oun<br>“<br>x 1<br>° oom<br>os<br>» » amber«0 opewoatesmw ww mw Sw wwentraww pte serewww 1 0» 0 ember0 ofp @steams7» w 0% Ww<br>@ ) ©<br>[= DPC=] Fam] [ee]<br>3" . g og F a oo a<br>——| dos ous Zoos<br>i 5 i he |<br>—— 02 Gig<br>ft ou -tir<br>: aa, :<br>. » » omir of» poy@ 0 » » im ‘i mw» ete«  peyote9 @ 7% ww Ww ©» 0 amber0 optyww atteww 6 10<br>@ © ©<br><!-- End of picture text -->

Fig. 3. Comparison of computational overhead. (a) Running time for _KeyGen_ . (b) Running time for _Hash_ . (c) Running time for _Verify_ . (d) Running time for _Adapt_ . (e) Running time for _Delegate_ . (f) Running time for _Update_ . 



<!-- Start of picture text -->
09ox || @DrcH<br>gon || OCHA 0.45918<br>M<br>Fog || SPRHBS<br>gi 5<br>i” 20urs t 8160'S O1SSIs620515<br>Eos<br>Fos<br>@ 02 vl wi VIy yY<br>wl VI MIMIVIMVIVGIY<br>> Wkall0 2tall Y3 I 4VAIL50 6NA I NAINA«67% 80 90 100IN<br>Number of polly attributes<br><!-- End of picture text -->

Fig. 4. Comparison of total computational overhead. 



<!-- Start of picture text -->
oo|[ti=se1 81=40 sl=2081=50 s# 1= 30<br>S os<br>z<br>207<br>z5 06<br>Sus Upper Quartile<br>So. \<br>£= 04 Median:0,214779s<<br>£ 0.2| Upper es<br>2 (|o1 noua Mean:0.3329000s<br>A<br><!-- End of picture text -->

Fig. 5. Computational overhead of REBS in actual environments. 

hash tuple _(h, t, r)_ ; and 3) the ciphertext (trapdoor auxiliary information) _InfoTrap_ . As shown in Table III, the sizes of the attribute keys and ciphertexts in each scheme increase with the number of attributes satisfying the redactable policy. Except for [33], the size of the hash tuples in the other schemes remains constant regardless of the number of attributes. Our scheme’s attribute key and hash tuple sizes are smaller than those of other schemes, and the ciphertext size is lower than that in [25]. Therefore, REBS demonstrates practical efficiency in both communication and storage. 

To evaluate the communication efficiency of REBS in practice, we conducted experiments with the following parameter sizes: 512-bit elements in G and G _p_ 1, 1024-bit elements in G _T_ , and 1024-bit elements in Z<sup>∗</sup> _N_<sup>.Thetotalnumberofattributes</sup> in the policy matrix (i.e., the number of rows) _l_ ranged from 10 to 50, with the number of attributes in the authorization set _k_ satisfying _k_ ≤ _l_ . 

Fig. 7 presents experimental data on the communication overhead of various schemes. REBS outperforms [25] and is comparable to [17], [19], and [33]. Our scheme employs 


29581 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 



<!-- Start of picture text -->
BE vetegate ML Urdate Keren il tosh Ml verry aan "AttributeKey Hash Tuple —@Ciphertext<br>LLhCCC_<br>me a 6 5% Merge 50 TE &—;$&§&Ee<br>§| oMMC].TB<br>@ rc) o Z|SE S$?.EKE CCC<br>6. Computational overhead of algorithms involved in REBS. (a) l =<br>= 10 , s s = 10. (b) l = 20 , k k = 15 , s s = 10. (c) l = 30 , k k = 15 , s s = 10.<br> = 20 20 , k k  = 15 15 , s s  = 20. 20. Zz<br>B35<br>xyx 0% 20% 40% 0% 80% 100%<br>zis Communication “The communication overhead rate overhead of  rate each of section  each section in REBS.<br><!-- End of picture text -->

Fig. 6. Computational overhead of algorithms involved in REBS. (a) _l_ = 20 _, k_ = 10 _, s s_ = 10. (b) _l_ = 20 _, k k_ = 15 _, s s_ = 10. (c) _l_ = 30 _, k k_ = 15 _, s s_ = 10. (d) _l_ = 20 20 _, k k_ = 15 15 _, s s_ = 20. 20. 

Fig. 8. Communication overhead rate of each section in REBS. 

attribute verification, affording precise control of security and redaction rights per node. 

- 3) _Decentralized and Autonomous Transactions:_ REBS backs decentralized energy trading, permitting secure and clear data exchange and transactions between IoT devices and sans centralized trust. 

Fig. 7. Comparison of communication overhead. 

a CHF with one ephemeral trapdoor resistant to key leakage attacks. To allow nodes that meet the policy to obtain ephemeral trapdoors and edit energy transactions, REBS requires attribute encryption for the trapdoors, slightly increasing the communication overhead. With ten attributes _(l_ = 10 _)_ , REBS reduces communication overheads by 23.6% compared with [25] and 23.5% compared with [19]. The communication overhead is approximately 28 160 bits, similar to [17] and [33]. When the number of attributes increases to 50 _(l_ = 50 _)_ , REBS reduces communication overheads by 23.5% compared with [25]. For 100 attributes, REBS’s communication overhead is only 227 840 bits, which is comparable to [17], [19], and [33] and significantly lower than [25]. Fig. 8 illustrates the communication overhead distribution across three components in REBS: attribute keys, hash tuples, and ciphertext (trapdoor auxiliary information). With 50 attributes, the proportions of communication overhead for attribute keys, hash tuples, and ciphertext are 7.1%, 2.7%, and 90.3%, respectively. As the number of attributes increases, the ciphertext size consistently accounts for over 80% of the total communication overhead in REBS. In summary, REBS supports system security while maintaining lower communication overhead. 

## _C. REBS in IoT Applications_ 

- REBS exhibits notable compatibility in the IoT ecosystem. 

- 1) _Data Consistency and Security:_ In the IoT, distributed devices yield copious sensitive data. REBS employs a redactable blockchain for storage, ensuring consistency and privacy via attribute-based policy hiding and authorizable verification, curbing leakage and misuse risks. 

- 2) _Flexible Access Control:_ REBS empowers dynamic permission management among IoT devices through controlled multiauthority key generation and redactor 

- 4) _Scalability and Performance:_ REBS features efficient data validation and access control, meeting the high processing needs of large-scale IoT networks and ensuring robust performance and scalability. 

## VIII. CONCLUSION AND FUTURE WORK 

We propose a REBS to address issues of trapdoor security risk and indefinite redactions in distributed energy trading management. Our solution includes an attribute-based redaction policy that integrates attribute verification and transaction-level content redaction by using a chameleon hash with ephemeral trapdoors. To protect node attribute values and mitigate privacy concerns for redaction nodes, we implement a partially attribute-based policy hiding mechanism. Compared with existing redactable blockchain schemes, REBS has an extended functionality with time-limited redaction and authorizable verification, increasing its practicality. Despite progress, REBS has the following security risk and limits in practice. It hides only node attribute values, leaving names visible. In high security, this risks privacy leaks. Furthermore, REBS uses re-encryption for node flexibility, but it adds overhead, making resource-limited devices bad for verification. 

Future work will focus on overcoming these limitations. Specifically, we intend to harness hidden vector encryption to obscure attribute-related information during the encryption process. By employing distinct vectors to regulate access for diverse nodes, comprehensive policy hiding can be attained. We also envisage integrating puncturable encryption to optimize the existing mechanism for attribute verification nodes, thereby enhancing both the efficiency and flexibility of managing such nodes. Moreover, efforts will be dedicated to refining the design of the redactable blockchain to ensure the traceability of redaction operations. This, in turn, facilitates the identification of malicious nodes and precludes the misuse of redaction permission. 


29582 

IEEE INTERNET OF THINGS JOURNAL, VOL. 12, NO. 15, 1 AUGUST 2025 

## REFERENCES 

- [1] W. Tushar et al., “A motivational game-theoretic approach for peerto-peer energy trading in the smart grid,” _Appl. Energy_ , vol. 243, pp. 10–20, Jun. 2019. 

- [2] M. Li, D. Hu, C. Lal, M. Conti, and Z. Zhang, “Blockchain-enabled secure energy trading with verifiable fairness in Industrial Internet of Things,” _IEEE Trans. Ind. Informat._ , vol. 16, no. 10, pp. 6564–6574, Oct. 2020. 

- [3] Y. Wang et al., “SPDS: A secure and auditable private data sharing scheme for smart grid based on blockchain,” _IEEE Trans. Ind. Informat._ , vol. 17, no. 11, pp. 7688–7699, Nov. 2021. 

- [4] B. Wang, L. Xu, and J. Wang, “A privacy-preserving trading strategy for blockchain-based P2P electricity transactions,” _Appl. Energy_ , vol. 335, Apr. 2023, Art. no. 120664. 

- [5] S. Sayeed, H. Marco-Gisbert, and T. Caira, “Smart contract: Attacks and protections,” _IEEE Access_ , vol. 8, pp. 24416–24427, 2020. 

- [6] M. I. Mehar et al., “Understanding a revolutionary and flawed grand experiment in blockchain: The DAO attack,” _J. Cases Inf. Technol._ , vol. 21, no. 1, pp. 19–32, 2019. 

- [7] N. Atzei, M. Bartoletti, and T. Cimoli, “A survey of attacks on Ethereum smart contracts (SoK),” in _Proc. 6th Int. Conf. Principles Security Trust_ , 2017, pp. 164–186. 

- [8] Parliament and the Council of the European Union, “General data protection regulation (GDPR),” Official Journal of the European Union, 2016. Accessed: Apr. 18, 2024. [Online]. Available: https://eur-lex. europa.eu/legal-content/EN/TXT/?uri=CELEX 

- [9] National People’s Congress, “Personal information protection law,” 2021. Accessed: Apr. 18, 2024. [Online]. Available: http://www.npc.gov. cn/npc/c30834/202108/a8c4e3672c74491a80b53a172bb753fe.shtml 

- [10] G. Ateniese, B. Magri, D. Venturi, and E. R. Andrade, “Redactable blockchain—or—rewriting history in bitcoin and friends,” in _Proc. IEEE Eur. Symp. Security Privacy, EuroSP_ , 2017, pp. 111–126. 

- [11] I. Puddu, A. Dmitrienko, and S. Capkun, “ _μ_ chain: How to forget without hard forks,” IACR Cryptol. ePrint Arch., IACR, Bellevue, WA, USA, Rep. 106/2017, 2017. [Online]. Available: http://eprint.iacr.org/2017/106 

- [12] D. Deuber, B. Magri, and S. A. K. Thyagarajan, “Redactable blockchain in the permissionless setting,” in _Proc. IEEE Symp. Security Privacy (SP)_ , 2019, pp. 124–138. 

- [13] Y. Ren, X. Cai, and M. Hu, “Privacy-preserving redactable blockchain for Internet of Things,” _Secur. Commun. Netw._ , vol. 6, pp. 1–12, Jan. 2021. 

- [14] M. Florian, S. A. Henningsen, S. Beaucamp, and B. Scheuermann, “Erasing data from blockchain nodes,” in _Proc. IEEE Eur. Symp. Security Privacy Workshops, EuroSP_ , 2019, pp. 367–376. 

- [15] S. A. K. Thyagarajan, A. Bhat, B. Magri, D. Tschudi, and A. Kate, “Reparo: Publicly verifiable layer to repair blockchains,” in _Proc. 25th Int. Conf. Financ. Cryptogr. Data Security_ , 2021, pp. 37–56. 

- [16] X. Li, J. Xu, L. Yin, Y. Lu, Q. Tang, and Z. Zhang, “Escaping from consensus: Instantly redactable blockchain protocols in permissionless setting,” _IEEE Trans. Dependable Secure Comput._ , vol. 20, no. 5, pp. 3699–3715, Sep./Oct. 2023. 

- [17] D. Derler, K. Samelin, D. Slamanig, and C. Striecks, “Fine-grained and controlled rewriting in blockchains: Chameleon-hashing gone attributebased,” in _Proc. 26th Annu. Netw. Distrib. Syst. Security Symp._ , 2019, pp. 1–15. 

- [18] Y. Tian, N. Li, Y. Li, P. Szalachowski, and J. Zhou, “Policybased chameleon hash for blockchain rewriting with black-box accountability,” in _Proc. Annu. Comput. Security Appl. Conf._ , 2020, pp. 813–828. 

- [19] S. Xu, X. Huang, J. Yuan, Y. Li, and R. H. Deng, “Accountable and fine-grained controllable rewriting in blockchains,” _IEEE Trans. Inf. Forensics Security_ , vol. 18, pp. 101–116, 2023. 

- [20] G. Panwar, R. Vishwanathan, and S. Misra, “Retrace: Revocable and traceable blockchain rewrites using attribute-based cryptosystems,” in _Proc. 26th ACM Symp. Access Control Models Technol._ , 2021, pp. 103–114. 

- [21] S. Chen, J. Li, Y. Zhang, and J. Han, “Efficient revocable attributebased encryption with verifiable data integrity,” _IEEE Internet Things J._ , vol. 11, no. 6, pp. 10441–10451, Mar. 2024. 

- [22] Y. Jia, S. Sun, Y. Zhang, Z. Liu, and D. Gu, “Redactable blockchain supporting supervision and self-management,” in _Proc. ACM Asia Conf.Comput. Commun. Security_ , 2021, pp. 844–858. 

- [23] W. Shao, J. Wang, L. Wang, C. Jia, S. Xu, and S. Zhang, “Auditable blockchain rewriting in permissioned setting with mandatory revocability for IoT,” _IEEE Internet Things J._ , vol. 10, no. 24, pp. 21322–21336, Dec. 2023. 

- [24] S. Xu, J. Ning, J. Ma, X. Huang, and R. H. Deng, “K-time modifiable and epoch-based redactable blockchain,” _IEEE Trans. Inf. Forensics Security_ , vol. 16, pp. 4507–4520, 2021. 

- [25] J. Ma, S. Xu, J. Ning, X. Huang, and R. H. Deng, “Redactable blockchain in decentralized setting,” _IEEE Trans. Inf. Forensics Security_ , vol. 17, pp. 1227–1242, 2022. 

- [26] D. Zhang, J. Le, X. Lei, T. Xiang, and X. Liao, “Secure redactable blockchain with dynamic support,” _IEEE Trans. Dependable Security Comput._ , vol. 21, no. 2, pp. 717–731, 2024. 

- [27] K. Huang, X. Zhang, Y. Mu, F. Rezaeibagha, and X. Du, “Scalable and redactable blockchain with update and anonymity,” _Inf. Sci._ , vol. 546, pp. 25–41, Feb. 2021. 

- [28] M. Jia et al., “Redactable blockchain from decentralized chameleon hash functions,” _IEEE Trans. Inf. Forensics Security_ , vol. 17, pp. 2771–2783, 2022. 

- [29] J. Shen, X. Chen, Z. Liu, and W. Susilo, “Verifiable and redactable blockchains with fully editing operations,” _IEEE Trans. Inf. Forensics Security_ , vol. 18, pp. 3787–3802, 2023. 

- [30] J. Li, H. Ma, J. Wang, Z. Song, W. Xu, and R. Zhang, “Wolverine: A scalable and transaction-consistent redactable permissionless blockchain,” _IEEE Trans. Inf. Forensics Security_ , vol. 18, pp. 1653–1666, 2023. 

- [31] W. Dai et al., “PRBFPT: A practical redactable blockchain framework with a public trapdoor,” _IEEE Trans. Inf. Forensics Security_ , vol. 19, pp. 2425–2437, 2024. 

- [32] Y. Zhang, Z. Ma, S. Luo, and P. Duan, “Dynamic trustbased redactable blockchain supporting update and traceability,” _IEEE Trans. Inf. Forensics Security_ , vol. 19, pp. 821–834, 2024. 

- [33] S. Xu, J. Ning, X. Li, J. Yuan, X. Huang, and R. H. Deng, “A privacy-preserving and redactable healthcare blockchain system,” _IEEE Trans. Serveys Comput._ , vol. 17, no. 2, pp. 364–377, Mar./Apr. 2024. 

- [34] K. Ashritha, M. Sindhu, and K. V. Lakshmy, “Redactable blockchain using enhanced chameleon hash function,” in _Proc. 5th Int. Conf. Adv. Comput. Commun. Syst. (ICACCS)_ , 2019, pp. 323–328. 

- [35] P. Li, H. Xu, T. Ma, and Y. Mu, “Research on fault-correcting blockchain technology,” _J. Cryptol. Res._ , vol. 5, no. 5, pp. 501–509, 2018. 

- [36] J. Camenisch, D. Derler, S. Krenn, H. C. Pöhls, K. Samelin, and D. Slamanig, “Chameleon-Hashes with ephemeral trapdoors—And applications to invisible sanitizable signatures,” in _Proc. Int. Conf. Pract. Theory Public-Key Cryptogr._ , 2017, pp. 152–182. 

- [37] S. Agrawal and M. Chase, “FAME: Fast attribute-based message encryption,” in _Proc. ACM SIGSAC Conf. Comput. Commun. Security, CCS_ , 2017, pp. 665–682. 

- [38] J. Lai, R. H. Deng, and Y. Li, “Expressive CP-ABE with partially hidden access structures,” in _Proc. 7th ACM Symp. Inf., Comput. Commun. Security_ , 2012, pp. 18–19. 

- [39] Z. Liu, Z. Cao, and D. S. Wong, “Efficient generation of linear secret sharing scheme matrices from threshold access trees,” Cryptology ePrint Archive, IACR, Bellevue, WA, USA, Rep. 374/2010, 2010. [Online]. Available: https://eprint.iacr.org/2010/374 

- [40] A. B. Lewko and B. Waters, “Decentralizing attribute-based encryption,” in _Proc. 30th Annu. Int. Conf. Theory Appl. Cryptograph. Techn._ , 2011, pp. 568–588. 

- [41] J. Katz, A. Sahai, and B. Waters, “Predicate encryption supporting disjunctions, polynomial equations, and inner products,” in _Proc. 27th Annu. Int. Conf. Theory Appl. Cryptograph. Techn._ , 2008, pp. 146–162. 

- [42] M. Bellare, C. Namprempre, D. Pointcheval, and M. Semanko, “The one-more-RSA-inversion problems and the security of Chaum’s blind signature scheme,” _J. Cryptol._ , vol. 16, no. 3, pp. 185–215, 2003. 

- [43] G. Ateniese and B. de Medeiros, “On the key exposure problem in chameleon hashes,” in _Proc. 4th Int. Conf. Secur. Commun. Netw._ , 2004, pp. 165–179. 

- [44] A. B. Lewko and B. Waters, “New techniques for dual system encryption and fully secure HIBE with short ciphertexts,” in _Proc. 7th Theory Cryptogr. Conf._ , 2010, pp. 455–479. 

- [45] A. D. Caro, V. Iovino, and G. Persiano, “Fully secure anonymous HIBE and secret-key anonymous IBE with short ciphertexts,” in _Proc. 4th Int. Conf. Pairing-Based Cryptogr. Pairing_ , 2010, pp. 347–366. 


29583 

XUE et al.: ATTRIBUTE-BASED POLICY-HIDING REDACTABLE BLOCKCHAIN WITH AUTHORIZABLE VERIFICATION 

**Jingting Xue** received the B.Sc. and Ph.D. degrees from the University of Electronic Science and Technology of China (UESTC), Chengdu, China, in 2014 and 2020, respectively. 

She is currently an Associate Professor with the School of Computer Science, Southwest Petroleum University, Chengdu. In June 2023, she joined the School of Computer Science and Engineering, UESTC, and the Science and Technology on Communication Security Laboratory, Institute of Southwestern Communication, Mianyang, China, as a Postdoctoral Research Fellow. During the Ph.D. studies, she was a visiting Ph.D. student with Nanyang Technological University, Singapore, in 2019, where she conducted research for one year. Her research interests include applied cryptography, cloud storage, and blockchain technology. 

**Liang Liu** received the B.Sc. degree from Xihua University, Chengdu, China, in 2022. He is currently pursuing the M.S. degree in computer science with the School of Computer Science and Software Engineering, Southwest Petroleum University, Chengdu. 



His research focuses on blockchain applications and secure multiparty computation systems. 

**Fagen Li** (Member, IEEE) received the Ph.D. degree in cryptography from Xidian University, Xi’an, China, in 2007. 

He is currently a Professor with the School of Computer Science and Engineering, University of Electronic Science and Technology of China (UESTC), Chengdu, China. From 2008 to 2009, he was a Postdoctoral Research Fellow with Future University Hakodate, Hakodate, Japan. From 2010 to 2012, he served as a Research Fellow with the Institute of Mathematics for Industry, Kyushu University, Fukuoka, Japan. His current research focuses on cryptographic protocols and network security systems. 

**Ximin Jing** received the B.Sc. degree from Chengdu University of Information Technology, Chengdu, China, in 2023. He is currently pursuing the M.Sc. degree in cyberspace security with the School of Computer and Software Engineering, Southwest Petroleum University, Chengdu. 



His research focuses on redactable blockchain applications and big data auditing. 

**Wenzheng Zhang** received the B.E. degree in computer systems organization from Southwest Communication Research Institute, Chengdu, China. 



He is currently a Senior Engineer with the Science and Technology on Communication Security Laboratory, Chengdu. His research interests include cryptographic theory and technologies. 

**Xiaojun Zhang** received the Ph.D. degree in information security from the University of Electronic Science and Technology of China (UESTC), Chengdu, China, in 2015. 

He is currently an Associate Professor with the School of Computer Science, Southwest Petroleum University, Chengdu. From 2016 to 2019, he was a Postdoctoral Research Fellow with UESTC, and from 2020 to 2022, he continued his Postdoctoral Research with the School of Cyber Science and Engineering, Shanghai Jiao Tong University, Shanghai, China. From 2018 to 2019, he was a Research Scholar with the School of Physical and Mathematical Sciences, Nanyang Technological University, Singapore. His research focuses on applied cryptography, big data security, and cloud computing security. 

**Yu Zhou** received the B.Sc. and M.S. degrees in mathematics from Lanzhou University, Lanzhou, China, in 2003 and 2006, respectively, and the Ph.D. degree in communication engineering from Xidian University, Xi’an, China, in 2009. 



Since 2010, he has been with the Science and Technology on Communication Security Laboratory, Chengdu, China. His research focuses on sequence design, coding theory, and cryptographic protocols. 


