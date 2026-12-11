IEEE TRANSACTIONS ON COMPUTERS, VOL. 74, NO. 6, JUNE 2025 

1911 

# Redactable Blockchain From Decentralized Chameleon Hash Functions, Revisited 

Cong Li , Qingni Shen , _Senior Member, IEEE_ , and Zhonghai Wu 

**_Abstract_ —Recently, redactable blockchains have attracted attention owing to enabling the contents of blocks to be re-written. The existing redactable blockchain solutions can be classified as two categories, the centralized one and decentralized one. In centralized solutions, a single blockchain node possessing the trapdoor conducts redaction operations. However, they suffer from the issue of single point of failure. In decentralized solutions, redaction operations are performed by numerous blockchain nodes cooperatively. But there also exists the issue of inefficiency or requiring a trusted party in these solutions. Subsequently, Jia et al. proposed a redactable blockchain solution from a decentralized chameleon hash function (DCH) they designed, which supports the threshold redaction, traceability and consistency check. Nevertheless, after carefully analyzing their solution, we find that it fails to achieve the security they claimed by presenting a concrete attack. To resolve this security issue, we propose a novel chameleon hash function scheme that achieves strong collision-resistant security while maintaining simple and efficient as the building block. Based on it, we then present an improved DCH scheme with sufficient security, so that the redactable blockchain from it can resist the presented attack. Theoretical and experimental analyses demonstrate that improved DCH achieves efficiency comparable to DCH.** 

**_Index Terms_ —Cryptanalysis, redactable blockchain, decentralization, Chameleon hash function.** 

## I. INTRODUCTION 

**B** LOCKCHAINplications and servicesis a promisingto be fullytechnologydecentralizedallowingwith-apout relying on any trusted third party. It has the feature of 

Received 6 August 2024; revised 7 February 2025; accepted 12 February 2025. Date of publication 21 February 2025; date of current version 12 May 2025. This work was supported by National Key R&D Program of China under Grant 2022YFB2703301 and Beijing Natural Science Foundation under Grant 4254081. Recommended for acceptance by X. Jia. _(Corresponding authors: Zhonghai Wu; Qingni Shen.)_ 

Cong Li is with the School of Software and Microelectronics, Peking University, Beijing 100871, China, also with the National Engineering Research Center for Software Engineering, Peking University, Beijing 100871, China, also with the Key Laboratory of High Confidence Software Technologies, Ministry of Education, Peking University, Beijing 100871, China, and also with PKU-OCTA Laboratory for Blockchain and Privacy Computing, Peking University, Beijing 100871, China (e-mail: li.cong@pku.edu.cn). 

Qingni Shen and Zhonghai Wu are with the School of Software and Microelectronics, Peking University, Beijing 102600, China, also with the National Engineering Research Center for Software Engineering, Peking University, Beijing 100871, China, also with the Key Laboratory of High Confidence Software Technologies, Ministry of Education, Peking University, Beijing 100871, China, and also with PKU-OCTA Laboratory for Blockchain and Privacy Computing, Peking University, Beijing 100871, China (e-mail: qingnishen@ss.pku.edu.cn; wuzh@pku.edu.cn). 

Digital Object Identifier 10.1109/TC.2025.3544878 

immutability, which means that once transactions are recorded on the blockchain after reaching the consensus, they cannot be tampered with. But in the meantime, this feature also results in some issues, for instance, not supporting to remove inappropriate content and being incompatible with legislations in numerous countries and organizations. To make the blockchain redactable, Ateniese et al. [1] proposed the notion of redactable blockchain based on the chameleon hash function. Subsequently, redactable blockchains can be divided into two types, the centralized one and the decentralized one. In centralized solutions (e.g. [1], [2], [3]), a single blockchain node possessing the trapdoor can perform the redaction operation. But they suffer from the issue of single point of failure. By contrast, in decentralized solutions (e.g. [4], [5], [6]), a certain number of blockchain nodes cooperatively redact the blocks. However, they also have their own flaws. For the solution [4], the voting process is time-consuming. For the solution [5], it is inflexible due to merely supporting ( _n, n_ )-threshold, and insecure owing to suffering from an attack presented in the literature [7]. And for the solution [6], requiring a trusted party in the trapdoor generation actually breaks the decentralized architecture of the system, and meanwhile it lacks the capability of traceability. To cope with the above problems, Jia et al. [8] firstly proposed a new decentralized chameleon hash function (DCH), in which the trapdoor is generated in a distributed manner. Then they presented a redactable blockchain based on DCH, achieving the threshold redaction, traceability and consistency check. Nonetheless, we find that there exists a severe security flaw in their redactable blockchain. In this paper, to resolve the aforementioned security issue, we focus on designing a novel DCH with sufficient security to build a secure redactable blockchain. 

## _A. Contribution_ 

The contributions of our work can be summarized as follows. 

- We identify a security vulnerability in Jia et al.’s redactable blockchain solution [8] and then present a concrete attack on it. The attack reveals that in their solution, the malicious full node can redact blocks that have not been redacted before without permissions from a sufficient number of other full nodes, provided that the original block<sup>1</sup> by redaction. at the same height has ever been redacted. 

> 1The original block denotes the block created by generation, rather than generated. 

0018-9340 © 2025 IEEE. All rights reserved, including rights for text and data mining, and training of artificial intelligence and similar technologies. Personal use is permitted, but republication/redistribution requires IEEE permission. See https://www.ieee.org/publications/rights/index.html for more information. 


IEEE TRANSACTIONS ON COMPUTERS, VOL. 74, NO. 6, JUNE 2025 

1912 

- We design a novel chameleon hash function that achieves strong collision-resistant security while maintaining simple and efficient as the building block. Then based on it, we propose an improved DCH with sufficient security, so that the redactable blockchain from it can resist the attack we present. Additionally, we also provide security analyses for our basic chameleon hash function and improved DCH. 

- We firstly give the detailed theoretical analysis of DCH [8] and improved DCH. We then implement them and conduct a series of experiments. Both results demonstrate that improved DCH has efficiency comparable to DCH, and more compact randomness with reducing the size by 50% compared to DCH. 

## _B. Organization_ 

In the remainder of this paper, Section II introduces main literatures about redactable blockchains. Then Section III describes the background knowledge of this work, including notations, bilinear pairings and the core parts of Jia et al.’s redactable blockchain solution [8]. Subsequently, Section IV presents a concrete attack on their solution and discusses the major reason causing the security flaw. Next, Section V proposes an improved DCH scheme with a stronger collision-resistant security, which can be leveraged to build the redactable blockchain against the presented attack. Afterward, Section VI provides performance evaluations for improved DCH. Eventually, Section VII summarizes our work. 

## II. RELATED WORK 

_Redactable blockchain in the centralized setting._ Ateniese et al. [1] proposed the notion of redactable blockchain, which leverages chameleon hash functions to replace traditional cryptographic hash functions used in the blockchain. They defined the enhanced collision-resistance (E-CollRes) notion. They also designed a generic construction of E-CollRes secure chameleon hash function and gave two instantiations. Derler et al. [2] rigorously studied relations among the existing collision-resistance notions and defined a stronger notion, dubbed full collision-resistance (F-CollRes). They then presented a generic construction of F-CollRes secure chameleon hash function and provided an instantiation. Besides, they built a redactable blockchain based on their chameleon hash function. Astrizi et al. [9] put forward a redactable blockchain based on the preimage chameleon hash function they designed. Compared with chameleon hash functions in the literatures [1], [2], theirs relies on neither public-key encryption schemes nor non-interactive zero-knowledge proofs, but employs a subset of chameleon hash functions, where one can find first preimages, not only second-preimages when holding the trapdoor. Huang et al. [10] brought forward a redactable blockchain with scalability, update and anonymity. To build their solution, they designed two cryptographic schemes, namely the time updatable chameleon hash function (TUCH) and linkable-and-redactable ring signature (LRRS). In TUCH, the randomness is merely valid in some specific time interval (e.g. an hour or a minute) and needs to be updated periodically. In LRRS, signatures can 

be redacted to fresh messages by the designated trapdoor holder and linked if they were signed by the same user. Jia et al. [11] proposed a redactable blockchain achieving self-management of personal data and supervision of improper content. They designed a stateful chameleon hash function with revocable subkey (sCHRS) as the underlying building block to prevent the redaction power from being abused by the malicious data owner. In sCHRS, the master private key can revoke the collision finding capability of the subordinate private key. Furthermore, they also used the witness transaction to record modifications and related status. Xu et al. [12] presented a redactable blockchain with _k_ -time modification and a monetary penalty. Concretely, it leverages a 1-degree polynomial with _k_ instantiations to limit the number of redacting operations, utilizes a digital signature to realize efficient privilege delegation, and signs the attribute set and public key of the modifier to enable fine-grained redacting control. 

Derler et al. [13] brought forward a transaction-level redactable blockchain with fine-grained rewriting control mechanism. They introduced the notion of policy-based chameleon hash function (PCH). In PCH, an expressive access policy is employed to substitute the public key in generating a chameleon hash value, and any trapdoor holder whose attribute set satisfies the policy can find collisions. After that, redactable blockchains based on accountable PCH [14], [15], revocable PCH [16], [17], revocable and traceable PCH [18], PCH with online/offline and outsourced computation [19] were put forward successively. 

Recently, Shen et al. [20] designed a redactable blockchain that supports fully editing operations and blockchain state verification. Li et al. [21] built a redactable blockchain offering transaction consistency and public accountability by introducing the notion of non-interactive chameleon hash function. Dai et al. [22] presented a practical redactable blockchain, which solves the issues of auditable editing and trapdoor management simultaneously, based on a smart contract voting protocol, new block structure and chameleon hash function. In addition, several literatures [23], [24], [25] studied non-chameleon-hashbased redactable blockchains. 

_Redactable blockchain in the decentralized setting._ Ateniese et al. [1] introduced a framework to build redactable blockchains in the decentralized setting. In their solution, the chameleon hash function is extended to DCH, where the trapdoor key is shared employing a _t_ -out-of- _n_ secret sharing scheme during the key generation phase and is reconstructed if the number _t_<sup>_′_</sup> of input shares exceeds the threshold value _t_ during the collision finding phase. However, the generic construction with E-CollRes they brought forward cannot be applied in the decentralized solution, since it requires to decrypt the randomness from the ciphertext, which may lead to the collision exposure issue when working in the distributed manner. Deuber et al. [4] proposed a redactable blockchain solution in the permissionless setting by employing a consensus-based voting. It is fully decentralized and does not rely on any heavy cryptographic primitives. Nonetheless, owing to voting for redaction and traversing blocks to check whether the consensus reaches or not, its performance decreases with the number of 


LI et al.: REDACTABLE BLOCKCHAIN FROM DECENTRALIZED CHAMELEON HASH FUNCTIONS, REVISITED 

1913 

transactions growth. Huang et al. [5] built a redactable consortium blockchain for Internet-of-Things (IoT), dubbed RCB, without a trusted authority. To realize their solution, they presented a DCH and an accountable-and-sanitizable chameleon signature. Nevertheless, Gao et al. [7] gave an attack on Huang et al.’s RCB [5] and pointed it out to be insecure. Zhang et al. [6] put forward a reusable and redactable blockchain with a fixed size in space, dubbed Re-chain. They also proposed a DCH to offer the redactable capability. However, it is not completely decentralized as it requires a trusted entity to participate in the trapdoor generation process. Jia et al. [8] presented a redactable blockchain based on a DCH and a new structure they designed, which stores the redaction history. It supports the threshold redacting and proactive updating features. They also utilized an RSA accumulator to realize an efficient consistency check. Wu et al. [26] brought forward a redactable consortium blockchain. To conform to characteristics of consortium blockchain, they firstly proposed a verifiable DCH (VDCH) to let multiple nodes determine the redaction operation cooperatively and check the correctness of shares. They then designed a new consensus protocol based on verifiable threshold signatures to speed up the redaction process and prevent malicious nodes from recovering and abusing the trapdoor of VDCH. Zhang et al. [27] proposed a transactionlevel redactable blockchain supporting multiple authorities and enriching fine-grained redaction control. They designed a multiauthority PCH (MAPCH) based on a multi-authority attributebased encryption (MA-ABE) [28] and CHET [29]. Moreover, they also provided a formal security proof of MAPCH. Ma et al. [30] further presented a new transaction-level redactable blockchain that supports to be rewritten in a fine-grained way and does not require the fully trusted central authority. They introduced the notion of decentralized PCH (DPCH) and put forward a DPCH instantiation using an MA-ABE [28], a CHET [29] and a digital signature [31]. Additionally, they also proved their DPCH secure and practical. Zhang et al. [32] brought forward a redactable blockchain achieving dynamic support and decentralized redaction. They proposed a dynamic and decentralized attribute-based chameleon hash function (DACH) with delegation, which provides the capability of dynamic redaction committee changing for their solution. DACH was constructed by leveraging a decentralized attribute-based encryption [33] and CHET [29]. 

## III. PRELIMINARIES 

## _A. Notation_ 

For an algorithm _A_ ( _·_ ), we use _y ← A_ ( _x_ ) or _A_ ( _x_ ) _→ y_ to denote a call of _A_ on input _x_ with _y_ as output and write _y_ = _A_ ( _x_ ; _r_ ) to emphasize that it is a deterministic algorithm with an internal randomness _r_ as the auxiliary input. For a private algorithm _A_ ( _κ, ·_ ) with some secret information _κ_ , such as the secret key, we use _Oκ_<sup>_A_(</sup><sup>_·_)todenotethecorresponding</sup> _def_ query oracle. For _n ∈_ N, we define [ _n_ ] = _{_ 1 _,_ 2 _, . . . , n}_ . For _def a, b ∈_ N and _a ≤ b_ , we define [ _a, b_ ] = _{a, a_ + 1 _, . . . , b}_ . 

## _B. Bilinear Pairings_ 

Let G _,_ GT be two multiplicative cyclic groups of prime order _p_ , _g_ be a generator of G and _e_ be a bilinear map such that _e_ : G _×_ G _→_ GT with the following properties: 

- _Bilinearity_ : _∀ u, v ∈_ G and _a, b ∈_ Z _p, e_ ( _u_<sup>_a_</sup> _, v_<sup>_b_</sup> ) = _e_ ( _u, v_ )<sup>_ab_</sup> . 

- _Non-degeneracy: e_ ( _g, g_ ) _̸_ = 1. 

- _Computable: ∀ u, v ∈_ G, _e_ ( _u, v_ ) can be computed efficiently. 

- The bilinear pairing used in this paper is symmetric, 

i.e. _e_ ( _u, v_ ) = _e_ ( _v, u_ ), _∀ u, v ∈_ G. 

## _C. Review of Jia et al.’s Redactable Blockchain_ 

We briefly review the core parts of Jia et al.’s redactable blockchain [8]. Concretely, they are DCH, the block generation, block redaction and consistency check phases. For more details, please refer to the literature [8]. 

_1) Decentralized Chameleon Hash Function:_ Let G be a GDH group of prime order _p_ , _g_ is a generator of G and ID : _{_ 0 _,_ 1 _}_<sup>_∗_</sup> _→_ Z<sup>_∗_</sup> _p_<sup>.</sup> 

_p_<sup>.</sup> _•_ KeyGen( _{_ 1<sup>_λ_</sup> _,_ 1<sup>_t_</sup> _}_<sup>_t_</sup> _i_ =1<sup>)</sup><sup>_→{pk, ski}t_</sup> _i_ =1<sup>. Take a security pa-</sup> rameter and the number _t_ of participants as inputs, the participant _Pi_ ( _i ∈_ [ _t_ ]) executes as follows. 

- Pick a ( _t −_ 1)-degree polynomial _fi_ ( _x_ ) =<sup>�</sup> _j_<sup>_t−_</sup> =0<sup>1</sup><sup>_ai,jxj_,</sup> where _ai,_ 0 _, . . . , ai,t−_ 1 _∈_ Z<sup>_∗_</sup> _p_<sup>are the random coefficients of</sup> _fi_ ( _x_ ). 

- Send ( _fi_ (ID( _Pj_ )) _,_ ( _g_<sup>_fi_(ID(</sup><sup>_P_1))</sup> _, . . . , g_<sup>_fi_(ID(</sup><sup>_Pt_))</sup> ) _, g_<sup>_ai,_0</sup> ) to _Pj_ , where _j ∈_ [ _t_ ] _\{i}_ . 

- When obtaining ( _fj_ (ID( _Pi_ )) _,_ ( _g_<sup>_fj_(ID(</sup><sup>_P_1))</sup> _, . . ., g_<sup>_fj_(ID(</sup><sup>_Pt_))</sup> ) _, g_<sup>_aj,_0</sup> ) from _Pj_ , check whether ( _g, fj_ (ID( _Pi_ )) _, g_<sup>_fj_(ID(</sup><sup>_Pi_))</sup> ) is correct and<sup>�</sup><sup>_t_</sup> _k_ =1<sup>_gλk·fj_(ID(</sup><sup>_Pk_)) =</sup><sup>_gaj,_0holds,where</sup> _λk_ =<sup>�</sup><sup>_t_</sup> _j_ =1 _,j̸_ = _k_ ID( _P_ ID _j_ )( _−P_ ID _<u>j</u>_ <u>)(</u> _Pk_ )<sup>mod</sup><sup>_p_.</sup> 

- Compute the public key _g_<sup>_s_</sup> _←_<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_gaj,_0,where</sup><sup>_s_=</sup> � _tj_ =1<sup>_aj,_0mod</sup><sup>_p_,andthetrapdoorkey(alsodubbedthe</sup> private key) _si ←_<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_fj_(ID(</sup><sup>_Pi_))mod</sup><sup>_p_=</sup><sup>_f_(ID(</sup><sup>_Pi_)),</sup> where _f_ ( _x_ ) =<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_fj_(</sup><sup>_x_).Returnthekeypair(</sup><sup>_gs, si_).</sup> 

_•_ Hash( _pk, m_ ) _→_ ( _h, r_ ). Take a public key _g_<sup>_s_</sup> and a message _m ∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> as inputs, the algorithm calculates _u ←_ H( _g_<sup>_s_</sup> _, m_ ), where H : G _× {_ 0 _,_ 1 _}_<sup>_∗_</sup> _→_ G is a cryptographic hash function, and picks a random exponent _e ∈_ Z<sup>_∗_</sup> _p_<sup>. It returns the hash value</sup> _h ← g_<sup>_e_</sup> _u_<sup>_m_</sup> and the randomness _r_ = ( _g_<sup>_e_</sup> _, g_<sup>_se_</sup> ). 

_•_ ReHash( _pk,_ ( _m, r_ )) _→ h_ . Take a public key _g_<sup>_s_</sup> and an original message/randomness pair ( _m, r_ = ( _g_<sup>_e_</sup> _, g_<sup>_se_</sup> )) as inputs. It computes _u ←_ H( _g_<sup>_s_</sup> _, m_ ) and returns the hash value _h ← g_<sup>_e_</sup> _u_<sup>_m_</sup> . 

_•_ Verify( _pk,_ ( _m, r_ ) _,_ ( _m_<sup>_′_</sup> _, r_<sup>_′_</sup> )) _→_ 0 _/_ 1. Take a public key _g_<sup>_s_</sup> , an original message/randomness pair ( _m, r_ = ( _g_<sup>_e_</sup> _, g_<sup>_se_</sup> )) and an another message/randomness pair ( _m_<sup>_′_</sup> _, r_<sup>_′_</sup> = ( _g_<sup>_e′_</sup> _, g_<sup>_se′_</sup> )) as inputs, and compute _u ←_ H( _g_<sup>_s_</sup> _, m_ ). Finally, it returns 1 if _g_<sup>_e_</sup> _u_<sup>_m_</sup> = _g_<sup>_e′_</sup> _u_<sup>_m′_</sup> and ( _g, g_<sup>_s_</sup> _, g_<sup>_e′_</sup> _, g_<sup>_se′_</sup> ) is a Diffie-Hellman tuple simultaneously; otherwise, it returns 0. 

_•_ Collision( _{ski, pk,_ ( _m, r_ ) _, m_<sup>_′_</sup> _}_<sup>_t_</sup> _i_ =1<sup>)</sup><sup>_→{r′}t_</sup> _i_ =1<sup>. Take a trap-</sup> door key _si_ , a public key _g_<sup>_s_</sup> , an original message/randomness pair ( _m, r_ = ( _g_<sup>_e_</sup> _, g_<sup>_se_</sup> )) and a fresh message _m_<sup>_′_</sup> _∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> as inputs, the participant _Pi_ ( _i ∈_ [ _t_ ]) executes as follows. 


IEEE TRANSACTIONS ON COMPUTERS, VOL. 74, NO. 6, JUNE 2025 

1914 

## **Algorithm 1:** Block Generation 

- **1 procedure** GENREQ( _B, tx, g_<sup>_s_</sup> _, g_ ) **2 begin 3** _header_<sup>_′_</sup> _, r_<sup>_′_</sup> _, acc_<sup>_′_</sup> _←_ GetHR( _B_ ) **4** _prev_  hash ← DCH._ ReHash( _g_<sup>_s_</sup> _,_ ( _header_<sup>_′_</sup> _− r_<sup>_′_</sup> _, r_<sup>_′_</sup> )) 

- **5 if** DH( _g, g_<sup>_s_</sup> _, r_<sup>_′_</sup> ) **then 6 for** _item_ in _tx_ **do 7 if** RedactTx( _item_ ) **then 8** _last_  hash_<sup>_′_</sup> _←_ GetSH( _item_ ) **9** _acc_<sup>_′_</sup> _←ACC._ Insert( _acc_<sup>_′_</sup> _, last_  hash_<sup>_′_</sup> ) 

- **10 end 11 end 12** _acc ← acc_<sup>_′_</sup> **13** _m_  root ←_ MHT( _tx_ ) **14** _e ←_ R Z _∗ p_ 

- **15** _r ←_ ( _g_<sup>_e_</sup> _, g_<sup>_se_</sup> ) **16** _header ←_ Con( _prev_  hash, ⊥, m_  root, acc, r_ ) **17 return** ( _header, tx_ ) **18 end 19 return** _⊥_ **20 end** 

- Compute _g_<sup>_e′_</sup> _← g_<sup>_e_</sup> _u_<sup>_m−m′_</sup> , where _u ←_ H( _g_<sup>_s_</sup> _, m_ ). 

- – Calculate _ηi ←_ ( _g_<sup>_e′_</sup> )<sup>_λi·si_</sup> , where _λi_ =<sup>�</sup><sup>_t_</sup> _j_ =1 _,j̸_ = _i_ ID( _P_ ID _j_ )( _−P_ ID _<u>j</u>_ <u>)(</u> _Pi_ )<sup>mod</sup><sup>_p_, and send</sup><sup>_ηi_to</sup><sup>_Pj_, where</sup><sup>_j ∈_[</sup><sup>_t_]</sup><sup>_\{i}_.</sup> 

- – When obtaining ( _η_ 1 _, ...ηi−_ 1 _, ηi_ +1 _, . . . , ηt_ ), compute _g_<sup>_se′_</sup> _←_<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_ηj_</sup> and return a new randomness _r_<sup>_′_</sup> = ( _g_<sup>_e′_</sup> _, g_<sup>_se′_</sup> ). 

- _2) Block Generation:_ Any of blockchain nodes can generate 

- a transaction and broadcast it to all full nodes. Assume the height of current block on-chain is h _−_ 1. Then a full node _P_ runs **Algorithm 1** to create a new block, which includes the valid transactions _tx_ , as the original block at height h. 

_3) Block Redaction:_ The full nodes have the capability of redacting transactions in blocks that have not been redacted. Assume a full node _P_ needs to redact the transactions _tx_ in a block _B_ of height h, it firstly checks whether _B_ has been redacted through the RSA accumulator _acc_ . If so, the redaction operation fails; otherwise, it continues to run the following protocol. 

- 1) The full node _P_ and the blockchain nodes generate new transactions _tx_<sup>_′_</sup> = ( _tx_ 1<sup>_′, . . . , tx′_</sup> _γ_<sup>)toreplacethetransac-</sup> tions _tx_ = ( _tx_ 1 _, . . . , txγ_ ), whose addresses are _addrtx_ = ( _addrtx_ 1 _, . . . , addrtxγ_ ). Then _P_ checks the signatures of _txi_ and _tx_<sup>_′_</sup> _i_<sup>,foreach</sup><sup>_i ∈_[</sup><sup>_γ_].</sup> 

- 2) _P_ generates a redaction request. The transactions _tx_ with addresses _addrtx_ in _B_ are substituted with _tx_<sup>_′_</sup> , and the new root _m_  root_<sup>_′_</sup> of Merkle hash tree is created. Then the hash value _last_  hash_<sup>_′_</sup> of the redacted block header _header_ = ( _prev_  hash, last_  hash, m_  root, acc, r_ ) is computed. Eventually, a redaction request _req_ = ( _last_  hash_<sup>_′_</sup> _, addrtx, tx_<sup>_′_</sup> _, m_  root_<sup>_′_</sup> ) is generated and sent to other full nodes by _P_ . 

- 3) After receiving the redaction request _req_ , full nodes _{P_ 1 _, . . . , Pn}\{P }_ find the block _B_ via _last_  hash_<sup>_′_</sup> . Subsequently, they judge whether _B_ has been redacted using the same method as _P_ does, and verify the signatures of _txi_ and _tx_<sup>_′_</sup> _i_<sup>, for each</sup><sup>_i ∈_[</sup><sup>_γ_]. Suppose</sup><sup>_t′_of</sup> _n_ full nodes _{P_ 1 _, . . . , Pt′ }_ approve _req_ , they then return their identities _{_ ID( _P_ 1) _, . . . ,_ ID( _Pt′_ ) _}_ to _P_ . If _t_<sup>_′_</sup> _≥ t_ ( _t_ is the threshold value), these full nodes _{P, P_ 1 _, . . . , Pt_<sup>_′_</sup> _}_ can run _DCH._ Collision( _{si, g_<sup>_s_</sup> _,_ (( _header_ 0 _− r_ 0) _, r_ 0) _,_ ( _prev_  hash, last_  hash_<sup>_′_</sup> _, m_  root_<sup>_′_</sup> _, acc_ ) _}i_<sup>_t_</sup> =1<sup>_′_+1)togener-</sup> ate a new randomness _r_<sup>_′_</sup> = ( _g_<sup>_e′_</sup> _, g_<sup>_se′_</sup> ). Note that, _header_ 0 and _r_ 0 are the header and randomness of the original block of height h respectively, and _{s_ 1 _, . . . , st′_ +1 _}_ are the trapdoor keys of above _t_<sup>_′_</sup> + 1 full nodes. 

- 4) _P_ assembles a part of the redaction request _req_ (i.e. _addrtx, m_  root_<sup>_′_</sup> _, last_  hash_<sup>_′_</sup> ), the corresponding hash values _hashtx_<sup>_′_</sup> of _tx_<sup>_′_</sup> and the randomness _r_<sup>_′_</sup> into _data_ = ( _addrtx, hashtx′ , m_  root_<sup>_′_</sup> _, last_  hash_<sup>_′_</sup> _, r_<sup>_′_</sup> ), and then packages _data_ into a transaction _txreq_ . Subsequently, it broadcasts _txreq_ in the network. The request _data_ can be verified by running _DCH._ Verify( _g_<sup>_s_</sup> _,_ ( _header − r, r_ ) _,_ (( _prev_  hash, last_  hash_<sup>_′_</sup> _, m_  root_<sup>_′_</sup> _, acc_ ) _, r_<sup>_′_</sup> )). If this algorithm returns 1, it is valid; otherwise, it is invalid. 

- 5) Some full node packages _txreq_ in a block. Next, all blockchain nodes redact the original block header _header_ to a new header _header_<sup>_′_</sup> = ( _prev_  hash, last_  hash_<sup>_′_</sup> _, m_  root_<sup>_′_</sup> _, acc, r_<sup>_′_</sup> ) successively, after _txreq_ is recorded on the blockchain. 

- _4) Consistency Check:_ The consistency check works as 

- follows. 

- 1) The client submits a query (h _, hashB_ ) to a blockchain node, where _hashB_ is the hash value of the block _B_ ’s header. 

- 2) Subsequently, the blockchain node finds the block _B_ and the proof locally using this query. If _B_ has been redacted, it gets the membership proof locally or by running the GenMem algorithm of the RSA accumulator _ACC_ . Otherwise, it obtains the non-membership proof locally or by running the GenNonMem algorithm of _ACC_ . Finally, it sends _B_ along with the proof to the client. 

- 3) After obtaining the requested block and proof, the client carries out an integrity check on this block. If the block passes this check, it continues to check the consistency of the block by running the CheckMem or CheckNonMem algorithm of _ACC_ locally, or with the aid of a blockchain node. 

## IV. CRYPTANALYSIS OF JIA ET AL.’S REDACTABLE BLOCKCHAIN 

According to the threat model of literature [8], the adversary 1) cannot compute the randomness without the trapdoor key of DCH, and 2) cannot redact the block when the number of compromised full nodes does not exceed the threshold value. Nonetheless, in this section, we will show Jia et al.’s solution [8] does not meet the above two security requirements. 


1915 

LI et al.: REDACTABLE BLOCKCHAIN FROM DECENTRALIZED CHAMELEON HASH FUNCTIONS, REVISITED 



<!-- Start of picture text -->
[nroot]©<br>II<br>Conoot)[nash©| |) |fprev mast] fastnase]| ea © Cesroon]©<br>|<br>[TashiComsat)© | lve: hash]|<br>0 a ed ea]<br><!-- End of picture text -->

Fig. 1. An attack on Jia et al.’s redactable blockchain. 

## _A. Cryptanalysis of DCH_ 

For DCH in Section III-C1, once given a collision ( _m, r_ = ( _g_<sup>_e_</sup> _, g_<sup>_se_</sup> ) _, m_<sup>_′_</sup> _, r_<sup>_′_</sup> = ( _g_<sup>_e′_</sup> _, g_<sup>_se′_</sup> ) _, h_ ), any user _U_ can find more collisions (for the message _m_ ) without employing the trapdoor key. We assume that a new message/randomness pair is ( _m_<sup>_′′_</sup> _, r_<sup>_′′_</sup> = ( _g_<sup>_e′′_</sup> _, g_<sup>_se′′_</sup> )), and display how _U_ calculates the randomness _r_<sup>_′′_</sup> below. 

Firstly, _U_ has the equation that _h_ = _g_<sup>_e_</sup> _u_<sup>_m_</sup> = _g_<sup>_e′_</sup> _u_<sup>_m′_</sup> , and then computes Eq. (1), (2), (3) as 



<!-- Start of picture text -->
g se u sm =  g se′ u sm′ , (1)<br><!-- End of picture text -->



<!-- Start of picture text -->
u sm−sm′ =  g se′ /g se , (2)<br><!-- End of picture text -->



<!-- Start of picture text -->
1<br>u s = ( g se′ /g se ) m−m ′ . (3)<br><!-- End of picture text -->

After obtaining _u_<sup>_s_</sup> , _U_ further calculates Eq. (4), (5) as 



<!-- Start of picture text -->
g e′′ =  g e u m−m′′ , (4)<br><!-- End of picture text -->



<!-- Start of picture text -->
m−m ′′<br>g se′′ =  g se ( u s ) m−m′′ =  g se ( g se′ /g se ) m−m ′ . (5)<br><!-- End of picture text -->

By now the randomness _r_<sup>_′′_</sup> is generated. Subsequently, the validity of the pair ( _m_<sup>_′′_</sup> _, r_<sup>_′′_</sup> = ( _g_<sup>_e′′_</sup> _, g_<sup>_se′′_</sup> )) can be checked by running the Verify algorithm (i.e. _g_<sup>_e′′_</sup> _u_<sup>_m′′_</sup> = _g_<sup>_e_</sup> _u_<sup>_m−m′′_</sup> _· u_<sup>_m′′_</sup> = _g_<sup>_e_</sup> _u_<sup>_m_</sup> = _h_ = _g_<sup>_e′_</sup> _u_<sup>_m′_</sup> and ( _g, g_<sup>_s_</sup> _, g_<sup>_e′′_</sup> _, g_<sup>_se′′_</sup> ) is a Diffie-Hellman tuple). 

Thus, in DCH, once some message/hash value pair has ever been found a collision, it can be found more collisions without using the trapdoor key. 

## _B. A Concrete Attack_ 

Based on the issue of DCH mentioned above, we give a concrete attack on Jia et al.’s redactable blockchain [8]. The detailed process of the attack is shown in Fig. 1. 

1. In the original state, there is an original block at height h (i.e. the block ①), whose header is _header_ 0 = ( _prev_  hash, last_  hash, m_  root, acc, r_ 0). Then some honest 

full node _Phonest_ intends to redact the transactions _tx_ 0 in the block ① to the new transactions _tx_<sup>_′_</sup> 0<sup>.Thestepsare:</sup> 

- 1) _Phonest_ replaces the transactions _tx_ 0 with _tx_<sup>_′_</sup> 0<sup>, where the</sup> address of _tx_ 0 is _addrtx_ 0 . 

- 2) _Phonest_ calculates the new root _m_  root_<sup>_′_</sup> of Merkle hash tree and the hash value _last_  hash_<sup>_′_</sup> of the redacted block header _header_ 0. Then _Phonest_ generates a redaction request _req_ 0 = ( _last_  hash_<sup>_′_</sup> _, addrtx_ 0 _, tx_<sup>_′_</sup> 0<sup>_, m_root′_) and</sup> sends it to the other full nodes. 

- 3) Once the number of full nodes that approve _req_ 0 (including _Phonest_ itself) is more than the threshold value, these full nodes can run the Collision algorithm of the underlying DCH to generate a new randomness _r_<sup>_′_</sup> cooperatively. 

- 4) _Phonest_ calculates the hash values _hashtx_<sup>_′_</sup> 0<sup>of</sup><sup>_tx_</sup> 0<sup>_′_.</sup> Then _Phonest_ assembles a request _data_ 0 = ( _addrtx_ 0 _, hashtx_<sup>_′_</sup> 0<sup>_, m_root′, last_hash′, r′_) and packages it into a</sup> transaction _txreq_ 0. 

- 5) Some full node (e.g. the miner) verifies _txreq_ 0 and packages it in the block ②. Then after _txreq_ 0 is recorded on the blockchain, all blockchain nodes redact _header_ 0 to a new block header _header_<sup>_′_</sup> = ( _prev_  hash, last_  hash_<sup>_′_</sup> _, m_  root_<sup>_′_</sup> _, acc, r_<sup>_′_</sup> ) and the block ③ (at height h) is generated. 

2. Henceforth, there are two blocks at height h. Under this circumstance, a malicious full node _P_ attempts to redact the transactions _tx_ in the block ③ to the new transactions _tx_<sup>�</sup> without approvals from other full nodes. The specific steps are: 

- 1) _P_ substitutes the transactions _tx_ with _tx_<sup>�</sup> = ( _tx_<sup>�</sup> 1 _, . . . , tx_ � _γ_ ) according to its will, where the address of _tx_ is _addrtx_ = ( _addrtx_ 1 _, . . . , addrtxγ_ ). 

- 2) _P_ generates the new root _m_  root_<sup>_′′_</sup> of Merkle hash tree. Then it computes the hash value _last_  hash_<sup>_′′_</sup> of the redacted block header _header_<sup>_′_</sup> . 

- 3) _P_ utilizes the vulnerability of the underlying DCH to calculate a fresh randomness _r_<sup>_′′_</sup> = ( _g_<sup>_e′′_</sup> _, g_<sup>_se′′_</sup> ) for ( _prev_  hash, last_  hash_<sup>_′′_</sup> _, m_  root_<sup>_′′_</sup> _, acc_ ) by taking 


IEEE TRANSACTIONS ON COMPUTERS, VOL. 74, NO. 6, JUNE 2025 

1916 

_header_ 0 and _r_ 0 as inputs without the involvement of other full nodes. 

- 4) _P_ calculates the hash values _hashtx_ �<sup>oftransactions</sup> _tx_ � and packages the request _data_ = ( _addrtx, hashtx_ �<sup>_, m_root′′, last_hash′′, r′′_)intoatransaction</sup> _txreq_ . Subsequently, _P_ broadcasts _txreq_ in the blockchain network. Apparently, the request _data_ can pass the validity check since _DCH._ Verify( _g_<sup>_s_</sup> _,_ ( _header_<sup>_′_</sup> _− r_<sup>_′_</sup> _, r_<sup>_′_</sup> ) _,_ (( _prev_  hash, last_  hash_<sup>_′′_</sup> _, m_  root_<sup>_′′_</sup> _, acc_ ) _, r_<sup>_′′_</sup> )) = 1. 

- 5) Some full node verifies _txreq_ and packages it in the block ⑤. Then after _txreq_ is recorded on the blockchain, all blockchain nodes redact _header_<sup>_′_</sup> to _header_<sup>_′′_</sup> = ( _prev_  hash, last_  hash_<sup>_′′_</sup> _, m_  root_<sup>_′′_</sup> _, acc, r_<sup>_′′_</sup> ) and the block ⑤ is generated. 

3. For the consistency check, according to **Algorithm 1** in Section III-C2, when the full node packages a redaction transaction in the block, it will add the hash value of redacted block header from the redaction transaction to the digest of all redacted blocks. So when _txreq_ 0 from _Phonest_ is packaged in the block ②, _acc_<sup>_′_</sup> _←ACC._ Insert( _acc, last_  hash_<sup>_′_</sup> ) is run. Similarly, when _txreq_ from the malicious full node _P_ is packaged in the block ④, _acc_<sup>_′′_</sup> _←ACC._ Insert( _acc_<sup>_′_</sup> _, last_  hash_<sup>_′′_</sup> ) is also executed. Apparently, this invalid redaction can pass the consistency check. 

Consequently, the attack is launched on Jia et al.’s solution [8] successfully. 

## _C. Revisiting the Reason_ 

The reason of causing the security flaw of Jia et al.’s solution [8] is that the collision-resistant security of DCH is not sufficient for the redactable blockchain application. For simplicity, setting the number of parties in DCH to 1, it degrades into a chameleon hash function working in the centralized manner, which achieves the key exposure freeness (KEF) [34], [35]. In this way, one can better observe the underlying reason from the security model level. Specifically, KEF can guarantee that the adversary cannot find collisions for the label (i.e. _u_ = _H_ ( _g_<sup>_s_</sup> _, m_ ) in DCH) that has never been submitted to the collision oracle. Nevertheless, it cannot prevent the adversary from finding collisions for the label that has ever been submitted. Unfortunately, to maintain the same hash value, the blocks at the same height in Jia et al.’s solution [8] need to share the same label, rather than leverage new and different labels. Informally, an original block at some height being redacted means that the corresponding label has been submitted to the collision oracle. As a result, the adversary is potential to find more collisions for this label. Hence, the (decentralized) chameleon hash function with KEF (or the analogous security level) is not suitable for building redactable blockchains, which fails to provide the sufficient collision-resistance and may lead to security flaws. 

## V. IMPROVED DCH 

Our construction of improved DCH proceeds in two steps. Firstly, we present a chameleon hash function construction as 

the underlying building block, which provides a sufficient security while maintaining simple and efficient. We then propose an improved DCH construction based on the proposed chameleon hash function, which has a stronger collision-resistant security compared with Jia et al.’s DCH [8]. Moreover, we conduct correctness and security analyses for improved DCH. 

## _A. Proposed Chameleon Hash Function Construction_ 

In this part, we give a concrete construction of our proposed chameleon hash function. The key differences between thestate-of-art chameleon hash function proposed by Chan et al. [36] and ours are outlined below. Firstly, their design idea is hashing without the public key of chameleon hash function. From this idea, they designed the hash structure without using the public key and the randomness as a non-interactive zero knowledge (NIZK) proof. Their scheme can resist the key replacement attack they proposed and naturally achieve full indistinguishability. By contrast, our design idea is reducing the collision-resistance of chameleon hash function to the EU-CMA security of signature. Based on this, we firstly leveraged the equation _r_<sup>_′_</sup> = _r · σ/σ_<sup>_′_</sup> to establish a link between our scheme and the underlying signature, and instantiated it with the BLS signature. Then we designed the hash and randomness structures to render the verification of validity of the hash/randomness pair ( _h, r_ ) feasible. Secondly, Chan et al.’s scheme [36] achieves full security, namely full collisionresistance and full indistinguishability. The strong security is their major concern. By comparison, ours achieves standard collision-resistance and indistinguishability, which provides good efficiency and sufficient security for redactable blockchains. Balancing the performance and security is our design goal. Thirdly, Chan et al.’s chameleon hash function construction [36] is a generic construction from a one-way function and a simulation-sound extractable NIZK (SSE NIZK) proof, which is general and has more application scenarios. The ECC-based construction is only an instantiation. In contrast, ours is a direct construction without relying on SSE NIZK (a relatively heavy cryptographic primitive), which is more practical and efficient. 

The construction is described as follows. 

_•_ PGen(1<sup>_λ_</sup> ) _→ pp_ : Output the public parameters _pp_ = (D _, H_ ), where D = (G _,_ G _T , g, p, e_ ) is the description of pairing group and _H_ : _{_ 0 _,_ 1 _}_<sup>_∗_</sup> _→_ G is a collision-resistant hash function. 

_•_ KeyGen( _pp_ ) _→_ ( _pk, sk_ ). Output the public key/secret key pair ( _pk, sk_ ) = ( _y, x_ ), where _x ∈_ Z _p_ is a random exponent and _y_ = _g_<sup>_x_</sup> . 

_•_ Hash( _pk, m_ ) _→_ ( _h, r_ ): Parse _pk_ as _y_ and _m ∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> , choose a random exponent _ξ ∈_ Z _p_ , calculate _h ← H_ ( _m_ ) _g_<sup>_ξ_</sup> and _r ← y_<sup>_ξ_</sup> . Return the hash value/randomness pair ( _h, r_ ). 

_•_ Verify( _pk, m, r, h_ ) _→_ 0 _/_ 1: Parse _pk_ as _y_ and _m ∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> . Return 1 if _e_ ( _h/H_ ( _m_ ) _, y_ ) = _e_ ( _g, r_ ); otherwise, return 0. 

_•_ Collision( _pk, sk, m, m_<sup>_′_</sup> _, r, h_ ) _→ r_<sup>_′_</sup> . Parse _pk_ as _y_ , _sk_ as _x_ and _m, m_<sup>_′_</sup> _∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> . Verify whether Verify( _y, m, r, h_ ) = 1. If not, return _⊥_ ; otherwise, calculate _r_<sup>_′_</sup> _← r ·_ ( _H_ ( _m_ ) _/H_ ( _m_<sup>_′_</sup> ))<sup>_x_</sup> . Return the fresh randomness _r_<sup>_′_</sup> . 


LI et al.: REDACTABLE BLOCKCHAIN FROM DECENTRALIZED CHAMELEON HASH FUNCTIONS, REVISITED 

1917 

## _B. Improved DCH Construction_ 

The construction of improved DCH is described below. 

_•_ PGen(1<sup>_λ_</sup> ) _→ pp_ : Output the public parameters _pp_ = (D _, H_ ), where D = (G _,_ G _T , g, p, e_ ) is the description of pairing group and _H_ : _{_ 0 _,_ 1 _}_<sup>_∗_</sup> _→_ G _,_ ID : _{_ 0 _,_ 1 _}_<sup>_∗_</sup> _→_ Z<sup>_∗_</sup> _p_<sup>arecollision-</sup> resistant hash functions. _•_ KeyGen( _pp, {_ 1<sup>_t_</sup> _}_<sup>_t_</sup> _i_ =1<sup>)</sup><sup>_→{pk, ski}t_</sup> _i_ =1<sup>. The participant</sup><sup>_Pi_</sup> ( _i ∈_ [ _t_ ]) executes the following protocol, where _t_ is the number of participants. 

- Pick a ( _t −_ 1)-degree polynomial _fi_ ( _x_ ) =<sup>�</sup><sup>_t_</sup> _j_<sup>_−_</sup> =0<sup>1</sup><sup>_ai,jxj_,</sup> where _ai,_ 0 _, . . . , ai,t−_ 1 _∈_ Z<sup>_∗_</sup> _p_<sup>are the random coefficients of</sup> _fi_ ( _x_ ). 

- Send ( _fi_ (ID( _Pj_ )) _,_ ( _g_<sup>_fi_(ID(</sup><sup>_P_1))</sup> _, . . . , g_<sup>_fi_(ID(</sup><sup>_Pt_))</sup> ) _, g_<sup>_ai,_0</sup> ) to _Pj_ , where _j ∈_ [ _t_ ] _\{i}_ . 

- When obtaining ( _fj_ (ID( _Pi_ )) _,_ ( _g_<sup>_fj_(ID(</sup><sup>_P_1))</sup> _, . . . , g_<sup>_fj_(ID(</sup><sup>_Pt_))</sup> ) _, g_<sup>_aj,_0</sup> ) from _Pj_ , check whether ( _g, fj_ (ID( _Pi_ )) _, g_<sup>_fj_(ID(</sup><sup>_Pi_))</sup> ) is correct and<sup>�</sup><sup>_t_</sup> _k_ =1<sup>_gλk·fj_(ID(</sup><sup>_Pk_)) =</sup><sup>_gaj,_0holds,where</sup> _λk_ =<sup>�</sup><sup>_t_</sup> _j_ =1 _,j̸_ = _k_ ID( _P_ ID _j_ )( _−P_ ID _<u>j</u>_ <u>)(</u> _Pk_ )<sup>.</sup> 

- Compute the public key _y_ = _g_<sup>_x_</sup> _←_<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_gaj,_0,where</sup> _x_ =<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_aj,_0,</sup> and the private key _xi ←_<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_fj_</sup> (ID( _Pi_ ))= _f_ (ID( _Pi_ )), where _f_ ( _x_ )=<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_fj_(</sup><sup>_x_).Output</sup> ( _pk, ski_ ) = ( _y, xi_ ). 

_•_ Hash( _pk, m_ ) _→_ ( _h, r_ ): Parse _pk_ as _y_ and _m ∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> , choose a random exponent _ξ ∈_ Z _p_ , calculate _h ← H_ ( _m_ ) _g_<sup>_ξ_</sup> and _r ← y_<sup>_ξ_</sup> . Return the hash value/randomness pair ( _h, r_ ). 

_•_ Verify( _pk, m, r, h_ ) _→_ 0 _/_ 1: Parse _pk_ as _y_ and _m ∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> . Return 1 if _e_ ( _h/H_ ( _m_ ) _, y_ ) = _e_ ( _g, r_ ); otherwise, return 0. _•_ Collision( _{pk, ski, m, m_<sup>_′_</sup> _, r, h}_<sup>_t_</sup> _i_ =1<sup>)</sup><sup>_→{r′}t_</sup> _i_ =1<sup>. The parti-</sup> cipant _Pi_ ( _i ∈_ [ _t_ ]) parses _pk_ as _y_ , _ski_ as _xi_ and _m, m_<sup>_′_</sup> _∈{_ 0 _,_ 1 _}_<sup>_∗_</sup> . Then _Pi_ executes the following protocol. – Calculate _ηi ←_ ( _H_ ( _m_ ) _/H_ ( _m_<sup>_′_</sup> ))<sup>_λi·xi_</sup> , where _λi_ = � _tj_ =1 _,j̸_ = _i_ ID( _P_ ID _j_ )( _−P_ ID _<u>j</u>_ <u>)(</u> _Pi_ )<sup>,send</sup><sup>_ηi_to</sup><sup>_Pj_, where</sup><sup>_j ∈_[</sup><sup>_t_]</sup><sup>_\{i}_.</sup> – After getting _ηj_ from all _Pj_ , where _j ∈_ [ _t_ ] _\{i}_ , calculate _r_<sup>_′_</sup> _← r ·_<sup>�</sup><sup>_t_</sup> _j_ =1<sup>_ηj_andreturnthe fresh randomness</sup><sup>_r′_.</sup> Unlike Jia et al.’s DCH [8], the actual random exponent _ξ_ employed in generating the hash value _h_ is hidden behind the randomness _r_ in the improved DCH construction, such that the hash value cannot be recalculated leveraging the public key _pk_ and the original message-randomness pair ( _m, r_ ) any more. Hence, a small modification needs to be made to the redactable blockchain structure (refer to Section III-A in the literature [8]), which is that the rand field needs to be extended to store the hash value of current block as well as the randomness. We rename this extended field as curr_hash&rand. 

## _C. Correctness and security analyses_ 

In this section, we demonstrate improved DCH achieving correctness, collision-resistance and indistinguishability. _Correctness_ . The correctness analysis of improved DCH is described below. 

- For the hash value/randomness pair ( _h, r_ ) generated by the Hash algorithm with the message _m_ as input, we have 



<!-- Start of picture text -->
e ( h/H ( m ) , y ) =  e ( H ( m ) g ξ /H ( m ) , y )<br>=  e ( g ξ , y )<br><!-- End of picture text -->



<!-- Start of picture text -->
=  e ( g, y ξ )<br>=  e ( g, r ) .<br><!-- End of picture text -->

- For the hash value/randomness pair ( _h, r_<sup>_′_</sup> ) generated by the Collision algorithm with the tuple ( _m, m_<sup>_′_</sup> _, r, h_ ) as input, we have 



<!-- Start of picture text -->
e ( h/H ( m ′ ) , y ) =  e ( H ( m ) g ξ /H ( m ′ ) , g x )<br>=  e ( g ξ · H ( m ) /H ( m ′ ) , g x )<br>=  e (( g x ) ξ ·  ( H ( m ) /H ( m ′ )) x , g )<br>=  e ( r ·  ( H ( m ) /H ( m ′ )) x , g )<br>=  e ( r ′ , g )<br>=  e ( g, r ′ ) .<br><!-- End of picture text -->

Hence, the correctness of improved DCH is proven. _Collision-resistance_ . There are generally two approaches to calculate a collision, namely, through the existing collisions and a trapdoor. For the first approach, the collision-resistance of improved DCH can be reduced to that of the underlying chameleon hash function. According to the definition of its collision-resistance (refer to Appendix A2), there does not exist a PPT adversary _A_ who can find a collision for a fresh message _m_<sup>_′_</sup> even if _A_ is allowed to access to the collision oracle polynomial times. Therefore, improved DCH is secure enough to resist the attack presented in Section IV-B. For the second approach, since employing the Share and Reconstruct algorithms of the secret sharing scheme in the trapdoor generation and collision finding phases respectively, there is no PPT adversary _A_ who can reconstruct the trapdoor key _x_ or compute the term (( _H_ ( _m_ ) _/H_ ( _m_<sup>_′_</sup> ))<sup>_x_</sup> , if _A_ acquires at most _t −_ 1 shares. Hence, the malicious full node also cannot bypass the decentralization mechanism to redact any block. In a nutshell, even though the original block at some height has been redacted, the malicious full node still cannot redact blocks at this height. 

_Indistinguishability_ . The proof for the indistinguishability of improved DCH is analogous to that of the proposed chameleon hash function (refer to Appendix B3). The detailed proof is therefore omitted here. 

## VI. PERFORMANCE ANALYSIS 

In this section, we evaluate performance of DCH [8] and improved DCH. 

## _A. Theoretical Analysis_ 

In Table I, we give the theoretical analysis of Jia et al.’s DCH [8] (shortened to DCH in the rest of the paper) and improved DCH from the aspects of computation and storage costs, respectively. For the computation cost aspect, we mainly consider the exponentiation operation in G (i.e. _E_ ), the hash calculation operation with G as the output space (i.e. _H_ G), the pairing operation (i.e. _P_ ) and the Diffie-Hellman tuple check operation in GDH group (i.e. V), since they are time-intensive. In terms of the KeyGen and Collision algorithms, we count the number of aforementioned operations one participant executes. 


IEEE TRANSACTIONS ON COMPUTERS, VOL. 74, NO. 6, JUNE 2025 

1918 

TABLE I 

COMPARISON BETWEEN DCH AND IMPROVED DCH ON THE THEORETICAL COMPUTATION AND STORAGE COSTS 

|Algo./Compo.|DCH [8]|Improved DCH|
|---|---|---|
|KeyGen|(_t_<sup>2 </sup>+_t_)_E_|(_t_<sup>2 </sup>+_t_)_E_|
|Hash|3_E_+_H_G|2_E_+_H_G|
|Verify|2_E_+V+_H_G|2_P_ +_H_G|
|Collision|2_E_+_H_G|_E_+ 2_H_G|
|_|pk|_|_|_G_|_|_|_G_|_|
|_|sk|_|_|_Z_p|_|_|_Z_p|_|
|_|h|_|_|_G_|_|_|_G_|_|
|_|r|_|2_|_G_|_|_|_G_|_|



Algo./Compo.: algorithm or component, _t_ : the number of involved participants, _E_ : the exponentiation operation in G, _H_ G: the hash calculation operation with G as the output space, V: the Diffie-Hellman tuple check operation in the GDH group, _P_ : the pairing operation, _|pk|_ : the size of a public key _pk_ , _|sk|_ : the size of a secret key _sk_ , _|h|_ : the size of a chameleon hash value _h_ , _|r|_ : the size of a randomness _r_ , _|_ G _|_ : the element length in G, _|_ Z _p|_ : the element length in Z _p._ 

For the storage cost aspect, we take the element length in G (i.e. _|_ G _|_ ) and the element length in Z _p_ (i.e. _|_ Z _p|_ ) into consideration. 

For the KeyGen algorithm, DCH and improved DCH basically have the same efficiency. For the Hash algorithm, improved DCH is superior to DCH, which costs 1 less E. For the Verify algorithm, provided that the GDH group is implemented with pairing, V is equal to 2 _P_ . In this situation, improved DCH is also prior to DCH with costing 2 less _E_ . For the Collision algorithm, due to the difference between the chameleon hash value’s structures, improved DCH costs approximately 1 more _H_ G (in regard to computational overhead, _H_ G _≫ E_ ) than DCH does. 

In the meantime, for the sizes of a public key, a secret key and a chameleon hash value, improved DCH costs the same bit lengths with DCH. For the size of a randomness, improved DCH requires _|_ G _|_ less bit lengths than DCH does, since the randomness of improved DCH consists of merely one term (i.e. _y_<sup>_ξ_</sup> ). In summary, although improved DCH enhances the security in comparison with DCH, it still has efficiency comparable to DCH. 

## _B. Experimental Analysis_ 

We implement DCH [8] and improved DCH in Pairing Based Cryptography Library (PBC) (version 0.5.14) [37] and and C++ 17. We employ the default Type A, Type E and Type F pairings from PBC, where the Type A pairings are constructed on the elliptic curve _y_<sup>2</sup> = _x_<sup>3</sup> + _x_ over the field F _q_ ( _|q|_ = 512 bits and the bit length of order _r_ is 160 bits), the Type E pairings<sup>2</sup> are constructed on elliptic curve _y_<sup>2</sup> = _x_<sup>3</sup> + _ax_ + _b_ over the field F _q_ ( _|q|_ = 1024 bits and the bit length of prime _r_ is 160 bits), and the Type F pairings are constructed on the elliptic curve _y_<sup>2</sup> = _x_<sup>3</sup> + _b_ over the field F _q_ (the bit length of order _r_ is 

> 2This type of pairings is constructed using the complex multiplication method. 

TABLE II 

COMPARISON BETWEEN DCH AND IMPROVED DCH ON EXECUTION TIME OF VARIOUS ALGORITHMS BASED ON DIFFERENT TYPES OF PAIRINGS 

|Pairing|Scheme|KeyGen|Hash|Verify|Collision|
|---|---|---|---|---|---|
|TpeA|DCH [8]|19.48|3.52|3.4|2.66|
|y|Improved DCH|19.11|3.49|2.14|3.45|
|TeE|DCH [8]|41.28|10.47|11.93|9.19|
|yp|Improved DCH|41.18|10.35|9.22|14.32|
|TypeF|DCH [8]|37.19|0.64|14.14|0.44|
||Improved DCH|37.18|0.46|13.72|0.23|



The unit of execution time for each algorithm is millisecond (ms). 

160 bits). Subsequently, numerous experiments are carried out on a desktop PC with Intel Core(TM) i5-13600KF (3.5GHz * 14) and 4GB RAM<sup>3</sup> running Ubuntu (22.04.3 LTS) in WSL<sup>4</sup> . Besides, we sample 1000 times and take the average execution time for each experiment. 

Table II displays the execution time of all algorithms in DCH and improved DCH for one participant based on different types of pairings, where the total number of participants is set to 5. For the KeyGen algorithm, improved DCH nearly has the same execution time as DCH, regardless of the underlying pairing varying. It has the best performance on the Type A pairings, spending about 19.1 ms, and the worst performance on the Type E pairings, costing approximately 41.2 ms. For the Hash algorithm, improved DCH merely has a very slight advantage over DCH on the Type A and Type E pairings. But on the Type F pairings, the advantage is obvious, with reducing execution time by 28.13%. For the Verify algorithm, improved DCH achieves better performance than DCH in all types of pairings, where the gaps are 1.26 ms, 2.71 ms and 0.42 ms on the Type A, Type E and Type F pairings, respectively. In contrast, for the Collision algorithm, DCH is more efficient than improved DCH on the Type A and Type E pairings, costing 0.79 ms and 5.13 ms less respectively. Nonetheless, on the Type F pairings, improved DCH spends 0.21 ms less. The reason is that in this type of pairings, _H_ G is relatively efficient, thus not dominating the execution time of algorithm. 

Considering that both of the KeyGen and Collision algorithms are affected by the number _t_ of participants, we further evaluate the relationship between the execution time and _t_ through several experiments, where the results are shown in Fig. 2. Fig 2(a) and Fig 2(c) display the changing of KeyGen’s execution time in DCH and improved DCH along with _t_ varying from 5 to 45 with 4 as the step size, respectively. Apparently, regardless in Fig. 2(a) or Fig. 2(c), the execution time increases quadratically with the growth of _t_ , reaching around 1280ms, 2770ms, 1420ms on the Type A, Type E and Type F pairings when _t_ = 45. Fig. 2(b) and Fig. 2(d) show the changing of Collision’s execution time in DCH and improved 

> 3Note that, the total memory size of PC is 32GB, but the memory size allocated by WSL for running Linux is 4GB. 

> 4WSL is the abbreviation of Windows Subsystem for Linux, which allows a Linux environment to run on the Windows machine directly without a separate virtual machine. 


LI et al.: REDACTABLE BLOCKCHAIN FROM DECENTRALIZED CHAMELEON HASH FUNCTIONS, REVISITED 

1919 



<!-- Start of picture text -->
Z|E2000, ————— TyeeTFType<br>2<br>EE 2500-<br>2.<br>B i000<br>5<br>2 0<br>° SIPVABA a TAS<br>Number of participants<br><!-- End of picture text -->



<!-- Start of picture text -->
il —— Tea<br>BiaEM a— Teeter<br>2<br>EyEr<br>2<br>2,<br>Ss<br>é<br>2<br>————593i<br>Numberaof participants9 a3 a7 a aS<br><!-- End of picture text -->



<!-- Start of picture text -->
(a) KeyGen of DCH (b) Collision of DCH<br>—— Typed ni] — Typea<br>E 2000] q2 — —— TF Type EOGis —— terTee<br>= 33) ——<br>E 1500 Ew<br>- i<br>Provo PB<br>€ Es<br>2 300 2<br>@ < ,| —_______—.<br>° ea<br>SIPVABH a TAS TTApAsa<br>Number of participants Number of participantsay as<br>(c) KeyGen of improved DCH (d) Collision of improved DCH<br><!-- End of picture text -->

Fig. 2. Execution time analysis on the KeyGen and Collision algorithms of DCH and improved DCH under different numbers of participants based on different types of pairings. 

DCH along with _t_ increasing from 5 to 45 with 4 as the step size, respectively. By contrast, the execution time in Fig. 2(b) and Fig. 2(d) is insensitive to the growth of _l_ . Specifically, in Fig. 2(b), the gaps between the maximum and minimum execution time are only 0.15 ms, 0.45 ms and 0.08 ms on the Type A, Type E and Type F pairings. And in Fig. 2(d), the gaps in the same condition are merely 0.18 ms, 0.6 ms and 0.08 ms on the corresponding pairings. 

In a nutshell, the result of the above experimental analysis on DCH and improved DCH is basically consistent with that of theoretical analysis in Section VI-A, demonstrating that improved DCH is comparably efficient as DCH. 

## VII. CONCLUSION 

In this work, we identified a security flaw in Jia et al.’s redactable blockchain solution [8] and brought forward a concrete attack on it. To build a secure redactable blockchain, we firstly presented a novel chameleon hash function scheme with balancing the security and performance as the underlying building block. Then based on the basic scheme, we proposed an improved DCH scheme that achieves a stronger security than Jia et al.’s DCH does [8], where the redactable blockchain from it can resist the attack we brought forward. Subsequently, we provided security analyses for both of our schemes. Finally, we conducted the theoretical analysis and experimental evaluation for DCH [8] and improved DCH. Both results reveal that improved DCH offers efficiency comparable to DCH [8]. 

## ACKNOWLEDGMENT 

We appreciate the anonymous reviewers for their constructive suggestions. 

## REFERENCES 

- [1] G. Ateniese, B. Magri, D. Venturi, and E. R. Andrade, “Redactable blockchain - or - rewriting history in bitcoin and friends,” in _Proc. IEEE Eur. Symp. Secur. Privacy (EuroS&P),_ Paris, France. Piscataway, NJ, USA: IEEE Press, Apr. 2017, pp. 111–126. 

- [2] D. Derler, K. Samelin, and D. Slamanig, “Bringing order to chaos: The case of collision-resistant chameleon-hashes,” in _Proc. 23rd IACR Int. Conf. Pract. Theory Public-Key Cryptography (PKC),_ Edinburgh, U.K. Cham, Switzerland: Springer, May 2020, pp. 462–492. 

- [3] Y. Li and S. Liu, “Tagged chameleon hash from lattices and application to redactable blockchain,” in _Proc. 27th IACR Int. Conf. Pract. Theory Public-Key Cryptography (PKC)_ , Sydney, NSW, Australia. Cham, Switzerland: Springer, Apr. 2024, pp. 288–320. 

- [4] D. Deuber, B. Magri, and S. A. K. Thyagarajan, “Redactable blockchain in the permissionless setting,” in _Proc. IEEE Symp. Secur. Privacy (SP),_ San Francisco, CA, USA. Piscataway, NJ, USA: IEEE Press, May 2019, pp. 124–138. 

- [5] K. Huang et al., “Building redactable consortium blockchain for industrial Internet-of-Things,” _IEEE Trans. Ind. Inform._ , vol. 15, no. 6, pp. 3670–3679, Jun. 2019. 

- [6] J. Zhang et al., “Serving at the edge: A redactable blockchain with fixed storage,” in _Proc. 17th Int. Conf. Web Inf. Syst. Appl. (WISA),_ Guangzhou, China. Cham, Switzerland: Springer, Sep. 2020, pp. 654–667. 

- [7] W. Gao, L. Chen, C. Rong, K. Liang, X. Zheng, and J. Yu, “Security analysis and improvement of a redactable consortium blockchain for industrial Internet-of-Things,” _Comput. J._ , vol. 65, no. 9, pp. 2430–2438, 2022. 

- [8] M. Jia et al., “Redactable blockchain from decentralized chameleon hash functions,” _IEEE Trans. Inf. Forensics Secur._ , vol. 17, pp. 2771–2783, 2022. 

- [9] T. L. Astrizi and R. Custódio, “Redacting blockchain without exposing chameleon hash collisions,” in _Proc. 21st Int. Conf. Cryptol. Netw. Secur. (CANS),_ Dubai, United Arab Emirates. Cham, Switzerland: Springer, Nov. 2022, pp. 339–358. 

- [10] K. Huang, X. Zhang, Y. Mu, F. Rezaeibagha, and X. Du, “Scalable and redactable blockchain with update and anonymity,” _Inf. Sci._ , vol. 546, pp. 25–41, 2021. 

- [11] Y. Jia, S. Sun, Y. Zhang, Z. Liu, and D. Gu, “Redactable blockchain supporting supervision and self-management,” in _Proc. ACM Asia Conf. Comput. Commun. Secur. (AsiaCCS),_ Virtual Event, Hong Kong. New York, NY, USA: ACM, Jun. 2021, pp. 844–858. 

- [12] S. Xu, J. Ning, J. Ma, X. Huang, and R. H. Deng, “K-time modifiable and epoch-based redactable blockchain,” _IEEE Trans. Inf. Forensics Secur._ , vol. 16, pp. 4507–4520, 2021. 

- [13] D. Derler, K. Samelin, D. Slamanig, and C. Striecks, “Fine-grained and controlled rewriting in blockchains: Chameleon-hashing gone attributebased,” in _Proc. 26th Annu. Netw. Distrib. Syst. Secur. Symp. (NDSS),_ San Diego, California, USA. Rosten, VA, USA: The Internet Society, Feb. 2019. 

- [14] Y. Tian, N. Li, Y. Li, P. Szalachowski, and J. Zhou, “Policy-based chameleon hash for blockchain rewriting with black-box accountability,” in _Proc. Annu. Comput. Secur. Appl. Conf. (ACSAC),_ Virtual Event/Austin, TX, USA. New York, NY, USA: ACM, Dec. 2020, pp. 813–828. 

- [15] S. Xu, X. Huang, J. Yuan, Y. Li, and R. H. Deng, “Accountable and fine-grained controllable rewriting in blockchains,” _IEEE Trans. Inf. Forensics Secur._ , vol. 18, pp. 101–116, 2023. 

- [16] S. Xu, J. Ning, J. Ma, G. Xu, J. Yuan, and R. H. Deng, “Revocable policy-based chameleon hash,” in _Proc. 26th Eur. Symp. Res. Comput. Secur. (ESORICS),_ Darmstadt, Germany. Cham, Switzerland: Springer, Oct. 2021, pp. 327–347. 

- [17] Y. Tian, A. Miyaji, K. Matsubara, H. Cui, and N. Li, “Revocable policybased chameleon hash for blockchain rewriting,” _Comput. J._ , vol. 66, no. 10, pp. 2365–2378, 2023. 

- [18] G. Panwar, R. Vishwanathan, and S. Misra, “Retrace: Revocable and traceable blockchain rewrites using attribute-based cryptosystems,” in _Proc. 26th ACM Symp. Access Control Models Technol. (SACMAT),_ Virtual Event, Spain. New York, NY, USA: ACM, Jun. 2021, pp. 103– 114. 

- [19] L. Guo, Q. Wang, and W.-C. Yau, “Online/offline rewritable blockchain with auditable outsourced computation,” _IEEE Trans. Cloud Comput._ , vol. 11, no. 1, pp. 499–514, Jan./Mar. 2023. 


IEEE TRANSACTIONS ON COMPUTERS, VOL. 74, NO. 6, JUNE 2025 

1920 

- [20] J. Shen, X. Chen, Z. Liu, and W. Susilo, “Verifiable and redactable blockchains with fully editing operations,” _IEEE Trans. Inf. Forensics Secur._ , vol. 18, pp. 3787–3802, 2023. 

- [21] J. Li, H. Ma, J. Wang, Z. Song, W. Xu, and R. Zhang, “Wolverine: A scalable and transaction-consistent redactable permissionless blockchain,” _IEEE Trans. Inf. Forensics Secur._ , vol. 18, pp. 1653–1666, 2023. 

- [22] W. Dai et al., “PRBFPT: A practical redactable blockchain framework with a public trapdoor,” _IEEE Trans. Inf. Forensics Secur._ , vol. 19, pp. 2425–2437, 2024. 

- [23] M. Florian, S. A. Henningsen, S. Beaucamp, and B. Scheuermann, “Erasing data from blockchain nodes,” in _Proc. IEEE Eur. Symp. Secur. Privacy Workshops (EuroS & P Workshops),_ Stockholm, Sweden. Piscataway, NJ, USA: IEEE Press, Jun. 2019, pp. 367–376. 

- [24] C. K. Pyoung and S. J. Baek, “Blockchain of finite-lifetime blocks with applications to edge-based IoT,” _IEEE Internet Things J._ , vol. 7, no. 3, pp. 2102–2116, Mar. 2020. 

- [25] R. Matzutt, B. Kalde, J. Pennekamp, A. Drichel, M. Henze, and K. Wehrle, “How to securely prune bitcoin’s blockchain,” in _Proc. IFIP Netw. Conf. (Netw.),_ Paris, France. Piscataway, NJ, USA: IEEE Press, Jun. 2020, pp. 298–306. 

- [36] K. Y. Chan, L. Chen, Y. Tian, and T. H. Yuen, “Reconstructing chameleon hash: Full security and the multi-party setting,” in _Proc. 19th ACM Asia Conf. Comput. Commun. Secur. (ASIA CCS),_ Singapore. New York, NY, USA: ACM, Jul. 2024, pp. 1076–1091. 

- [37] B. Lynn. The pairing-based crytography library. Accessed: Aug. 7, 2024. [Online]. Available: http://crypto.stanford.edu/pbc/ 



**Cong Li** received the Ph.D. degree from Peking University, Beijing, China, in 2022. Previously, he worked as a Postdoctoral Fellow with the School of Computer Science, Peking University, Beijing, China. Currently, he is an Assistant Professor with the School of Software and Microelectronics, Peking University. His research interests include applied cryptography, blockchain, cloud security, and privacy-preserving computing. 

- [26] X. Wu, X. Du, Q. Yang, N. Wang, and W. Wang, “Redactable consortium blockchain based on verifiable distributed chameleon hash functions,” _J. Parallel Distrib. Comput._ , vol. 183, 2024, Art. no. 104777. 

- [27] Z. Zhang, T. Li, Z. Wang, and J. Liu, “Redactable transactions in consortium blockchain: Controlled by multi-authority CP-ABE,” in _Proc. 26th Australas. Conf. Inf. Secur. Privacy (ACISP),_ Virtual Event. Cham, Switzerland: Springer, Dec. 2021, pp. 408–429. 

- [28] Y. Rouselakis and B. Waters, “Efficient statically-secure large-universe multi-authority attribute-based encryption,” in _Proc. 19th Int. Conf. Financial Cryptogr. Data Secur. (FC),_ San Juan, Puerto Rico. Berlin, Heidelberg, Germany: Springer, Jan. 2015, pp. 315–332. 

- [29] J. Camenisch, D. Derler, S. Krenn, H. C. Pöhls, K. Samelin, and D. Slamanig, “Chameleon-hashes with ephemeral trapdoors - and applications to invisible sanitizable signatures,” in _Proc. 20th IACR Int. Conf. Pract. Theory Public-Key Cryptogr. (PKC),_ Amsterdam, The Netherlands. Berlin, Heidelberg, Germany: Springer, Mar. 2017, pp. 152–182. 

- [30] J. Ma, S. Xu, J. Ning, X. Huang, and R. H. Deng, “Redactable blockchain in decentralized setting,” _IEEE Trans. Inf. Forensics Secur._ , vol. 17, pp. 1227–1242, 2022. 

- [31] D. Boneh, B. Lynn, and H. Shacham, “Short signatures from the weil pairing,” _J. Cryptol._ , vol. 17, no. 4, pp. 297–319, 2004. 

- [32] D. Zhang, J. Le, X. Lei, T. Xiang, and X. Liao, “Secure redactable blockchain with dynamic support,” _IEEE Trans. Dependable Secur. Comput._ , vol. 21, no. 2, pp. 717–731, Mar./Apr. 2024. 

- [33] A. B. Lewko and B. Waters, “Decentralizing attribute-based encryption,” in _Proc. 30th Annu. Int. Conf. Theory Appl. Cryptogr. Techn. (EUROCRYPT),_ Tallinn, Estonia. Berlin, Heidelberg, Germany: Springer, May 2011, pp. 568–588. 

- [34] X. Chen, F. Zhang, and K. Kim, “Chameleon hashing without key exposure,” in _Proc. 7th Int. Conf. Inf. Secur. (ISC),_ Palo Alto, CA, USA. Berlin, Heidelberg, Germany: Springer, Sep. 2004, pp. 87–98. 

- [35] X. Chen, F. Zhang, H. Tian, B. Wei, and K. Kim, “Discrete logarithm based chameleon hashing and signatures without key exposure,” _Comput. Electr. Eng._ , vol. 37, no. 4, pp. 614–623, 2011. 

**Qingni Shen** (Senior Member, IEEE) received the Ph.D. degree from the Institute of Software Chinese Academy of Sciences, Beijing, China, in 2006. Currently, she is a Professor with the School of Software and Microelectronics, Peking University, Beijing, China. Her research interests include operating system and virtualization security, privacy preserving in cloud and big data, trusted computing. She is a Senior Member of ACM and CCF Member. She is now serving for many international conferences, including TrustCom, SecureComm and ever as the Chair of Publicity Committee or the member of Program Committee of ICICS in 2017, 2015, 2013, 2011, 2009, and 2007. 



**Zhonghai Wu** received the Ph.D. degree from Zhejiang University, Hangzhou, China, in 1997. Previously, he worked as a Postdoctoral and Senior Research Fellow with the Institute of Computer Science and Technology, Peking University, Beijing, China. He has been involved both in research and application development of distributed system and multimedia applications. Currently, he is the Executive President of the School of Software and Microelectronics, Peking University, Beijing, China. His research interests include context-aware ser- 

vices, embedded software and system, cloud services and security, and open innovation. 


