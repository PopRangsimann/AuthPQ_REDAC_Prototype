// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title BatchRegistry — the on-chain part of AuthPQ-REDAC (implementation plan §2.1).
/// @notice The EVM cannot verify ML-DSA, SHA3-256 (FIPS 202) or PQCH shares. Those checks run in
/// each validator's verification sidecar; finalize and expire are accepted only with ECDSA
/// attestations from a quorum of sidecars (decision D6). Large values (keys, CH_b, r_b, shares)
/// are carried in calldata and events; the contract stores their keccak-256 hashes.
contract BatchRegistry {
    // ---------------------------------------------------------------- configuration

    address public immutable admin; // consortium account (Phase 1 registrations)
    uint64 public immutable lockTimeout; // seconds (Phase 4 Step 4)
    uint256 public immutable attestQuorum; // sidecar attestations required
    mapping(address => bool) public isAttestor;

    // ---------------------------------------------------------------- registries

    mapping(bytes32 => bytes32) public keyHash; // keccak(id) => keccak(ML-DSA public key)
    mapping(bytes32 => bytes32) public policyCommit; // keccak(pid, pv) => CP
    mapping(bytes32 => uint256) public revokedAt; // keccak(id) => block number (0 = not revoked)

    uint64 public epoch; // current epoch e (0 = none yet)
    uint32 public threshold; // t of the current epoch
    bytes32 public pkHash; // keccak(pk_CH)
    address[] private members; // members[k-1] is member k
    mapping(address => uint32) public memberIndex; // current epoch: address => k, 0 = not a member

    // ---------------------------------------------------------------- batches and locks

    struct Batch {
        bytes32 mr; // MR_b
        bytes32 chHash; // keccak(CH_b)
        bytes32 rHash; // keccak(r_b)
        uint64 v; // v_b
        uint64 e; // epoch of the last write
        bool exists;
    }

    struct Lock {
        uint64 v;
        bytes32 ct; // C^T
        bytes32 mrNew; // MR_b' (sidecars need it to compute M_b')
        address holder;
        uint64 expiresAt;
        bool active;
    }

    mapping(uint64 => Batch) public batches;
    mapping(uint64 => Lock) public locks;
    mapping(bytes32 => mapping(uint32 => bool)) private shareFrom; // lock id => member k => submitted
    // Locks taken on each batch so far. It enters the lock id, so a batch locked again for the
    // same (v, C^T) after an expiry starts with no shares recorded (otherwise every member's
    // share for the retry would be refused as a duplicate and the batch could never finalize).
    mapping(uint64 => uint64) private lockSeq;

    // ---------------------------------------------------------------- events

    event KeyRegistered(string id, bytes pk);
    event PolicyRegistered(string pid, uint64 pv, bytes32 cp);
    event Revoked(string id);
    event EpochRegistered(uint64 e, uint32 t, address[] members, bytes[] mldsaKeys, bytes32[] vdHashes, bytes32 pkHash);
    event Anchored(uint64 indexed b, bytes32 mr, bytes32 chHash, bytes32 rHash, uint64 e, bytes data);
    event Locked(uint64 indexed b, uint64 v, bytes32 ct, bytes32 mrNew, address holder, uint64 expiresAt);
    event ShareSubmitted(uint64 indexed b, bytes32 indexed ct, uint32 k, bytes partialShare, bytes tau);
    event Finalized(uint64 indexed b, uint64 vNew, bytes32 ct, bytes32 mrNew, bytes32 rHash, bytes data);
    event Expired(uint64 indexed b, uint64 v, bytes32 ct);
    event Updated(uint64 indexed b, uint64 vNew, bool perTx, bytes32 mrNew, bytes32 rHash, bytes data);

    // ---------------------------------------------------------------- errors

    error NotAdmin();
    error Exists();
    error Unknown();
    error BadEpoch();
    error NotMember();
    error VersionMismatch();
    error LockActive();
    error NoLock();
    error Duplicate();
    error NotExpired();
    error Quorum();

    constructor(address[] memory attestors, uint256 quorum, uint64 lockTimeoutSeconds) {
        if (quorum == 0 || quorum > attestors.length) revert Quorum();
        for (uint256 i = 0; i < attestors.length; i++) {
            if (isAttestor[attestors[i]]) revert Duplicate();
            isAttestor[attestors[i]] = true;
        }
        admin = msg.sender;
        attestQuorum = quorum;
        lockTimeout = lockTimeoutSeconds;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    // ---------------------------------------------------------------- Phase 1

    function registerKey(string calldata id, bytes calldata pk) external onlyAdmin {
        bytes32 k = keccak256(bytes(id));
        if (keyHash[k] != bytes32(0)) revert Exists();
        keyHash[k] = keccak256(pk);
        emit KeyRegistered(id, pk);
    }

    function registerPolicy(string calldata pid, uint64 pv, bytes32 cp) external onlyAdmin {
        bytes32 k = keccak256(abi.encode(pid, pv));
        if (policyCommit[k] != bytes32(0)) revert Exists();
        policyCommit[k] = cp;
        emit PolicyRegistered(pid, pv, cp);
    }

    function revoke(string calldata id) external onlyAdmin {
        bytes32 k = keccak256(bytes(id));
        if (revokedAt[k] != 0) revert Exists();
        revokedAt[k] = block.number;
        emit Revoked(id);
    }

    /// Epoch e with threshold t. mldsaKeys[k-1] is member k's ML-DSA key (BAC and τ checks);
    /// vdHashes[k-1] the hash of its PQCH share-verification data, served by the dealer's output.
    function registerEpoch(
        uint64 e,
        uint32 t,
        address[] calldata newMembers,
        bytes[] calldata mldsaKeys,
        bytes32[] calldata vdHashes,
        bytes32 pk
    ) external onlyAdmin {
        uint256 n = newMembers.length;
        if (e <= epoch || t == 0 || t > n || mldsaKeys.length != n || vdHashes.length != n) revert BadEpoch();
        if (epoch != 0 && pk != pkHash) revert BadEpoch(); // pk_CH is unchanged by resharing
        for (uint256 i = 0; i < members.length; i++) {
            memberIndex[members[i]] = 0;
        }
        delete members;
        for (uint256 i = 0; i < n; i++) {
            if (memberIndex[newMembers[i]] != 0) revert Duplicate();
            members.push(newMembers[i]);
            memberIndex[newMembers[i]] = uint32(i + 1);
        }
        epoch = e;
        threshold = t;
        pkHash = pk;
        emit EpochRegistered(e, t, newMembers, mldsaKeys, vdHashes, pk);
    }

    /// Anchors S_b with v_b = 0. data carries CH_b, r_b⁰ and the batch's transaction records.
    function anchor(uint64 b, bytes32 mr, bytes32 chHash, bytes32 rHash, bytes calldata data) external onlyAdmin {
        if (batches[b].exists) revert Exists();
        if (epoch == 0) revert BadEpoch();
        batches[b] = Batch(mr, chHash, rHash, 0, epoch, true);
        emit Anchored(b, mr, chHash, rHash, epoch, data);
    }

    // ---------------------------------------------------------------- Phase 4 Step 4

    function lock(uint64 b, uint64 v, bytes32 ct, bytes32 mrNew) external {
        if (memberIndex[msg.sender] == 0) revert NotMember();
        Batch storage bt = batches[b];
        if (!bt.exists) revert Unknown();
        if (bt.v != v) revert VersionMismatch();
        if (locks[b].active) revert LockActive();
        uint64 exp = uint64(block.timestamp) + lockTimeout;
        lockSeq[b] += 1;
        locks[b] = Lock(v, ct, mrNew, msg.sender, exp, true);
        emit Locked(b, v, ct, mrNew, msg.sender, exp);
    }

    function lockId(uint64 b, Lock storage l) private view returns (bytes32) {
        return keccak256(abi.encode(b, l.v, l.ct, lockSeq[b]));
    }

    /// One share per current member for the locked C^T. τ and the share are verified by the
    /// sidecars, which count only valid shares.
    function submitShare(uint64 b, bytes32 ct, bytes calldata partialShare, bytes calldata tau) external {
        uint32 k = memberIndex[msg.sender];
        if (k == 0) revert NotMember();
        Lock storage l = locks[b];
        if (!l.active || l.ct != ct) revert NoLock();
        bytes32 id = lockId(b, l);
        if (shareFrom[id][k]) revert Duplicate();
        shareFrom[id][k] = true;
        emit ShareSubmitted(b, ct, k, partialShare, tau);
    }

    /// Anyone may finalize with a quorum of sidecar attestations over the transition.
    /// data carries the change tuples and r_b'.
    function finalize(
        uint64 b,
        uint64 v,
        bytes32 ct,
        bytes32 mrNew,
        bytes32 rHash,
        bytes calldata data,
        bytes[] calldata attestations
    ) external {
        Lock storage l = locks[b];
        Batch storage bt = batches[b];
        if (!l.active || l.v != v || l.ct != ct || l.mrNew != mrNew) revert NoLock();
        if (bt.v != v) revert VersionMismatch();
        bytes32 digest = keccak256(
            abi.encode("AuthPQ-REDAC/finalize", block.chainid, address(this), b, v, ct, mrNew, rHash, keccak256(data))
        );
        requireQuorum(digest, attestations);
        bt.mr = mrNew;
        bt.rHash = rHash;
        bt.v = v + 1;
        bt.e = epoch;
        delete locks[b];
        emit Finalized(b, v + 1, ct, mrNew, rHash, data);
    }

    /// Releases a lock after its timeout, with a quorum of attestations that fewer than t valid
    /// shares were recorded.
    function expire(uint64 b, bytes[] calldata attestations) external {
        Lock storage l = locks[b];
        if (!l.active) revert NoLock();
        if (block.timestamp < l.expiresAt) revert NotExpired();
        bytes32 digest = keccak256(abi.encode("AuthPQ-REDAC/expire", block.chainid, address(this), b, l.v, l.ct));
        requireQuorum(digest, attestations);
        emit Expired(b, l.v, l.ct);
        delete locks[b];
    }

    // ---------------------------------------------------------------- baselines

    /// The comparison schemes' redaction (docs/baselines.md, rule 6): one transaction per
    /// redaction, accepted with a quorum of sidecar attestations, without a lock or on-chain
    /// shares. Block-level (B-Li, Scheme [1]): the batch's version must be current, and S_b
    /// becomes (MR_b', r_b'). data carries the change tuple and r_b'.
    function updateBatch(
        uint64 b,
        uint64 v,
        bytes32 mrNew,
        bytes32 rHash,
        bytes calldata data,
        bytes[] calldata attestations
    ) external {
        Batch storage bt = batches[b];
        if (!bt.exists) revert Unknown();
        if (bt.v != v) revert VersionMismatch();
        if (locks[b].active) revert LockActive();
        bytes32 digest = keccak256(
            abi.encode("AuthPQ-REDAC/update-batch", block.chainid, address(this), b, v, mrNew, rHash, keccak256(data))
        );
        requireQuorum(digest, attestations);
        bt.mr = mrNew;
        bt.rHash = rHash;
        bt.v = v + 1;
        bt.e = epoch;
        emit Updated(b, v + 1, false, mrNew, rHash, data);
    }

    /// Per-transaction chameleon hash (B-Liu, Scheme [26]; B-Xue, Scheme [32]): the Merkle leaf
    /// is the transaction's chameleon hash, which a redaction keeps, so MR_b and r_b do not
    /// change; data carries the change tuple and the transaction's new randomness. There is no
    /// version check, because redactions of different transactions do not conflict, and no
    /// replay protection (docs/baselines.md, B-Liu and B-Xue: the cheaper option).
    function updateTx(uint64 b, bytes calldata data, bytes[] calldata attestations) external {
        Batch storage bt = batches[b];
        if (!bt.exists) revert Unknown();
        bytes32 digest = keccak256(abi.encode("AuthPQ-REDAC/update-tx", block.chainid, address(this), b, keccak256(data)));
        requireQuorum(digest, attestations);
        bt.v += 1;
        emit Updated(b, bt.v, true, bt.mr, bt.rHash, data);
    }

    // ---------------------------------------------------------------- views

    function memberList() external view returns (address[] memory) {
        return members;
    }

    function shareSubmitted(uint64 b, uint32 k) external view returns (bool) {
        Lock storage l = locks[b];
        return l.active && shareFrom[lockId(b, l)][k];
    }

    // ---------------------------------------------------------------- attestations

    // secp256k1 group order / 2: signatures with a larger s are rejected (malleability).
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    function requireQuorum(bytes32 digest, bytes[] calldata sigs) private view {
        address[] memory seen = new address[](sigs.length);
        uint256 count = 0;
        for (uint256 i = 0; i < sigs.length; i++) {
            address a = recover(digest, sigs[i]);
            if (a == address(0) || !isAttestor[a]) continue;
            bool dup = false;
            for (uint256 j = 0; j < count; j++) {
                if (seen[j] == a) dup = true;
            }
            if (!dup) seen[count++] = a;
        }
        if (count < attestQuorum) revert Quorum();
    }

    function recover(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        if (uint256(s) > HALF_N || (v != 27 && v != 28)) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
