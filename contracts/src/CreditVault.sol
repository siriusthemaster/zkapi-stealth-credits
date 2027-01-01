// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Minimal ERC-20 surface the vault uses.
interface IERC20Minimal {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// @title CreditVault
/// @author Sirius (@siriusthemaster)
/// @notice Prepaid API credit vault. A client pays a fixed denomination, in ETH or in one ERC-20
/// test asset, together with an ERC-8441 announcement for a one-time stealth address of its own
/// meta-address. The vault appends the hidden credit commitment to a per-denomination Merkle tree.
/// Credits are usage units for one provider; the vault creates no transferable asset.
///
/// Spends are proven off-chain to the provider with a hash-based STARK (see circuits/ and
/// docs/PROOF-SYSTEM.md). The vault does not verify STARK proofs. It enforces:
/// - fixed denominations and exact payment;
/// - unique commitments, unique credit nullifiers (settlement) and unique exit nullifiers;
/// - credit conservation: settled + refunded credits never exceed issued credits;
/// - exits only with a provider-signed EIP-712 voucher bound to this chain and this vault.
contract CreditVault {
    /// @notice Modulus of the 128-bit STARK field. Commitments and nullifiers pack two elements.
    uint256 public constant FIELD_MODULUS = 340282366920938463463374557953744961537;
    uint256 public constant DEPTH = 20;
    uint256 public constant SCHEME_ID = 3;
    uint256 public constant ANNOUNCED_KEY_LENGTH = 1121;
    uint256 public constant DENOMINATIONS = 3;
    bytes32 public constant DOMAIN_LABEL_HASH = keccak256("zkapi-credit-vault/domain/v1");
    bytes32 public constant EXIT_TYPEHASH = keccak256(
        "Exit(uint8 denomination,bytes32 exitNullifier,uint32 refundCredits,address recipient,uint256 deadline)"
    );
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("zkapi CreditVault");
    bytes32 internal constant VERSION_HASH = keccak256("1");
    /// @dev zeros(0..19) concatenated, 32 bytes each.
    bytes internal constant ZERO_TABLE =
        hex"0000000000000000000000000000000000000000000000000000000000000000ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5b4c11951957c6f8f642c4af61cd6b24640fec6dc7fc607ee8206a99e92410d3021ddb9a356815c3fac1026b6dec5df3124afbadb485c9ba5a3e3398a04b7ba85e58769b32a1beaf1ea27375a44095a0d1fb664ce2dd358e7fcbfb78c26a193440eb01ebfc9ed27500cd4dfc979272d1f0913cc9f66540d7e8005811109e1cf2d887c22bd8750d34016ac3c66b5ff102dacdd73f6b014e710b51e8022af9a1968ffd70157e48063fc33c97a050f7f640233bf646cc98d9524c6b92bcf3ab56f839867cc5f7f196b93bae1e27e6320742445d290f2263827498b54fec539f756afcefad4e508c098b9a7e1d8feb19955fb02ba9675585078710969d3440f5054e0f9dc3e7fe016e050eff260334f18a5d4fe391d82092319f5964f2e2eb7c1c3a5f8b13a49e282f609c317a833fb8d976d11517c571d1221a265d25af778ecf8923490c6ceeb450aecdc82e28293031d10c7d73bf85e57bf041a97360aa2c5d99cc1df82d9c4b87413eae2ef048f94b4d3554cea73d92b0f7af96e0271c691e2bb5c67add7c6caf302256adedf7ab114da0acfe870d449a3a489f781d659e8beccda7bce9f4e8618b6bd2f4132ce798cdc7a60e7e1460a7299e3c6342a579626d22733e50f526ec2fa19a22b31e8ed50f23cd1fdf94c9154ed3a7609a2f1ff981fe1d3b5c807b281e4683cc6d6315cf95b9ade8641defcb32372f1c126e398ef7a5a2dce0a8a7f68bb74560f8f71837c2c2ebbcbf7fffb42ae1896f13f7c7479a0b46a28b6f55540f89444f63de0378e3d121be09e06cc9ded1c20e65876d36aa0";
    uint256 internal constant HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    /// @notice address(0) for ETH, otherwise the ERC-20 test asset.
    address public immutable asset;
    /// @notice Provider key: signs exit vouchers and settles spent credits.
    address public immutable provider;
    /// @notice Asset units per credit.
    uint256 public immutable creditPrice;
    uint32 internal immutable credits0;
    uint32 internal immutable credits1;
    uint32 internal immutable credits2;

    struct Tree {
        uint32 size;
        bytes32 root;
        bytes32[20] filled;
    }

    struct Ledger {
        uint64 issued;
        uint64 settled;
        uint64 refunded;
    }

    Tree[3] internal trees;
    Ledger public ledger;
    mapping(bytes32 => bool) public commitmentUsed;
    mapping(bytes32 => bool) public creditNullifierUsed;
    mapping(bytes32 => bool) public exitNullifierUsed;
    uint256 internal locked = 1;

    /// @notice ERC-5564 Announcement, same signature and topic. `announcedKey` is `epk || ct`.
    event Announcement(
        uint256 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes announcedKey,
        bytes metadata
    );
    event CreditDeposited(uint8 indexed denomination, uint32 leafIndex, bytes32 commitment, bytes32 root);
    event SpendsSettled(uint256 count, uint256 amount);
    event CreditExited(bytes32 indexed exitNullifier, uint8 denomination, uint32 refundCredits, address recipient);

    error BadDenomination();
    error WrongAmount();
    error NonCanonical();
    error CommitmentExists();
    error BadAnnouncement();
    error TreeFull();
    error NotProvider();
    error NullifierUsed();
    error Conservation();
    error Expired();
    error BadRecipient();
    error RefundTooLarge();
    error BadSignature();
    error TransferFailed();
    error Reentrant();

    modifier nonReentrant() {
        if (locked != 1) revert Reentrant();
        locked = 2;
        _;
        locked = 1;
    }

    constructor(address asset_, address provider_, uint256 creditPrice_, uint32[3] memory credits_) {
        require(provider_ != address(0) && creditPrice_ != 0, "config");
        require(credits_[0] != 0 && credits_[0] < credits_[1] && credits_[1] < credits_[2], "denominations");
        require(credits_[2] <= 65536, "credits above the 16-bit range check");
        asset = asset_;
        provider = provider_;
        creditPrice = creditPrice_;
        credits0 = credits_[0];
        credits1 = credits_[1];
        credits2 = credits_[2];
    }

    // ------------------------------------------------------------------ views

    function credits(uint8 denomination) public view returns (uint32) {
        if (denomination == 0) return credits0;
        if (denomination == 1) return credits1;
        if (denomination == 2) return credits2;
        revert BadDenomination();
    }

    function amountOf(uint8 denomination) public view returns (uint256) {
        return uint256(credits(denomination)) * creditPrice;
    }

    /// @notice Field element that binds proofs to one chain and one vault.
    function domainOf(uint256 chainId, address vault) public pure returns (uint256) {
        return uint256(keccak256(abi.encode(DOMAIN_LABEL_HASH, chainId, vault))) % FIELD_MODULUS;
    }

    function domainElement() external view returns (uint256) {
        return domainOf(block.chainid, address(this));
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    function exitDigest(
        uint8 denomination,
        bytes32 exitNullifier,
        uint32 refundCredits,
        address recipient,
        uint256 deadline
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(EXIT_TYPEHASH, denomination, exitNullifier, refundCredits, recipient, deadline)
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function root(uint8 denomination) external view returns (bytes32) {
        credits(denomination);
        Tree storage t = trees[denomination];
        return t.size == 0 ? zeros(DEPTH) : t.root;
    }

    function size(uint8 denomination) external view returns (uint32) {
        credits(denomination);
        return trees[denomination].size;
    }

    function outstandingCredits() public view returns (uint256) {
        Ledger memory l = ledger;
        return uint256(l.issued) - l.settled - l.refunded;
    }

    /// @notice keccak zero subtree roots: zeros(0) = 0, zeros(i+1) = keccak(zeros(i), zeros(i)).
    function zeros(uint256 i) public pure returns (bytes32) {
        if (i == 0) return bytes32(0);
        if (i == 1) return 0xad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5;
        if (i == 2) return 0xb4c11951957c6f8f642c4af61cd6b24640fec6dc7fc607ee8206a99e92410d30;
        if (i == 3) return 0x21ddb9a356815c3fac1026b6dec5df3124afbadb485c9ba5a3e3398a04b7ba85;
        if (i == 4) return 0xe58769b32a1beaf1ea27375a44095a0d1fb664ce2dd358e7fcbfb78c26a19344;
        if (i == 5) return 0x0eb01ebfc9ed27500cd4dfc979272d1f0913cc9f66540d7e8005811109e1cf2d;
        if (i == 6) return 0x887c22bd8750d34016ac3c66b5ff102dacdd73f6b014e710b51e8022af9a1968;
        if (i == 7) return 0xffd70157e48063fc33c97a050f7f640233bf646cc98d9524c6b92bcf3ab56f83;
        if (i == 8) return 0x9867cc5f7f196b93bae1e27e6320742445d290f2263827498b54fec539f756af;
        if (i == 9) return 0xcefad4e508c098b9a7e1d8feb19955fb02ba9675585078710969d3440f5054e0;
        if (i == 10) return 0xf9dc3e7fe016e050eff260334f18a5d4fe391d82092319f5964f2e2eb7c1c3a5;
        if (i == 11) return 0xf8b13a49e282f609c317a833fb8d976d11517c571d1221a265d25af778ecf892;
        if (i == 12) return 0x3490c6ceeb450aecdc82e28293031d10c7d73bf85e57bf041a97360aa2c5d99c;
        if (i == 13) return 0xc1df82d9c4b87413eae2ef048f94b4d3554cea73d92b0f7af96e0271c691e2bb;
        if (i == 14) return 0x5c67add7c6caf302256adedf7ab114da0acfe870d449a3a489f781d659e8becc;
        if (i == 15) return 0xda7bce9f4e8618b6bd2f4132ce798cdc7a60e7e1460a7299e3c6342a579626d2;
        if (i == 16) return 0x2733e50f526ec2fa19a22b31e8ed50f23cd1fdf94c9154ed3a7609a2f1ff981f;
        if (i == 17) return 0xe1d3b5c807b281e4683cc6d6315cf95b9ade8641defcb32372f1c126e398ef7a;
        if (i == 18) return 0x5a2dce0a8a7f68bb74560f8f71837c2c2ebbcbf7fffb42ae1896f13f7c7479a0;
        if (i == 19) return 0xb46a28b6f55540f89444f63de0378e3d121be09e06cc9ded1c20e65876d36aa0;
        if (i == 20) return 0xc65e9645644786b620e2dd2ad648ddfcbf4a7e5b1a3a4ecfe7f64667a3f0b7e2;
        revert("depth");
    }

    // ------------------------------------------------------------------ deposit

    /// @notice Pays one denomination and records `commitment`. `metadata[0]` is the ERC-8441 view
    /// tag; the rest of `metadata` is free and unauthenticated, as in ERC-5564.
    function deposit(
        uint8 denomination,
        bytes32 commitment,
        address stealthAddress,
        bytes calldata announcedKey,
        bytes calldata metadata
    ) external payable nonReentrant returns (uint32 leafIndex) {
        uint32 c = credits(denomination);
        uint256 amount = uint256(c) * creditPrice;
        _checkFieldPair(commitment);
        if (commitment == bytes32(0)) revert NonCanonical();
        if (commitmentUsed[commitment]) revert CommitmentExists();
        if (stealthAddress == address(0) || announcedKey.length != ANNOUNCED_KEY_LENGTH || metadata.length == 0) {
            revert BadAnnouncement();
        }
        if (asset == address(0)) {
            if (msg.value != amount) revert WrongAmount();
        } else {
            if (msg.value != 0) revert WrongAmount();
            uint256 before = IERC20Minimal(asset).balanceOf(address(this));
            _callOptionalBool(asset, abi.encodeCall(IERC20Minimal.transferFrom, (msg.sender, address(this), amount)));
            if (IERC20Minimal(asset).balanceOf(address(this)) - before != amount) revert WrongAmount();
        }
        commitmentUsed[commitment] = true;
        ledger.issued += c;
        bytes32 newRoot;
        (leafIndex, newRoot) = _insert(trees[denomination], commitment);
        emit CreditDeposited(denomination, leafIndex, commitment, newRoot);
        emit Announcement(SCHEME_ID, stealthAddress, msg.sender, announcedKey, metadata);
    }

    // ------------------------------------------------------------------ settlement

    /// @notice Provider claims payment for spent credits by publishing their credit nullifiers.
    /// Each nullifier is accepted once. The provider is trusted to publish only nullifiers it saw
    /// in valid spend proofs; the vault bounds the total by the credits issued.
    function recordSpends(bytes32[] calldata nullifiers) external nonReentrant {
        if (msg.sender != provider) revert NotProvider();
        uint256 n = nullifiers.length;
        for (uint256 i; i < n; ++i) {
            bytes32 x = nullifiers[i];
            _checkFieldPair(x);
            if (x == bytes32(0)) revert NonCanonical();
            if (creditNullifierUsed[x]) revert NullifierUsed();
            creditNullifierUsed[x] = true;
        }
        Ledger memory l = ledger;
        if (uint256(l.settled) + l.refunded + n > l.issued) revert Conservation();
        ledger.settled = l.settled + uint64(n);
        uint256 amount = n * creditPrice;
        emit SpendsSettled(n, amount);
        _pay(provider, amount);
    }

    // ------------------------------------------------------------------ exit

    /// @notice Withdraws the unused credit of one note. The provider learned the note's credit key
    /// from an exit proof, counted the used slots and signed the refund for this recipient.
    function exit(
        uint8 denomination,
        bytes32 exitNullifier,
        uint32 refundCredits,
        address recipient,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (block.timestamp > deadline) revert Expired();
        if (recipient == address(0)) revert BadRecipient();
        if (refundCredits > credits(denomination)) revert RefundTooLarge();
        if (exitNullifierUsed[exitNullifier]) revert NullifierUsed();
        if (uint256(s) > HALF_ORDER || (v != 27 && v != 28)) revert BadSignature();
        address signer = ecrecover(exitDigest(denomination, exitNullifier, refundCredits, recipient, deadline), v, r, s);
        if (signer == address(0) || signer != provider) revert BadSignature();
        Ledger memory l = ledger;
        if (uint256(l.settled) + l.refunded + refundCredits > l.issued) revert Conservation();
        exitNullifierUsed[exitNullifier] = true;
        ledger.refunded = l.refunded + refundCredits;
        emit CreditExited(exitNullifier, denomination, refundCredits, recipient);
        _pay(recipient, uint256(refundCredits) * creditPrice);
    }

    // ------------------------------------------------------------------ internal

    function _checkFieldPair(bytes32 x) internal pure {
        uint256 v = uint256(x);
        if ((v >> 128) >= FIELD_MODULUS || (v & type(uint128).max) >= FIELD_MODULUS) revert NonCanonical();
    }

    function _insert(Tree storage t, bytes32 leaf) internal returns (uint32 index, bytes32 cur) {
        index = t.size;
        if (index >= uint32(1 << DEPTH)) revert TreeFull();
        cur = leaf;
        uint256 idx = index;
        bytes memory zt = ZERO_TABLE;
        for (uint256 i; i < DEPTH; ++i) {
            if (idx & 1 == 0) {
                // A left node is read back only once its subtree is complete, i.e. when the low i
                // bits of the index are all ones. Skipping the other writes keeps the result
                // identical and saves up to 19 storage writes per deposit.
                uint256 mask = (uint256(1) << i) - 1;
                if (uint256(index) & mask == mask) t.filled[i] = cur;
                bytes32 z;
                assembly ("memory-safe") {
                    z := mload(add(zt, add(32, shl(5, i))))
                }
                cur = _hash(cur, z);
            } else {
                cur = _hash(t.filled[i], cur);
            }
            idx >>= 1;
        }
        t.root = cur;
        t.size = index + 1;
    }

    function _hash(bytes32 a, bytes32 b) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            mstore(0x00, a)
            mstore(0x20, b)
            h := keccak256(0x00, 0x40)
        }
    }

    function _pay(address to, uint256 amount) internal {
        if (amount == 0) return;
        if (asset == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _callOptionalBool(asset, abi.encodeCall(IERC20Minimal.transfer, (to, amount)));
        }
    }

    function _callOptionalBool(address target, bytes memory data) internal {
        if (target.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
