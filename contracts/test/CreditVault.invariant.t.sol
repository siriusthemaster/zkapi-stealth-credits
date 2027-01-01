// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Base} from "./Base.sol";
import {CreditVault} from "../src/CreditVault.sol";
import {TestAsset} from "../src/TestAsset.sol";

/// @notice Random sequences of deposits, settlements and exits, including replay and tamper
/// attempts that must revert.
/// @author Sirius (@siriusthemaster)
contract Handler is Base {
    uint256 internal constant PROVIDER_KEY = 0xA11CE; // disposable test key
    CreditVault public immutable vault;
    TestAsset public immutable testAsset; // zero for the ETH vault
    address public immutable provider;
    uint256 public immutable price;

    uint256 public ghostIssued;
    uint256 public ghostDepositedValue;
    uint256 public ghostPaidOut;
    uint256 public counter;
    bool public replayAccepted;
    bool public tamperAccepted;

    bytes32[] public nullifiers;
    bytes32[] public exitNullifiers;
    mapping(bytes32 => uint256) public timesAccepted;

    struct Voucher {
        uint8 d;
        bytes32 en;
        uint32 refund;
        address to;
        uint256 dl;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    Voucher[] internal vouchers;
    bytes internal announcedKey;

    constructor(CreditVault vault_, TestAsset asset_) {
        vault = vault_;
        testAsset = asset_;
        provider = vault_.provider();
        price = vault_.creditPrice();
        announcedKey = new bytes(1121);
        announcedKey[0] = 0x02;
    }

    function _fresh(uint256 salt) internal returns (bytes32) {
        counter++;
        uint256 mask = (uint256(type(uint120).max) << 128) | type(uint120).max;
        bytes32 x = bytes32(uint256(keccak256(abi.encode(salt, counter, address(this)))) & mask);
        return x == bytes32(0) ? bytes32(uint256(1)) : x;
    }

    function deposit(uint256 seed) external {
        uint8 d = uint8(seed % 3);
        uint256 amount = vault.amountOf(d);
        address payer = address(uint160(0x1000 + (seed % 7)));
        bytes32 c = _fresh(seed);
        if (address(testAsset) == address(0)) {
            vm.deal(payer, amount);
            vm.prank(payer);
            vault.deposit{value: amount}(d, c, payer, announcedKey, hex"2a");
        } else {
            testAsset.mint(payer, amount);
            vm.startPrank(payer);
            testAsset.approve(address(vault), amount);
            vault.deposit(d, c, payer, announcedKey, hex"2a");
            vm.stopPrank();
        }
        ghostIssued += vault.credits(d);
        ghostDepositedValue += amount;
    }

    function settle(uint256 seed, uint8 k) external {
        uint256 n = bound(k, 1, 12);
        if (n > vault.outstandingCredits()) return;
        bytes32[] memory batch = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            unchecked {
                batch[i] = _fresh(seed + i);
            }
        }
        vm.prank(provider);
        vault.recordSpends(batch);
        for (uint256 i; i < n; ++i) {
            nullifiers.push(batch[i]);
            timesAccepted[batch[i]]++;
        }
        ghostPaidOut += n * price;
    }

    function replaySettle(uint256 seed) external {
        if (nullifiers.length == 0) return;
        bytes32[] memory batch = new bytes32[](1);
        batch[0] = nullifiers[seed % nullifiers.length];
        vm.prank(provider);
        try vault.recordSpends(batch) {
            replayAccepted = true;
        } catch {}
    }

    function exitNote(uint256 seed, uint32 refund) external {
        uint8 d = uint8(seed % 3);
        uint256 cap = vault.credits(d);
        uint256 out = vault.outstandingCredits();
        if (out < cap) cap = out;
        uint32 r32 = uint32(bound(refund, 0, cap));
        Voucher memory w;
        w.d = d;
        w.en = _fresh(seed ^ 0xe);
        w.refund = r32;
        w.to = address(uint160(0x2000 + (seed % 5)));
        w.dl = block.timestamp + 1 days;
        (w.v, w.r, w.s) = vm.sign(PROVIDER_KEY, vault.exitDigest(d, w.en, r32, w.to, w.dl));
        vault.exit(d, w.en, r32, w.to, w.dl, w.v, w.r, w.s);
        vouchers.push(w);
        exitNullifiers.push(w.en);
        timesAccepted[w.en]++;
        ghostPaidOut += uint256(r32) * price;
    }

    function replayExit(uint256 seed) external {
        if (vouchers.length == 0) return;
        Voucher memory w = vouchers[seed % vouchers.length];
        try vault.exit(w.d, w.en, w.refund, w.to, w.dl, w.v, w.r, w.s) {
            replayAccepted = true;
        } catch {}
    }

    function tamperExit(uint256 seed, uint32 delta) external {
        uint8 d = uint8(seed % 3);
        bytes32 en = _fresh(seed ^ 0x7);
        address to = address(0x3000);
        uint256 dl = block.timestamp + 1 days;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PROVIDER_KEY, vault.exitDigest(d, en, 1, to, dl));
        uint32 changed = uint32(bound(delta, 2, vault.credits(d)));
        try vault.exit(d, en, changed, to, dl, v, r, s) {
            tamperAccepted = true;
        } catch {}
        // a stranger's signature over the honest amount
        (v, r, s) = vm.sign(0xB0B, vault.exitDigest(d, en, 1, to, dl));
        try vault.exit(d, en, 1, to, dl, v, r, s) {
            tamperAccepted = true;
        } catch {}
    }

    function nullifierCount() external view returns (uint256) {
        return nullifiers.length;
    }

    function exitCount() external view returns (uint256) {
        return exitNullifiers.length;
    }
}

abstract contract InvariantBase is Base {
    CreditVault internal vault;
    TestAsset internal testAsset;
    Handler internal handler;
    address[] internal targets;

    function targetContracts() public view returns (address[] memory) {
        return targets;
    }

    function _balance() internal view returns (uint256) {
        return address(testAsset) == address(0) ? address(vault).balance : testAsset.balanceOf(address(vault));
    }

    /// Credit conservation: every credit issued is outstanding, settled or refunded, and the
    /// vault holds exactly the value of the outstanding credits.
    function invariant_creditConservation() public view {
        (uint64 issued, uint64 settled, uint64 refunded) = vault.ledger();
        assertEq(issued, handler.ghostIssued(), "issued");
        assertTrue(uint256(settled) + refunded <= issued, "settled + refunded <= issued");
        assertEq(_balance(), vault.outstandingCredits() * vault.creditPrice(), "balance = outstanding value");
        assertEq(handler.ghostDepositedValue(), handler.ghostPaidOut() + _balance(), "value in = value out + held");
    }

    /// Unique nullifiers: each accepted settlement or exit nullifier was accepted exactly once,
    /// and every replay or tampered voucher reverted.
    function invariant_uniqueNullifiers() public view {
        (, uint64 settled,) = vault.ledger();
        uint256 n = handler.nullifierCount();
        assertEq(settled, n, "one settled credit per nullifier");
        for (uint256 i; i < n; ++i) {
            bytes32 x = handler.nullifiers(i);
            assertTrue(vault.creditNullifierUsed(x), "marked");
            assertEq(handler.timesAccepted(x), 1, "accepted once");
        }
        uint256 m = handler.exitCount();
        for (uint256 i; i < m; ++i) {
            bytes32 x = handler.exitNullifiers(i);
            assertTrue(vault.exitNullifierUsed(x), "exit marked");
            assertEq(handler.timesAccepted(x), 1, "exit accepted once");
        }
        assertTrue(!handler.replayAccepted(), "replay accepted");
        assertTrue(!handler.tamperAccepted(), "tampered voucher accepted");
    }
}

contract CreditVaultEthInvariantTest is InvariantBase {
    function setUp() public {
        vault = new CreditVault(address(0), vm.addr(0xA11CE), 1e14, [uint32(100), 1000, 10000]);
        handler = new Handler(vault, TestAsset(address(0)));
        targets.push(address(handler));
    }
}

contract CreditVaultAssetInvariantTest is InvariantBase {
    function setUp() public {
        testAsset = new TestAsset();
        vault = new CreditVault(address(testAsset), vm.addr(0xA11CE), 1e16, [uint32(100), 1000, 10000]);
        handler = new Handler(vault, testAsset);
        targets.push(address(handler));
    }
}
