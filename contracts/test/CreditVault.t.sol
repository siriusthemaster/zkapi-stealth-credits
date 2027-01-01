// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Base, Vm} from "./Base.sol";
import {CreditVault} from "../src/CreditVault.sol";
import {TestAsset} from "../src/TestAsset.sol";

/// @author Sirius (@siriusthemaster)
contract CreditVaultTest is Base {
    uint256 internal constant PROVIDER_KEY = 0xA11CE; // disposable test key
    uint256 internal constant OTHER_KEY = 0xB0B; // disposable test key
    uint256 internal constant PRICE = 1e14; // wei per credit
    uint256 internal constant ASSET_PRICE = 1e16; // asset units per credit

    CreditVault internal vault;
    CreditVault internal assetVault;
    TestAsset internal testAsset;
    address internal provider;

    bytes32[] internal commitments;
    bytes32[] internal roots;
    address[] internal stealthAddresses;
    uint256[] internal viewTags;
    bytes[] internal announcedKeys;
    string internal fixture;

    function setUp() public {
        provider = vm.addr(PROVIDER_KEY);
        vault = new CreditVault(address(0), provider, PRICE, [uint32(100), 1000, 10000]);
        testAsset = new TestAsset();
        assetVault = new CreditVault(address(testAsset), provider, ASSET_PRICE, [uint32(100), 1000, 10000]);
        fixture = vm.readFile("fixtures/vault-vectors.json");
        commitments = vm.parseJsonBytes32Array(fixture, ".commitments");
        roots = vm.parseJsonBytes32Array(fixture, ".roots");
        stealthAddresses = vm.parseJsonAddressArray(fixture, ".stealthAddresses");
        viewTags = vm.parseJsonUintArray(fixture, ".viewTags");
        for (uint256 i; i < commitments.length; ++i) {
            announcedKeys.push(vm.parseJsonBytes(fixture, string.concat(".announcedKeys[", _str(i), "]")));
        }
    }

    // ------------------------------------------------------------ helpers

    function _str(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0";
        bytes memory b;
        while (v != 0) {
            b = abi.encodePacked(bytes1(uint8(48 + v % 10)), b);
            v /= 10;
        }
        return string(b);
    }

    function _meta(uint256 i) internal view returns (bytes memory) {
        return abi.encodePacked(uint8(viewTags[i]), uint8(0));
    }

    /// Stealth payment: fund the note's one-time address, which then deposits.
    function _depositEth(uint256 i, uint8 denom) internal returns (uint32) {
        uint256 amount = vault.amountOf(denom);
        vm.deal(stealthAddresses[i], amount);
        vm.prank(stealthAddresses[i]);
        return vault.deposit{value: amount}(denom, commitments[i], stealthAddresses[i], announcedKeys[i], _meta(i));
    }

    function _sign(uint256 key, CreditVault v, uint8 d, bytes32 en, uint32 refund, address to, uint256 dl)
        internal
        view
        returns (uint8, bytes32, bytes32)
    {
        return vm.sign(key, v.exitDigest(d, en, refund, to, dl));
    }

    // ------------------------------------------------------------ parity with the Rust side

    function test_domainElementMatchesRust() public view {
        uint256 expected = uint256(vm.parseJsonBytes32(fixture, ".domain"));
        address fv = vm.parseJsonAddress(fixture, ".vault");
        assertEq(vault.domainOf(vm.parseJsonUint(fixture, ".chainId"), fv), expected, "domain");
        assertTrue(vault.domainOf(1, fv) != expected, "chain separates");
        assertTrue(vault.domainOf(31337, address(0xBEEF)) != expected, "vault separates");
    }

    function test_zeroHashes() public view {
        for (uint256 i; i < 20; ++i) {
            assertEq(vault.zeros(i + 1), keccak256(abi.encode(vault.zeros(i), vault.zeros(i))), "zero chain");
        }
        assertEq(vault.root(0), vm.parseJsonBytes32(fixture, ".emptyRoot"), "empty root");
    }

    // ------------------------------------------------------------ deposits

    function test_validDeposit() public {
        vm.recordLogs();
        uint32 idx = _depositEth(0, 0);
        assertEq(idx, 0, "index");
        assertEq(vault.size(0), 1, "size");
        assertEq(vault.root(0), roots[0], "root matches Rust keccak tree");
        assertTrue(vault.commitmentUsed(commitments[0]), "recorded");
        (uint64 issued,,) = vault.ledger();
        assertEq(issued, 100, "issued");
        assertEq(address(vault).balance, 100 * PRICE, "balance");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2, "two events");
        Vm.Log memory a = logs[1];
        assertEq(a.topics[0], keccak256("Announcement(uint256,address,address,bytes,bytes)"), "ERC-5564 topic");
        assertEq(uint256(a.topics[1]), 3, "schemeId");
        assertEq(address(uint160(uint256(a.topics[2]))), stealthAddresses[0], "stealth address");
        assertEq(address(uint160(uint256(a.topics[3]))), stealthAddresses[0], "caller");
        (bytes memory ak, bytes memory md) = abi.decode(a.data, (bytes, bytes));
        assertEq(keccak256(ak), keccak256(announcedKeys[0]), "announced key");
        assertEq(uint8(md[0]), viewTags[0], "view tag first");
    }

    function _naiveRoot(bytes32[] memory leaves) internal view returns (bytes32) {
        bytes32[] memory level = leaves;
        for (uint256 l; l < 20; ++l) {
            uint256 m = (level.length + 1) / 2;
            if (m == 0) m = 1;
            bytes32[] memory next = new bytes32[](m);
            for (uint256 k; k < m; ++k) {
                bytes32 a = 2 * k < level.length ? level[2 * k] : vault.zeros(l);
                bytes32 b = 2 * k + 1 < level.length ? level[2 * k + 1] : vault.zeros(l);
                next[k] = keccak256(abi.encode(a, b));
            }
            level = next;
        }
        return level[0];
    }

    /// The incremental tree (with skipped frontier writes) equals a full recomputation for 70 leaves.
    function test_incrementalTreeMatchesNaive() public {
        uint256 n = 70;
        bytes32[] memory leaves = new bytes32[](n);
        uint256 amount = vault.amountOf(0);
        vm.deal(address(this), 100 ether);
        for (uint256 i; i < n; ++i) {
            bytes32 c = bytes32(
                uint256(keccak256(abi.encode("leaf", i))) & ((uint256(type(uint120).max) << 128) | type(uint120).max)
            );
            vault.deposit{value: amount}(0, c, stealthAddresses[0], announcedKeys[0], _meta(0));
            bytes32[] memory prefix = new bytes32[](i + 1);
            leaves[i] = c;
            for (uint256 k; k <= i; ++k) prefix[k] = leaves[k];
            if (i < 9 || i % 8 == 7 || i == n - 1) assertEq(vault.root(0), _naiveRoot(prefix), "root");
        }
    }

    function test_rootsMatchRustAfterEveryDeposit() public {
        for (uint256 i; i < commitments.length; ++i) {
            _depositEth(i, 0);
            assertEq(vault.root(0), roots[i], "root");
        }
        assertEq(vault.size(0), commitments.length, "size");
        assertEq(vault.size(1), 0, "other denomination untouched");
    }

    function test_doubleDepositReverts() public {
        _depositEth(0, 0);
        uint256 amount = vault.amountOf(0);
        vm.deal(address(this), 10 ether);
        vm.expectRevert(CreditVault.CommitmentExists.selector);
        vault.deposit{value: amount}(0, commitments[0], stealthAddresses[0], announcedKeys[0], _meta(0));
        uint256 amount1 = vault.amountOf(1);
        vm.expectRevert(CreditVault.CommitmentExists.selector);
        vault.deposit{value: amount1}(1, commitments[0], stealthAddresses[0], announcedKeys[0], _meta(0));
    }

    function test_changedAmountReverts() public {
        vm.deal(address(this), 10 ether);
        uint256 amount = vault.amountOf(1);
        uint256 small = vault.amountOf(0);
        vm.expectRevert(CreditVault.WrongAmount.selector);
        vault.deposit{value: amount - 1}(1, commitments[1], stealthAddresses[1], announcedKeys[1], _meta(1));
        vm.expectRevert(CreditVault.WrongAmount.selector);
        vault.deposit{value: amount + 1}(1, commitments[1], stealthAddresses[1], announcedKeys[1], _meta(1));
        vm.expectRevert(CreditVault.WrongAmount.selector);
        vault.deposit{value: small}(1, commitments[1], stealthAddresses[1], announcedKeys[1], _meta(1));
        vm.expectRevert(CreditVault.BadDenomination.selector);
        vault.deposit{value: amount}(3, commitments[1], stealthAddresses[1], announcedKeys[1], _meta(1));
        vm.expectRevert(CreditVault.WrongAmount.selector);
        assetVault.deposit{value: 1}(0, commitments[1], stealthAddresses[1], announcedKeys[1], _meta(1));
    }

    function test_nonCanonicalOrMalformedDepositReverts() public {
        vm.deal(address(this), 10 ether);
        uint256 amount = vault.amountOf(0);
        uint256 p = vault.FIELD_MODULUS();
        vm.expectRevert(CreditVault.NonCanonical.selector);
        vault.deposit{value: amount}(0, bytes32(p << 128), stealthAddresses[0], announcedKeys[0], _meta(0));
        vm.expectRevert(CreditVault.NonCanonical.selector);
        vault.deposit{value: amount}(0, bytes32(p), stealthAddresses[0], announcedKeys[0], _meta(0));
        vm.expectRevert(CreditVault.NonCanonical.selector);
        vault.deposit{value: amount}(0, bytes32(0), stealthAddresses[0], announcedKeys[0], _meta(0));
        vm.expectRevert(CreditVault.BadAnnouncement.selector);
        vault.deposit{value: amount}(0, commitments[0], address(0), announcedKeys[0], _meta(0));
        vm.expectRevert(CreditVault.BadAnnouncement.selector);
        vault.deposit{value: amount}(0, commitments[0], stealthAddresses[0], hex"02", _meta(0));
        vm.expectRevert(CreditVault.BadAnnouncement.selector);
        vault.deposit{value: amount}(0, commitments[0], stealthAddresses[0], announcedKeys[0], "");
    }

    function test_assetDepositAndExit() public {
        address payer = stealthAddresses[0];
        uint256 amount = assetVault.amountOf(0);
        testAsset.mint(payer, amount);
        vm.startPrank(payer);
        testAsset.approve(address(assetVault), amount - 1);
        vm.expectRevert();
        assetVault.deposit(0, commitments[0], payer, announcedKeys[0], _meta(0));
        testAsset.approve(address(assetVault), amount);
        assetVault.deposit(0, commitments[0], payer, announcedKeys[0], _meta(0));
        vm.stopPrank();
        assertEq(testAsset.balanceOf(address(assetVault)), amount, "vault holds asset");
        assertEq(assetVault.root(0), roots[0], "same tree as the ETH vault for the same first leaf");
        address to = address(0xBEEF01);
        bytes32 en = keccak256("exit-asset");
        (uint8 v, bytes32 r, bytes32 s) = _sign(PROVIDER_KEY, assetVault, 0, en, 40, to, block.timestamp + 1);
        assetVault.exit(0, en, 40, to, block.timestamp + 1, v, r, s);
        assertEq(testAsset.balanceOf(to), 40 * ASSET_PRICE, "refund");
        assertEq(assetVault.outstandingCredits(), 60, "outstanding");
    }

    // ------------------------------------------------------------ exits (withdrawal of unused credit)

    function test_validExitPaysRefund() public {
        _depositEth(0, 1);
        address to = address(0xBEEF02);
        bytes32 en = keccak256("exit-0");
        uint256 dl = block.timestamp + 100;
        (uint8 v, bytes32 r, bytes32 s) = _sign(PROVIDER_KEY, vault, 1, en, 997, to, dl);
        vault.exit(1, en, 997, to, dl, v, r, s);
        assertEq(to.balance, 997 * PRICE, "refund paid");
        assertTrue(vault.exitNullifierUsed(en), "exit nullifier");
        (,, uint64 refunded) = vault.ledger();
        assertEq(refunded, 997, "refunded");
        assertEq(address(vault).balance, 3 * PRICE, "rest stays for settlement");
    }

    function test_unauthorizedExitReverts() public {
        _depositEth(0, 1);
        address to = address(0xBEEF03);
        bytes32 en = keccak256("exit-1");
        uint256 dl = block.timestamp + 100;
        // signed by a key that is not the provider
        (uint8 v, bytes32 r, bytes32 s) = _sign(OTHER_KEY, vault, 1, en, 500, to, dl);
        vm.expectRevert(CreditVault.BadSignature.selector);
        vault.exit(1, en, 500, to, dl, v, r, s);
        // valid provider voucher, but redirected to another recipient
        (v, r, s) = _sign(PROVIDER_KEY, vault, 1, en, 500, to, dl);
        vm.expectRevert(CreditVault.BadSignature.selector);
        vault.exit(1, en, 500, address(0xBAD), dl, v, r, s);
        // valid voucher with a changed amount
        vm.expectRevert(CreditVault.BadSignature.selector);
        vault.exit(1, en, 501, to, dl, v, r, s);
        // valid voucher, other denomination
        vm.expectRevert(CreditVault.BadSignature.selector);
        vault.exit(0, en, 50, to, dl, v, r, s);
        // malleated (high s) signature
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        vm.expectRevert(CreditVault.BadSignature.selector);
        vault.exit(1, en, 500, to, dl, v == 27 ? 28 : 27, r, bytes32(n - uint256(s)));
        // the genuine voucher still works once, then never again
        vault.exit(1, en, 500, to, dl, v, r, s);
        vm.expectRevert(CreditVault.NullifierUsed.selector);
        vault.exit(1, en, 500, to, dl, v, r, s);
    }

    function test_exitVoucherIsBoundToChainAndVault() public {
        _depositEth(0, 1);
        CreditVault twin = new CreditVault(address(0), provider, PRICE, [uint32(100), 1000, 10000]);
        vm.deal(address(this), 1 ether);
        twin.deposit{value: twin.amountOf(1)}(1, commitments[5], stealthAddresses[5], announcedKeys[5], _meta(5));
        address to = address(0xBEEF04);
        bytes32 en = keccak256("exit-2");
        uint256 dl = block.timestamp + 100;
        (uint8 v, bytes32 r, bytes32 s) = _sign(PROVIDER_KEY, vault, 1, en, 10, to, dl);
        vm.expectRevert(CreditVault.BadSignature.selector);
        twin.exit(1, en, 10, to, dl, v, r, s);
        vm.chainId(1);
        vm.expectRevert(CreditVault.BadSignature.selector);
        vault.exit(1, en, 10, to, dl, v, r, s);
        vm.chainId(31337);
        vault.exit(1, en, 10, to, dl, v, r, s);
        assertEq(to.balance, 10 * PRICE, "paid once on the right vault");
    }

    function test_exitLimits() public {
        _depositEth(0, 0);
        address to = address(0xBEEF05);
        bytes32 en = keccak256("exit-3");
        (uint8 v, bytes32 r, bytes32 s) = _sign(PROVIDER_KEY, vault, 0, en, 101, to, block.timestamp);
        vm.expectRevert(CreditVault.RefundTooLarge.selector);
        vault.exit(0, en, 101, to, block.timestamp, v, r, s);
        (v, r, s) = _sign(PROVIDER_KEY, vault, 0, en, 10, to, block.timestamp);
        uint256 t0 = block.timestamp;
        vm.warp(t0 + 1);
        vm.expectRevert(CreditVault.Expired.selector);
        vault.exit(0, en, 10, to, t0, v, r, s);
        // refund of a full 1000-credit note when only 100 credits were issued
        (v, r, s) = _sign(PROVIDER_KEY, vault, 1, en, 1000, to, t0 + 1);
        vm.expectRevert(CreditVault.Conservation.selector);
        vault.exit(1, en, 1000, to, t0 + 1, v, r, s);
        (v, r, s) = _sign(PROVIDER_KEY, vault, 0, en, 10, address(0), t0 + 1);
        vm.expectRevert(CreditVault.BadRecipient.selector);
        vault.exit(0, en, 10, address(0), t0 + 1, v, r, s);
    }

    // ------------------------------------------------------------ settlement nullifiers

    function test_recordSpendsUniqueAndBounded() public {
        _depositEth(0, 0);
        bytes32[] memory batch = new bytes32[](3);
        batch[0] = bytes32(uint256(1));
        batch[1] = bytes32(uint256(2));
        batch[2] = bytes32(uint256(3));
        vm.expectRevert(CreditVault.NotProvider.selector);
        vault.recordSpends(batch);
        vm.prank(provider);
        vault.recordSpends(batch);
        assertEq(provider.balance, 3 * PRICE, "provider paid");
        bytes32[] memory again = new bytes32[](1);
        again[0] = bytes32(uint256(2));
        vm.prank(provider);
        vm.expectRevert(CreditVault.NullifierUsed.selector);
        vault.recordSpends(again);
        bytes32[] memory dupInBatch = new bytes32[](2);
        dupInBatch[0] = bytes32(uint256(9));
        dupInBatch[1] = bytes32(uint256(9));
        vm.prank(provider);
        vm.expectRevert(CreditVault.NullifierUsed.selector);
        vault.recordSpends(dupInBatch);
        bytes32[] memory tooMany = new bytes32[](98);
        for (uint256 i; i < 98; ++i) {
            tooMany[i] = bytes32(uint256(100 + i));
        }
        vm.prank(provider);
        vm.expectRevert(CreditVault.Conservation.selector);
        vault.recordSpends(tooMany);
        bytes32[] memory bad = new bytes32[](1);
        bad[0] = bytes32(vault.FIELD_MODULUS());
        vm.prank(provider);
        vm.expectRevert(CreditVault.NonCanonical.selector);
        vault.recordSpends(bad);
    }

    // ------------------------------------------------------------ gas (measured, local EVM)

    function test_gasMeasurements() public {
        uint256 amount = vault.amountOf(0);
        vm.deal(address(this), 100 ether);
        bytes memory ak = announcedKeys[0];
        bytes memory md = _meta(0);
        address sa = stealthAddresses[0];
        bytes32[] memory cs = commitments;
        uint256 g = gasleft();
        vault.deposit{value: amount}(0, cs[0], sa, ak, md);
        emit log_named_uint("gas deposit ETH first leaf", g - gasleft());
        g = gasleft();
        vault.deposit{value: amount}(0, cs[1], sa, ak, md);
        emit log_named_uint("gas deposit ETH second leaf", g - gasleft());
        for (uint256 i = 2; i < 11; ++i) {
            vault.deposit{value: amount}(0, cs[i], sa, ak, md);
        }
        g = gasleft();
        vault.deposit{value: amount}(0, cs[11], sa, ak, md);
        emit log_named_uint("gas deposit ETH twelfth leaf", g - gasleft());

        testAsset.mint(address(this), 1000 ether);
        testAsset.approve(address(assetVault), type(uint256).max);
        g = gasleft();
        assetVault.deposit(0, cs[0], sa, ak, md);
        emit log_named_uint("gas deposit asset first leaf", g - gasleft());
        g = gasleft();
        assetVault.deposit(0, cs[1], sa, ak, md);
        emit log_named_uint("gas deposit asset second leaf", g - gasleft());

        bytes32 en = keccak256("gas-exit");
        address to = address(0xBEEF06);
        vm.deal(to, 1); // existing account, so the number excludes the new-account surcharge
        (uint8 v, bytes32 r, bytes32 s) = _sign(PROVIDER_KEY, vault, 0, en, 50, to, block.timestamp);
        g = gasleft();
        vault.exit(0, en, 50, to, block.timestamp, v, r, s);
        emit log_named_uint("gas exit ETH", g - gasleft());
        en = keccak256("gas-exit-asset");
        (v, r, s) = _sign(PROVIDER_KEY, assetVault, 0, en, 50, to, block.timestamp);
        g = gasleft();
        assetVault.exit(0, en, 50, to, block.timestamp, v, r, s);
        emit log_named_uint("gas exit asset", g - gasleft());

        bytes32[] memory one = new bytes32[](1);
        one[0] = bytes32(uint256(77));
        vm.prank(provider);
        g = gasleft();
        vault.recordSpends(one);
        emit log_named_uint("gas recordSpends 1", g - gasleft());
        bytes32[] memory ten = new bytes32[](10);
        for (uint256 i; i < 10; ++i) {
            ten[i] = bytes32(uint256(1000 + i));
        }
        vm.prank(provider);
        g = gasleft();
        vault.recordSpends(ten);
        emit log_named_uint("gas recordSpends 10", g - gasleft());
    }

    receive() external payable {}
}
