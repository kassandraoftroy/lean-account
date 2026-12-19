// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {LeanAccountBase} from "../src/LeanAccountBase.sol";
import {Setup} from "./utils/Setup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

/// Prague supplies EIP-7702. Only the proposed EIP-7851 instruction is modeled: record the
/// requested target without applying the deferred designation or changing ECDSA authority.
contract SponsoredDelegationHarness is LeanAccountWith4337 {
    address public pendingDelegate;

    constructor(IEntryPoint entryPoint_, address helper) LeanAccountWith4337(entryPoint_, helper) {}

    function _setSelfDelegate(address target) internal override {
        pendingDelegate = target;
    }
}

contract SponsoredSetupTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    TestPaymasterAcceptAll paymaster;

    function setUp() public override {
        super.setUp();
        vm.setEvmVersion("prague");
        paymaster = new TestPaymasterAcceptAll(entryPoint);
        paymaster.deposit{value: 1 ether}();
    }

    function _sponsored(IPortableAccountCore.Signer memory signer, bytes memory authorization, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op, bytes32 digest)
    {
        bytes memory init = abi.encodeCall(implementation.initializeSponsored4337, (signer, authorization));
        // Compute the UserOp hash before delegation. EntryPoint v0.9 substitutes the delegate for the marker.
        op = _op(alice, abi.encodePacked(address(implementation), init), callData);
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 250_000);
        op.preVerificationGas = 450_000;
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        digest = entryPoint.getUserOpHash(op);
        op.initCode = abi.encodePacked(bytes20(hex"7702"), init);
    }

    function _setupProof(IPortableAccountCore.Signer memory signer) internal view returns (bytes memory) {
        return _ecdsa(aliceKey, implementation.sponsoredSetupHash(alice, signer));
    }

    function test_sponsorPaysForDelegationSetupAndFirstAction() public {
        LeanSphincsSigner.Key memory key = _key("new PQ key");
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes memory callData = _singleCall(address(counter), 0, abi.encodeCall(counter.increment, ()));
        bytes memory authorization = _setupProof(signer);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, authorization, callData);
        op.signature = _pack(key.sign(digest, 0));
        emit log_named_uint("Sponsored PQ setup and first action bytes", abi.encode(op).length);
        assertLe(abi.encode(op).length, 8192);
        assertEq(alice.balance, 0);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        assertEq(counter.count(), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        _assertSigner(LeanAccountWith4337(payable(alice)), signer);

        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        LeanAccountWith4337(payable(alice)).initializeSponsored4337(signer, authorization);
    }

    function test_sponsoredSetupCanUseANewEcdsaKeyWithoutAnAction() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("new ECDSA key");
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(owner));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _pack(_ecdsa(ownerKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);
        assertEq(entryPoint.getNonce(alice, 0), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        _assertSigner(LeanAccountWith4337(payable(alice)), signer);
    }

    /// Carter's first sponsored operation requests retirement of legacy ECDSA after validating
    /// the new PQ key. Its only action is migrate to the current delegate, with no Frames.
    function _retirement()
        internal
        view
        returns (PackedUserOperation memory op, bytes32 digest, IPortableAccountCore.Signer memory signer)
    {
        LeanSphincsSigner.Key memory key = _key("Carter");
        signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes memory callData = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));
        (op, digest) = _sponsored(signer, _setupProof(signer), callData);
        op.signature = _pack(key.sign(digest, 0));
    }

    function test_sponsoredSetupRequestsRetirementInTheFirstOperation() public {
        implementation = new SponsoredDelegationHarness(entryPoint, frameHelper);
        (PackedUserOperation memory op,, IPortableAccountCore.Signer memory signer) = _retirement();
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        SponsoredDelegationHarness account = SponsoredDelegationHarness(payable(alice));
        assertEq(account.pendingDelegate(), address(implementation));
        _assertSigner(account, signer);
        assertEq(entryPoint.getNonce(address(account), 0), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
    }

    function test_sponsorCannotAddRetirementToSetup() public {
        (address incoming, uint256 incomingKey) = makeAddrAndKey("new signer");
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(incoming));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _pack(_ecdsa(incomingKey, digest));
        op.callData = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));

        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(address(LeanAccountWith4337(payable(alice)).signer().verifier), address(0));
    }

    /// EntryPoint preserves successful validation when execution fails. On Prague, setup alone
    /// succeeds and the EOA still has legacy ECDSA authority. Wallets must check the actual designation.
    function test_without7851FailedRetirementKeepsSetup() public {
        (PackedUserOperation memory op, bytes32 digest, IPortableAccountCore.Signer memory signer) = _retirement();
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            digest, alice, 0, abi.encodeWithSelector(LeanAccountBase.FrameInstructionFailed.selector)
        );
        _handle(op);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        _assertSigner(LeanAccountWith4337(payable(alice)), signer);
    }

    function test_sponsorCannotReplaceTheSigner() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signer);
        (address other, uint256 otherKey) = makeAddrAndKey("other");
        signer.key = abi.encodePacked(other);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, authorization, "");
        op.signature = _pack(_ecdsa(otherKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA13 EIP7702 sender init failed",
                abi.encodeWithSelector(LeanAccountWith4337.InvalidProof.selector)
            )
        );
        _handle(op);
        assertEq(address(LeanAccountWith4337(payable(alice)).signer().verifier), address(0));
    }

    function test_firstUserOperationMustProveTheNewKey() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(makeAddr("new signer")));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _pack(_ecdsa(aliceKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(address(LeanAccountWith4337(payable(alice)).signer().verifier), address(0));
    }

    function test_sponsoredSetupRequiresSenderCreator() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signer);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        LeanAccountWith4337(payable(alice)).initializeSponsored4337(signer, authorization);
    }

    function test_senderCreatorCannotInitializeAnEmptyProxy() public {
        LeanAccountWith4337 proxy = LeanAccountWith4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(alice));
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        proxy.initializeSponsored4337(signer, "");
    }

    function test_sponsoredSetupMatchesWalletTypedData() public view {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"verifier","type":"address"},{"name":"key","type":"bytes"}],',
            '"Initialize4337":[{"name":"implementation","type":"address"},{"name":"signer","type":"Signer"}]},',
            '"primaryType":"Initialize4337","domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(alice),
            '"},"message":{"implementation":"',
            vm.toString(address(implementation)),
            '","signer":{"verifier":"',
            vm.toString(address(ecdsaVerifier)),
            '","key":"',
            vm.toString(signer.key),
            '"}}}'
        );
        assertEq(implementation.sponsoredSetupHash(alice, signer), vm.eip712HashTypedData(typedData));
    }

    function test_sponsoredSetupDomain() public {
        LeanSphincsSigner.Key memory key = _key("new PQ key");
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes32 digest = implementation.sponsoredSetupHash(alice, signer);
        assertNotEq(digest, implementation.sponsoredSetupHash(recipient, signer));
        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper);
        assertNotEq(digest, other.sponsoredSetupHash(alice, signer));
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, implementation.sponsoredSetupHash(alice, signer));
    }
}
