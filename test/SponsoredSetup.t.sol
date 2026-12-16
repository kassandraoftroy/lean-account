// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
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

    function _sponsored(IPortableAccountCore.Signer[] memory signers, bytes memory authorization, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op, bytes32 digest)
    {
        bytes memory init = abi.encodeCall(implementation.initializeSponsored4337, (signers, authorization));
        // Compute the UserOp hash before delegation. EntryPoint v0.9 substitutes the delegate for the marker.
        op = _op(alice, abi.encodePacked(address(implementation), init), callData);
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 250_000);
        op.preVerificationGas = 450_000;
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        digest = entryPoint.getUserOpHash(op);
        op.initCode = abi.encodePacked(bytes20(hex"7702"), init);
    }

    function _setupProof(IPortableAccountCore.Signer[] memory signers) internal view returns (bytes memory) {
        return _ecdsa(aliceKey, implementation.sponsoredSetupHash(alice, signers));
    }

    function test_sponsorPaysForDelegationSetupAndFirstAction() public {
        LeanSphincsSigner.Key memory key = _key("new PQ key");
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes memory callData =
            abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(counter.increment, ())));
        bytes memory authorization = _setupProof(signers);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, authorization, callData);
        op.signature = _by(0, _sphincs(key, digest));
        assertEq(alice.balance, 0);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        assertEq(counter.count(), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        _assertSigners(LeanAccountWith4337(payable(alice)), signers);

        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        LeanAccountWith4337(payable(alice)).initializeSponsored4337(signers, authorization);
    }

    function test_sponsoredSetupCanUseAnIndependentHybridSignerList() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("new ECDSA key");
        LeanSphincsSigner.Key memory key = _key("new PQ key");
        IPortableAccountCore.Signer[] memory list = _hybridSigners(owner, key);
        bytes memory action =
            abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(counter.increment, ())));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(list, _setupProof(list), action);
        op.signature = _hybrid(ownerKey, key, digest);
        assertLe(abi.encode(op).length, 8192);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        assertEq(counter.count(), 1);
        assertEq(alice.balance, 0);
        _assertSigners(LeanAccountWith4337(payable(alice)), list);
    }

    /// Carter's first sponsored operation requests retirement of legacy ECDSA after validating
    /// the new PQ key. Its only action is migrate to the current delegate, with no Frames.
    function _retirement()
        internal
        view
        returns (PackedUserOperation memory op, bytes32 digest, IPortableAccountCore.Signer[] memory signers)
    {
        LeanSphincsSigner.Key memory key = _key("Carter");
        signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes memory callData = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));
        (op, digest) = _sponsored(signers, _setupProof(signers), callData);
        op.signature = _by(0, _sphincs(key, digest));
    }

    function test_sponsoredSetupRequestsRetirementInTheFirstOperation() public {
        implementation = new SponsoredDelegationHarness(entryPoint, frameHelper);
        (PackedUserOperation memory op,, IPortableAccountCore.Signer[] memory signers) = _retirement();
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        SponsoredDelegationHarness account = SponsoredDelegationHarness(payable(alice));
        assertEq(account.pendingDelegate(), address(implementation));
        _assertSigners(account, signers);
        assertEq(account.getNonce(), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
    }

    function test_sponsorCannotAddRetirementToSetup() public {
        (address incoming, uint256 incomingKey) = makeAddrAndKey("new signer");
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(incoming));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, _setupProof(signers), "");
        op.signature = _by(0, _ecdsa(incomingKey, digest));
        op.callData = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));

        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(LeanAccountWith4337(payable(alice)).signers().length, 0);
    }

    /// EntryPoint preserves successful validation when execution fails. On Prague, setup alone
    /// succeeds and the EOA still has legacy ECDSA authority. Wallets must check the actual designation.
    function test_without7851FailedRetirementKeepsSetup() public {
        (PackedUserOperation memory op, bytes32 digest, IPortableAccountCore.Signer[] memory signers) = _retirement();
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            digest, alice, 0, abi.encodeWithSelector(LeanAccountBase.FrameInstructionFailed.selector)
        );
        _handle(op);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        _assertSigners(LeanAccountWith4337(payable(alice)), signers);
    }

    function test_sponsorCannotReplaceTheSignerList() public {
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signers);
        (address other, uint256 otherKey) = makeAddrAndKey("other");
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(other));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, authorization, "");
        op.signature = _by(0, _ecdsa(otherKey, digest));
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
        assertEq(LeanAccountWith4337(payable(alice)).signers().length, 0);
    }

    function test_firstUserOperationMustProveNewKeys() public {
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(makeAddr("new signer")));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, _setupProof(signers), "");
        op.signature = _by(0, _ecdsa(aliceKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(LeanAccountWith4337(payable(alice)).signers().length, 0);
    }

    function test_sponsoredSetupRequiresSenderCreator() public {
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signers);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        LeanAccountWith4337(payable(alice)).initializeSponsored4337(signers, authorization);
    }

    function test_senderCreatorCannotInitializeAnEmptyProxy() public {
        LeanAccountWith4337 proxy = LeanAccountWith4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        proxy.initializeSponsored4337(signers, "");
    }

    function test_sponsoredSetupMatchesWalletTypedData() public view {
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"id","type":"bytes32"},{"name":"config","type":"bytes12"},',
            '{"name":"authenticator","type":"address"}],',
            '"Initialize4337":[{"name":"implementation","type":"address"},{"name":"signers","type":"Signer[]"}]},',
            '"primaryType":"Initialize4337","domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(alice),
            '"},"message":{"implementation":"',
            vm.toString(address(implementation)),
            '","signers":[{"id":"',
            vm.toString(signers[0].id),
            '","config":"0x000000000000000000000000","authenticator":"',
            vm.toString(address(ecdsaVerifier)),
            '"}]}}'
        );
        assertEq(implementation.sponsoredSetupHash(alice, signers), vm.eip712HashTypedData(typedData));
    }

    function test_sponsoredSetupDomain() public {
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, _key("new PQ key"));
        bytes32 digest = implementation.sponsoredSetupHash(alice, signers);
        assertNotEq(digest, implementation.sponsoredSetupHash(recipient, signers));
        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper);
        assertNotEq(digest, other.sponsoredSetupHash(alice, signers));
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, implementation.sponsoredSetupHash(alice, signers));
    }
}
