// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableAccountClassic} from "../src/interfaces/IPortableAccountClassic.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {DefaultAuthenticators} from "../src/libraries/DefaultAuthenticators.sol";
import {Setup} from "./utils/Setup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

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
        bytes memory proof = key.sign(digest, 0);
        op.signature = _auth(signer, proof);
        emit log_named_uint("Sponsored PQ setup and first action bytes", abi.encode(op).length);
        assertLe(abi.encode(op).length, 8192);
        assertEq(alice.balance, 0);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectCall(
            address(signer.authenticator),
            abi.encodeCall(IAuthenticator.authenticate, (digest, bytes.concat(signer.key, proof))),
            1
        );
        _handle(op);

        assertEq(counter.count(), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        _assertSigner(LeanAccount4337(payable(alice)), signer);

        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanAccount4337.AlreadyInitialized.selector);
        LeanAccount4337(payable(alice)).initializeSponsored4337(signer, authorization);
    }

    function test_sponsorPaysForHybridSetupWithoutAnAction() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("new ECDSA key");
        LeanSphincsSigner.Key memory key = _key("new PQ key");
        IPortableAccountCore.Signer memory signer = DefaultAuthenticators.hybridSigner(owner, key.pkSeed, key.pkRoot);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _auth(signer, bytes.concat(_ecdsa(ownerKey, digest), key.sign(digest, 0)));
        emit log_named_uint("Sponsored hybrid setup bytes", abi.encode(op).length);
        assertLe(abi.encode(op).length, 8192);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        assertEq(entryPoint.getNonce(alice, 0), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        _assertSigner(LeanAccount4337(payable(alice)), signer);
    }

    function test_sponsoredSetupCanUseANewEcdsaKeyWithoutAnAction() public {
        (address owner, uint256 ownerKey) = makeAddrAndKey("new ECDSA key");
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(owner));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _auth(signer, _ecdsa(ownerKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);
        assertEq(entryPoint.getNonce(alice, 0), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        _assertSigner(LeanAccount4337(payable(alice)), signer);
    }

    function test_delegatedEoaCanSelfFundSetupAndFirstPaymentThroughSenderCreator() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        LeanAccount4337 account = LeanAccount4337(payable(alice));
        address[4] memory callers = [address(this), address(factory), address(entryPoint), alice];
        for (uint256 i; i < callers.length; ++i) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount4337.NotInitializer.selector);
            account.initialize4337(initial);
        }
        _assertNoSigner(alice);

        vm.deal(alice, 2 ether);
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes memory init = abi.encodeCall(account.initializeSponsored4337, (initial, _setupProof(initial)));
        op.initCode = abi.encodePacked(bytes20(hex"7702"), init);
        op.signature = _auth(initial, key.sign(entryPoint.getUserOpHash(op), 0));
        vm.expectEmit(address(keystore));
        emit IKeystore.SignerAdded(alice, keccak256(initial.key), address(leanSphincsAuthenticator), 0);
        _handle(op);
        _assertSigner(account, initial);
        assertLt(alice.balance, 1 ether);
        assertEq(recipient.balance, 1 ether);
    }

    function test_sponsorCannotAddMigrationToSetup() public {
        (address incoming, uint256 incomingKey) = makeAddrAndKey("new signer");
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(incoming));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _auth(signer, _ecdsa(incomingKey, digest));
        op.callData = abi.encodeCall(IPortableAccountClassic.migrate, (address(implementation), ""));

        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        _assertNoSigner(alice);
    }

    /// The EOA keeps its EIP-7702 delegation. Only a proxy can migrate through the classic wallet.
    function test_sponsoredSetupSurvivesRejectedProxyMigrationOnDelegatedEoa() public {
        LeanSphincsSigner.Key memory key = _key("Carter");
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        LeanAccount4337 target = new LeanAccount4337(entryPoint, keystore);
        bytes memory callData = abi.encodeCall(IPortableAccountClassic.migrate, (address(target), ""));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), callData);
        op.signature = _auth(signer, key.sign(digest, 0));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            digest, alice, 0, abi.encodeWithSelector(LeanAccount4337.NotPortableAccount.selector)
        );
        _handle(op);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        LeanAccount4337 account = LeanAccount4337(payable(alice));
        _assertSigner(account, signer);
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(alice, 0), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        vm.prank(alice, alice);
        vm.expectRevert(LeanAccount4337.NotPortableAccount.selector);
        account.migrate(address(target), "");
    }

    function test_sponsorCannotReplaceTheSigner() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signer);
        (address other, uint256 otherKey) = makeAddrAndKey("other");
        signer.key = abi.encodePacked(other);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, authorization, "");
        op.signature = _auth(signer, _ecdsa(otherKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA13 EIP7702 sender init failed",
                abi.encodeWithSelector(LeanAccount4337.InvalidProof.selector)
            )
        );
        _handle(op);
        _assertNoSigner(alice);
    }

    function test_firstUserOperationMustProveTheNewKey() public {
        IPortableAccountCore.Signer memory signer =
            _signer(ecdsaAuthenticator, abi.encodePacked(makeAddr("new signer")));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signer, _setupProof(signer), "");
        op.signature = _auth(signer, _ecdsa(aliceKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        _assertNoSigner(alice);
    }

    function test_sponsoredSetupRequiresSenderCreator() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signer);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(LeanAccount4337.NotInitializer.selector);
        LeanAccount4337(payable(alice)).initializeSponsored4337(signer, authorization);
        vm.prank(alice, alice);
        vm.expectRevert(LeanAccount4337.NotInitializer.selector);
        LeanAccount4337(payable(alice)).initializeSponsored4337(signer, authorization);
    }

    function test_senderCreatorCannotInitializeAnEmptyProxy() public {
        LeanAccount4337 proxy = LeanAccount4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanAccount4337.NotInitializer.selector);
        proxy.initializeSponsored4337(signer, "");
    }

    function test_sponsoredSetupMatchesWalletTypedData() public view {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(recipient));
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"authenticator","type":"address"},{"name":"key","type":"bytes"}],',
            '"Initialize4337":[{"name":"implementation","type":"address"},{"name":"signer","type":"Signer"}]},',
            '"primaryType":"Initialize4337","domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(alice),
            '"},"message":{"implementation":"',
            vm.toString(address(implementation)),
            '","signer":{"authenticator":"',
            vm.toString(address(ecdsaAuthenticator)),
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
        LeanAccount4337 other = new LeanAccount4337(entryPoint, keystore);
        assertNotEq(digest, other.sponsoredSetupHash(alice, signer));
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, implementation.sponsoredSetupHash(alice, signer));
    }
}
