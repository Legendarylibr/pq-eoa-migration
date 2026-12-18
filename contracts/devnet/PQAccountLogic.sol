// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Frame} from "./Frame.sol";

/// @title PQAccountLogic: the code an existing ECDSA account delegates to when it migrates.
/// @notice The account keeps its address and its assets. What changes is who can authorize spending:
///         from here on a transaction needs a secp256k1 claim *and* a leanSPHINCS claim, both over
///         the transaction's signature hash. The old key is a hedge against a classical break of
///         leanSPHINCS, not a fallback: forging it alone gains an attacker nothing.
///
///         The account's code is `0xef0101 || this`, an ECDSA-disabled EIP-7702 delegation, so the
///         old key can no longer send transactions or sign 7702 authorizations. Storage belongs to
///         the account, not to this implementation.
///
///         Entry points:
///         - `verify()`: the protocol calls this in the account's VERIFY frame.
///         - `register(bytes32)`: the migration's second SENDER frame calls it, from the account to
///           itself, to store the claim key. Once, and only once.
///         - `setDelegate(address)`: re-delegates the account, e.g. to drop the secp256k1 half.
///
/// @dev On this revision the claim key is `keccak256(publicKey)`, a single word, and the public key
///      itself rides in the proof, so the account stores the claim key and never sees the key.
contract PQAccountLogic {
    /// Slot 0: the leanSPHINCS claim key, `keccak256(publicKey)`, written once by `register`.
    bytes32 public ownerKey;

    error NotEntryPoint();
    error NotVerifyFrame();
    error MissingK1Claim();
    error MissingPqClaim();
    error NoKeyRegistered();
    error BadKeyLength(uint256 got);
    error NotSelfCall();
    error AlreadyRegistered();

    /// @notice The protocol calls this in the account's VERIFY frame, before any SENDER frame runs.
    ///         The frame is a STATICCALL, so this only reads and then approves.
    function verify() external {
        if (msg.sender != Frame.ENTRY_POINT) revert NotEntryPoint();
        uint256 index = Frame.currentFrame();
        if (Frame.frameMode(index) != Frame.MODE_VERIFY) revert NotVerifyFrame();

        bytes32 signed = Frame.sigHash();
        if (!Frame.hasClaim(Frame.SECP256K1_VERIFIER, bytes32(uint256(uint160(address(this)))), signed)) {
            revert MissingK1Claim();
        }
        if (ownerKey == 0) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, ownerKey, signed)) revert MissingPqClaim();

        Frame.approve(Frame.allowedScope(index));
    }

    /// @notice Stores the account's leanSPHINCS claim key. Called by the account itself, in the
    ///         SENDER frame that follows the set-delegate frame of the same atomic batch, and only
    ///         if this transaction proves possession of that key.
    function register(bytes32 key) external {
        if (msg.sender != address(this)) revert NotSelfCall();
        if (ownerKey != 0) revert AlreadyRegistered();
        if (key == 0) revert BadKeyLength(0);
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, key, Frame.sigHash())) revert MissingPqClaim();
        ownerKey = key;
    }

    /// @notice Re-delegates the account, keeping ECDSA authority disabled. `SETSELFDELEGATE` is
    ///         self-only, so this runs only when the account calls itself; the leanSPHINCS claim
    ///         over the transaction's signature hash is what authorizes it.
    function setDelegate(address implementation) external {
        if (msg.sender != address(this)) revert NotSelfCall();
        if (ownerKey == 0) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, ownerKey, Frame.sigHash())) revert MissingPqClaim();
        Frame.setSelfDelegate(implementation);
    }

    receive() external payable {}
}
