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
///         - `register(bytes)`: the migration's second SENDER frame calls it, from the account to
///           itself, to store the new public key. Once, and only once.
///         - `setDelegate(address)`: re-delegates the account, e.g. to drop the secp256k1 half.
contract PQAccountLogic {
    /// Slot 0: the 40-byte leanSPHINCS public key, written once by `register`.
    bytes public pk;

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

        // Both claims, over the transaction's own signature hash: the zero `msg` in each claim is
        // resolved by the protocol to the 32-byte and 40-byte signature hash respectively.
        if (!Frame.hasClaim(Frame.SECP256K1_VERIFIER, k1Claim())) revert MissingK1Claim();
        bytes memory key = pk;
        if (key.length != 40) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, pqClaim(key))) revert MissingPqClaim();

        Frame.approve(Frame.allowedScope(index));
    }

    /// @notice Stores the account's leanSPHINCS public key. Called by the account itself, in the
    ///         SENDER frame that follows the set-delegate frame of the same atomic batch, and only
    ///         if this transaction proves possession of that key.
    function register(bytes calldata key) external {
        if (msg.sender != address(this)) revert NotSelfCall();
        if (pk.length != 0) revert AlreadyRegistered();
        if (key.length != 40) revert BadKeyLength(key.length);
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, pqClaim(key))) revert MissingPqClaim();
        pk = key;
    }

    /// @notice Re-delegates the account, keeping ECDSA authority disabled. `SETSELFDELEGATE` is
    ///         self-only, so this runs only when the account calls itself; the leanSPHINCS claim
    ///         over the transaction's signature hash is what authorizes it.
    function setDelegate(address implementation) external {
        if (msg.sender != address(this)) revert NotSelfCall();
        bytes memory key = pk;
        if (key.length != 40) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, pqClaim(key))) revert MissingPqClaim();
        Frame.setSelfDelegate(implementation);
    }

    /// @notice `0x2020 || leftpad32(address(this)) || <32-byte signature hash>`: the claim every
    ///         ECDSA-authority check in the protocol tests for, and the one the old key signed.
    function k1Claim() public view returns (bytes memory) {
        return abi.encodePacked(bytes2(0x2020), bytes32(uint256(uint160(address(this)))), bytes32(0));
    }

    /// @notice `0x2828 || pk || <40-byte signature hash>`: the claim the new key signed.
    function pqClaim(bytes memory key) public pure returns (bytes memory) {
        return abi.encodePacked(bytes2(0x2828), key, new bytes(40));
    }

    receive() external payable {}
}
