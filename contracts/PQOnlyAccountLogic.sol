// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Frame} from "./Frame.sol";

/// @title PQOnlyAccountLogic: the same account, authorized by leanSPHINCS alone.
/// @notice The account reaches this by calling `setDelegate` on its hybrid implementation. It is the
///         end state of the migration: no protocol-level ECDSA authority at all, and no secp256k1
///         claim in any transaction. It is also the only direction that is available — ECDSA
///         authority cannot be restored, so this step cannot be undone.
contract PQOnlyAccountLogic {
    /// Slot 0: the 40-byte public key, written by the hybrid implementation before this one runs.
    bytes public pk;

    error NotEntryPoint();
    error NotVerifyFrame();
    error MissingPqClaim();
    error NoKeyRegistered();
    error NotSelfCall();

    function verify() external {
        if (msg.sender != Frame.ENTRY_POINT) revert NotEntryPoint();
        uint256 index = Frame.currentFrame();
        if (Frame.frameMode(index) != Frame.MODE_VERIFY) revert NotVerifyFrame();
        bytes memory key = pk;
        if (key.length != 40) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, pqClaim(key))) revert MissingPqClaim();
        Frame.approve(Frame.allowedScope(index));
    }

    function setDelegate(address implementation) external {
        if (msg.sender != address(this)) revert NotSelfCall();
        bytes memory key = pk;
        if (key.length != 40) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, pqClaim(key))) revert MissingPqClaim();
        Frame.setSelfDelegate(implementation);
    }

    function pqClaim(bytes memory key) public pure returns (bytes memory) {
        return abi.encodePacked(bytes2(0x2828), key, new bytes(40));
    }

    receive() external payable {}
}
