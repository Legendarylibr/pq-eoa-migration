// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Frame} from "./Frame.sol";

/// @title PQOnlyAccountLogic: the same account, authorized by leanSPHINCS alone.
/// @notice The account reaches this by calling `setDelegate` on its hybrid implementation. It is the
///         end state of the migration: no protocol-level ECDSA authority at all, and no secp256k1
///         claim in any transaction. It is also the only direction that is available — ECDSA
///         authority cannot be restored, so this step cannot be undone.
contract PQOnlyAccountLogic {
    /// Slot 0: the claim key, written by the hybrid implementation before this one runs.
    bytes32 public ownerKey;

    error NotEntryPoint();
    error NotVerifyFrame();
    error MissingPqClaim();
    error NoKeyRegistered();
    error NotSelfCall();

    function verify() external {
        if (msg.sender != Frame.ENTRY_POINT) revert NotEntryPoint();
        uint256 index = Frame.currentFrame();
        if (Frame.frameMode(index) != Frame.MODE_VERIFY) revert NotVerifyFrame();
        if (ownerKey == 0) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, ownerKey, Frame.sigHash())) revert MissingPqClaim();
        Frame.approve(Frame.allowedScope(index));
    }

    function setDelegate(address implementation) external {
        if (msg.sender != address(this)) revert NotSelfCall();
        if (ownerKey == 0) revert NoKeyRegistered();
        if (!Frame.hasClaim(Frame.LEANSPHINCS_VERIFIER, ownerKey, Frame.sigHash())) revert MissingPqClaim();
        Frame.setSelfDelegate(implementation);
    }

    receive() external payable {}
}
