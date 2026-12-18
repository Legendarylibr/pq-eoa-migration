// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Frame: the EIP-8141 instructions an account needs, as Solidity functions.
/// @notice Reference implementation of the current draft: length-prefixed claims
///         (`k || m || key || msg`) and `HASCLAIM(verifier, offset, length)`.
/// @dev No released compiler implements this revision. The hegota-devnet-0 solc fork implements the
///      earlier layout, where a claim is a fixed 32-byte key followed by a 32-byte message and
///      `HASCLAIM` takes (verifier, key, message) as stack words. Compile this against a fork that
///      implements the current text, or read it as the specification of what the account does.
///
///      Every function is `internal`, so the instructions compile into the calling contract. That
///      matters for `approve` and `setSelfDelegate`: they act on the account whose code runs them.
library Frame {
    /// A VERIFY, DEFAULT or PROOF frame is called by the entry point; a SENDER frame by the sender.
    address internal constant ENTRY_POINT = address(0xaa);

    /// Protocol verifiers: claim-only addresses. Only a PROOF frame can run them.
    address internal constant SECP256K1_VERIFIER = 0x00000000000000000000000000000000000081A1;
    address internal constant LEANSPHINCS_VERIFIER = 0x00000000000000000000000000000000000081a3;

    /// APPROVE scopes.
    uint256 internal constant SCOPE_PAYMENT = 1;
    uint256 internal constant SCOPE_EXECUTION = 2;
    uint256 internal constant SCOPE_EXECUTION_AND_PAYMENT = 3;

    /// Frame modes.
    uint256 internal constant MODE_DEFAULT = 0;
    uint256 internal constant MODE_VERIFY = 1;
    uint256 internal constant MODE_SENDER = 2;
    uint256 internal constant MODE_PROOF = 3;

    /// TXPARAM and FRAMEPARAM ids.
    uint256 internal constant TX_CURRENT_FRAME = 0x0a;
    uint256 internal constant FRAME_MODE = 0x02;
    uint256 internal constant FRAME_ALLOWED_SCOPE = 0x06;

    /// The index of the frame that is executing.
    function currentFrame() internal view returns (uint256 index) {
        assembly {
            index := txparam(TX_CURRENT_FRAME)
        }
    }

    /// The mode of a frame: MODE_VERIFY when the protocol is asking this account to validate.
    function frameMode(uint256 index) internal view returns (uint256 mode) {
        assembly {
            mode := frameparam(index, FRAME_MODE)
        }
    }

    /// The scope the executing frame's flags allow this account to approve.
    function allowedScope(uint256 index) internal view returns (uint256 scope) {
        assembly {
            scope := frameparam(index, FRAME_ALLOWED_SCOPE)
        }
    }

    /// Whether a PROOF frame of this transaction proved exactly this claim under `verifier`.
    /// The protocol checked every proof before any other frame ran, so this is a lookup.
    /// @param claim the claim bytes, including both length bytes and excluding the proof.
    function hasClaim(address verifier, bytes memory claim) internal view returns (bool proven) {
        assembly {
            proven := hasclaim(verifier, add(claim, 0x20), mload(claim))
        }
    }

    /// Approves the transaction for `scope` and ends the frame, like RETURN with no data.
    function approve(uint256 scope) internal {
        assembly {
            approve(0, 0, scope)
        }
    }

    /// Writes `0xef0101 || implementation` as this account's code, irreversibly disabling ECDSA
    /// authority. Only callable from the account's own delegated code, and only from a frame that
    /// is not in a batch.
    function setSelfDelegate(address implementation) internal {
        assembly {
            setselfdelegate(implementation)
        }
    }
}
