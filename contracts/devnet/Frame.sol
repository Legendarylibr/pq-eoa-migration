// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Frame: the EIP-8141 instructions an account needs, as Solidity functions.
/// @notice EIP-8141 at `4ac9c0fd`, the revision hegota-devnet-0 runs. Compile with the compiler built
///         by `solc/build.sh` and `--evm-version osaka+eip8141+eip7851`.
/// @dev A claim here is a fixed 32-byte key followed by a 32-byte message, and `HASCLAIM` takes both
///      as stack words. The current EIP text instead length-prefixes the claim and passes a memory
///      slice; that revision is in `contracts/draft/`.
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
    uint256 internal constant TX_SIG_HASH = 0x08;
    uint256 internal constant TX_CURRENT_FRAME = 0x0a;
    uint256 internal constant FRAME_MODE = 0x02;
    uint256 internal constant FRAME_ALLOWED_SCOPE = 0x06;

    /// The canonical signature hash: what the transaction's signers signed.
    function sigHash() internal view returns (bytes32 h) {
        assembly {
            h := txparam(TX_SIG_HASH)
        }
    }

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

    /// Whether a PROOF frame of this transaction proved that `key` authorized `message` under
    /// `verifier`. The protocol checked the proof before any other frame ran, so this is a lookup.
    /// Pass a `verifier` you trust: any contract can act as a verifier.
    function hasClaim(address verifier, bytes32 key, bytes32 message) internal view returns (bool proven) {
        assembly {
            proven := hasclaim(verifier, key, message)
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
