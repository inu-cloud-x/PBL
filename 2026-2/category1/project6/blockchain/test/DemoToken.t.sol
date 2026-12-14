// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "../src/DemoToken.sol";

contract TokenSpender {
    function spend(DemoToken token, address from, address to, uint256 amount) external {
        require(token.transferFrom(from, to, amount));
    }
}

contract DemoTokenTest {
    function testInitialSupply() public {
        DemoToken token = new DemoToken(address(this));
        require(token.totalSupply() == 1_000 ether);
        require(token.balanceOf(address(this)) == 1_000 ether);
    }

    function testTransferAndAllowance() public {
        DemoToken token = new DemoToken(address(this));
        TokenSpender spender = new TokenSpender();
        require(token.transfer(address(0xBEEF), 100 ether));
        require(token.balanceOf(address(0xBEEF)) == 100 ether);
        require(token.approve(address(spender), 40 ether));
        spender.spend(token, address(this), address(0xCAFE), 40 ether);
        require(token.balanceOf(address(0xCAFE)) == 40 ether);
        require(token.allowance(address(this), address(spender)) == 0);
    }

    function testRejectZeroRecipient() public {
        DemoToken token = new DemoToken(address(this));
        try token.transfer(address(0), 1) { revert("expected revert"); } catch {}
    }

    function testRejectOverspend() public {
        DemoToken token = new DemoToken(address(this));
        try token.transfer(address(0xBEEF), 1_001 ether) { revert("expected revert"); } catch {}
    }
}
