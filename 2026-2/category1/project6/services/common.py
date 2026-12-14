"""Small read-only Ethereum helpers shared by the two lab APIs."""

import os

from web3 import Web3


WEI = 10**18
TOKEN_ABI = [
    {"type": "function", "name": "balanceOf", "stateMutability": "view", "inputs": [{"name": "account", "type": "address"}], "outputs": [{"type": "uint256"}]},
    {"type": "function", "name": "transfer", "stateMutability": "nonpayable", "inputs": [{"name": "to", "type": "address"}, {"name": "value", "type": "uint256"}], "outputs": [{"type": "bool"}]},
    {"type": "event", "name": "Transfer", "anonymous": False, "inputs": [{"name": "from", "type": "address", "indexed": True}, {"name": "to", "type": "address", "indexed": True}, {"name": "value", "type": "uint256", "indexed": False}]},
]


def client() -> tuple[Web3, object]:
    w3 = Web3(Web3.HTTPProvider(os.environ["KCG_RPC_URL"], request_kwargs={"timeout": 8}))
    if not w3.is_connected() or w3.eth.chain_id != 31337:
        raise RuntimeError("Local chain unavailable")
    token = w3.eth.contract(address=Web3.to_checksum_address(os.environ["KCG_TOKEN_CONTRACT"]), abi=TOKEN_ABI)
    return w3, token


def checksum(value: str) -> str:
    if not Web3.is_address(value):
        raise ValueError("Invalid address")
    return Web3.to_checksum_address(value)
