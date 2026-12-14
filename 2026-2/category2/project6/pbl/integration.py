"""Attach generated functions to the SDK's existing eth_call call sites."""


def install_generated():
    from generated.sync_ccip import handle_offchain_lookup
    from generated.async_ccip import async_handle_offchain_lookup
    import web3.eth.eth
    import web3.eth.async_eth

    web3.eth.eth.handle_offchain_lookup = handle_offchain_lookup
    web3.eth.async_eth.async_handle_offchain_lookup = async_handle_offchain_lookup
