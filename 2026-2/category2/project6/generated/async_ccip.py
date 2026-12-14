# Derived from web3.py 7.13.0 (MIT). Generated; do not edit.
from pbl.worker_client import fetch_async
from typing import Any, Dict
from aiohttp import ClientSession, ClientTimeout
from eth_abi import abi
from eth_typing import URI
from web3._utils.http import DEFAULT_HTTP_TIMEOUT
from web3._utils.type_conversion import to_bytes_if_hex, to_hex_if_bytes
from web3.exceptions import MultipleFailedRequests, Web3ValidationError
from web3.types import TxParams

async def async_handle_offchain_lookup(offchain_lookup_payload: Dict[str, Any], transaction: TxParams) -> bytes:
    formatted_sender = to_hex_if_bytes(offchain_lookup_payload['sender']).lower()
    formatted_data = to_hex_if_bytes(offchain_lookup_payload['callData']).lower()
    if formatted_sender != to_hex_if_bytes(transaction['to']).lower():
        raise Web3ValidationError('Cannot handle OffchainLookup raised inside nested call. Returned `sender` value does not equal `to` address in transaction.')
    session = ClientSession()
    for url in offchain_lookup_payload['urls']:
        formatted_url = URI(str(url).replace('{sender}', str(formatted_sender)).replace('{data}', str(formatted_data)))
        try:
            if '{data}' in url and '{sender}' in url:
                response = await fetch_async(formatted_url, None, DEFAULT_HTTP_TIMEOUT)
            else:
                response = await fetch_async(formatted_url, {'data': formatted_data, 'sender': formatted_sender}, DEFAULT_HTTP_TIMEOUT)
        except Exception:
            continue
        if 400 <= response.status <= 499:
            await session.close()
            response.raise_for_status()
        if not 200 <= response.status <= 299:
            continue
        result = await response.json()
        if 'data' not in result.keys():
            await session.close()
            raise Web3ValidationError("Improperly formatted response for offchain lookup HTTP request - missing 'data' field.")
        encoded_data_with_function_selector = b''.join([to_bytes_if_hex(offchain_lookup_payload['callbackFunction']), abi.encode(['bytes', 'bytes'], [to_bytes_if_hex(result['data']), to_bytes_if_hex(offchain_lookup_payload['extraData'])])])
        await session.close()
        return encoded_data_with_function_selector
    await session.close()
    raise MultipleFailedRequests('Offchain lookup failed for supplied urls.')
