from zephyrcoin import Blockchain, Wallet, Transaction, TransactionInput, TransactionOutputon

def test_basic_mining():
    bc = Blockchain()
    wallet = Wallet()
    coinbase = Transaction(
        inputs=[TransactionInput("0"*64, 0xffffffff)],
        outputs=[TransactionOutput(
            amount=50_00000000,
            pubkey_hash=hashlib.new('ripemd160', hashlib.sha256(wallet.public_key.to_string()).digest()).digest()
        )]
    )
    coinbase.txid = coinbase.compute_hash()
    new_block = Block(
        version=1,
        prev_block_hash=bc.get_latest_block().block_hash,
        merkle_root="",
        timestamp=int(time.time()),
        bits=bc.get_latest_block().bits,
        nonce=0,
        transactions=[coinbase]
    )
    new_block.merkle_root = new_block.compute_merkle_root()
    new_block.block_hash = bc.mine_block(new_block)
    assert bc.add_block(new_block)

