# zephyrcoin.py
import hashlib
import time
import json
import binascii
from typing import List, Dict, Optional
from dataclasses import dataclass, asdict
from ecdsa import SigningKey, SECP256k1, VerifyingKey
import asyncio
import websockets

# ========================================
# Configuration
# ========================================
GENESIS_COINBASE_DATA = "ZephyrCoin genesis block - 2025"
INITIAL_DIFFICULTY = 0x1d00ffff               # Same as Bitcoin's genesis difficulty
TARGET_BLOCK_TIME = 120                        # 2 minutes per block
DIFFICULTY_ADJUSTMENT_INTERVAL = 10           # Recalculate every 10 blocks

@dataclass
class TransactionInput:
    prev_tx_hash: str          # hex
    output_index: int          # vout
    signature: Optional[bytes] = None   # scriptSig (we use raw signature for simplicity)
    pubkey: Optional[bytes] = None

@dataclass
class TransactionOutput:
    amount: int                # in satoshis (smallest unit)
    pubkey_hash: bytes         # 20-byte RIPEMD160(SHA256(pubkey))

@dataclass
class Transaction:
    version: int = 1
    inputs: List[TransactionInput] = None
    outputs: List[TransactionOutput] = None
    locktime: int = 0
    txid: str = ""

    def __post_init__(self):
        self.inputs = self.inputs or []
        self.outputs = self.outputs or []

    def compute_hash(self) -> str:
        # Simple double SHA256 of serialized transaction (without signatures for txid)
        raw = json.dumps({
            "version": self.version,
            "inputs": [{"prev_tx_hash": i.prev_tx_hash, "output_index": i.output_index} for i in self.inputs],
            "outputs": [{"amount": o.amount, "pubkey_hash": binascii.hexlify(o.pubkey_hash).decode()} for o in self.outputs],
            "locktime": self.locktime
        }, sort_keys=True).encode()
        return hashlib.sha256(hashlib.sha256(raw).digest()).digest().hex()

    def sign_input(self, input_index: int, private_key: SigningKey):
        # Very simplified signing – in production use proper script evaluation
        tx_copy = Transaction(
            version=self.version,
            inputs=[TransactionInput(i.prev_tx_hash, i.output_index) for i in self.inputs],
            outputs=self.outputs,
            locktime=self.locktime
        )
        hash_to_sign = bytes.fromhex(tx_copy.compute_hash())
        signature = private_key.sign_digest(hash_to_sign, sigencode=ecdsa.util.sigencode_der)
        self.inputs[input_index].signature = signature
        self.inputs[input_index].pubkey = private_key.verifying_key.to_string()

@dataclass
class Block:
    version: int
    prev_block_hash: str
    merkle_root: str
    timestamp: int
    bits: int                  # compact difficulty
    nonce: int
    transactions: List[Transaction]
    block_hash: str = ""

    def compute_merkle_root(self) -> str:
        tx_hashes = [bytes.fromhex(tx.compute_hash()) for tx in self.transactions]
        while len(tx_hashes) > 1:
            if len(tx_hashes) % 2:
                tx_hashes.append(tx_hashes[-1])
            new_level = []
            for i in range(0, len(tx_hashes), 2):
                combined = tx_hashes[i] + tx_hashes[i+1]
                new_level.append(hashlib.sha256(hashlib.sha256(combined).digest()).digest())
            tx_hashes = new_level
        return tx_hashes[0].hex() if tx_hashes else "0"*64

    def header_hex(self) -> str:
        return (self.version.to_bytes(4, "little").hex() +
                bytes.fromhex(self.prev_block_hash)[::-1].hex() +
                bytes.fromhex(self.merkle_root)[::-1].hex() +
                self.timestamp.to_bytes(4, "little").hex() +
                self.bits.to_bytes(4, "little").hex() +
                self.nonce.to_bytes(4, "little").hex())

    def compute_hash(self) -> str:
        header = bytes.fromhex(self.header_hex())
        return hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()

# ========================================
# Updated Configuration
# ========================================
TARGET_BLOCK_TIME = 120                        # 2 minutes per block (like Bitcoin's 10 min, but faster)
DIFFICULTY_ADJUSTMENT_INTERVAL = 10            # Retarget every 10 blocks
MAX_RETARGET_FACTOR = 4                        # Difficulty can at most 4x or 1/4x

class Blockchain:
    def __init__(self):
        self.chain: List[Block] = []
        self.utxos: Dict[str, List[TransactionOutput]] = {}
        self.create_genesis_block()

    def create_genesis_block(self):
        coinbase_tx = Transaction(
            inputs=[TransactionInput("0"*64, 0xffffffff)],
            outputs=[TransactionOutput(
                amount=50_00000000,  # 50 ZEP (8 decimals)
                pubkey_hash=hashlib.new('ripemd160', b"ZephyrCoinGenesis").digest()
            )]
        )
        coinbase_tx.txid = coinbase_tx.compute_hash()

        genesis = Block(
            version=1,
            prev_block_hash="0"*64,
            merkle_root="",
            timestamp=1733356800,  # Dec 5, 2025 00:00:00 UTC
            bits=0x1d00ffff,       # Classic Bitcoin genesis difficulty
            nonce=0,
            transactions=[coinbase_tx]
        )
        genesis.merkle_root = genesis.compute_merkle_root()
        genesis.block_hash = self.mine_block(genesis)
        self.chain.append(genesis)
        self.update_utxos(genesis)
        print(f"Genesis block created: {genesis.block_hash}")

    def bits_to_target(self, bits: int) -> int:
        """Convert compact bits to 256-bit target"""
        exp = bits >> 24
        mant = bits & 0xffffff
        if exp <= 3:
            return mant >> (8 * (3 - exp))
        else:
            return mant * (256 ** (exp - 3))

    def target_to_bits(self, target: int) -> int:
        """Convert 256-bit target back to compact bits"""
        if target == 0:
            return 0
        target_bytes = target.to_bytes(32, 'big')
        # Find first non-zero byte
        for i, b in enumerate(target_bytes):
            if b != 0:
                break
        else:
            i = 31
            b = 1

        if i >= 3 and target_bytes[i-3] >= 0x80:  # rounding up
            i -= 3
            mant = ((target_bytes[i] << 24) |
                    (target_bytes[i+1] << 16) |
                    (target_bytes[i+2] << 8) |
                    target_bytes[i+3]) >> 8
            exp = i + 4
        else:
            mant = ((target_bytes[i] << 16) |
                    (target_bytes[i+1] << 8) |
                    target_bytes[i+2])
            exp = i + 3

        return (exp << 24) | (mant & 0xffffff)

    def retarget_difficulty(self) -> int:
        """Bitcoin-style retarget every N blocks"""
        if len(self.chain) <= DIFFICULTY_ADJUSTMENT_INTERVAL:
            return INITIAL_DIFFICULTY

        last_adjustment_block = self.chain[-DIFFICULTY_ADJUSTMENT_INTERVAL]
        latest_block = self.chain[-1]

        actual_time = latest_block.timestamp - last_adjustment_block.timestamp
        expected_time = TARGET_BLOCK_TIME * DIFFICULTY_ADJUSTMENT_INTERVAL

        # Clamp to 1/4x – 4x change (Bitcoin rule)
        if actual_time < expected_time // 4:
            actual_time = expected_time // 4
        if actual_time > expected_time * 4:
            actual_time = expected_time * 4

        old_target = self.bits_to_target(last_adjustment_block.bits)
        new_target = (old_target * actual_time) // expected_time

        return self.target_to_bits(new_target)

    def mine_block(self, block: Block) -> str:
        target = self.bits_to_target(block.bits)
        print(f"Mining block {len(self.chain)+1} | Difficulty bits: {hex(block.bits)} | Target: ~1 in {target.bit_length()-1}")

        start_time = time.time()
        while True:
            hash_result = block.compute_hash()
            hash_int = int(hash_result, 16)

            if hash_int < target:
                elapsed = time.time() - start_time
                print(f"Block mined in {elapsed:.2f}s! Hash: {hash_result}")
                return hash_result

            block.nonce += 1

            # Optional: dynamic update display
            if block.nonce % 50000 == 0:
                elapsed = time.time() - start_time
                print(f"   Nonce: {block.nonce:,} | {elapsed:.1f}s | {hash_result}")

    def add_block(self, block: Block) -> bool:
        latest = self.get_latest_block()

        # 1. Check chain continuity
        if block.prev_block_hash != latest.block_hash:
            print("Invalid prev_block_hash")
            print("Invalid prev_block_hash")
            return False

        # 2. Verify Merkle root
        if block.merkle_root != block.compute_merkle_root():
            print("Invalid Merkle root")
            return False

        # 3. Verify PoW
        if int(block.compute_hash(), 16) >= self.bits_to_target(block.bits):
            print("Invalid PoW")
            return False

        # 4. Set correct difficulty for next block
        if len(self.chain) % DIFFICULTY_ADJUSTMENT_INTERVAL == 0 and len(self.chain) != 0:
            block.bits = self.retarget_difficulty()
            print(f"Difficulty retargeted! New bits: {hex(block.bits)}")

        # Accept block
        self.chain.append(block)
        self.update_utxos(block)
        print(f"Block #{len(self.chain)} accepted | {time.strftime('%Y-%m-%d %H:%M', time.localtime(block.timestamp))} | {block.block_hash[:16]}...")
        return True

    def get_latest_block(self) -> Block:
        return self.chain[-1]

    def update_utxos(self, block: Block):
        for tx in block.transactions:
            # Spend inputs
            for inp in tx.inputs:
                if inp.prev_tx_hash != "0"*64:
                    if inp.prev_tx_hash in self.utxos:
                        outputs = self.utxos[inp.prev_tx_hash]
                        if inp.output_index < len(outputs):
                            outputs[inp.output_index] = None
            # Add new outputs
            self.utxos[tx.txid] = tx.outputs.copy()

# Simple wallet
class Wallet:
    def __init__(self):
        self.private_key = SigningKey.generate(curve=SECP256k1)
        self.public_key = self.private_key.verifying_key
        self.address = self.public_key_to_address()

    def public_key_to_address(self) -> str:
        pub_bytes = self.public_key.to_string()
        sha = hashlib.sha256(pub_bytes).digest()
        ripemd = hashlib.new('ripemd160', sha).digest()
        return "Z" + binascii.hexlify(ripemd).decode()  # Zephyr addresses start with Z

async def miner_loop():
    blockchain = Blockchain()
    wallet = Wallet()
    print(f"Miner wallet: {wallet.address}\n")

    while True:
        coinbase_tx = Transaction(
            inputs=[TransactionInput("0"*64, 0xffffffff)],
            outputs=[TransactionOutput(
                amount=50_00000000,  # 50.00000000 ZEP
                pubkey_hash=hashlib.new('ripemd160', hashlib.sha256(wallet.public_key.to_string()).digest()).digest()
            )]
        )
        coinbase_tx.txid = coinbase_tx.compute_hash()

        new_block = Block(
            version=1,
            prev_block_hash=blockchain.get_latest_block().block_hash,
            merkle_root="",
            timestamp=int(time.time()),
            bits=blockchain.get_latest_block().bits,  # inherit current difficulty
            nonce=0,
            transactions=[coinbase_tx]
        )

        new_block.merkle_root = new_block.compute_merkle_root()
        new_block.block_hash = blockchain.mine_block(new_block)
        blockchain.add_block(new_block)

        await asyncio.sleep(0.1)  # let other coroutines breathe

if __name__ == "__main__":
    asyncio.run(miner_loop())

