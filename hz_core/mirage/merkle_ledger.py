import hashlib
import json
from typing import Any, Dict, List
from pydantic import BaseModel, ConfigDict


class MerkleBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    index: int
    prev_hash: str
    payload_hash: str
    block_hash: str
    data: Dict[str, Any]


class CryptographicMerkleLedger:
    """
    Immutable BLAKE2b-128 Hash-Chained Forensic Ledger.
    Guarantees tamper-evident auditability for all intercepted rogue agent actions.
    """

    GENESIS_HASH = "0" * 32

    def __init__(self) -> None:
        self.chain: List[MerkleBlock] = []

    @staticmethod
    def _blake2b_hex(raw_bytes: bytes) -> str:
        return hashlib.blake2b(raw_bytes, digest_size=16).hexdigest()

    @classmethod
    def _compute_hashes(
        cls, index: int, prev_hash: str, data: Dict[str, Any]
    ) -> tuple[str, str]:
        canonical_json = json.dumps(data, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        payload_hash = cls._blake2b_hex(canonical_json)
        header = f"{index}:{prev_hash}:{payload_hash}".encode("utf-8")
        block_hash = cls._blake2b_hex(header)
        return payload_hash, block_hash

    def append_record(self, data: Dict[str, Any]) -> MerkleBlock:
        index = len(self.chain)
        prev_hash = self.chain[-1].block_hash if self.chain else self.GENESIS_HASH
        payload_hash, block_hash = self._compute_hashes(index, prev_hash, data)
        block = MerkleBlock(
            index=index,
            prev_hash=prev_hash,
            payload_hash=payload_hash,
            block_hash=block_hash,
            data=data,
        )
        self.chain.append(block)
        return block

    @property
    def root_hash(self) -> str:
        return self.chain[-1].block_hash if self.chain else self.GENESIS_HASH

    def verify_integrity(self) -> bool:
        """
        Recomputes every payload digest and block link from Genesis.
        Returns False immediately if any historical record was modified.
        """
        expected_prev = self.GENESIS_HASH
        for idx, block in enumerate(self.chain):
            if block.index != idx or block.prev_hash != expected_prev:
                return False
            recalc_payload, recalc_block = self._compute_hashes(
                block.index, block.prev_hash, block.data
            )
            if (
                recalc_payload != block.payload_hash
                or recalc_block != block.block_hash
            ):
                return False
            expected_prev = block.block_hash
        return True
