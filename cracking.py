#!/usr/bin/env python3
from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Optional, Tuple

from hashing import HashVerifier


@dataclass
class CrackResult:
    found: bool
    password: Optional[str]
    tried: int


class BruteForcer:
    """
    Exhaustively generates all candidates length N over charset, sequentially, exactly once.
    Single-threaded by construction.
    """

    def __init__(self, verifier: HashVerifier, charset: str, length: int) -> None:
        self.verifier = verifier
        self.charset = charset
        self.length = length

    def run(self) -> CrackResult:
        tried = 0
        for L in range(1, self.length + 1):
            for tup in itertools.product(self.charset, repeat=L):
                tried += 1
                candidate = "".join(tup)
                if self.verifier.verify(candidate):
                    return CrackResult(found=True, password=candidate, tried=tried)
        return CrackResult(found=False, password=None, tried=tried)