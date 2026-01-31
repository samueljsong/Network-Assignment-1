#!/usr/bin/env python3
from __future__ import annotations

import argparse
import socket
import time

from common import MessageIO, Job, Result, PROTOCOL_VERSION
from cracking import BruteForcer
from hashing import build_verifier, detect_algorithm_name


class WorkerApp:
    def __init__(self, controller_host: str, port: int) -> None:
        self.controller_host = controller_host
        self.port = port

    def run(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.controller_host, self.port))

        try:
            # Register
            MessageIO.send_msg(sock, {"type": "REGISTER", "v": PROTOCOL_VERSION})

            # Receive job
            job_msg = MessageIO.recv_msg(sock)
            job = Job.from_dict(job_msg)

            # Build verifier (supports bcrypt/yescrypt/sha*/md5 depending on environment)
            algo = detect_algorithm_name(job.full_hash)
            verifier = build_verifier(job.full_hash)

            # Crack single-threaded
            t0 = time.perf_counter()
            brute = BruteForcer(verifier=verifier, charset=job.charset, length=job.length)
            crack_res = brute.run()
            t1 = time.perf_counter()

            compute_time = t1 - t0
            result = Result(found=crack_res.found, password=crack_res.password, compute_time=compute_time)

            # Send result
            MessageIO.send_msg(sock, result.to_dict())
            return 0

        finally:
            try:
                sock.close()
            except Exception:
                pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", required=True, help="Controller host/IP")
    parser.add_argument("-p", type=int, required=True, help="Controller port")
    args = parser.parse_args()

    app = WorkerApp(args.c, args.p)
    raise SystemExit(app.run())


if __name__ == "__main__":
    main()
