#!/usr/bin/env python3
"""Exercise the native chain demo over loopback with valid and hostile peers."""
import argparse
import hashlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

from build_native_modules import ROOT, bundle


def listening(port):
    # Linux's socket table lets us wait without consuming the single accept.
    return any(line.split()[1].endswith(f":{port:04X}") and line.split()[3] == "0A"
               for line in Path("/proc/net/tcp").read_text().splitlines()[1:])


def wait_listening(proc, port):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Node server exited early ({proc.returncode})")
        if listening(port):
            return
        time.sleep(0.02)
    raise RuntimeError("Node server did not listen")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_server(node, port, checkpoint):
    return subprocess.Popen([str(node), "serve", str(port), str(checkpoint)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish_server(proc):
    try:
        out, err = proc.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise
    if proc.returncode:
        raise RuntimeError(f"Node server failed {proc.returncode}: {out} {err}")


def fake_sync(node, wire, checkpoint, trusted_digest=None, fragment=False):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(60)
        port = listener.getsockname()[1]

        def send():
            with listener.accept()[0] as peer:
                if fragment:
                    for i in range(0, len(wire), 13):
                        peer.sendall(wire[i:i + 13])
                        time.sleep(0.001)
                else:
                    peer.sendall(wire)

        thread = threading.Thread(target=send)
        thread.start()
        try:
            command = [str(node), "sync", str(port), str(checkpoint)]
            if trusted_digest is not None:
                command[1] = "resume"
                command.append(trusted_digest)
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        finally:
            thread.join(timeout=65)
        if thread.is_alive():
            raise RuntimeError("Fake peer did not finish")
        return result



def stalled_sync(node, checkpoint, drip=False, initial=b"partial"):
    # Keep the connection open after the supplied bytes until the node closes it.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        port = listener.getsockname()[1]

        stop = threading.Event()

        def send_partial():
            with listener.accept()[0] as peer:
                peer.settimeout(10)
                peer.sendall(initial)
                if drip:
                    while not stop.wait(0.7):
                        try:
                            peer.sendall(b"x")
                        except OSError:
                            break
                else:
                    peer.recv(1)

        thread = threading.Thread(target=send_partial)
        thread.start()
        try:
            result = subprocess.run([str(node), "sync", str(port), str(checkpoint)],
                                    capture_output=True, text=True, timeout=9)
        finally:
            stop.set()
            thread.join(timeout=11)
        if thread.is_alive():
            raise RuntimeError("Stalled peer did not observe connection closure")
        return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        source, node = folder / "node.ub", folder / "node"
        source.write_text(bundle(ROOT / "ubeloer_primitives/native_chain/node_cli.ub"))
        subprocess.run([str(args.compiler.resolve()), str(source), str(node)],
                       check=True, timeout=120)
        node.chmod(0o700)
        # Invalid endpoints must be rejected before opening sockets or writing files.
        port_checkpoint = folder / "port.ckpt"
        port_checkpoint.write_bytes(b"existing checkpoint")
        for mode, expected in (("serve", 4), ("sync", 4), ("sync-trusted", 5),
                               ("resume", 5), ("resume-trusted", 6)):
            arguments = [str(node), mode, "1", str(port_checkpoint), "0" * 64, "0" * 64, "extra"]
            for count in range(2, 8):
                if count == expected:
                    continue
                result = subprocess.run(arguments[:count], capture_output=True, timeout=5)
                if result.returncode not in (1, 50) or port_checkpoint.read_bytes() != b"existing checkpoint":
                    raise RuntimeError(f"Wrong argument count {count} reached {mode}")
        for port in ("", "0", "65536", "999999999999999999999999", "-1", "+1", "12x", " 80", "80 "):
            for mode in ("serve", "sync", "sync-trusted", "resume", "resume-trusted"):
                result = subprocess.run([str(node), mode, port, str(port_checkpoint), "invalid", "invalid"],
                                        capture_output=True, timeout=5)
                if result.returncode != 3 or port_checkpoint.read_bytes() != b"existing checkpoint":
                    raise RuntimeError(f"Invalid port {port!r} reached {mode}")
        for port in ("1", "65535"):
            # A bad digest stops execution before any connection attempt.
            result = subprocess.run([str(node), "sync-trusted", port, str(port_checkpoint), "invalid"],
                                    capture_output=True, timeout=5)
            if result.returncode != 51 or port_checkpoint.read_bytes() != b"existing checkpoint":
                raise RuntimeError(f"Valid boundary port {port} was rejected")
        served, synced = folder / "served.ckpt", folder / "synced.ckpt"
        port = free_port()
        proc = run_server(node, port, served)
        try:
            wait_listening(proc, port)
            result = subprocess.run([str(node), "sync", str(port), str(synced)],
                                    capture_output=True, text=True, timeout=60)
            if result.returncode or "NODE_SYNC_OK" not in result.stdout:
                raise RuntimeError(f"Node sync failed: {result.returncode} {result.stdout} {result.stderr}")
            finish_server(proc)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        if served.read_bytes() != synced.read_bytes():
            raise RuntimeError("Server and client checkpoints differ")

        # Capture the canonical wire from the native server for adversarial peers.
        port = free_port()
        proc = run_server(node, port, folder / "capture.ckpt")
        try:
            wait_listening(proc, port)
            with socket.create_connection(("127.0.0.1", port), timeout=60) as peer:
                chunks = []
                while chunk := peer.recv(464):
                    chunks.append(chunk)
            wire = b"".join(chunks)
            finish_server(proc)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        if len(wire) != 464:
            raise RuntimeError(f"Unexpected wire size {len(wire)}")
        bad_sig = bytearray(wire)
        bad_sig[368] ^= 1
        bad_digest = bytearray(wire)
        bad_digest[-1] ^= 1
        bad_time = bytearray(wire)
        bad_time[231] = 0  # second timestamp is no longer increasing
        for name, payload in (("signature", bad_sig), ("digest", bad_digest),
                              ("timestamp", bad_time), ("truncated", wire[:-1])):
            destination = folder / f"{name}.ckpt"
            destination.write_bytes(b"existing checkpoint")
            result = fake_sync(node, payload, destination)
            if result.returncode == 0 or destination.read_bytes() != b"existing checkpoint":
                raise RuntimeError(f"{name} peer was accepted or changed the checkpoint")
        # Recover from authenticated checkpoints at every supported height.
        def checkpoint_bytes(height, timestamp, head, accounts):
            return (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 777, height, timestamp)
                    + head + struct.pack(">Q", len(accounts))
                    + b"".join(struct.pack(">QQ", *account) for account in accounts))

        height0 = checkpoint_bytes(0, 1000, bytes(32), [(100, 0), (0, 0), (0, 0)])
        height1_head = hashlib.sha256(
            b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 777, 1)
            + wire[24:56] + wire[56:88] + struct.pack(">QQ", 1001, int.from_bytes(wire[16:24], "big"))
        ).digest()
        height1 = checkpoint_bytes(1, 1001, height1_head, [(75, 1), (25, 0), (0, 0)])
        height2 = bytes.fromhex(served.read_text())
        for height, checkpoint in enumerate((height0, height1, height2)):
            destination = folder / f"resume-{height}.ckpt"
            destination.write_text(checkpoint.hex())
            trusted = hashlib.sha256(checkpoint).hexdigest()
            result = fake_sync(node, wire, destination, trusted)
            if result.returncode or destination.read_bytes() != served.read_bytes():
                raise RuntimeError(f"Resume from height {height} failed: {result.returncode}")

        # A validly authenticated checkpoint from a different branch is rejected.
        alternate = bytearray(height1)
        alternate[37] ^= 1
        destination = folder / "alternate.ckpt"
        destination.write_text(alternate.hex())
        original = destination.read_bytes()
        result = fake_sync(node, wire, destination, hashlib.sha256(alternate).hexdigest())
        if result.returncode == 0 or destination.read_bytes() != original:
            raise RuntimeError("Nonancestor checkpoint was accepted or changed")

        # Local parsing and authentication must fail before trying the network.
        for name, contents, trusted in (
            ("bad-digest", height1.hex(), "0" * 64),
            ("bad-hex", "z" * 250, hashlib.sha256(height1).hexdigest()),
            ("oversized", "0" * 251, hashlib.sha256(height1).hexdigest()),
            ("bad-trust", height1.hex(), "x" * 64),
        ):
            destination = folder / f"{name}.ckpt"
            destination.write_text(contents)
            result = subprocess.run([str(node), "resume", "1", str(destination), trusted],
                                    capture_output=True, timeout=60)
            if result.returncode not in (51, 52, 53) or destination.read_text() != contents:
                raise RuntimeError(f"{name} local checkpoint was not rejected safely")

        # A FIFO without a writer must be rejected without blocking in open.
        fifo = folder / "checkpoint.fifo"
        os.mkfifo(fifo)
        result = subprocess.run([str(node), "resume", "1", str(fifo),
                                 hashlib.sha256(height1).hexdigest()],
                                capture_output=True, timeout=3)
        if result.returncode != 52 or not fifo.is_fifo():
            raise RuntimeError("FIFO checkpoint was not rejected safely")

        destination = folder / "resume-hostile.ckpt"
        destination.write_text(height1.hex())
        original = destination.read_bytes()
        result = fake_sync(node, bad_sig, destination, hashlib.sha256(height1).hexdigest())
        if result.returncode == 0 or destination.read_bytes() != original:
            raise RuntimeError("Hostile resume peer changed the checkpoint")

        destination = folder / "stalled.ckpt"
        destination.write_bytes(b"existing checkpoint")
        for drip in (False, True):
            result = stalled_sync(node, destination, drip=drip)
            if result.returncode != 32 or destination.read_bytes() != b"existing checkpoint":
                raise RuntimeError("Stalled peer was accepted or changed the checkpoint")
        for result in (fake_sync(node, wire + b"x", destination),
                       stalled_sync(node, destination, initial=wire)):
            if result.returncode != 32 or destination.read_bytes() != b"existing checkpoint":
                raise RuntimeError("Noncanonical frame was accepted or changed the checkpoint")
        fragmented = folder / "fragmented.ckpt"
        result = fake_sync(node, wire, fragmented, fragment=True)
        if result.returncode or fragmented.read_bytes() != served.read_bytes():
            raise RuntimeError("Valid fragmented frame was rejected")

        destination = folder / "blocked.ckpt"
        destination.write_bytes(b"existing checkpoint")
        temporary = folder / "blocked.ckpt.tmp"
        temporary.write_bytes(b"existing temporary")
        result = fake_sync(node, wire, destination)
        if (result.returncode == 0 or destination.read_bytes() != b"existing checkpoint"
                or temporary.read_bytes() != b"existing temporary"):
            raise RuntimeError("Checkpoint staging conflict changed existing files")
        temporary.unlink()
        if list(folder.glob("*.tmp")):
            raise RuntimeError("Temporary checkpoint left behind")
    print("Native loopback sync and adversarial peer checks passed")


if __name__ == "__main__":
    main()
