#!/usr/bin/env python3
"""Exercise the native chain demo over loopback with valid and hostile peers."""
import argparse
from pathlib import Path
import socket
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


def fake_sync(node, wire, checkpoint):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(60)
        port = listener.getsockname()[1]

        def send():
            with listener.accept()[0] as peer:
                peer.sendall(wire)

        thread = threading.Thread(target=send)
        thread.start()
        try:
            result = subprocess.run([str(node), "sync", str(port), str(checkpoint)],
                                    capture_output=True, text=True, timeout=60)
        finally:
            thread.join(timeout=65)
        if thread.is_alive():
            raise RuntimeError("Fake peer did not finish")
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
