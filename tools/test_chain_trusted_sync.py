#!/usr/bin/env python3
"""Check independently pinned checkpoint digests over native loopback sync."""
import argparse
import hashlib
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading

from build_native_modules import ROOT, bundle
from test_chain_node_sync import finish_server, free_port, run_server, wait_listening


def alternate_wire(wire, checkpoint):
    # Keep the valid signed transfer and choose another valid work nonce.
    # The resulting header and checkpoint differ from the trusted endpoint.
    parent, state_root = wire[240:272], wire[272:304]
    old_nonce = int.from_bytes(wire[232:240], "big")
    target = (1 << 248) - 1
    for nonce in range(4096):
        if nonce == old_nonce:
            continue
        head = hashlib.sha256(b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 777, 2)
                              + parent + state_root + struct.pack(">QQ", 1002, nonce)).digest()
        if int.from_bytes(head, "big") <= target:
            break
    else:
        raise RuntimeError("Could not find alternate valid work nonce")
    altered = bytearray(wire)
    altered[232:240] = struct.pack(">Q", nonce)
    new_checkpoint = bytearray(checkpoint)
    new_checkpoint[37:69] = head
    altered[432:] = hashlib.sha256(new_checkpoint).digest()
    return bytes(altered), bytes(new_checkpoint)


def sync_from_peer(node, wire, destination, trusted=None, local=None):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(15)
        port = listener.getsockname()[1]

        def send():
            with listener.accept()[0] as peer:
                peer.sendall(wire)

        thread = threading.Thread(target=send)
        thread.start()
        try:
            if local is not None:
                mode = "resume" if trusted is None else "resume-trusted"
            else:
                mode = "sync" if trusted is None else "sync-trusted"
            command = [str(node), mode, str(port), str(destination)]
            if local is not None:
                command.append(local)
            if trusted is not None:
                command.append(trusted)
            return subprocess.run(command, capture_output=True, text=True, timeout=30)
        finally:
            thread.join(timeout=16)
            if thread.is_alive():
                raise RuntimeError("Peer did not finish")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        source, node = folder / "node.ub", folder / "node"
        source.write_text(bundle(ROOT / "ubeloer_primitives/native_chain/node_cli.ub"))
        subprocess.run([str(args.compiler.resolve()), str(source), str(node)], check=True, timeout=120)
        node.chmod(0o700)
        served = folder / "served.ckpt"
        port = free_port()
        proc = run_server(node, port, served)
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
            raise RuntimeError("Invalid native wire length")
        checkpoint = bytes.fromhex(served.read_text())
        trusted = hashlib.sha256(checkpoint).hexdigest()
        alternate, alternate_checkpoint = alternate_wire(wire, checkpoint)

        destination = folder / "trusted.ckpt"
        result = sync_from_peer(node, wire, destination, trusted)
        if result.returncode or bytes.fromhex(destination.read_text()) != checkpoint:
            raise RuntimeError(f"Trusted sync failed: {result.returncode}")

        # The alternate is valid under consensus rules and accepted by legacy
        # sync, but its checkpoint differs from the independently pinned one.
        legacy = folder / "legacy.ckpt"
        result = sync_from_peer(node, alternate, legacy)
        if result.returncode or bytes.fromhex(legacy.read_text()) != alternate_checkpoint:
            raise RuntimeError(f"Alternate fixture was not valid: {result.returncode}")
        destination.write_bytes(b"existing checkpoint")
        result = sync_from_peer(node, alternate, destination, trusted)
        if result.returncode != 55 or destination.read_bytes() != b"existing checkpoint":
            raise RuntimeError("Alternate endpoint bypassed the trusted digest")

        # Both branches share the first block. Pinning the local checkpoint
        # alone cannot distinguish their valid second blocks.
        first_head = hashlib.sha256(
            b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 777, 1)
            + wire[24:56] + wire[56:88] + struct.pack(">QQ", 1001, int.from_bytes(wire[16:24], "big"))
        ).digest()
        local_checkpoint = (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 777, 1, 1001)
                            + first_head + struct.pack(">Q6Q", 3, 75, 1, 25, 0, 0, 0))
        local_digest = hashlib.sha256(local_checkpoint).hexdigest()
        resumed = folder / "resumed.ckpt"
        resumed.write_text(local_checkpoint.hex())
        result = sync_from_peer(node, wire, resumed, trusted, local_digest)
        if result.returncode or bytes.fromhex(resumed.read_text()) != checkpoint:
            raise RuntimeError("Trusted resume failed for the pinned endpoint")

        resumed.write_text(local_checkpoint.hex())
        result = sync_from_peer(node, alternate, resumed, local=local_digest)
        if result.returncode or bytes.fromhex(resumed.read_text()) != alternate_checkpoint:
            raise RuntimeError("Alternate descendant was not valid for ordinary resume")
        resumed.write_text(local_checkpoint.hex())
        result = sync_from_peer(node, alternate, resumed, trusted, local_digest)
        if result.returncode != 55 or resumed.read_text() != local_checkpoint.hex():
            raise RuntimeError("Trusted resume accepted an alternate descendant")

        for local, terminal, expected in (("x" * 64, trusted, 51),
                                          (local_digest, "x" * 64, 51),
                                          ("0" * 64, trusted, 53)):
            result = subprocess.run([str(node), "resume-trusted", "12345", str(resumed), local, terminal],
                                    capture_output=True, timeout=10)
            if result.returncode != expected or resumed.read_text() != local_checkpoint.hex():
                raise RuntimeError("Invalid resume anchors changed the checkpoint")

        corrupt = bytearray(wire)
        corrupt[368] ^= 1
        result = sync_from_peer(node, corrupt, destination, trusted)
        if result.returncode == 0 or destination.read_bytes() != b"existing checkpoint":
            raise RuntimeError("Corrupt signature changed the checkpoint")
        result = subprocess.run([str(node), "sync-trusted", "12345", str(destination), "x" * 64],
                                capture_output=True, timeout=10)
        if result.returncode != 51 or destination.read_bytes() != b"existing checkpoint":
            raise RuntimeError("Malformed trusted digest was not rejected")
    print("Trusted checkpoint sync checks passed")


if __name__ == "__main__":
    main()
