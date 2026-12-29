"""Join the native ARTEX recorder and its task proxy over the private audit mount.

The worker still has only its task network. Neither that network nor the
shared egress bridge can reach a new controller port. No HTTP parsing here.
"""
import asyncio
import os
from pathlib import Path
import sys


async def pump(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def bridge(reader, writer, dest):
    peer = None
    try:
        if isinstance(dest, Path):
            other, peer = await asyncio.open_unix_connection(dest)
        else:
            other, peer = await asyncio.open_connection("127.0.0.1", dest)
        await asyncio.gather(pump(reader, peer), pump(other, writer))
    except OSError:
        pass  # The only failure path is to close. Never fall back to direct access.
    finally:
        if peer:
            peer.close()
        writer.close()


async def ready(*ports):
    for port in ports:
        for _ in range(100):
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                break
            except OSError:
                await asyncio.sleep(.05)
        else:
            raise RuntimeError(f"ARTEX listener {port} unavailable")


async def run(task=None, check=False):
    if task:
        # Controller. Only the public CA goes to the isolated worker.
        audit = Path("/app/data/egress-audit") / task
        if check:
            await ready(8788, 8811)
            if not (audit / "record.sock").is_socket():
                raise RuntimeError("ARTEX recorder socket unavailable")
            return
        work = Path("/app/data/tasks") / task
        for directory in (audit, work):
            directory.mkdir(mode=0o755, exist_ok=True)
            if directory.resolve() != directory:
                raise ValueError("unexpected ARTEX task mount")
        cert = Path("/app/data/traffic/_ca/mitmproxy-ca-cert.pem").read_bytes()
        if b"PRIVATE KEY" in cert or b"BEGIN CERTIFICATE" not in cert:
            raise ValueError("invalid recorder certificate")
        public = work / ".artex-recorder.crt"
        public.unlink(missing_ok=True)
        with public.open("xb") as out:
            out.write(cert)
            os.fchmod(out.fileno(), 0o644)
        local, target, port, remote = audit / "record.sock", 8788, 8811, audit / "policy.sock"
        listen = "127.0.0.1"
    else:
        # Proxy container. Its original 3128 listener now sits behind the recorder.
        local, target, port, remote = Path("/audit/policy.sock"), 3129, 3128, Path("/audit/record.sock")
        listen = "0.0.0.0"
        policy = await asyncio.create_subprocess_exec("/usr/local/bin/artex-egress-proxy",
                                                      env={**os.environ, "ARTEX_PROXY_PORT": str(target)})
        await ready(target)
    local.unlink(missing_ok=True)
    async with await asyncio.start_unix_server(lambda r, w: bridge(r, w, target), path=local), \
               await asyncio.start_server(lambda r, w: bridge(r, w, remote), listen, port):
        if task:
            os.chown(local, 10001, 10001)
            local.chmod(0o600)
            await asyncio.Future()
        else:
            raise SystemExit(await policy.wait())


if __name__ == "__main__":
    asyncio.run(run(*sys.argv[1:]))
