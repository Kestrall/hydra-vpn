"""Proxy SOCKS5 minimal (CONNECT, sans authentification), stdlib asyncio.

Les connexions sortent avec la table de routage du conteneur, donc par le tunnel ; le coupe-circuit jette tout
le reste. Le nom de domaine est résolu ici (socks5h), par le DNS du tunnel : pas de fuite DNS côté PC.
"""
import asyncio
import ipaddress
import socket


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            w.close()
        except OSError:
            pass


def reply(code):
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


async def handle(r, w):
    try:
        ver, n = await asyncio.wait_for(r.readexactly(2), 20)
        methods = await r.readexactly(n)
        if ver != 5 or 0 not in methods:
            w.write(b"\x05\xff")
            return
        w.write(b"\x05\x00")
        ver, cmd, _, atyp = await asyncio.wait_for(r.readexactly(4), 20)
        if atyp == 1:
            host = socket.inet_ntoa(await r.readexactly(4))
        elif atyp == 3:
            host = (await r.readexactly((await r.readexactly(1))[0])).decode("idna")
        elif atyp == 4:
            host = str(ipaddress.IPv6Address(await r.readexactly(16)))
        else:
            w.write(reply(8))
            return
        port = int.from_bytes(await r.readexactly(2), "big")
        if cmd != 1:                                  # seul CONNECT est géré
            w.write(reply(7))
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port, family=socket.AF_INET), 20)
        except socket.gaierror:
            w.write(reply(4))
            return
        except (OSError, asyncio.TimeoutError):
            w.write(reply(5))
            return
        w.write(reply(0))
        await w.drain()
        await asyncio.gather(pipe(r, uw), pipe(ur, w))
    except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeError):
        pass
    finally:
        try:
            w.close()
        except OSError:
            pass


def serve(host, port):
    async def main():
        srv = await asyncio.start_server(handle, host, port, reuse_address=True)
        async with srv:
            await srv.serve_forever()
    asyncio.run(main())
