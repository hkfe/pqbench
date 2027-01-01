import socket, struct, time, sys
TCP_CONNECTION_INFO = 0x106
def info(s):
    b = s.getsockopt(socket.IPPROTO_TCP, TCP_CONNECTION_INFO, 120)
    txp, txb, rtxb, rxp, rxb, rxooo, rtxp = struct.unpack_from("<7Q", b, 56)
    srtt = struct.unpack_from("<I", b, 4+4*10)[0]
    return dict(txp=txp, rtxp=rtxp, rtxb=rtxb, srtt=srtt)
res = []
for line in open("/tmp/lsrv/ch.txt"):
    host, hx = line.split(); ch = bytes.fromhex(hx)
    for rep in range(3):
        for cond in ("C", "G"):
            s = socket.create_connection((host, 443), timeout=5)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            t0 = time.monotonic(); s.sendall(ch)
            if cond == "G": s.sendall(b"\x14\x03\x03\x00\x01\x01")
            got = 0; tfb = None
            s.settimeout(3)
            try:
                while got < 3000:
                    d = s.recv(65536)
                    if not d: break
                    if tfb is None: tfb = (time.monotonic() - t0) * 1e3
                    got += len(d)
            except socket.timeout: pass
            i = info(s); s.close()
            print(host, cond, rep, f"tfb={tfb and round(tfb,1)}", i, flush=True)
            time.sleep(1.1)
