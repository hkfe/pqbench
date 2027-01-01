import socket, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("192.168.64.1", 18443)); s.listen(16)
def h(c):
    c.settimeout(2); n=0
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            n+=len(d)
    except Exception: pass
    print("got", n, flush=True); c.close()
while True:
    c,a=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
