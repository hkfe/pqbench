import socket, ssl, subprocess, sys, time, random
dst=sys.argv[1]; port=int(sys.argv[2]); guard=sys.argv[3]=="G"; iface="lima0"
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
inc,out=ssl.MemoryBIO(),ssl.MemoryBIO(); o=ctx.wrap_bio(inc,out,server_hostname="example.com")
try: o.do_handshake()
except ssl.SSLWantReadError: pass
ch=out.read()
sp=random.randint(40000,60000)
cap=subprocess.Popen(["tcpdump","-i",iface,"-n","-U","-w",f"/tmp/lt_{sys.argv[3]}_{sp}.pcap",f"host {dst} and tcp port {sp}"],stderr=subprocess.DEVNULL); time.sleep(1)
r=socket.socket(); r.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); r.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,iface.encode()); r.bind(("0.0.0.0",sp)); r.connect((dst,port))
r.sendmsg([ch],[],socket.MSG_EOR)
if guard: r.sendmsg([b"\x14\x03\x03\x00\x01\x01"])
time.sleep(1); r.close(); time.sleep(0.5); cap.terminate(); cap.wait()
print(f"/tmp/lt_{sys.argv[3]}_{sp}.pcap")
