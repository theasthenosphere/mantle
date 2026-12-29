import socket,subprocess,time,pathlib,struct,json,hashlib
d=pathlib.Path(__file__).resolve().parent
# Synthetic loopback network, no internet; fixture from pinned public node CLI.
s=socket.socket();s.bind(("127.0.0.1",0));port=s.getsockname()[1];s.close()
p=subprocess.Popen([str(d/"node"),"serve",str(port),str(d/"s3.ckpt")],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
try:
 deadline=time.monotonic()+10
 attempts=[]
 while True:
  if p.poll() is not None: raise RuntimeError(f"server exited {p.returncode} before connect")
  q=subprocess.run([str(d/"node"),"sync",str(port),str(d/"c3.ckpt")],capture_output=True,timeout=30)
  attempts.append(q.returncode)
  if q.returncode != 31: break
  if time.monotonic()>deadline: raise RuntimeError(f"server not ready after attempts {attempts}")
  time.sleep(.25)
 print("connect_attempts",attempts)
 o,e=p.communicate(timeout=30)
 equal=(d/"s3.ckpt").read_bytes()==(d/"c3.ckpt").read_bytes()
 assert p.returncode==q.returncode==0 and equal
 print(json.dumps(dict(server=p.returncode,server_out=o.decode(),server_err=e.decode(),client=q.returncode,client_out=q.stdout.decode(),client_err=q.stderr.decode(),checkpoint_match=equal,checkpoint_sha256=hashlib.sha256((d/"s3.ckpt").read_bytes()).hexdigest())))
finally:
 if p.poll() is None:p.terminate();p.wait(timeout=5)
D,H,L,N,K,V,T=4,8,1,2,1,6,6;kv=D*K//N
n=V*D+L*D+L*D*D+2*L*D*kv+L*D*D+L*D+2*L*D*H+L*H*D+D
(d/"model.bin").write_bytes(struct.pack("<7i",D,H,L,N,K,V,T)+b"".join(struct.pack("<f",(((i*17+3)%19)-9)*.05) for i in range(n)))
pieces=[(0.,b"<unk>"),(0.,b"<s>"),(0.,b"</s>"),(-1.,b"h"),(-1.,b"i"),(5.,b"hi")]
(d/"tokenizer.bin").write_bytes(struct.pack("<i",5)+b"".join(struct.pack("<fi",s,len(b))+b for s,b in pieces))
p=subprocess.run([str(d/"llama"),str(d/"model.bin"),str(d/"tokenizer.bin"),"4","0","hi"],capture_output=True,timeout=20)
assert p.returncode==0 and p.stdout.startswith(b"hi")
print(json.dumps(dict(inference_rc=p.returncode,stdout=p.stdout.decode(),stderr=p.stderr.decode(),expected_prefix_hi=True,model_sha256=hashlib.sha256((d/"model.bin").read_bytes()).hexdigest(),tokenizer_sha256=hashlib.sha256((d/"tokenizer.bin").read_bytes()).hexdigest())))
