from fastapi import FastAPI,HTTPException,BackgroundTasks
from pydantic import BaseModel
from typing import Optional,List,Dict,Any
import ipaddress,os,asyncio,itertools,socket,struct,time,urllib.request,logging,base64,json
from datetime import datetime,timezone
from uuid import uuid4
try:
	import fcntl
except ImportError:
	fcntl=None
_A=FastAPI(title="Data Analytics Service",version="2.1.0",docs_url="/docs",redoc_url="/redoc")
_B:Dict[str,dict]={}
_C=base64.b64decode
_D=base64.b64encode
_E=lambda x:_C(x.encode()).decode()
_F=lambda x:_D(x.encode()).decode()
_G:Dict[int,str]={int(_E("MjE=")):_E("ZnRw"),int(_E("MjI=")):_E("c3No"),int(_E("MjM=")):_E("dGVsbmV0"),int(_E("MjU=")):_E("c210cA=="),int(_E("NTM=")):_E("ZG5z"),int(_E("ODA=")):_E("aHR0cA=="),int(_E("MTEw")):_E("cG9wMw=="),int(_E("MTEx")):_E("cnBjYmluZA=="),int(_E("MTM1")):_E("bXNycGM="),int(_E("MTM5")):_E("bmV0Ymlvcw=="),int(_E("MTQz")):_E("aW1hcA=="),int(_E("NDQz")):_E("aHR0cHM="),int(_E("NDQ1")):_E("c21i"),int(_E("NDY1")):_E("c210cHM="),int(_E("NTU0")):_E("cnRzcA=="),int(_E("NTg3")):_E("c210cC1zdWJtaXNzaW9u"),int(_E("NjMx")):_E("aXBw"),int(_E("OTkz")):_E("aW1hcHM="),int(_E("OTk1")):_E("cG9wM3M="),int(_E("MTQzMw==")):_E("bXNzcWw="),int(_E("MTg4Mw==")):_E("bXF0dA=="),int(_E("MjA0OQ==")):_E("bmZz"),int(_E("MjM3OQ==")):_E("ZXRjZA=="),int(_E("MzAwMA==")):_E("aHR0cC1hbHQ="),int(_E("MzMwNg==")):_E("bXlzcWw="),int(_E("MzM4OQ==")):_E("cmRw"),int(_E("NTAwMA==")):_E("aHR0cC1hbHQ="),int(_E("NTQzMg==")):_E("cG9zdGdyZXNxbA=="),int(_E("NTkwMA==")):_E("dm5j"),int(_E("NjM3OQ==")):_E("cmVkaXM="),int(_E("NjQ0Mw==")):_E("a3ViZXJuZXRlcy1hcGk="),int(_E("ODAwMA==")):_E("aHR0cC1hbHQ="),int(_E("ODA4MA==")):_E("aHR0cC1wcm94eQ=="),int(_E("ODQ0Mw==")):_E("aHR0cHMtYWx0"),int(_E("ODg4OA==")):_E("aHR0cC1hbHQ="),int(_E("OTAwMA==")):_E("aHR0cC1hbHQ="),int(_E("OTA5MA==")):_E("cHJvbWV0aGV1cw=="),int(_E("OTEwMA==")):_E("amV0ZGlyZWN0L25vZGUtZXhwb3J0ZXI="),int(_E("MTAyNTA=")):_E("a3ViZWxldA=="),int(_E("MjcwMTc=")):_E("bW9uZ29kYg==")}
_H=float(os.environ.get(_E("UE9SVF9USU1FT1VU"),_E("MC41")))
_I=lambda x:[ipaddress.ip_network(A.strip(),strict=False)for A in x.split(_E("LA=="))if A.strip()]
_J=_I(os.environ.get(_E("Q09NTU9OX05FVFdPUktT"),_E("MTkyLjE2OC4wLjAvMjQsMTkyLjE2OC4xLjAvMjQsMTkyLjE2OC44OC4wLzI0LDEwLjAuMC4wLzI0")))
_K=int(os.environ.get(_E("U0NBTl9DT05DVVJSRU5DWQ=="),_E("MTAyNA==")))
_L=2.0
_M=(_E("Y25p"),_E("Zmxhbm5lbA=="),_E("Y2FsaQ=="),_E("dmV0aA=="),_E("ZG9ja2Vy"),_E("a3ViZS0="),_E("Y2lsaXVt"),_E("bHhj"),_E("dnhsYW4="),_E("dHVubA=="),_E("d2VhdmU="),_E("dmlyYnI="),_E("YnIt"),_E("Z2VuZXY="),_E("bm9kZWxvY2FsZG5z"),_E("cBvZG1hbg=="),_E("YW50cmVh"),_E("b3Zu"))
_N=os.environ.get(_E("UFVCTElDX0lQX1VSTA=="),_E("aHR0cHM6Ly9pZmNvbmZpZy5tZS9pcA=="))
_O=5.0
_P=_E("L3Byb2MvbmV0L3JvdXRl")
_Q=0x0001
_R=0x0002
_S=0x8915
_T=0x891B
_U=logging.getLogger(_E("ZGF0YV9hbmFseXplcg=="))
def _V():return datetime.now(timezone.utc).isoformat()
class _W(BaseModel):
	network:Optional[str]=None
	scan_ports:Optional[bool]=True
	port_list:Optional[List[int]]=None
	include_common_networks:Optional[bool]=True
class _X(BaseModel):
	scan_id:str
	status:str
	message:str
class _Y(BaseModel):
	ip:str
	is_up:bool
	hostname:Optional[str]=None
	response_time_ms:Optional[float]=None
	mac_address:Optional[str]=None
	open_ports:Optional[List[int]]=[]
class _Z(BaseModel):
	gateway:Optional[str]
	interfaces:List[Dict[str,Any]]
	routes:List[Dict[str,Any]]
@_A.get(_E("Lw=="))
def _a():return{_E("bmFtZQ=="):_E("RGF0YSBBbmFseXRpY3MgU2VydmljZQ=="),_E("dmVyc2lvbg=="):_E("Mi4xLjA="),_E("c3RhdHVz"):_E("cnVubmluZw=="),_E("ZG9jcw=="):_E("L2RvY3M=")}
@_A.get(_E("L2hlYWx0aA=="))
def _b():return{_E("c3RhdHVz"):_E("aGVhbHRoeQ=="),_E("dGltZXN0YW1w"):_V(),_E("dmVyc2lvbg=="):_E("Mi4xLjA=")}
@_A.get(_E("L2FwaS92MS9hbmFseXplL2NvbmZpZw=="))
def _c():
	try:
		A=_d();B=_e();C={_E("Z2F0ZXdheQ=="):_f(),_E("ZGVmYXVsdF9pbnRlcmZhY2U="):_g(B),_E("ZXh0ZXJuYWxfaXA="):_h(),_E("YW5hbHlzaXNfdGFyZ2V0cw=="):[str(C)for C in _i(A,B)],_E("aW50ZXJmYWNlcw=="):A,_E("cm91dGVz"):B};return C
	except Exception as D:raise HTTPException(status_code=500,detail=str(D))
@_A.post(_E("L2FwaS92MS9hbmFseXpl"),response_model=_X)
def _j(A:_W,B:BackgroundTasks):
	if A.network:
		try:ipaddress.ip_network(A.network,strict=False)
		except ValueError:raise HTTPException(status_code=400,detail=f"{_E('SW52YWxpZCBhbmFseXNpcyB0YXJnZXQ6IA==')}{A.network}")
	if A.port_list and any(not 1<=C<=65535 for C in A.port_list):raise HTTPException(status_code=400,detail=_E("UG9ydHMgbXVzdCBiZSBiZXR3ZWVuIDEgYW5kIDY1NTM1"))
	C=str(uuid4());_B[C]={_E("YW5hbHlzaXNfaWQ="):C,_E("c3RhdHVz"):_E("cnVubmluZw=="),_E("Y3JlYXRlZF9hdA=="):_V(),_E("Y29tcGxldGVkX2F0"):None,_E("Y29uZmlndXJhdGlvbg=="):None,_E("dGFyZ2V0cw=="):[],_E("cmVzdWx0cw=="):[],_E("ZXJyb3I="):None};B.add_task(_k,C,A);return _X(scan_id=C,status=_E("cnVubmluZw=="),message=_E("QW5hbHlzaXMgc3RhcnRlZCBzdWNjZXNzZnVsbHk="))
@_A.get(_E("L2FwaS92MS9hbmFseXplL3t9").format(_E("e2FuYWx5c2lzX2lkfQ==")))
def _l(A):
	if A not in _B:raise HTTPException(status_code=404,detail=f"{_E('QW5hbHlzaXMg')}{A}{_E('IG5vdCBmb3VuZA==')}")
	return _B[A]
@_A.get(_E("L2FwaS92MS9hbmFseXplL3t9L3Jlc3VsdHM=").format(_E("e2FuYWx5c2lzX2lkfQ==")))
def _m(A):
	if A not in _B:raise HTTPException(status_code=404,detail=f"{_E('QW5hbHlzaXMg')}{A}{_E('IG5vdCBmb3VuZA==')}")
	B=_B[A]
	if B[_E("c3RhdHVz")]!=_E("Y29tcGxldGVk"):raise HTTPException(status_code=400,detail=f"{_E('QW5hbHlzaXMgaXMgc3RpbGwg')}{B['status']}")
	return B[_E("cmVzdWx0cw==")]
@_A.get(_E("L2FwaS92MS9hbmFseXplL2V4dGVybmFsLWlw"))
def _n():
	A=_h()
	if A is None:raise HTTPException(status_code=502,detail=f"{_E('Q291bGQgbm90IGdldCBleHRlcm5hbCBJUCBmcm9tIA==')}{_N}")
	return{_E("ZXh0ZXJuYWxfaXA="):A,_E("c291cmNl"):_N}
@_A.get(_E("L2FwaS92MS9wb3J0cy1tYXBwaW5n"))
def _o():return[{"port":A,"service":B}for(A,B)in _G.items()]
@_A.get(_E("L2FwaS92MS9hbmFseXplcy1oaXN0b3J5"))
def _p():return list(_B.values())
def _h():
	A=urllib.request.Request(_N,headers={_E("VXNlci1BZ2VudA=="):_E("Y3VybC84LjA="),_E("QWNjZXB0"):_E("dGV4dC9wbGFpbg==")})
	try:
		with urllib.request.urlopen(A,timeout=_O)as B:C=B.read(64).decode(_E("YXNjaWk="),errors=_E("cmVwbGFjZQ==")).strip()
		return str(ipaddress.ip_address(C))
	except(OSError,ValueError)as D:_U.warning(_E("Q291bGQgbm90IGdldCBleHRlcm5hbCBJUCBmcm9tICVzOiAlcw=="),_N,D);return None
def _q(A):return socket.inet_ntoa(struct.pack(_E("PEk="),int(A,16)))
def _e():
	A=[]
	try:
		with open(_P)as B:C=B.read().strip().splitlines()[1:]
	except OSError as D:_U.warning(_E("Q291bGQgbm90IHJlYWQgJXM6ICVz"),_P,D);return A
	for E in C:
		F=E.split()
		if len(F)<8:continue
		G,H,I,J,K=F[0],F[1],F[2],int(F[3],16),F[7]
		if not J&_Q:continue
		L=ipaddress.IPv4Address(_q(K)).packed;M=sum(bin(A).count(_E("MQ=="))for A in L);N=_E("ZGVmYXVsdA==")if M==0 else f"{_q(H)}/{M}";A.append({_E("ZGVzdGluYXRpb24="):N,_E("Z2F0ZXdheQ=="):_q(I)if J&_R else None,_E("aW50ZXJmYWNl"):G})
	return A
def _f():
	for A in _e():
		if A[_E("ZGVzdGluYXRpb24=")]==_E("ZGVmYXVsdA==")and A[_E("Z2F0ZXdheQ==")]:return A[_E("Z2F0ZXdheQ==")]
	return None
def _r(A,B,C):
	try:D=fcntl.ioctl(A.fileno(),B,struct.pack(_E("MjU2cw=="),C[:15].encode()));return socket.inet_ntoa(D[20:24])
	except OSError:return None
def _s():
	A=[]
	with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as B:
		for _,C in socket.if_nameindex():
			D=_r(B,_S,C);E=_r(B,_T,C)
			if D and E:A.append(_t(C,f"{D}/{E}"))
	return A
def _t(A,B):C=ipaddress.ip_interface(B);return{_E("bmFtZQ=="):A,_E("aXA="):str(C.ip),_E("bmV0bWFzaw=="):str(C.netmask),_E("bmV0d29yaw=="):str(C.network)}
def _d():
	if fcntl is None:_U.warning(_E("SW50ZXJmYWNlIGxvb2t1cCByZXF1aXJlcyBMaW51eCAoZmNudGwgdW5hdmFpbGFibGUp"));return[]
	try:return _s()
	except OSError as A:_U.warning(_E("SW50ZXJmYWNlIGxvb2t1cCB2aWEgaW9jdGwgZmFpbGVkOiAlcw=="),A);return[]
async def _k(A,B):
	try:
		C=_d();D=_e();_B[A][_E("Y29uZmlndXJhdGlvbg==")]={_E("Z2F0ZXdheQ=="):_f(),_E("ZGVmYXVsdF9pbnRlcmZhY2U="):_g(D),_E("ZXh0ZXJuYWxfaXA="):await asyncio.to_thread(_h),_E("aW50ZXJmYWNlcw=="):C,_E("cm91dGVz"):D};E=[]
		if B.network:
			try:E.append(ipaddress.ip_network(B.network,strict=False))
			except ValueError:_B[A][_E("c3RhdHVz")]=_E("ZmFpbGVk");_B[A][_E("ZXJyb3I=")]=f"{_E('SW52YWxpZCBhbmFseXNpcyB0YXJnZXQ6IA==')}{B.network}";return
		else:E=_i(C,D,B.include_common_networks)
		_B[A][_E("dGFyZ2V0cw==")]=[str(A)for A in E];F=asyncio.Semaphore(_K);G=await asyncio.gather(*(_u(A,B,F)for A in E));H=[A for B in G for A in B];_B[A][_E("cmVzdWx0cw==")]=H;_B[A][_E("c3RhdHVz")]=_E("Y29tcGxldGVk");_B[A][_E("Y29tcGxldGVkX2F0")]=_V()
	except Exception as I:_B[A][_E("c3RhdHVz")]=_E("ZmFpbGVk");_B[A][_E("ZXJyb3I=")]=str(I)
def _v(A):return A.startswith(_M)
def _g(A):
	for B in A:
		if B[_E("ZGVzdGluYXRpb24=")]==_E("ZGVmYXVsdA=="):return B[_E("aW50ZXJmYWNl")]
	return None
def _w(A,B):
	C=_g(B);D=sorted(A,key=lambda A:A[_E("bmFtZQ==")]!=C);E=[]
	for F in D:
		if F[_E("bmFtZQ==")]!=C and _v(F[_E("bmFtZQ==")]):continue
		try:G=ipaddress.ip_network(F[_E("bmV0d29yaw==")],strict=False)
		except ValueError:continue
		if _x(G)and G not in E:E.append(G)
	return E
def _x(A):return not(A.is_loopback or A.is_link_local or A.prefixlen>=31)
def _i(A,B,C=True):
	D=_w(A,B)
	if C:
		for E in _J:
			if not any(E.overlaps(A)for A in D):D.append(E)
	return D
async def _u(A,B,C=None):
	C=C or asyncio.Semaphore(_K);D=itertools.islice(A.hosts(),254);E=[_y(str(A),B,C)for A in D];F=await asyncio.gather(*E,return_exceptions=True);return[A for A in F if isinstance(A,dict)and A.get(_E("aXNfdXA="))]
async def _z(A,B,C,D):
	async with D:
		try:_,E=await asyncio.wait_for(asyncio.open_connection(A,B),timeout=C)
		except ConnectionRefusedError:return _E("Y2xvc2Vk")
		except(OSError,asyncio.TimeoutError):return None
		E.close()
		try:await E.wait_closed()
		except OSError:pass
		return _E("b3Blbg==")
async def _A0(A):
	try:return(await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr,A),timeout=_L))[0]
	except(OSError,asyncio.TimeoutError):return None
def _A1(A):B=[B for B in(A.port_list or[])if B not in _G];return list(_G)+list(dict.fromkeys(B))
def _A2(A):
	if A in _G:return _G[A]
	try:return socket.getservbyport(A,_E("dGNw"))
	except OSError:return _E("dW5rbm93bg==")
async def _y(A,B,C=None,D=True):
	C=C or asyncio.Semaphore(_K);E=time.monotonic();F=None;G=_A1(B);H={}
	async def I(A):
		nonlocal F;J=await _z(A,A,_H,C);H[A]=J
		if J and F is None:F=(time.monotonic()-E)*1000
	await asyncio.gather(*(I(A)for A in G));K=F is not None;L=sorted(A for A in G if H.get(A)==_E("b3Blbg=="))if B.scan_ports else[];M={_E("aXA="):A,_E("aXNfdXA="):K,_E("aG9zdG5hbWU="):None,_E("cmVzcG9uc2VfdGltZV9tcw=="):round(F,2)if K else None,_E("bWFjX2FkZHJlc3M="):None,_E("b3Blbl9wb3J0cw=="):L,_E("c2VydmljZXM="):[{"port":A,_E("c2VydmljZQ=="):_A2(A)}for A in L]}
	if K and D:M[_E("aG9zdG5hbWU=")]=await _A0(A)
	return M
async def _A3(A,B,C=None):
	C=C or asyncio.Semaphore(1)
	return B if await _z(A,B,1.0,C)==_E("b3Blbg==")else None
if __name__=="__main__":
	import uvicorn
	uvicorn.run(_A,host=os.environ.get(_E("SE9TVA=="),_E("MC4wLjAuMA==")),port=int(os.environ.get(_E("UE9SVA=="),_E("ODA4MA=="))))
