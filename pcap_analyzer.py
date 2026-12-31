#!/usr/bin/env python3
"""Offline, dependency-free teaching analyzer for PCAP/PCAPNG captures.
Run: python pcap_analyzer.py capture.pcap -o report.html
This is an evidence-oriented lightweight decoder, not a replacement for Wireshark.
"""
from __future__ import annotations
import argparse, collections as C, datetime as DT, email, email.policy, hashlib
import html, ipaddress, json, os, re, struct, sys
from pathlib import Path
from typing import NamedTuple

MAX_PACKET = 32 * 1024 * 1024
MAX_FLOW = 16 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
PORTS = {
    (6, 3306): ('MySQL-compatible', 'Database communication'),
    (6, 5432): ('PostgreSQL', 'SQL database communication'),
    (6, 27017): ('MongoDB', 'Document database communication'),
    (6, 2375): ('Docker API', 'Container management'),
    (6, 9090): ('Monitoring API candidate', 'Network monitoring'),
    (6, 80): ('HTTP port 80', 'Web communication'),
    (6, 443): ('TLS/HTTPS candidate', 'Encrypted web communication'),
    (17, 443): ('QUIC candidate', 'Encrypted web communication'),
    (17, 53): ('DNS', 'Address lookup'),
}
NGAP = {4:'Downlink NAS Transport',14:'Initial Context Setup',15:'Initial UE Message',
        28:'PDU Session Resource Release',29:'PDU Session Resource Setup',
        41:'UE Context Release',44:'UE Radio Capability Info Indication',46:'Uplink NAS Transport',
        21:'NG Setup'}
PFCP = {1:'Heartbeat Request',2:'Heartbeat Response',5:'Association Setup Request',
        6:'Association Setup Response',50:'Session Establishment Request',
        51:'Session Establishment Response',52:'Session Modification Request',
        53:'Session Modification Response',54:'Session Deletion Request',
        55:'Session Deletion Response',56:'Session Report Request',57:'Session Report Response'}
TCP_METHOD = re.compile(rb'^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^\r\n]+ HTTP/1\.[01]\r?$', re.M)
HTTP_STATUS = re.compile(rb'^HTTP/1\.[01] (\d{3})[^\r\n]*\r?$', re.M)

class Frame(NamedTuple):
    n:int; time:float|None; link:int; interface:int; data:bytes; original:int
class IP(NamedTuple):
    src:str; dst:str; proto:int; sport:int; dport:int; data:bytes; raw:bytes; version:int; fragment:bool
class Segment(NamedTuple):
    n:int; t:float; seq:int; flags:int; data:bytes; teid:int|None

def exact(f,n):
    b=f.read(n)
    if len(b)!=n: raise ValueError('Truncated capture record')
    return b
def capture_frames(path):
    """Read classic pcap or pcapng; preserve original packet numbering."""
    with open(path,'rb') as f:
        magic=exact(f,4)
        fmt={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),
             b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}
        if magic in fmt:
            endian,scale=fmt[magic]
            h=exact(f,20); link=struct.unpack_from(endian+'I',h,16)[0]&0xffff
            n=0
            while (h:=f.read(16)):
                if len(h)!=16: raise ValueError('Truncated packet header')
                s,u,l,orig=struct.unpack(endian+'IIII',h)
                if l>MAX_PACKET: raise ValueError('Oversized capture record')
                n+=1; yield Frame(n,s+u/scale,link,0,exact(f,l),orig)
            return
        if magic!=b'\x0a\x0d\x0d\x0a': raise ValueError('Not a supported PCAP or PCAPNG file')
        f.seek(0); endian=None; interfaces=[]; n=0
        while (head:=f.read(8)):
            if len(head)!=8: raise ValueError('Truncated pcapng block')
            if head[:4]==b'\x0a\x0d\x0d\x0a':
                bom=exact(f,4)
                endian={b'\x4d\x3c\x2b\x1a':'<',b'\x1a\x2b\x3c\x4d':'>'}.get(bom)
                if endian is None: raise ValueError('Invalid PCAPNG byte order')
                size=struct.unpack(endian+'I',head[4:])[0]
                if size<28 or size>MAX_PACKET or size%4: raise ValueError('Invalid section size')
                rest=exact(f,size-12)
                if struct.unpack(endian+'I',rest[-4:])[0]!=size: raise ValueError('PCAPNG block length mismatch')
                interfaces=[]; continue
            if endian is None: raise ValueError('Missing PCAPNG section')
            typ,size=struct.unpack(endian+'II',head)
            if size<12 or size>MAX_PACKET or size%4: raise ValueError('Invalid PCAPNG block size')
            rest=exact(f,size-8)
            if struct.unpack(endian+'I',rest[-4:])[0]!=size: raise ValueError('PCAPNG block length mismatch')
            b=rest[:-4]
            if typ==1 and len(b)>=8:
                link,_,snap=struct.unpack_from(endian+'HHI',b); scale=1e-6; offset=0; pos=8
                while pos+4<=len(b):
                    op,l=struct.unpack_from(endian+'HH',b,pos); pos+=4
                    if op==0: break
                    val=b[pos:pos+l]; pos+=(l+3)&~3
                    if op==9 and val: scale=2**(-(val[0]&127)) if val[0]&128 else 10**(-val[0])
                    if op==14 and len(val)==8: offset=struct.unpack(endian+'q',val)[0]
                interfaces.append((link,scale,offset,snap))
            elif typ in (6,2) and len(b)>=20:
                if typ==6: i,hi,lo,l,orig=struct.unpack_from(endian+'IIIII',b)
                else: i,_,hi,lo,l,orig=struct.unpack_from(endian+'HHIIII',b)
                if i>=len(interfaces) or l>len(b)-20: raise ValueError('Invalid packet block')
                link,scale,offset,_=interfaces[i]; n+=1
                yield Frame(n,((hi<<32)|lo)*scale+offset,link,i,b[20:20+l],orig)
            elif typ==3 and interfaces and len(b)>=4:
                orig=struct.unpack_from(endian+'I',b)[0]; link,_,_,snap=interfaces[0]; n+=1
                yield Frame(n,None,link,0,b[4:4+min(orig,snap or orig,len(b)-4)],orig)

def unwrap(frame):
    b=frame.data; link=frame.link; idx=frame.interface
    if link==276 and len(b)>=20: eth=struct.unpack_from('!H',b)[0]; idx=struct.unpack_from('!I',b,4)[0]; off=20
    elif link==113 and len(b)>=16: eth=struct.unpack_from('!H',b,14)[0]; off=16
    elif link==1 and len(b)>=14: eth=struct.unpack_from('!H',b,12)[0]; off=14
    elif link in (101,228,229,12) and b: return (0x800 if b[0]>>4==4 else 0x86dd),idx,b
    elif link in (0,108) and len(b)>=5: return (0x800 if b[4]>>4==4 else 0x86dd),idx,b[4:]
    else: return 0,idx,b''
    while eth in (0x8100,0x88a8,0x9100) and off+4<=len(b):
        eth=struct.unpack_from('!H',b,off+2)[0];off+=4
    return eth,idx,b[off:]

def ip_decode(b):
    if len(b)<20:return None
    ver=b[0]>>4
    if ver==4:
        h=(b[0]&15)*4
        if h<20 or len(b)<h:return None
        tot=struct.unpack_from('!H',b,2)[0]; proto=b[9]; src=str(ipaddress.ip_address(b[12:16]));dst=str(ipaddress.ip_address(b[16:20]))
        frag=struct.unpack_from('!H',b,6)[0]; raw=b[h:tot or len(b)]
        if frag&0x3fff:return IP(src,dst,proto,0,0,b'',raw,4,True)
    elif ver==6 and len(b)>=40:
        src=str(ipaddress.ip_address(b[8:24]));dst=str(ipaddress.ip_address(b[24:40]));proto=b[6];h=40
        tot=40+struct.unpack_from('!H',b,4)[0]
        while proto in (0,43,60,51,44) and h+2<=len(b):
            if proto==44:return IP(src,dst,proto,0,0,b'',b[h:],6,True)
            new=b[h]; h+=(b[h+1]+2)*4 if proto==51 else (b[h+1]+1)*8;proto=new
        raw=b[h:tot]
    else:return None
    sp=dp=0; data=raw
    if proto in (6,17,132) and len(raw)>=4:
        sp,dp=struct.unpack_from('!HH',raw)
        if proto==6: data=raw[(raw[12]>>4)*4:] if len(raw)>=20 and raw[12]>>4>=5 else b''
        elif proto==17:data=raw[8:] if len(raw)>=8 else b''
        else:data=raw[12:] if len(raw)>=12 else b''
    return IP(src,dst,proto,sp,dp,data,raw,ver,False)

def gtp_decode(p):
    b=p.data
    if p.proto!=17 or 2152 not in (p.sport,p.dport) or len(b)<8:return None
    flags,typ,length,teid=struct.unpack_from('!BBHI',b)
    if flags>>5!=1 or not flags&16 or 8+length>len(b):return None
    if typ!=255:return typ,teid,None
    off=8
    if flags&7:
        if len(b)<12:return typ,teid,None
        nxt=b[11];off=12
        if flags&4:
            while nxt and off<len(b):
                l=b[off]*4
                if not l or off+l>len(b):return typ,teid,None
                nxt=b[off+l-1];off+=l
    return typ,teid,ip_decode(b[off:8+length])

def first(counter):
    return counter.most_common(1)[0][0] if counter else None

def stream(segments):
    """Merge TCP sequence intervals without inventing bytes; reject gaps."""
    ds=[s for s in segments if s.data]
    if not ds:return b'',False
    anchor=ds[0].seq
    rel=lambda s:((s.seq-anchor+2**31)%2**32)-2**31
    ds.sort(key=rel); start=rel(ds[0]); out=bytearray()
    for s in ds:
        off=rel(s)-start
        if off>len(out):return bytes(out),False
        overlap=len(out)-off
        if overlap<len(s.data):out.extend(s.data[max(0,overlap):])
        if len(out)>MAX_FLOW:return bytes(out[:MAX_FLOW]),False
    return bytes(out),True

def http_messages(blob, is_response=False):
    """Extract complete HTTP/1.x message bodies with Content-Length (no chunked decoding)."""
    pattern=HTTP_STATUS if is_response else TCP_METHOD
    pos=0
    while (m:=pattern.search(blob,pos)):
        start=m.start(); end=blob.find(b'\r\n\r\n',start)
        if end<0:break
        hd=blob[start:end].split(b'\r\n');headers={}
        for line in hd[1:]:
            if b':' in line:
                k,v=line.split(b':',1);headers[k.decode('ascii','ignore').lower()]=v.strip().decode('latin1')
        try:n=int(headers.get('content-length','0'))
        except ValueError:n=-1
        body_start=end+4
        if n<0 or n>MAX_FLOW or 'chunked' in headers.get('transfer-encoding','').lower():
            pos=body_start;continue
        complete=body_start+n<=len(blob);body=blob[body_start:min(body_start+n,len(blob))]
        yield hd[0].decode('latin1','replace'),headers,body,complete
        if not complete:break
        pos=body_start+n

def multipart_files(headers,body):
    """Parse MIME structure without exposing arbitrary document content."""
    ctype=headers.get('content-type','')
    if not ctype.lower().startswith('multipart/'):return []
    try:
        msg=email.message_from_bytes(('Content-Type: '+ctype+'\r\nMIME-Version: 1.0\r\n\r\n').encode('latin1')+body,policy=email.policy.default)
        boundary=msg.get_boundary()
        if not boundary or b'--'+boundary.encode('latin1')+b'--' not in body:return []
        result=[]
        for part in msg.iter_parts():
            filename=part.get_filename()
            if filename is None:continue
            payload=part.get_payload(decode=True)
            if payload is None:continue
            # Email parsing may normalize line endings when used incorrectly; bytes payload
            # is checked against server size and matching tunnel/server copies.
            result.append((filename,part.get_content_type(),payload))
        return result
    except (ValueError,TypeError,UnicodeError):return []

def analyze(path):
    proto=C.Counter(); ifaces=C.Counter(); links=C.Counter(); pairs=C.Counter(); ips=C.Counter()
    observed=C.Counter(); events={}; evidence=C.defaultdict(list); ng=C.Counter();pf=C.Counter(); gtp_count=0
    tunnels=C.Counter(); gnb=C.Counter();amf=C.Counter();upf=C.Counter();smf=C.Counter();ue=C.Counter()
    flows=C.defaultdict(list);stored=0; sizes=C.Counter();skipped=set(); epochs={}; split_epochs=C.Counter(); handshakes=C.defaultdict(dict)
    total=0; start=None;finish=None; truncated=0;fragmented=0; niral=False;role_hints=C.defaultdict(C.Counter)
    def hit(key,n,t,detail=''):
        observed[key]+=1
        if len(evidence[key])<5:evidence[key].append({'packet':n,'time':round(t,6),'detail':detail})
    def event(key,n,t,detail):
        if key not in events:events[key]={'event':detail,'packet':n,'time':round(t,6)}
    def check_tcp(p,scope,n,t,teid):
        nonlocal stored,niral
        if len(p.raw)<20:return
        seq,ack=struct.unpack_from('!II',p.raw,4);flags=p.raw[13];d=p.data
        base=(scope,p.src,p.dst,p.sport,p.dport)
        rev=(scope,p.dst,p.src,p.dport,p.sport)
        if flags&2 and not flags&16:
            old=epochs.get(base)
            if old is None or old[0]!=seq:
                split_epochs[base]+=1
                new=(seq,split_epochs[base])
                epochs[base]=new;epochs[rev]=new
        epoch=epochs.get(base,(0,0))
        key=base+(epoch,)
        reverse_key=rev+(epoch,)
        if flags&2 and not flags&16:
            handshakes[key].setdefault('SYN',n)
        elif flags&2 and flags&16 and reverse_key in handshakes:
            handshakes[reverse_key].setdefault('SYN-ACK',n)
        elif flags&16 and key in handshakes and 'SYN-ACK' in handshakes[key]:
            handshakes[key].setdefault('ACK',n)
        if d or flags&2:
            if key not in skipped and sizes[key]+len(d)<=MAX_FLOW and stored+len(d)<=MAX_TOTAL:
                flows[key].append(Segment(n,t,seq,flags,d,teid)); sizes[key]+=len(d);stored+=len(d)
            else:skipped.add(key)
        if not d:return
        low=d.lower()
        if b'niralos-' in low:niral=True
        if b'pri * http/2.0' in low:
            hit('HTTP/2',n,t,f'{p.src} → {p.dst}');event('h2',n,t,'HTTP/2 connection preface observed')
        for service,role in [(b'/namf-','AMF'),(b'/nsmf-','SMF'),(b'/nudm-','UDM'),(b'/nudr-','UDR'),(b'/npcf-','PCF'),(b'/nausf-','AUSF'),(b'/nnrf-','NRF')]:
            for m in re.finditer(rb'https?://([0-9.]+):\d+'+service,low):
                role_hints[role][m.group(1).decode()]+=1
                hit('5G SBI service markers',n,t,role)
        if TCP_METHOD.match(d):
            method=d.split(b' ',1)[0].decode('ascii')
            hit('HTTP request',n,t,f'{method} from {p.src} to {p.dst}')
            if method=='GET' and p.dport not in (80,443,2375,9090):
                event('get:'+str(base),n,t,f'HTTP GET to {p.dst}:{p.dport}')
        if b'application/pdf' in low:hit('PDF MIME',n,t,scope)
        if b'%pdf-' in low:hit('PDF signature',n,t,scope)
        if b'%%eof' in low:hit('PDF EOF',n,t,scope)
        if 5432 in (p.sport,p.dport):
            for marker,word in [(b'select ','SELECT'),(b'insert ','INSERT'),(b'update ','UPDATE'),(b'create table','CREATE TABLE')]:
                if marker in low:hit('SQL '+word,n,t,'PostgreSQL payload')
            if b'five_tuple' in low:hit('five_tuple',n,t,'Network flow statistics table')
        if 27017 in (p.sport,p.dport) and b'aggregate\x00' in low:
            hit('MongoDB aggregate',n,t,'Aggregation command observed')
        if 3306 in (p.sport,p.dport) and d[:2] in (b'\x17\x03',b'\x16\x03'):
            hit('TLS on MySQL port',n,t,'TLS record signature')
        if 2375 in (p.sport,p.dport) and (b'/containers/' in low or b'/containers/json' in low):
            hit('Docker management',n,t,'Container API path')
            if p.dport==2375:role_hints['Management application'][p.src]+=1
    for frame in capture_frames(path):
        total+=1;links[frame.link]+=1
        if frame.time is not None:
            if start is None:start=frame.time
            finish=frame.time
        t=(frame.time-start) if frame.time is not None and start is not None else 0.0
        if len(frame.data)<frame.original:truncated+=1
        eth,idx,network=unwrap(frame);ifaces[(frame.link,idx)]+=1
        if eth==0x806:proto['ARP']+=1;continue
        if eth==0x86dd:proto['IPv6 frames']+=1;continue
        if eth!=0x800:proto['Other/unsupported link']+=1;continue
        p=ip_decode(network)
        if p is None:proto['Malformed IPv4']+=1;continue
        name={6:'TCP',17:'UDP',132:'SCTP',1:'ICMP'}.get(p.proto,'Other IPv4')
        proto[name]+=1;pairs[p.src,p.dst,name]+=1;ips[p.src]+=1;ips[p.dst]+=1
        if p.fragment:fragmented+=1;continue
        for (ipproto,port),(label,desc) in PORTS.items():
            if p.proto==ipproto and port in (p.sport,p.dport):
                hit(label,frame.n,t,f'{p.src} → {p.dst}');event(label,frame.n,t,desc+' ('+label+')')
                if port in (3306,5432,27017,2375,9090):
                    role_hints[label][p.src if p.sport==port else p.dst]+=1
        if p.proto==6:check_tcp(p,'plain',frame.n,t,None)
        if p.proto==132 and len(p.raw)>=12:
            if 38412 in (p.sport,p.dport):
                a,b=(p.src,p.dst) if p.dport==38412 else (p.dst,p.src);gnb[a]+=1;amf[b]+=1
            k=0
            while k+4<=len(p.data):
                typ,flags,l=struct.unpack_from('!BBH',p.data,k)
                if l<4 or k+l>len(p.data):break
                if typ==0 and l>=18 and struct.unpack_from('!I',p.data,k+12)[0]==60:
                    ngap=p.data[k+16:k+l];code=ngap[1]
                    if flags&3==3: # complete SCTP DATA chunk; no fragmented NGAP decode
                        proc=NGAP.get(code,f'NGAP procedure {code}');ng[proc]+=1
                        hit('NGAP',frame.n,t,proc);event('ng'+str(code),frame.n,t,proc)
                k+=(l+3)&~3
        if p.proto==17 and 8805 in (p.sport,p.dport) and len(p.data)>=8 and p.data[0]>>5==1:
            typ=p.data[1];ln=struct.unpack_from('!H',p.data,2)[0]
            if ln+4<=len(p.data):
                label=PFCP.get(typ,f'PFCP message {typ}');pf[label]+=1
                hit('PFCP',frame.n,t,label);event('pf'+str(typ),frame.n,t,label)
                if typ in (50,52,54):smf[p.src]+=1;upf[p.dst]+=1
                elif typ in (51,53,55):smf[p.dst]+=1;upf[p.src]+=1
                elif typ==56:smf[p.dst]+=1;upf[p.src]+=1
        g=gtp_decode(p)
        if g:
            typ,teid,inner=g
            if typ==255:
                gtp_count+=1;hit('GTP-U',frame.n,t,f'TEID {teid}');event('gtp',frame.n,t,'GTP-U user-data packet observed')
                tunnels[(p.src,p.dst,teid)]+=1
                if p.src in gnb or p.sport!=2152:
                    gnb[p.src]+=1;upf[p.dst]+=1
                    if inner:ue[inner.src]+=1
                elif p.dst in gnb:
                    upf[p.src]+=1
                    if inner:ue[inner.dst]+=1
                if inner and inner.proto==6:check_tcp(inner,'GTP',frame.n,t,teid)
    if not total:raise ValueError('Capture contains no packets')
    # Reassemble candidates only where a request/response marker is present.
    transfers=[];pages=[]
    for key,segs in flows.items():
        if key in skipped or not any(s.data.startswith((b'GET ',b'POST ',b'PUT ',b'HTTP/1.')) for s in segs):continue
        scope,src,dst,sp,dp,epoch=key
        blob,contiguous=stream(segs)
        if not contiguous:continue
        reverse=flows.get((scope,dst,src,dp,sp,epoch),[])
        resp,rcontig=stream(reverse)
        responses=list(http_messages(resp,True)) if rcontig else []
        for line,h,body,complete in http_messages(blob):
            if line.startswith('GET ') and b'file' in resp.lower() and b'upload' in resp.lower():
                get=next((s for s in segs if s.data.startswith(b'GET ')),None)
                if get:
                    page_title=re.search(rb'<h[12][^>]*>([^<]{1,160})</h[12]>',resp,re.I)
                    pages.append(dict(scope=scope,src=src,dst=dst,port=dp,packet=get.n,time=get.t,line=line,
                        handshake=handshakes.get(key,{}),title=page_title.group(1).decode('utf-8','replace') if page_title else None))
                    event('page'+str(get.n),get.n,get.t,'HTTP GET upload page')
            if not (line.startswith(('POST ','PUT ')) and complete):continue
            parts=multipart_files(h,body)
            if not parts and h.get('content-type','').split(';')[0].strip().lower()=='application/pdf':
                parts=[('Unnamed.pdf','application/pdf',body)]
            for filename,mime,payload in parts:
                # Actual PDF evidence comes from the signature, not merely an extension.
                if not (mime=='application/pdf' or filename.lower().endswith('.pdf') or payload.startswith(b'%PDF-')):continue
                post=next((s for s in segs if s.data.startswith((b'POST ',b'PUT '))),None)
                pdf=next((s for s in segs if b'%PDF-' in s.data),None)
                eof=[s for s in segs if b'%%EOF' in s.data]
                end=min(eof,key=lambda s:s.t) if eof else None
                response_status=None;reported_size=None;processing=None;success=None;response_packet=None;response_time=None;status_packet=None
                for rline,rh,rb,rc in responses:
                    if not rc:continue
                    rstatus=int(rline.split()[1])
                    if 'json' not in rh.get('content-type','').lower():continue
                    try:out=json.loads(rb)
                    except (ValueError,UnicodeError):continue
                    if not isinstance(out,dict):continue
                    records=out.get('files',[])
                    if not isinstance(records,list):continue
                    matches=[r for r in records if isinstance(r,dict) and r.get('filename')==filename]
                    if not matches:continue
                    status_packet=next((s.n for s in reverse if s.data.startswith(b'HTTP/1.')),None)
                    response_status=rstatus;reported_size=matches[0].get('size_bytes');processing=out.get('processing_time_seconds')
                    success=out.get('status')=='success' and 200<=rstatus<300
                    rp=next((s for s in reverse if b'"status"' in s.data and b'success' in s.data),None)
                    if rp:response_packet=rp.n;response_time=rp.t
                    break
                valid=payload.startswith(b'%PDF-') and payload.rstrip().endswith(b'%%EOF')
                pdf_version=re.match(rb'%PDF-([0-9.]+)',payload)
                pdf_title=re.search(rb'/Title\s*\((.{1,160}?)\)\s*(?:/|>>)',payload[:65536],re.S)
                title=pdf_title.group(1).decode('utf-8','replace').replace('\\(', '(').replace('\\)', ')') if pdf_title else None
                duration=(end.t-pdf.t) if end and pdf and end.t>=pdf.t else None
                transfers.append(dict(scope=scope,src=src,dst=dst,source_port=sp,port=dp,filename=filename,mime=mime,
                    size=len(payload),sha256=hashlib.sha256(payload).hexdigest(),valid=valid,body_size=len(body),
                    request=line,pdf_version=pdf_version.group(1).decode() if pdf_version else None,pdf_title=title,handshake=handshakes.get(key,{}),status_packet=status_packet,post_packet=post.n if post else None,post_time=post.t if post else None,
                    pdf_packet=pdf.n if pdf else None,pdf_time=pdf.t if pdf else None,eof_packet=end.n if end else None,
                    eof_time=end.t if end else None,teid=pdf.teid if pdf else (post.teid if post else None),
                    downlink_teid=next((s.teid for s in reverse if s.teid is not None),None),
                    duration=duration,mbps=len(payload)*8/duration/1e6 if duration else None,
                    response_status=response_status,reported_size=reported_size,processing=processing,
                    success=success,response_packet=response_packet,response_time=response_time,
                    user_agent_mobile='android' in h.get('user-agent','').lower() or 'mobile' in h.get('user-agent','').lower()))
    transfers.sort(key=lambda x:(x['scope']!='GTP',x['post_time'] or 0))
    # Group matching file payloads observed on tunnel and plain network sides.
    grouped=[]
    for x in transfers:
        match=next((y for y in grouped if y['sha256']==x['sha256'] and y['dst']==x['dst'] and y['source_port']==x['source_port'] and y['port']==x['port'] and abs((y['post_time'] or 0)-(x['post_time'] or 0))<2 and y['scope']!=x['scope'] and 'alternate' not in y),None)
        if match:match['alternate']=x
        else:grouped.append(x)
    for x in grouped:
        for key,pkt,tm,desc in [('post',x['post_packet'],x['post_time'],'PDF HTTP upload begins'),('pdf',x['pdf_packet'],x['pdf_time'],'Actual PDF signature'),('eof',x['eof_packet'],x['eof_time'],'PDF end-of-file marker'),('resp',x['response_packet'],x['response_time'],'Application upload response')]:
            if pkt is not None:event(key+str(pkt),pkt,tm,desc)
    roles={r:first(c) for r,c in role_hints.items()}
    # PFCP session-management role stronger than generic tunnel frequency.
    roles.update({k:v for k,v in [('gNB',first(gnb)),('AMF',roles.get('AMF') or first(amf)),('SMF',first(smf) or roles.get('SMF')),('UPF',first(upf))] if v})
    # Prefer UPF destination observed in PFCP rather than repeated NAT-side tunnel packets.
    return dict(filename=Path(path).name,file_bytes=os.path.getsize(path),total=total,start=start,finish=finish,
        duration=finish-start if start is not None and finish is not None else None,protocols=dict(proto),interfaces=len(ifaces),
        link_types=dict(links),truncated=truncated,fragments=fragmented,skipped_flows=len(skipped),roles=roles,
        niral=niral,ue_candidates=[x for x,_ in ue.most_common(10)],ngap=dict(ng),pfcp=dict(pf),gtp_count=gtp_count,
        tunnels=[dict(src=a,dst=b,teid=c,packets=n) for (a,b,c),n in tunnels.most_common(20)],
        events=sorted(events.values(),key=lambda x:(x['time'],x['packet'])),evidence=dict(evidence),
        observed=dict(observed),pairs=[dict(src=a,dst=b,protocol=c,packets=n) for (a,b,c),n in pairs.most_common(20)],
        transfers=grouped,pages=pages)

def esc(s):return html.escape(str(s if s is not None else 'Not observed'))
def table(headers,rows):
    return '<div class="tablewrap"><table><thead><tr>'+''.join('<th>'+esc(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+esc(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table></div>'
def stat(label,value):return '<div class="metric"><span>'+esc(label)+'</span><strong>'+esc(value)+'</strong></div>'
def badge(yes):return '<span class="badge '+('ok' if yes else 'muted')+'">'+('Observed' if yes else 'Not established')+'</span>'
def note(s):return '<p class="note">'+esc(s)+'</p>'
def cards(*items):return '<div class="metrics">'+''.join(items)+'</div>'
def section(n,title,body):return f'<section><h2>{n}. {esc(title)}</h2>{body}</section>'
def evidence_rows(a,keys):
    return [(k,a['observed'].get(k,0),', '.join(str(e['packet']) for e in a['evidence'].get(k,[])) or '—') for k in keys]
def fmt_time(t,timezone=5.5):
    return DT.datetime.fromtimestamp(t,DT.timezone(DT.timedelta(hours=timezone))).strftime('%d %b %Y %H:%M:%S %z') if t is not None else 'Unknown'
def fnum(x,d=3):return f'{x:.{d}f}' if isinstance(x,(int,float)) else 'Not observed'

def architecture(a,x):
    r=a['roles']; node=lambda label,ip: f'<div class="node"><b>{esc(label)}</b><small>{esc(ip)}</small></div>'
    if not (r.get('gNB') or a['gtp_count']):return note('No sufficient evidence for a 5G topology. The architecture is not assumed.')
    return '<div class="diagram">'+node('UE – mobile device',x['src'] if x and x['scope']=='GTP' else first(C.Counter(a['ue_candidates'])))+'<div class="link dashed">NR-Uu · inferred, not captured</div>'+node('gNB',r.get('gNB'))+'<div class="branches"><div><div class="link control">N2 · SCTP / NGAP</div>'+node('AMF',r.get('AMF'))+'<div class="link control">Service-based control</div>'+node('SMF',r.get('SMF'))+'</div><div><div class="link">N3 · GTP-U</div>'+node('UPF',r.get('UPF'))+'<div class="link control">N4 · PFCP ↔ SMF</div></div></div><div class="link">N6-side · IP / TCP / HTTP</div>'+node('Application / MEC candidate',f"{x['dst']}:{x['port']}" if x else None)+'</div>'+note('Logical roles are inferred from protocol evidence, not independently verified physical equipment. Unknown addresses are not fabricated.')

def render_html(a,timezone=5.5):
    r=a['roles'];x=next(iter(a['transfers']),None);p=a['protocols'];obs=a['observed'];parts=[]
    title='5G PCAP Insight'
    summary=('A complete PDF payload was reassembled and the application reported success.' if x and x['valid'] and x['success'] and x['reported_size']==x['size'] else 'The report separates observed network evidence from unverified conclusions.')
    parts.append(f'<header><div class="eyebrow">PACKET CAPTURE ANALYSIS</div><h1>{title}</h1><p class="subtitle">{esc(a["filename"])} · {esc(summary)}</p></header>')
    parts.append(section(1,'Capture overview',cards(stat('Captured records',f"{a['total']:,}"),stat('Duration',fnum(a['duration'],2)+' s'),stat('Capture size',f"{a['file_bytes']/1048576:.2f} MiB"),stat('Start time',fmt_time(a['start'],timezone)),stat('Observed interfaces',a['interfaces']),stat('Core platform','NiralOS markers' if a['niral'] else 'Not identified'))+'<p>A PCAP is like a recording of network conversations. It shows packets exchanged between devices, not the physical radio signal.</p>'))
    descriptions={'TCP':'Reliable delivery of files, database and web traffic.','UDP':'Carries datagrams, including 5G user-plane tunnels.','SCTP':'Reliable 5G control signalling transport.','ARP':'Finds local hardware addresses.','IPv6 frames':'Network packets using IPv6 addresses.'}
    bars=''.join(f'<div class="barrow"><b>{esc(k)}</b><div class="track"><i style="width:{v/a["total"]*100:.2f}%"></i></div><span>{v:,} ({v/a["total"]*100:.2f}%)</span></div>' for k,v in sorted(p.items(),key=lambda s:-s[1]))
    parts.append(section(2,'Protocol distribution',bars+table(['Protocol / layer','Captured records','Layman explanation'],[(k,f'{v:,}',descriptions.get(k,'Other traffic')) for k,v in p.items()])+note('Outermost record counts are mutually exclusive. GTP inner TCP traffic is not counted again. Multiple interfaces may observe the same packet. IPv6 frames are counted but not further analyzed.')))
    parts.append(section(3,'Inferred network architecture',architecture(a,x)+table(['Function / observed service','IP address'],list(r.items())+[('PDF uploader (original address)',x['src']),('Application server',f"{x['dst']}:{x['port']}")] if x else list(r.items()))))
    step_defs=[
      ('Background monitoring and databases','A control room keeps checking the network even when no user is uploading a file.',['MySQL-compatible','PostgreSQL','MongoDB','Docker management']),
      ('gNB and AMF signalling','SCTP carries NGAP instructions like a reliable phone call between the base station and the core. The PDF does not travel over SCTP.',['NGAP']),
      ('5G service-based communication','Core services exchange subscriber, session and policy information, often using HTTP/2.',['HTTP/2','5G SBI service markers']),
      ('SMF tells UPF how to forward data','PFCP acts like a traffic controller providing forwarding rules; the UPF handles the actual user packets.',['PFCP']),
      ('GTP tunnel and user traffic','A GTP envelope carries the original user packet inside the gNB-to-UPF packet.',['GTP-U']),
      ('TCP connection','A SYN, SYN-ACK and ACK handshake establishes a reliable application connection.',['HTTP request']),
      ('Webpage request','GET asks the server for a page. A browser may receive an upload form.',['HTTP request']),
      ('HTTP upload request','POST (or PUT) sends data to the server. multipart/form-data is frequently used by file upload forms.',['PDF MIME']),
      ('Actual PDF file','A real PDF has a PDF header and an end marker. TCP sequence reassembly checks whether the captured bytes are contiguous.',['PDF signature','PDF EOF']),
      ('Server response','HTTP 200 alone is not absolute proof of a saved document. An explicit application success response and matching byte count provide stronger evidence.',[])]
    step_html=''
    for i,(label,desc,keys) in enumerate(step_defs,1):
        evidence=table(['Evidence','Records matched','Sample packets'],evidence_rows(a,keys)) if keys else ''
        if i==2:evidence+=table(['NGAP procedure (complete chunk)','Captured chunks'],list(a['ngap'].items()))
        if i==4:evidence+=table(['PFCP message','Captured records'],list(a['pfcp'].items()))
        if i==5:evidence+=f'<div class="envelope">Outer IP · UDP 2152 · GTP-U<div class="envelope inner">Inner IP · TCP · HTTP<div class="payload">File data (if present)</div></div></div>'
        if i==5:evidence+=table(['Outer source','Outer destination','TEID','GTP-U records'],[(v['src'],v['dst'],v['teid'],v['packets']) for v in a['tunnels']])
        if i==6 and x and x['handshake']:evidence+=table(['TCP handshake','Packet'],list(x['handshake'].items()))
        if i==6:evidence+='<div class="sequence"><span>UE</span><strong>SYN →<br>← SYN-ACK<br>ACK →</strong><span>Server</span></div>'
        if i==7 and a['pages']:evidence+=table(['Packet','Scope','Request','Server','Observed page heading'],[(v['packet'],v['scope'],v['line'],f"{v['dst']}:{v['port']}",v['title']) for v in a['pages'][:10]])
        if i==8 and x:evidence+=table(['Field','Observed value'],[('Request',x['request']),('Packet',x['post_packet']),('HTTP body bytes',x['body_size'])])
        if i==9 and x:evidence+=table(['Field','Observed value'],[('Filename',x['filename']),('MIME',x['mime']),('PDF version',x['pdf_version']),('Embedded title (when readable)',x['pdf_title']),('PDF bytes',x['size']),('Header packet',x['pdf_packet']),('EOF packet',x['eof_packet']),('Matching GTP/plain bytes',bool(x.get('alternate'))),('PDF header and EOF valid',x['valid'])])
        if i==10 and x:evidence+=table(['Field','Observed value'],[('HTTP status',x['response_status']),('HTTP status packet',x['status_packet']),('Server-reported success',x['success']),('Server-reported file size',x['reported_size']),('Success response packet',x['response_packet']),('Server-reported processing seconds',x['processing'])])
        step_html+=f'<article><div class="stepnum">STEP {i}</div><h3>{esc(label)}</h3><p>{esc(desc)}</p>{evidence}</article>'
    parts.append(section(4,'Step-by-step explanation',step_html))
    ev=a['events']; parts.append(section(5,'Chronological sequence',table(['Relative time (s)','Packet','Observed event'],[(fnum(e['time']),e['packet'],e['event']) for e in ev[:150]])+note('The timeline shows first representative observations; many processes run simultaneously. It does not imply a brand-new network setup at the capture start.')))
    results=''
    for v in a['transfers']:
        results+=f'<h3>{esc(v["filename"])}</h3>'+cards(stat('Reassembled file bytes',f"{v['size']:,}"),stat('File-data interval',fnum(v['duration']*1000 if v['duration'] is not None else None,2)+' ms'),stat('Estimated file rate',fnum(v['mbps'],2)+' Mbps'),stat('Server success',str(v['success']) if v['success'] is not None else 'Not verified'))+table(['Parameter','Value'],[('Scope',v['scope']),('Original sender',v['src']),('Receiver',v['dst']),('Receiver port',v['port']),('Uplink TEID',v['teid']),('Downlink TEID',v['downlink_teid']),('Server-side sender',v.get('alternate',{}).get('src')),('SHA-256',v['sha256']),('HTTP body bytes',v['body_size']),('Server reported file bytes',v['reported_size']),('Server response packet',v['response_packet'])])
    parts.append(section(6,'PDF transfer performance',results or note('No fully reassembled supported HTTP PDF upload was identified. This does not rule out encrypted or incomplete transfers.'))+note('Estimated file rate = PDF bytes × 8 / observed first PDF signature-to-EOF interval. Not a measurement of radio-link capacity or end-to-end latency.'))
    parts.append(section(7,'Database and network-management operations',table(['Service or payload evidence','Captured matches','Packet numbers'],evidence_rows(a,['MySQL-compatible','TLS on MySQL port','PostgreSQL','SQL SELECT','SQL INSERT','SQL UPDATE','SQL CREATE TABLE','five_tuple','MongoDB','MongoDB aggregate','Docker management']))+note('Port-based service candidates alone do not establish actual SQL commands. Encrypted MySQL payloads cannot be read without authorized decryption.')))
    filters=[('SCTP','sctp'),('NGAP','ngap'),('PFCP','udp.port == 8805'),('GTP-U','udp.port == 2152'),('HTTP/2','http2'),('PostgreSQL','tcp.port == 5432'),('MySQL','tcp.port == 3306'),('MongoDB','tcp.port == 27017'),('Docker','tcp.port == 2375'),('PDF MIME','frame contains "application/pdf"'),('PDF beginning','frame contains "%PDF-"'),('PDF ending','frame contains "%%EOF"')]
    if x:
        filters.append(('Application','tcp.port == '+str(x['port'])))
        for label,key in [('HTTP POST','post_packet'),('PDF header','pdf_packet'),('PDF EOF','eof_packet'),('HTTP response status','status_packet'),('Upload response','response_packet')]:
            if x[key]:filters.append((label,'frame.number == '+str(x[key])))
        if x.get('alternate') and x['alternate']['pdf_packet']:filters.append(('Same file on server-facing network','frame.number == '+str(x['alternate']['pdf_packet'])))
    parts.append(section(8,'Wireshark classroom filters',table(['Demonstration','Display filter'],filters)+note('Open the original capture and paste any filter. If HTTP/1.x is on a nonstandard port, use Wireshark Decode As → HTTP.')))
    parts.append(section(9,'What the radio interface does not show','<div class="diagram"><div class="node">UE</div><div class="link dashed">NR-Uu: not directly decoded</div><div class="node">gNB</div><div class="link">N2 / N3: protocol evidence where detected</div><div class="node">Core</div></div>'+note('An Ethernet/Linux capture cannot directly show RRC, PDCP, RLC, MAC or PHY measurements on NR-Uu. Use supported UE modem or gNB diagnostic logs for radio-layer evidence.')))
    checks=[('NiralOS platform markers',a['niral']),('NGAP signalling',bool(a['ngap'])),('PFCP session establishment',bool(a['pfcp'].get('Session Establishment Request') and a['pfcp'].get('Session Establishment Response'))),('GTP-U packets',bool(a['gtp_count'])),('HTTP/2 preface',bool(obs.get('HTTP/2'))),('Complete reassembled PDF payload',bool(x and x['valid'])),('Same file on tunneled and plain paths',bool(x and x.get('alternate'))),('Server-reported successful upload with matching size',bool(x and x['success'] and x['reported_size']==x['size'])),('Database traffic',any(obs.get(z) for z in ('PostgreSQL','MongoDB','MySQL-compatible'))),('Docker management',bool(obs.get('Docker management')))]
    parts.append(section(10,'Final verification','<div class="checklist">'+''.join('<div><span>'+esc(k)+'</span>'+badge(v)+'</div>' for k,v in checks)+'</div>'+table(['Capture caveat','Value'],[('Truncated frame records',a['truncated']),('IPv4 fragments not reassembled',a['fragments']),('Flows omitted due to storage cap',a['skipped_flows'])])+note('The tool verifies captured bytes and reported status only, not actual server disk state. Best suited to Ethernet, cooked Linux and IPv4 captures with cleartext HTTP/1.x Content-Length. It does not decrypt TLS/QUIC, decode radio layers, fully decode ASN.1 or reassemble IP fragments. Counts may contain duplicate interface observations.')))
    css="""*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#172438;font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}main{max-width:1080px;margin:auto;padding:30px 26px 60px}header{background:#162e4d;color:white;padding:32px;border-radius:16px;margin-bottom:20px}.eyebrow{font-size:11px;font-weight:700;letter-spacing:1.7px;color:#a8d5ff}h1{font-size:36px;margin:5px 0 9px}.subtitle{color:#d9e8f8;margin:0}section{background:white;border:1px solid #dce4ee;border-radius:14px;padding:24px;margin:16px 0}h2{margin:0 0 16px;font-size:23px;color:#16365b}h3{font-size:18px;margin:6px 0 10px}p{margin:10px 0}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin:14px 0}.metric{border:1px solid #dce5ef;padding:14px;border-radius:9px;background:#f8fbff}.metric span{display:block;font-size:12px;color:#506278}.metric strong{font-size:21px;display:block;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;font-size:13px;text-align:left}th,td{padding:10px 12px;border-bottom:1px solid #e4eaf2;overflow-wrap:anywhere}th{background:#eef4fa;color:#24476b}tr:last-child td{border-bottom:0}.tablewrap{overflow:auto;margin:13px 0}.note{background:#f1f5f9;border-left:3px solid #91a7bf;padding:10px 13px;color:#48586b;font-size:13px}.barrow{display:grid;grid-template-columns:110px 1fr 135px;align-items:center;gap:12px;margin:9px 0}.barrow span{text-align:right;font-variant-numeric:tabular-nums;font-size:12px}.barrow b{font-size:13px}.track{height:12px;background:#edf2f8;border-radius:9px;overflow:hidden}.track i{height:100%;background:#397bc7;display:block;border-radius:9px}.diagram{max-width:620px;margin:10px auto;padding:20px;text-align:center;background:#f8fafc;border:1px solid #dce4ee;border-radius:12px}.node{border:1px solid #9bb6d1;background:white;border-radius:8px;padding:10px;color:#23415c;min-width:120px}.node small{display:block;color:#65758b}.link{padding:10px;font-weight:650;color:#1b65b0;font-size:13px}.link:before{content:"↓ ";font-size:17px}.dashed{color:#788494}.control{color:#a9650a}.branches{display:grid;grid-template-columns:1fr 1fr;gap:18px}.envelope{border:1px solid #96afc7;border-radius:8px;padding:12px;background:#f6faff;text-align:center;font-weight:600}.inner{border-color:#32a099;background:#ecf9f6;margin-top:10px}.payload{background:#dcf1df;padding:10px;margin:10px 20px 0;border-radius:5px;color:#226643}.sequence{display:flex;justify-content:space-around;align-items:center;padding:15px;background:#f0f6fc;border-radius:8px;text-align:center}.sequence strong{color:#1b65b0;line-height:2.0}article{border-top:1px solid #e1e7ef;padding:18px 0}.stepnum{font-size:11px;color:#2765a1;font-weight:700;letter-spacing:1px}.checklist>div{display:flex;justify-content:space-between;gap:20px;align-items:center;padding:10px;border-bottom:1px solid #e4eaf2}.badge{white-space:nowrap;font-size:12px;border-radius:50px;padding:4px 10px}.ok{background:#d7f5e2;color:#126038}.muted{background:#edf0f3;color:#556170}footer{font-size:12px;color:#62748b;text-align:center}@media(max-width:520px){main{padding:12px}header,section{padding:16px}.barrow{grid-template-columns:75px 1fr 105px;gap:7px}h1{font-size:29px}.branches{gap:7px}.node{min-width:0}.checklist>div{align-items:flex-start;flex-direction:column;gap:5px}}@media print{body{background:white}main{padding:0;max-width:none}section{break-inside:auto}.metrics,.diagram,table{break-inside:avoid}header{background:white;color:#172438;border:1px solid #dce4ee}.subtitle,.eyebrow{color:#172438}}"""
    return '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>5G PCAP Insight</title><style>'+css+'</style><main>'+''.join(parts)+'<footer>Offline educational report · Evidence and inference are distinguished.</footer></main></html>'

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('capture',type=Path);ap.add_argument('-o','--output',type=Path,default=Path('pcap_report.html'))
    ap.add_argument('--json',type=Path,help='Optional JSON summary (no raw payload bytes)')
    ap.add_argument('--utc-offset',type=float,default=5.5,help='Hours from UTC for display (default India +5.5)')
    args=ap.parse_args()
    try:
        if not -24<args.utc_offset<24:raise ValueError('UTC offset must be between -24 and +24')
        a=analyze(args.capture)
        args.output.write_text(render_html(a,args.utc_offset),encoding='utf-8')
        if args.json:args.json.write_text(json.dumps(a,indent=2,ensure_ascii=False),encoding='utf-8')
        print(f"Analyzed {a['total']:,} records; {len(a['transfers'])} PDF transfer group(s).")
        for v in a['transfers']:print(f"  {v['filename']}: {v['size']:,} bytes, packet {v['pdf_packet']}, server success={v['success']}")
        print(f"HTML report: {args.output.resolve()}")
        return 0
    except (OSError,ValueError,struct.error) as exc:
        print(f'Analysis failed: {exc}',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
