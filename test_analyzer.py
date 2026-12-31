"""Small self-contained regression tests; no real capture is bundled."""
import tempfile
import struct
import unittest
from pathlib import Path
from pcap_analyzer import analyze, render_html, stream, Segment

class Tests(unittest.TestCase):
    def test_stream(self):
        s=[Segment(1,0,100,0,b'abc',None),Segment(2,1,100,0,b'abc',None),Segment(3,2,103,0,b'def',None)]
        self.assertEqual(stream(s),(b'abcdef',True))
        self.assertEqual(stream([s[0],Segment(4,2,104,0,b'f',None)]),(b'abc',False))
    def test_pcap_and_pcapng(self):
        # A single Ethernet ARP frame, not a real network capture.
        pkt=bytes(12)+b'\x08\x06'+bytes(28)
        pcap=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack('<IIII',100,1,len(pkt),len(pkt))+pkt
        def block(t,body):
            body+=b'\x00'*((-len(body))%4);length=12+len(body)
            return struct.pack('<II',t,length)+body+struct.pack('<I',length)
        ng=block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))+block(1,struct.pack('<HHI',1,0,65535))+block(6,struct.pack('<IIIII',0,0,100000001,len(pkt),len(pkt))+pkt)
        with tempfile.TemporaryDirectory() as tmp:
            for name,data in [('a.pcap',pcap),('a.pcapng',ng)]:
                p=Path(tmp)/name;p.write_bytes(data);a=analyze(p)
                self.assertEqual(a['total'],1);self.assertEqual(a['protocols'],{'ARP':1})
                self.assertEqual(a['transfers'],[]);self.assertIn('No fully reassembled',render_html(a))

if __name__=='__main__':unittest.main()
