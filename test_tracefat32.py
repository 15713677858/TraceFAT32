import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from tracefat32 import Volume, analyze, jpeg_structure

# Small decodable JPEG fixture committed with the source for offline reproduction.
JPEG = (Path(__file__).parent / 'sample.jpg').read_bytes()

def fixture(path, mutate=None):
    clusters=65525; fatsecs=512; first=32+2*fatsecs; total=first+clusters
    data=bytearray(total*512)
    struct.pack_into('<H',data,11,512); data[13]=1; struct.pack_into('<H',data,14,32); data[16]=2
    struct.pack_into('<I',data,32,total); struct.pack_into('<I',data,36,fatsecs); struct.pack_into('<I',data,44,2)
    data[510:512]=b'\x55\xaa'
    for f in (32,32+fatsecs):
        for c,v in ((0,0x0ffffff8),(1,0xffffffff),(2,0x0fffffff),(5,0x0fffffff)):
            struct.pack_into('<I',data,f*512+c*4,v)
    root=first*512
    def ent(slot,name,cl,size,deleted=False):
        p=root+slot*32; data[p:p+11]=name; data[p+11]=0x20
        if deleted: data[p]=0xe5
        struct.pack_into('<H',data,p+26,cl); struct.pack_into('<I',data,p+28,size)
    ent(0,b'REPORT  TXT',3,7,True); ent(1,b'BLOCKED TXT',5,5,True); ent(2,b'LIVE    TXT',5,5)
    data[(first+1)*512:(first+1)*512+7]=b'example'
    data[(first+2)*512:(first+2)*512+len(JPEG)]=JPEG
    if mutate: mutate(data,first,fatsecs)
    path.write_bytes(data)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.image=self.root/'evidence.img'; fixture(self.image)
    def tearDown(self): self.tmp.cleanup()
    def test_recovery_and_jpeg(self):
        before=hashlib.sha256(self.image.read_bytes()).hexdigest(); r=analyze(self.image,self.root/'out')
        self.assertEqual(r['directory_entries'][0]['status'],'candidate_contiguous_unverified')
        self.assertEqual((self.root/'out'/r['directory_entries'][0]['output']).read_bytes(),b'example')
        self.assertEqual(r['directory_entries'][1]['status'],'rejected_allocated_cluster')
        self.assertEqual(len(r['jpeg_candidates']),1)
        self.assertEqual((self.root/'out'/r['jpeg_candidates'][0]['output']).read_bytes(), JPEG)
        self.assertEqual(before,hashlib.sha256(self.image.read_bytes()).hexdigest())
    def test_bad_signature(self):
        b=bytearray(self.image.read_bytes()); b[510]=0
        with self.assertRaises(ValueError): Volume(b)
    def test_truncated(self):
        with self.assertRaises(ValueError): Volume(self.image.read_bytes()[:-1])
    def test_fat_mismatch(self):
        b=bytearray(self.image.read_bytes()); b[(32+512)*512+12]=1
        with self.assertRaises(ValueError): Volume(b)
    def test_existing_output(self):
        (self.root/'out').mkdir()
        with self.assertRaises(FileExistsError): analyze(self.image,self.root/'out')
    def test_jpeg_marker_rejection(self):
        self.assertTrue(jpeg_structure(JPEG)); self.assertFalse(jpeg_structure(b'\xff\xd8junk\xff\xd9'))
    def test_root_cycle(self):
        def alter(d,first,fs):
            for f in (32,32+fs): struct.pack_into('<I',d,f*512+8,2)
            d[first*512:first*512+32]=b'\xe5'+b'A'*31
            for i in range(1,16): d[first*512+i*32]=0xe5
        fixture(self.image,alter)
        with self.assertRaisesRegex(ValueError, 'cyclic'):
            list(Volume(self.image.read_bytes()).root_entries())

    def test_root_chain_across_clusters(self):
        def alter(d, first, fs):
            for f in (32, 32+fs):
                struct.pack_into('<I', d, f*512+8, 6)
                struct.pack_into('<I', d, f*512+24, 0x0fffffff)
            for slot in range(3, 16):
                d[first*512+slot*32] = 0xe5
                d[first*512+slot*32+11] = 0x0f
            target = (first+4)*512
            d[target:target+32] = d[first*512+64:first*512+96]
        fixture(self.image, alter)
        entries = list(Volume(self.image.read_bytes()).root_entries())
        self.assertEqual(entries[-1]['slot'], 16)
        self.assertEqual(entries[-1]['name'], 'LIVE.TXT')

    def test_deleted_out_of_range(self):
        def alter(d, first, fs):
            struct.pack_into('<H', d, first*512+20, 1)
            struct.pack_into('<H', d, first*512+26, 0xffff)
        fixture(self.image, alter)
        result = analyze(self.image, self.root/'out')
        self.assertEqual(result['directory_entries'][0]['status'], 'rejected_out_of_range')

if __name__=='__main__': unittest.main()
