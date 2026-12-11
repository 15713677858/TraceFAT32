"""Read-only FAT32 root directory inspection and conservative recovery."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

def sha(data):
    return hashlib.sha256(data).hexdigest()

class Volume:
    def __init__(self, data):
        self.data = data
        if len(data) < 512 or data[510:512] != b'\x55\xaa':
            raise ValueError('Missing FAT boot signature')
        u16 = lambda p: struct.unpack_from('<H', data, p)[0]
        u32 = lambda p: struct.unpack_from('<I', data, p)[0]
        self.bps, self.spc, self.res, self.nfat = u16(11), data[13], u16(14), data[16]
        self.total, self.fatsz, self.root = u32(32), u32(36), u32(44)
        flags = u16(40)
        if (self.bps not in (512, 1024, 2048, 4096) or self.spc not in (1,2,4,8,16,32,64,128)
            or not self.res or self.nfat not in (1,2) or u16(17) or u16(22)
            or u16(19) or not self.total or not self.fatsz or u16(42) != 0):
            raise ValueError('Unsupported or invalid FAT32 BPB')
        self.first_data = self.res + self.nfat * self.fatsz
        if self.total <= self.first_data or len(data) != self.total * self.bps:
            raise ValueError('Image size or geometry inconsistent with BPB')
        self.count = (self.total-self.first_data)//self.spc
        self.cluster_size = self.bps*self.spc
        if self.count < 65525 or self.count >= 0x0ffffff5 or self.fatsz*self.bps//4 < self.count+2:
            raise ValueError('Invalid FAT32 cluster count or FAT size')
        if not 2 <= self.root < self.count+2:
            raise ValueError('Invalid root cluster')
        active = (flags & 15) if flags & 0x80 else 0
        if active >= self.nfat:
            raise ValueError('Invalid active FAT')
        fats = [data[(self.res+i*self.fatsz)*self.bps:(self.res+(i+1)*self.fatsz)*self.bps] for i in range(self.nfat)]
        if not flags & 0x80 and any(x != fats[0] for x in fats[1:]):
            raise ValueError('Mirrored FAT copies disagree')
        self.fat = fats[active]

    def entry(self, cluster):
        return struct.unpack_from('<I', self.fat, cluster*4)[0] & 0x0fffffff

    def offset(self, cluster):
        if not 2 <= cluster < self.count+2:
            raise ValueError('Cluster out of range')
        return (self.first_data+(cluster-2)*self.spc)*self.bps

    def chain(self, start):
        seen = set()
        while True:
            if start in seen or not 2 <= start < self.count+2:
                raise ValueError('Invalid or cyclic root directory chain')
            seen.add(start)
            yield start
            nxt = self.entry(start)
            if nxt >= 0x0ffffff8:
                return
            start = nxt

    def root_entries(self):
        slot = 0
        for cluster in self.chain(self.root):
            block = self.data[self.offset(cluster):self.offset(cluster)+self.cluster_size]
            for pos in range(0, len(block), 32):
                e = block[pos:pos+32]
                if e[0] == 0:
                    return
                if e[11] == 0x0f or e[11] & 0x18:
                    slot += 1
                    continue
                name = e[:8].decode('ascii', 'replace').rstrip() + ('.'+e[8:11].decode('ascii','replace').rstrip() if e[8:11].strip() else '')
                if e[0] == 0xe5:
                    name = '?' + name[1:]
                yield {'slot': slot, 'name': name, 'deleted': e[0] == 0xe5,
                       'start_cluster': (struct.unpack_from('<H', e, 20)[0]<<16)|struct.unpack_from('<H', e, 26)[0],
                       'size': struct.unpack_from('<I', e, 28)[0]}
                slot += 1

def jpeg_structure(blob):
    # Checks marker framing and required SOF/SOS; does not decode image data.
    if not blob.startswith(b'\xff\xd8') or not blob.endswith(b'\xff\xd9'):
        return False
    i, sof, sos = 2, False, False
    while i < len(blob)-2:
        if blob[i] != 0xff:
            return False
        while i < len(blob) and blob[i] == 0xff: i += 1
        if i >= len(blob): return False
        marker = blob[i]; i += 1
        if marker == 0xd9: return sof and sos and i == len(blob)
        if marker in (0xd8, 0x00) or 0xd0 <= marker <= 0xd7: return False
        if marker == 0x01: continue
        if i+2 > len(blob): return False
        length = int.from_bytes(blob[i:i+2], 'big')
        if length < 2 or i+length > len(blob): return False
        if marker in (0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf): sof = True
        i += length
        if marker == 0xda:
            sos = True
            while i+1 < len(blob):
                if blob[i] != 0xff: i += 1; continue
                j = i+1
                while j < len(blob) and blob[j] == 0xff: j += 1
                if j >= len(blob): return False
                if blob[j] == 0x00 or 0xd0 <= blob[j] <= 0xd7: i = j+1; continue
                break
    return sof and sos and blob[i:i+2] == b'\xff\xd9' and i+2 == len(blob)

def analyze(image, output, max_jpeg=10*1024*1024):
    data = Path(image).read_bytes()
    vol = Volume(data)
    out = Path(output)
    out.mkdir(parents=False, exist_ok=False)
    report = {'tool':'TraceFAT32 1.0', 'evidence_size':len(data), 'evidence_sha256':sha(data),
              'geometry':{'bytes_per_sector':vol.bps,'sectors_per_cluster':vol.spc,'clusters':vol.count,'root_cluster':vol.root},
              'directory_entries':[], 'jpeg_candidates':[], 'limits':['FAT32 volume image only; root short names only', 'Deleted recovery assumes contiguous free clusters; content is unverified', 'JPEG carving scans contiguous free clusters; no image decoding or fragmentation recovery']}
    for e in vol.root_entries():
        if not e['deleted']:
            e['status']='listed_only'
        elif not e['size'] or e['start_cluster'] < 2:
            e['status']='rejected_empty_or_invalid'
        else:
            count = (e['size']+vol.cluster_size-1)//vol.cluster_size
            start = e['start_cluster']
            if start+count > vol.count+2:
                e['status']='rejected_out_of_range'
            elif any(vol.entry(c) != 0 for c in range(start,start+count)):
                e['status']='rejected_allocated_cluster'
            else:
                offset = vol.offset(start); blob = data[offset:offset+e['size']]
                name = 'deleted_%06d.bin' % e['slot']; (out/name).write_bytes(blob)
                e.update(status='candidate_contiguous_unverified',offset=offset,sha256=sha(blob),output=name)
        report['directory_entries'].append(e)
    # Scan independent free runs. Limit candidate search to avoid unbounded JPEGs.
    c = 2
    while c < vol.count+2:
        if vol.entry(c) != 0:
            c += 1; continue
        begin = c
        while c < vol.count+2 and vol.entry(c) == 0: c += 1
        lo, hi = vol.offset(begin), vol.offset(c-1)+vol.cluster_size
        pos = lo
        while pos < hi:
            start = data.find(b'\xff\xd8', pos, hi)
            if start < 0: break
            end = data.find(b'\xff\xd9', start+2, min(hi,start+max_jpeg))
            if end >= 0:
                blob = data[start:end+2]
                if jpeg_structure(blob):
                    name = 'jpeg_%06d.jpg' % len(report['jpeg_candidates'])
                    (out/name).write_bytes(blob)
                    report['jpeg_candidates'].append({'offset':start,'size':len(blob),'sha256':sha(blob),'output':name,'status':'candidate_unverified'})
            pos = start+2
    (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    return report

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image'); p.add_argument('output',help='new output directory')
    args = p.parse_args()
    try:
        result = analyze(args.image,args.output)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except (OSError, ValueError) as exc:
        p.exit(2, 'Error: %s\n' % exc)

if __name__ == '__main__': main()
