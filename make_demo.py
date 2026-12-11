"""Generate a synthetic FAT32 volume for reproducible demonstrations."""
import argparse
from pathlib import Path
from test_tracefat32 import fixture
p=argparse.ArgumentParser(); p.add_argument('output'); args=p.parse_args()
target=Path(args.output)
if target.exists(): p.error('output already exists')
fixture(target)
print('Synthetic volume created:',target)
